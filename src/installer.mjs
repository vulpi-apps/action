import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { extractBinaryFromArchive } from "./archive.mjs";
import { shouldVerifyAttestation, parseVerifyAttestationMode, verifyArchiveAttestation } from "./attestation.mjs";
import { resolveExpectedSha256, verifyFileSha256 } from "./checksums.mjs";
import { ActionError } from "./errors.mjs";
import { normalizeVulpiTag, resolveHostTarget, selectReleaseAsset } from "./targets.mjs";

const DEFAULT_VULPI_REPO = "vulpi-apps/vulpi";

/**
 * Fetch JSON from GitHub Releases API with clear diagnostics on errors/rate-limits.
 * @param {string} url
 * @param {{ token?: string, fetchFn?: typeof fetch }} [options]
 */
export async function fetchGitHubJson(url, options = {}) {
	const fetchFn = options.fetchFn ?? globalThis.fetch;
	const headers = {
		Accept: "application/vnd.github+json",
		"User-Agent": "vulpi-apps-action",
	};
	if (options.token) {
		headers.Authorization = `Bearer ${options.token}`;
	}
	const res = await fetchFn(url, { headers });
	if (!res.ok) {
		const body = await res.text().catch(() => "");
		throw new ActionError(
			res.status === 404 ? "ASSET_NOT_FOUND" : "NETWORK_ERROR",
			`GitHub API request failed (${res.status} ${res.statusText}) for ${url}${body ? `: ${body.slice(0, 240)}` : ""}`,
			{ status: res.status, url },
		);
	}
	return res.json();
}

/**
 * Download text from a release asset URL.
 * @param {string} url
 * @param {{ token?: string, fetchFn?: typeof fetch }} [options]
 * @returns {Promise<string>}
 */
export async function fetchTextAsset(url, options = {}) {
	const fetchFn = options.fetchFn ?? globalThis.fetch;
	const headers = { "User-Agent": "vulpi-apps-action" };
	if (options.token) {
		headers.Authorization = `Bearer ${options.token}`;
	}
	const res = await fetchFn(url, { headers, redirect: "follow" });
	if (!res.ok) {
		throw new ActionError(
			"NETWORK_ERROR",
			`Failed to download "${url}" (${res.status} ${res.statusText}).`,
			{ status: res.status, url },
		);
	}
	return res.text();
}

/**
 * Download a binary/archive file to `destPath`.
 * @param {string} url
 * @param {string} destPath
 * @param {{ token?: string, fetchFn?: typeof fetch }} [options]
 */
export async function downloadToFile(url, destPath, options = {}) {
	const fetchFn = options.fetchFn ?? globalThis.fetch;
	const headers = { "User-Agent": "vulpi-apps-action" };
	if (options.token) {
		headers.Authorization = `Bearer ${options.token}`;
	}
	const res = await fetchFn(url, { headers, redirect: "follow" });
	if (!res.ok) {
		throw new ActionError(
			"NETWORK_ERROR",
			`Failed to download release asset "${url}" (${res.status} ${res.statusText}).`,
			{ status: res.status, url },
		);
	}
	const buf = Buffer.from(await res.arrayBuffer());
	fs.mkdirSync(path.dirname(destPath), { recursive: true });
	fs.writeFileSync(destPath, buf);
	return destPath;
}

function linkVulpiModule(repoDir, homeDir, platform) {
	const vmodulesDir = path.join(homeDir, ".vmodules");
	fs.mkdirSync(vmodulesDir, { recursive: true });
	const linkPath = path.join(vmodulesDir, "vulpi");
	try {
		fs.lstatSync(linkPath);
		return;
	} catch {
		// Does not exist yet
	}
	if (platform === "win32") {
		fs.symlinkSync(repoDir, linkPath, "junction");
	} else {
		fs.symlinkSync(repoDir, linkPath, "dir");
	}
}

/**
 * Build the native `vulpi` CLI from `vulpi-apps/vulpi` source using `v`.
 * @param {{ ref: string, repo?: string, cacheDir: string, target: { slug: string, binaryName: string }, platform?: string, homeDir?: string, spawnSyncFn?: typeof spawnSync }} options
 */
export function buildVulpiFromSource(options) {
	const platform = options.platform ?? process.platform;
	const homeDir = options.homeDir ?? os.homedir();
	const runSync = options.spawnSyncFn ?? spawnSync;
	const repo = options.repo ?? DEFAULT_VULPI_REPO;
	const ref = options.ref && options.ref !== "latest" ? options.ref : "main";

	const vCheck = runSync("v", ["version"], { encoding: "utf8" });
	if (vCheck.status !== 0) {
		throw new ActionError(
			"SOURCE_BUILD_FAILED",
			`Cannot build vulpi CLI from source: V compiler ("v") is not available on PATH. Set v-version or ensure V is installed before running vulpi-apps/action.`,
		);
	}

	const safeRef = ref.replace(/[^A-Za-z0-9._-]/g, "_");
	const sourceBase = path.join(options.cacheDir, "source", safeRef);
	const repoDir = path.join(sourceBase, "repo");
	fs.rmSync(repoDir, { recursive: true, force: true });
	fs.mkdirSync(sourceBase, { recursive: true });

	const cloneArgs = ["clone", "--depth", "1"];
	if (ref !== "HEAD") {
		cloneArgs.push("--branch", ref);
	}
	cloneArgs.push(`https://github.com/${repo}.git`, repoDir);
	const cloneRes = runSync("git", cloneArgs, { encoding: "utf8" });
	if (cloneRes.status !== 0) {
		throw new ActionError(
			"SOURCE_BUILD_FAILED",
			`Failed to clone ${repo}@${ref}: ${cloneRes.stderr || cloneRes.error?.message || `exit ${cloneRes.status}`}`,
		);
	}

	linkVulpiModule(repoDir, homeDir, platform);

	const destDir = path.join(sourceBase, options.target.slug);
	fs.mkdirSync(destDir, { recursive: true });
	const outBin = path.join(destDir, options.target.binaryName);

	const buildArgs = ["-no-parallel"];
	if (platform === "darwin") {
		buildArgs.push("-cc", "clang");
	} else {
		buildArgs.push("-cc", "gcc");
	}
	buildArgs.push("-o", outBin, path.join(repoDir, "cmd", "vulpi"));

	const buildRes = runSync("v", buildArgs, {
		cwd: repoDir,
		encoding: "utf8",
		env: { ...process.env, VJOBS: "1" },
	});
	if (buildRes.status !== 0 || !fs.existsSync(outBin)) {
		throw new ActionError(
			"SOURCE_BUILD_FAILED",
			`Failed to compile cmd/vulpi from ${repo}@${ref}: ${buildRes.stderr || buildRes.stdout || buildRes.error?.message || `exit ${buildRes.status}`}`,
		);
	}
	if (platform !== "win32") {
		fs.chmodSync(outBin, 0o755);
	}
	return {
		binaryPath: outBin,
		binDir: destDir,
		version: ref,
		source: "source",
		target: options.target.slug,
	};
}

/**
 * Install the `vulpi` CLI binary from GitHub Releases (with SHA-256 verification)
 * or fall back to building from `vulpi-apps/vulpi` source when `buildFromSource` is true
 * or when no release asset exists for the host target yet.
 * @param {{ vulpiVersion?: string, buildFromSource?: boolean, fallbackOnMissingAsset?: boolean, requireChecksum?: boolean, explicitSha256?: string, verifyAttestation?: "auto" | "true" | "false", githubToken?: string, repo?: string, cacheDir?: string, platform?: string, arch?: string, libc?: "glibc" | "musl" | null, targetOverride?: string, fetchFn?: typeof fetch, spawnSyncFn?: typeof spawnSync, homeDir?: string }} [options]
 */
export async function installVulpiCli(options = {}) {
	const platform = options.platform ?? process.platform;
	const arch = options.arch ?? process.arch;
	const target = resolveHostTarget({
		platform,
		arch,
		libc: options.libc,
		targetOverride: options.targetOverride,
	});

	const repo = options.repo ?? DEFAULT_VULPI_REPO;
	const requestedTag = normalizeVulpiTag(options.vulpiVersion ?? "latest");
	const cacheDir =
		options.cacheDir ??
		path.join(process.env.RUNNER_TOOL_CACHE || os.tmpdir(), "vulpi-action-cache");
	const buildFromSource = Boolean(options.buildFromSource);
	const fallbackOnMissingAsset = options.fallbackOnMissingAsset ?? true;
	const requireChecksum = options.requireChecksum ?? true;

	if (buildFromSource) {
		return buildVulpiFromSource({
			ref: requestedTag === "latest" ? "main" : requestedTag,
			repo,
			cacheDir,
			target,
			platform,
			homeDir: options.homeDir,
			spawnSyncFn: options.spawnSyncFn,
		});
	}

	const apiBase = `https://api.github.com/repos/${repo}/releases`;
	const releaseUrl =
		requestedTag === "latest" ? `${apiBase}/latest` : `${apiBase}/tags/${encodeURIComponent(requestedTag)}`;

	const release = await fetchGitHubJson(releaseUrl, {
		token: options.githubToken,
		fetchFn: options.fetchFn,
	});
	const resolvedTag = release?.tag_name || requestedTag;
	const asset = selectReleaseAsset(release, target);

	if (!asset) {
		const available = (release?.assets ?? []).map((a) => a.name).join(", ") || "(none)";
		if (fallbackOnMissingAsset) {
			return buildVulpiFromSource({
				ref: resolvedTag === "latest" ? "main" : resolvedTag,
				repo,
				cacheDir,
				target,
				platform,
				homeDir: options.homeDir,
				spawnSyncFn: options.spawnSyncFn,
			});
		}
		throw new ActionError(
			"ASSET_NOT_FOUND",
			`No Vulpi CLI release asset found for target "${target.slug}" in ${repo} release "${resolvedTag}". Available assets: ${available}.`,
			{ target: target.slug, tag: resolvedTag, availableAssets: (release?.assets ?? []).map((a) => a.name) },
		);
	}

	const expected = await resolveExpectedSha256({
		asset,
		releaseAssets: release.assets ?? [],
		fetchTextFn: (url) => fetchTextAsset(url, { token: options.githubToken, fetchFn: options.fetchFn }),
		explicitSha256: options.explicitSha256,
	});
	if (!expected && requireChecksum) {
		throw new ActionError(
			"CHECKSUM_UNAVAILABLE",
			`No SHA-256 digest or SHA256SUMS asset found for "${asset.name}" in ${repo} release "${resolvedTag}". Refusing unverified binary download.`,
			{ asset: asset.name, tag: resolvedTag },
		);
	}

	const downloadStage = fs.mkdtempSync(path.join(os.tmpdir(), "vulpi-dl-"));
	try {
		const archivePath = path.join(downloadStage, asset.name);
		await downloadToFile(asset.browser_download_url, archivePath, {
			token: options.githubToken,
			fetchFn: options.fetchFn,
		});

		let verifiedSha256 = null;
		if (expected) {
			verifiedSha256 = verifyFileSha256(archivePath, expected.sha256);
		}

		// Checksums published next to the archive prove integrity only; build
		// provenance additionally proves the archive came from the release workflow.
		const attestationMode = parseVerifyAttestationMode(options.verifyAttestation);
		let attestationVerified = false;
		if (shouldVerifyAttestation(attestationMode, release)) {
			verifyArchiveAttestation({
				archivePath,
				repo,
				token: options.githubToken,
				spawnSyncFn: options.spawnSyncFn,
			});
			attestationVerified = true;
		}

		const binDir = path.join(cacheDir, "releases", resolvedTag, target.slug);
		const binaryPath = extractBinaryFromArchive(archivePath, binDir, target.binaryName, { platform });

		return {
			binaryPath,
			binDir,
			version: resolvedTag,
			source: "release",
			assetName: asset.name,
			sha256: verifiedSha256,
			checksumSource: expected?.source ?? null,
			attestationVerified,
			target: target.slug,
		};
	} finally {
		fs.rmSync(downloadStage, { recursive: true, force: true });
	}
}
