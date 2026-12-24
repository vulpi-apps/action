import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { generateChecksumsFile } from "./checksums.mjs";
import { ActionError } from "./errors.mjs";
import { installVulpiCli } from "./installer.mjs";
import { buildUpdaterManifest, normalizeUpdaterArch, normalizeUpdaterPlatform, readProjectMeta } from "./manifest.mjs";
import { defaultBundleFormatForTarget, isMobileTarget, normalizeActionTarget } from "./targets.mjs";

const VALID_MODES = new Set(["check", "build", "bundle"]);

/**
 * Parse boolean-like GitHub Action string inputs safely.
 * @param {string | boolean | undefined} value
 * @param {boolean} [defaultValue]
 * @returns {boolean}
 */
export function parseBooleanInput(value, defaultValue = false) {
	if (typeof value === "boolean") return value;
	const clean = String(value ?? "").trim().toLowerCase();
	if (!clean) return defaultValue;
	if (clean === "true" || clean === "1" || clean === "yes") return true;
	if (clean === "false" || clean === "0" || clean === "no") return false;
	throw new ActionError("INVALID_INPUT", `Invalid boolean value "${value}". Expected "true" or "false".`);
}

/**
 * Parse comma- or whitespace-separated bundle formats.
 * @param {string | string[] | undefined} raw
 * @returns {string[]}
 */
export function parseBundleFormats(raw) {
	if (Array.isArray(raw)) {
		return raw.map((f) => String(f).trim()).filter(Boolean);
	}
	const list = String(raw ?? "bundle")
		.split(/[,\s]+/)
		.map((f) => f.trim())
		.filter(Boolean);
	return list.length > 0 ? list : ["bundle"];
}

function appendFileIfSet(filePath, line) {
	if (!filePath) return;
	fs.appendFileSync(filePath, `${line}\n`, "utf8");
}

function writeGitHubOutput(outputPath, key, value) {
	if (!outputPath) return;
	const text = String(value ?? "");
	if (text.includes("\n")) {
		const delim = `VULPI_EOF_${Date.now()}`;
		fs.appendFileSync(outputPath, `${key}<<${delim}\n${text}\n${delim}\n`, "utf8");
	} else {
		fs.appendFileSync(outputPath, `${key}=${text}\n`, "utf8");
	}
}

function copyDirContents(srcDir, destDir) {
	if (!fs.existsSync(srcDir) || !fs.statSync(srcDir).isDirectory()) return;
	fs.mkdirSync(destDir, { recursive: true });
	for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
		const srcPath = path.join(srcDir, entry.name);
		const destPath = path.join(destDir, entry.name);
		if (entry.isDirectory()) {
			if (entry.name === "staging" || entry.name === "stage" || entry.name.endsWith("-stage")) continue;
			copyDirContents(srcPath, destPath);
		} else if (entry.isFile()) {
			fs.copyFileSync(srcPath, destPath);
		}
	}
}

/**
 * Collect built/bundled outputs from `<projectDir>/target/{release,bundle,package,mobile}` into `artifactsDir`.
 * @param {string} projectDir
 * @param {string} artifactsDir
 */
export function collectArtifacts(projectDir, artifactsDir) {
	fs.rmSync(artifactsDir, { recursive: true, force: true });
	fs.mkdirSync(artifactsDir, { recursive: true });

	const releaseDir = path.join(projectDir, "target", "release");
	const bundleDir = path.join(projectDir, "target", "bundle");
	const packageDir = path.join(projectDir, "target", "package");
	const mobileDir = path.join(projectDir, "target", "mobile");

	if (fs.existsSync(packageDir)) {
		copyDirContents(packageDir, artifactsDir);
	}
	if (fs.existsSync(bundleDir)) {
		copyDirContents(bundleDir, path.join(artifactsDir, "bundle"));
	}
	if (fs.existsSync(releaseDir)) {
		copyDirContents(releaseDir, path.join(artifactsDir, "release"));
	}
	if (fs.existsSync(mobileDir)) {
		copyDirContents(mobileDir, path.join(artifactsDir, "mobile"));
	}
	return artifactsDir;
}

function runCommand(command, args, options = {}) {
	const runSync = options.spawnSyncFn ?? spawnSync;
	const res = runSync(command, args, {
		cwd: options.cwd,
		env: options.env ?? process.env,
		stdio: options.stdio ?? "inherit",
		encoding: "utf8",
		shell: Boolean(options.shell),
	});
	if (res.error) {
		throw new ActionError(
			"COMMAND_FAILED",
			`Failed to execute "${command}": ${res.error.message}`,
		);
	}
	if (res.status !== 0) {
		throw new ActionError(
			"COMMAND_FAILED",
			`Command "${[command, ...args].join(" ")}" exited with code ${res.status}.`,
			{ exitCode: res.status },
		);
	}
	return res;
}

/**
 * Execute the complete Vulpi GitHub Action workflow.
 * @param {Record<string, unknown>} rawOptions
 */
export async function runAction(rawOptions = {}) {
	const mode = String(rawOptions.mode ?? "build").trim().toLowerCase();
	if (!VALID_MODES.has(mode)) {
		throw new ActionError(
			"INVALID_INPUT",
			`Invalid mode "${mode}". Supported modes: check, build, bundle.`,
		);
	}

	const projectPath = path.resolve(String(rawOptions.projectPath ?? ".").trim() || ".");
	if (!fs.existsSync(projectPath) || !fs.statSync(projectPath).isDirectory()) {
		throw new ActionError("INVALID_INPUT", `Project path does not exist or is not a directory: "${projectPath}".`);
	}

	const target = normalizeActionTarget(rawOptions.target);
	const rawFormats = rawOptions.bundleFormats;
	const parsedFormats = parseBundleFormats(rawFormats);
	const bundleFormats =
		isMobileTarget(target) && (rawFormats === undefined || String(rawFormats).trim() === "" || String(rawFormats).trim() === "bundle")
			? [defaultBundleFormatForTarget(target)]
			: parsedFormats;
	const frontendBuildCommand = String(rawOptions.frontendBuildCommand ?? "").trim();
	const generateUpdater = parseBooleanInput(rawOptions.generateUpdaterManifest, false);
	const signingKeyEnv = String(rawOptions.signingKeyEnv ?? "").trim();
	const buildFromSource = parseBooleanInput(rawOptions.buildFromSource, false);
	const env = rawOptions.env ?? process.env;
	const spawnSyncFn = rawOptions.spawnSyncFn ?? spawnSync;

	const installFn = rawOptions.installVulpiCliFn ?? installVulpiCli;
	const installed = await installFn({
		vulpiVersion: String(rawOptions.vulpiVersion ?? "latest"),
		buildFromSource,
		githubToken: rawOptions.githubToken ? String(rawOptions.githubToken) : env.GITHUB_TOKEN,
		cacheDir: rawOptions.cacheDir ? String(rawOptions.cacheDir) : undefined,
		verifyAttestation: rawOptions.verifyAttestation,
		explicitSha256: rawOptions.explicitSha256 ? String(rawOptions.explicitSha256) : undefined,
		fallbackOnMissingAsset: rawOptions.fallbackOnMissingAsset,
		platform: rawOptions.platform,
		arch: rawOptions.arch,
		fetchFn: rawOptions.fetchFn,
		spawnSyncFn,
	});

	appendFileIfSet(env.GITHUB_PATH, installed.binDir);

	if (frontendBuildCommand) {
		runCommand(frontendBuildCommand, [], {
			cwd: projectPath,
			env,
			shell: true,
			spawnSyncFn,
		});
	}

	if (mode === "check") {
		runCommand(installed.binaryPath, ["check", "."], {
			cwd: projectPath,
			env,
			spawnSyncFn,
		});
	} else if (mode === "build") {
		const buildArgs = target === "auto" ? ["build", "."] : ["build", "--target", target, "."];
		runCommand(installed.binaryPath, buildArgs, {
			cwd: projectPath,
			env,
			spawnSyncFn,
		});
	} else if (mode === "bundle") {
		if (!isMobileTarget(target)) {
			const buildArgs = target === "auto" ? ["build", "."] : ["build", "--target", target, "."];
			runCommand(installed.binaryPath, buildArgs, {
				cwd: projectPath,
				env,
				spawnSyncFn,
			});
		}
		for (const fmt of bundleFormats) {
			const args = fmt === "bundle" ? ["bundle", "."] : ["bundle", "--format", fmt, "."];
			runCommand(installed.binaryPath, args, {
				cwd: projectPath,
				env,
				spawnSyncFn,
			});
		}
	}

	const artifactsDir = path.join(projectPath, "target", "artifacts");
	collectArtifacts(projectPath, artifactsDir);
	const { checksumsPath, entries } = generateChecksumsFile(artifactsDir);

	let updaterManifestPath = "";
	if (generateUpdater) {
		let signingKeyHex = "";
		if (signingKeyEnv) {
			signingKeyHex = String(env[signingKeyEnv] ?? "").trim();
			if (!signingKeyHex) {
				throw new ActionError(
					"SIGNING_KEY_MISSING",
					`signing-key-env was set to "${signingKeyEnv}", but environment variable "${signingKeyEnv}" is unset or empty.`,
				);
			}
		}

		const meta = readProjectMeta(projectPath);
		const manifestPlatform = normalizeUpdaterPlatform(
			rawOptions.updaterPlatform ||
				(target !== "auto" && !isMobileTarget(target) ? target : rawOptions.platform ?? process.platform),
		);
		const manifestArch = normalizeUpdaterArch(rawOptions.updaterArch || rawOptions.arch || process.arch);
		const ttlRaw = String(rawOptions.updaterTtl ?? "").trim();
		const ttlSec = ttlRaw ? Number.parseInt(ttlRaw, 10) : undefined;
		if (ttlRaw && (!Number.isInteger(ttlSec) || ttlSec <= 0)) {
			throw new ActionError("INVALID_INPUT", `Invalid updater-ttl "${ttlRaw}". Expected a positive integer number of seconds.`);
		}

		const manifest = buildUpdaterManifest({
			version: meta.version,
			artifacts: entries,
			channel: String(rawOptions.updaterChannel ?? "stable"),
			baseUrl: String(rawOptions.updaterBaseUrl ?? ""),
			githubRepository: env.GITHUB_REPOSITORY,
			signingKeyHex,
			platform: manifestPlatform,
			arch: manifestArch,
			ttlSec,
			vulpiBinary: installed.binaryPath,
			spawnSyncFn,
		});
		const manifestJson = `${JSON.stringify(manifest, null, 2)}\n`;
		updaterManifestPath = path.join(artifactsDir, "updater-manifest.json");
		fs.writeFileSync(updaterManifestPath, manifestJson, "utf8");
		if (manifest.platform && manifest.arch) {
			const perTargetPath = path.join(artifactsDir, `updater-manifest-${manifest.platform}-${manifest.arch}.json`);
			fs.writeFileSync(perTargetPath, manifestJson, "utf8");
		}
	}

	const outputFile = env.GITHUB_OUTPUT;
	writeGitHubOutput(outputFile, "artifacts-dir", artifactsDir);
	writeGitHubOutput(outputFile, "checksums-path", checksumsPath);
	writeGitHubOutput(outputFile, "updater-manifest-path", updaterManifestPath);
	writeGitHubOutput(outputFile, "vulpi-binary", installed.binaryPath);
	writeGitHubOutput(outputFile, "vulpi-version", installed.version);

	return {
		mode,
		projectPath,
		installed,
		artifactsDir,
		checksumsPath,
		updaterManifestPath,
		artifacts: entries,
	};
}
