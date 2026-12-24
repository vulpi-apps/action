import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { sha256Buffer } from "./checksums.mjs";
import { ActionError } from "./errors.mjs";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const TOKEN_RE = /^[A-Za-z0-9._-]+$/;

export const UPDATER_MANIFEST_FORMAT_V1 = 1;
export const UPDATER_MANIFEST_FORMAT_V2 = 2;
export const DEFAULT_UPDATER_TTL_SEC = 30 * 24 * 60 * 60;
export const DEFAULT_MAX_CLOCK_SKEW_SEC = 300;

/**
 * Normalize a platform string into Vulpi's updater manifest vocabulary
 * (`linux`, `darwin`, `windows`).
 * @param {string | undefined} raw
 * @returns {string}
 */
export function normalizeUpdaterPlatform(raw) {
	const clean = String(raw ?? "").trim().toLowerCase();
	if (clean === "linux") return "linux";
	if (clean === "darwin" || clean === "macos" || clean === "osx") return "darwin";
	if (clean === "windows" || clean === "win32" || clean === "win") return "windows";
	return clean;
}

/**
 * Normalize a CPU architecture string into Vulpi's updater manifest vocabulary
 * (`x86_64`, `aarch64`).
 * @param {string | undefined} raw
 * @returns {string}
 */
export function normalizeUpdaterArch(raw) {
	const clean = String(raw ?? "").trim().toLowerCase();
	if (clean === "x86_64" || clean === "x64" || clean === "amd64") return "x86_64";
	if (clean === "aarch64" || clean === "arm64") return "aarch64";
	return clean;
}

/**
 * Extract a quoted or bare field from `v.mod` content.
 * @param {string} content
 * @param {string} field
 * @returns {string}
 */
export function parseVmodField(content, field) {
	const prefix = `${field}:`;
	for (const rawLine of String(content ?? "").split(/\r?\n/)) {
		const trimmed = rawLine.trim();
		if (!trimmed.startsWith(prefix)) continue;
		const rest = trimmed.slice(prefix.length).trim();
		if (rest.length >= 2 && (rest[0] === "'" || rest[0] === '"')) {
			const quote = rest[0];
			const end = rest.indexOf(quote, 1);
			if (end !== -1) {
				return rest.slice(1, end);
			}
		}
		if (rest.length > 0) {
			return rest.split(/[ \t,]/)[0];
		}
	}
	return "";
}

/**
 * Read project metadata (`name`, `version`, `description`) from `vulpi.config.json` and/or `v.mod`.
 * @param {string} projectDir
 */
export function readProjectMeta(projectDir) {
	const absDir = path.resolve(projectDir);
	let name = "";
	let version = "";
	let description = "";

	const configPath = path.join(absDir, "vulpi.config.json");
	if (fs.existsSync(configPath)) {
		try {
			const cfg = JSON.parse(fs.readFileSync(configPath, "utf8"));
			if (typeof cfg?.name === "string" && cfg.name.trim()) name = cfg.name.trim();
			if (typeof cfg?.version === "string" && cfg.version.trim()) version = cfg.version.trim();
			if (typeof cfg?.description === "string" && cfg.description.trim()) description = cfg.description.trim();
		} catch (err) {
			throw new ActionError(
				"MANIFEST_ERROR",
				`Invalid JSON in "${configPath}": ${err instanceof Error ? err.message : String(err)}`,
			);
		}
	}

	const vmodPath = path.join(absDir, "v.mod");
	if (fs.existsSync(vmodPath)) {
		const vmod = fs.readFileSync(vmodPath, "utf8");
		if (!name) name = parseVmodField(vmod, "name");
		if (!version) version = parseVmodField(vmod, "version");
		if (!description) description = parseVmodField(vmod, "description");
	}

	return {
		name: name || path.basename(absDir),
		version: version || "0.1.0",
		description,
	};
}

/**
 * Return the ADR-0008 v2 canonical signed payload matching `vulpi/updater/updater.v:canonical_payload_v2`.
 * @param {{ version: string, sha256: string, channel: string, platform: string, arch: string, url: string, issued_at: number, expires_at: number }} manifest
 * @returns {string}
 */
export function canonicalUpdaterPayloadV2(manifest) {
	const sha = String(manifest.sha256 ?? "").trim().toLowerCase();
	return (
		`vulpi-update-manifest-v2\n` +
		`version=${manifest.version}\n` +
		`sha256=${sha}\n` +
		`channel=${manifest.channel}\n` +
		`platform=${manifest.platform}\n` +
		`arch=${manifest.arch}\n` +
		`url=${manifest.url}\n` +
		`issued_at=${manifest.issued_at}\n` +
		`expires_at=${manifest.expires_at}\n`
	);
}

/**
 * Return the ADR-0008 canonical signed payload matching `vulpi/updater/updater.v:canonical_payload`.
 * Dispatches to v2 when `manifest.format_version === 2` and legacy v1 otherwise.
 * @param {{ format_version?: number, version: string, sha256: string, channel: string, platform?: string, arch?: string, url?: string, issued_at?: number, expires_at?: number }} manifest
 * @returns {string}
 */
export function canonicalUpdaterPayload(manifest) {
	if (manifest.format_version === UPDATER_MANIFEST_FORMAT_V2) {
		return canonicalUpdaterPayloadV2(manifest);
	}
	const sha = String(manifest.sha256 ?? "").trim().toLowerCase();
	return `vulpi-update-manifest-v1\nversion=${manifest.version}\nsha256=${sha}\nchannel=${manifest.channel}\n`;
}

/**
 * Validate a manifest's v2 required fields matching `vulpi/updater/updater.v:validate_v2`.
 * @param {Record<string, any>} manifest
 */
function validateManifestForSigning(manifest) {
	if (!SEMVER_RE.test(String(manifest.version ?? ""))) {
		throw new ActionError("MANIFEST_ERROR", `Update version "${manifest.version}" is not valid SemVer.`);
	}
	const url = String(manifest.url ?? "");
	if (!url.startsWith("https://") || url.length <= "https://".length) {
		throw new ActionError("MANIFEST_ERROR", `Update url "${url}" must use https://.`);
	}
	const sha = String(manifest.sha256 ?? "").trim();
	if (!sha) {
		throw new ActionError("MANIFEST_ERROR", "Update sha256 must not be empty.");
	}
	if (manifest.format_version === UPDATER_MANIFEST_FORMAT_V2) {
		for (const [field, val] of [
			["channel", manifest.channel],
			["platform", manifest.platform],
			["arch", manifest.arch],
		]) {
			const s = String(val ?? "");
			if (!s || !TOKEN_RE.test(s)) {
				throw new ActionError(
					"MANIFEST_ERROR",
					`Update ${field} "${s}" must be a non-empty token of letters, digits, ".", "_" and "-" in a v2 manifest.`,
				);
			}
		}
		for (let i = 0; i < url.length; i += 1) {
			const code = url.charCodeAt(i);
			if (code <= 0x20 || code === 0x7f) {
				throw new ActionError("MANIFEST_ERROR", "Update url must not contain whitespace or control characters.");
			}
		}
		if (!Number.isInteger(manifest.issued_at) || manifest.issued_at <= 0) {
			throw new ActionError("MANIFEST_ERROR", "Update issued_at must be a positive Unix timestamp in a v2 manifest.");
		}
		if (!Number.isInteger(manifest.expires_at) || manifest.expires_at <= manifest.issued_at) {
			throw new ActionError("MANIFEST_ERROR", "Update expires_at must be greater than issued_at in a v2 manifest.");
		}
	}
}

/**
 * Split a `platforms` map key such as `linux-x86_64` into `[platform, arch]`.
 * @param {string} key
 * @returns {[string, string]}
 */
export function splitPlatformKey(key) {
	const idx = String(key ?? "").indexOf("-");
	if (idx <= 0 || idx >= key.length - 1) {
		throw new ActionError("MANIFEST_ERROR", `Platform key "${key}" must look like <platform>-<arch>.`);
	}
	return [key.slice(0, idx), key.slice(idx + 1)];
}

/**
 * Derive the 16-hex-char `key_id` for a 32-byte raw Ed25519 public key.
 * @param {Uint8Array} rawPublicKey32
 * @returns {string}
 */
export function deriveKeyIdFromPublicKeyRaw(rawPublicKey32) {
	if (!(rawPublicKey32 instanceof Uint8Array) || rawPublicKey32.byteLength !== 32) {
		throw new ActionError("MANIFEST_ERROR", "Ed25519 public key must be exactly 32 bytes.");
	}
	return sha256Buffer(rawPublicKey32).slice(0, 16);
}

function parseEd25519PrivateKey(privateKeyHex) {
	const cleanHex = String(privateKeyHex ?? "").trim();
	if (!/^[0-9a-fA-F]+$/.test(cleanHex)) {
		throw new ActionError("MANIFEST_ERROR", "Ed25519 private key must be valid hex.");
	}
	const raw = Buffer.from(cleanHex, "hex");
	if (raw.byteLength !== 32 && raw.byteLength !== 64) {
		throw new ActionError(
			"MANIFEST_ERROR",
			`Ed25519 private key must be a 32-byte seed or 64-byte private key, got ${raw.byteLength} bytes.`,
		);
	}
	const seed = raw.subarray(0, 32);
	const privateKey = crypto.createPrivateKey({
		key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
		format: "der",
		type: "pkcs8",
	});
	const spkiDer = crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" });
	const rawPublicKey = spkiDer.subarray(spkiDer.length - 32);
	const keyId = deriveKeyIdFromPublicKeyRaw(rawPublicKey);
	return { privateKey, keyId };
}

/**
 * Sign an ADR-0008 updater manifest (v2 or legacy v1) with a hex-encoded 32-byte Ed25519 seed or 64-byte private key.
 * Also signs every entry in `manifest.platforms` when present, matching `vulpi/updater/keys.v`.
 * @param {Record<string, any>} manifest
 * @param {string} privateKeyHex
 */
export function signUpdaterManifest(manifest, privateKeyHex) {
	validateManifestForSigning(manifest);
	const { privateKey, keyId } = parseEd25519PrivateKey(privateKeyHex);
	const payload = canonicalUpdaterPayload(manifest);
	const sig = crypto.sign(null, Buffer.from(payload, "utf8"), privateKey);

	const signed = {
		...manifest,
		key_id: keyId,
		signature: sig.toString("base64"),
	};

	if (manifest.platforms && typeof manifest.platforms === "object" && !Array.isArray(manifest.platforms)) {
		const signedPlatforms = {};
		for (const [platKey, entry] of Object.entries(manifest.platforms)) {
			if (!entry || typeof entry !== "object") {
				throw new ActionError("MANIFEST_ERROR", `Platform entry "${platKey}" must be a JSON object.`);
			}
			const [plat, arch] = splitPlatformKey(platKey);
			const entryChannel =
				typeof entry.channel === "string" && entry.channel.trim() ? entry.channel.trim() : manifest.channel;
			const entryManifest = {
				version: manifest.version,
				url: entry.url,
				sha256: String(entry.sha256 ?? "").trim().toLowerCase(),
				channel: entryChannel,
				format_version: manifest.format_version,
				...(manifest.format_version === UPDATER_MANIFEST_FORMAT_V2
					? {
							platform: plat,
							arch,
							issued_at: entry.issued_at ?? manifest.issued_at,
							expires_at: entry.expires_at ?? manifest.expires_at,
						}
					: {}),
			};
			validateManifestForSigning(entryManifest);
			const entrySig = crypto.sign(null, Buffer.from(canonicalUpdaterPayload(entryManifest), "utf8"), privateKey);
			signedPlatforms[platKey] = {
				...entry,
				sha256: entryManifest.sha256,
				channel: entryChannel,
				key_id: keyId,
				signature: entrySig.toString("base64"),
				...(manifest.format_version === UPDATER_MANIFEST_FORMAT_V2
					? {
							platform: plat,
							arch,
							issued_at: entryManifest.issued_at,
							expires_at: entryManifest.expires_at,
						}
					: {}),
			};
		}
		signed.platforms = signedPlatforms;
	}

	return signed;
}

/**
 * Sign an updater manifest by delegating to `vulpi update sign --manifest-format 2`
 * when a compatible `vulpi` CLI binary is available, falling back to `signUpdaterManifest`
 * when no binary is supplied or an older binary does not support `--manifest-format`.
 * Private key material is written to a mode-0600 temp file and deleted before return.
 * @param {Record<string, any>} manifest
 * @param {string} privateKeyHex
 * @param {{ vulpiBinary?: string, ttlSec?: number, spawnSyncFn?: typeof spawnSync }} [options]
 */
export function signUpdaterManifestWithCli(manifest, privateKeyHex, options = {}) {
	const vulpiBinary = String(options.vulpiBinary ?? "").trim();
	if (!vulpiBinary) {
		return signUpdaterManifest(manifest, privateKeyHex);
	}
	const runSync = options.spawnSyncFn ?? spawnSync;
	const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vulpi-action-sign-"));
	try {
		const inPath = path.join(tmpDir, "unsigned.json");
		const outPath = path.join(tmpDir, "signed.json");
		const keyPath = path.join(tmpDir, "signing.key");
		fs.writeFileSync(inPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
		fs.writeFileSync(keyPath, `${String(privateKeyHex).trim()}\n`, { encoding: "utf8", mode: 0o600 });

		const args = ["update", "sign", "--manifest", inPath, "--key", keyPath, "--out", outPath];
		if (manifest.format_version === UPDATER_MANIFEST_FORMAT_V2) {
			args.push("--manifest-format", "2");
			if (Number.isInteger(options.ttlSec) && options.ttlSec > 0 && !manifest.expires_at) {
				args.push("--ttl", String(options.ttlSec));
			}
		}

		const res = runSync(vulpiBinary, args, { encoding: "utf8" });
		if (res.error) {
			return signUpdaterManifest(manifest, privateKeyHex);
		}
		if (res.status !== 0) {
			const combined = `${res.stderr ?? ""}\n${res.stdout ?? ""}`;
			if (/unknown flag.*--manifest-format|unknown command.*update/i.test(combined)) {
				return signUpdaterManifest(manifest, privateKeyHex);
			}
			throw new ActionError(
				"MANIFEST_ERROR",
				`vulpi update sign exited with code ${res.status}: ${combined.trim()}`,
			);
		}
		const signedRaw = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : String(res.stdout ?? "");
		return JSON.parse(signedRaw);
	} finally {
		fs.rmSync(tmpDir, { recursive: true, force: true });
	}
}

/**
 * Verify an ADR-0008 updater manifest signature against a hex-encoded 32-byte raw Ed25519 public key.
 * Rejects legacy v1 manifests by default unless `options.allowLegacy` is true (matching `vulpi.updater`).
 * @param {Record<string, any>} manifest
 * @param {string} publicKeyHex
 * @param {{ allowLegacy?: boolean, channel?: string, platform?: string, arch?: string, now?: number, maxClockSkewSec?: number, maxValiditySec?: number }} [options]
 * @returns {boolean}
 */
export function verifyUpdaterManifestSignature(manifest, publicKeyHex, options = {}) {
	const cleanPubHex = String(publicKeyHex ?? "").trim();
	if (!/^[0-9a-fA-F]{64}$/.test(cleanPubHex)) {
		return false;
	}
	const isV2 = manifest?.format_version === UPDATER_MANIFEST_FORMAT_V2;
	if (!isV2) {
		if (manifest?.format_version && manifest.format_version !== UPDATER_MANIFEST_FORMAT_V1) {
			return false;
		}
		if (!options.allowLegacy) {
			return false;
		}
	}

	const rawPub = Buffer.from(cleanPubHex, "hex");
	const expectedKeyId = deriveKeyIdFromPublicKeyRaw(rawPub);
	const pubKey = crypto.createPublicKey({
		key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]),
		format: "der",
		type: "spki",
	});

	const verifyOne = (targetManifest) => {
		try {
			validateManifestForSigning(targetManifest);
		} catch {
			return false;
		}
		if (targetManifest.key_id !== expectedKeyId || typeof targetManifest.signature !== "string") {
			return false;
		}
		if (options.channel && targetManifest.channel !== options.channel) {
			return false;
		}
		if (isV2) {
			if (options.platform && targetManifest.platform !== options.platform) {
				return false;
			}
			if (options.arch && targetManifest.arch !== options.arch) {
				return false;
			}
		}
		const sig = Buffer.from(targetManifest.signature, "base64");
		const payload = canonicalUpdaterPayload(targetManifest);
		if (!crypto.verify(null, Buffer.from(payload, "utf8"), pubKey, sig)) {
			return false;
		}
		if (isV2) {
			const now = options.now ?? Math.floor(Date.now() / 1000);
			const skew = options.maxClockSkewSec ?? DEFAULT_MAX_CLOCK_SKEW_SEC;
			if (now >= targetManifest.expires_at) return false;
			if (targetManifest.issued_at > now + skew) return false;
			if (options.maxValiditySec > 0 && targetManifest.expires_at - targetManifest.issued_at > options.maxValiditySec) {
				return false;
			}
		}
		return true;
	};

	if (isV2 && options.platform && options.arch) {
		if (manifest.platform === options.platform && manifest.arch === options.arch) {
			return verifyOne(manifest);
		}
		const key = `${options.platform}-${options.arch}`;
		const entry = manifest.platforms?.[key];
		if (!entry || typeof entry !== "object") {
			return false;
		}
		return verifyOne({
			version: manifest.version,
			url: entry.url,
			sha256: entry.sha256,
			channel: entry.channel || manifest.channel,
			key_id: entry.key_id,
			signature: entry.signature,
			format_version: UPDATER_MANIFEST_FORMAT_V2,
			platform: options.platform,
			arch: options.arch,
			issued_at: entry.issued_at ?? manifest.issued_at,
			expires_at: entry.expires_at ?? manifest.expires_at,
		});
	}

	if (!verifyOne(manifest)) {
		return false;
	}

	if (manifest.platforms && typeof manifest.platforms === "object") {
		for (const [platKey, entry] of Object.entries(manifest.platforms)) {
			if (!entry || typeof entry !== "object") return false;
			let plat = "";
			let arch = "";
			try {
				[plat, arch] = splitPlatformKey(platKey);
			} catch {
				return false;
			}
			const ok = verifyOne({
				version: manifest.version,
				url: entry.url,
				sha256: entry.sha256,
				channel: entry.channel || manifest.channel,
				key_id: entry.key_id,
				signature: entry.signature,
				format_version: manifest.format_version,
				...(isV2
					? {
							platform: plat,
							arch,
							issued_at: entry.issued_at ?? manifest.issued_at,
							expires_at: entry.expires_at ?? manifest.expires_at,
						}
					: {}),
			});
			if (!ok) return false;
		}
	}

	return true;
}

const IGNORED_ARTIFACT_RE =
	/(?:^|\/)(?:SHA256SUMS|updater-manifest[^/]*\.json|[^/]+-sbom\.(?:cdx|spdx)\.json|manifest\.json|WebView2Loader\.dll|MicrosoftEdgeWebview2Setup\.exe|Uninstall\.exe)$/i;
const IGNORED_ARTIFACT_EXTS = [
	".sha256",
	".sha256sum",
	".sig",
	".asc",
	".json",
	".desktop",
	".png",
	".svg",
	".xpm",
	".ico",
	".icns",
	".manifest",
	".plist",
	".dll",
	".pdb",
	".txt",
	".md",
];

function isNonUpdaterMetadataFile(relPath) {
	const norm = String(relPath ?? "").replace(/\\/g, "/");
	if (IGNORED_ARTIFACT_RE.test(norm)) return true;
	if (norm.includes("/resources/") || norm.startsWith("resources/")) return true;
	if (norm.includes("/share/") || norm.startsWith("share/")) return true;
	const lower = norm.toLowerCase();
	return IGNORED_ARTIFACT_EXTS.some((ext) => lower.endsWith(ext));
}

function isWindowsInstallerExe(relPath) {
	const base = path.posix.basename(String(relPath ?? "").replace(/\\/g, "/")).toLowerCase();
	return base.endsWith("-setup.exe") || base.includes("installer") || base === "uninstall.exe";
}

/**
 * Infer `{ platform, arch }` from an artifact path or explicit metadata, falling back
 * to caller-provided defaults.
 * @param {{ path: string, platform?: string, arch?: string }} entry
 * @param {{ platform?: string, arch?: string }} [fallback]
 * @returns {{ platform: string, arch: string }}
 */
export function inferArtifactTarget(entry, fallback = {}) {
	const norm = String(entry?.path ?? "").replace(/\\/g, "/").toLowerCase();
	let platform = normalizeUpdaterPlatform(entry?.platform);
	let arch = normalizeUpdaterArch(entry?.arch);

	if (!platform) {
		if (norm.includes("darwin") || norm.includes("macos") || norm.includes(".app/") || norm.endsWith(".dmg") || norm.endsWith(".pkg")) {
			platform = "darwin";
		} else if (norm.includes("windows") || norm.includes("win32") || norm.includes("win64") || norm.endsWith(".exe") || norm.endsWith(".msi")) {
			platform = "windows";
		} else if (norm.includes("linux") || norm.endsWith(".appimage") || norm.endsWith(".deb") || norm.endsWith(".rpm")) {
			platform = "linux";
		}
	}

	if (!arch) {
		if (norm.includes("aarch64") || norm.includes("arm64")) {
			arch = "aarch64";
		} else if (norm.includes("x86_64") || norm.includes("amd64") || norm.includes("x64")) {
			arch = "x86_64";
		}
	}

	return {
		platform: platform || normalizeUpdaterPlatform(fallback.platform ?? process.platform),
		arch: arch || normalizeUpdaterArch(fallback.arch ?? process.arch),
	};
}

/**
 * Score an artifact for in-place updater installability on `platform`.
 * Lower score is better. Directly swappable binaries / AppImages / `.app` archives
 * are always preferred over OS package installers (`.deb`, `.rpm`, `.dmg`, `.msi`, `*-setup.exe`).
 * @param {string} relPath
 * @param {string} platform
 * @returns {number}
 */
function scoreUpdaterArtifact(relPath, platform) {
	const norm = String(relPath ?? "").replace(/\\/g, "/");
	const lower = norm.toLowerCase();
	const base = path.posix.basename(lower);
	const hasExt = base.includes(".");

	if (platform === "linux") {
		if (lower.endsWith(".appimage")) return 0;
		if (lower.startsWith("release/") && !hasExt) return 1;
		if (lower.startsWith("bundle/bin/") && !hasExt) return 2;
		if (!hasExt) return 3;
		if (lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) return 4;
		if (lower.endsWith(".zip")) return 5;
		if (lower.endsWith(".deb")) return 20;
		if (lower.endsWith(".rpm")) return 21;
		return 30;
	}

	if (platform === "darwin") {
		if (lower.endsWith(".app.tar.gz") || lower.endsWith(".app.tgz")) return 0;
		if (lower.endsWith(".app.zip")) return 1;
		if (lower.startsWith("release/") && !hasExt) return 2;
		if (lower.includes(".app/contents/macos/")) return 3;
		if (lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) return 4;
		if (lower.endsWith(".zip")) return 5;
		if (!hasExt) return 6;
		if (lower.endsWith(".dmg")) return 20;
		if (lower.endsWith(".pkg")) return 21;
		return 30;
	}

	if (platform === "windows") {
		if (lower.endsWith(".exe") && !isWindowsInstallerExe(lower)) {
			if (lower.startsWith("release/")) return 0;
			if (lower.startsWith("bundle/")) return 1;
			return 2;
		}
		if (lower.endsWith(".zip")) return 3;
		if (lower.endsWith(".tar.gz")) return 4;
		if (lower.endsWith(".exe") && isWindowsInstallerExe(lower)) return 20;
		if (lower.endsWith(".msi")) return 21;
		return 30;
	}

	if (lower.endsWith(".appimage")) return 0;
	if (lower.startsWith("release/")) return 1;
	if (lower.endsWith(".tar.gz") || lower.endsWith(".zip")) return 5;
	return 20;
}

/**
 * Select the best updater-installable artifact entry for `target` from checksums entries.
 * Prefers artifacts `vulpi.updater` can actually swap (binary, AppImage, `.app` archive)
 * over package installers (`.deb`, `.rpm`, `.dmg`, `.pkg`, `.msi`, `*-setup.exe`).
 * @param {Array<{ path: string, sha256: string, size?: number, platform?: string, arch?: string }>} entries
 * @param {{ platform?: string, arch?: string }} [target]
 */
export function selectPrimaryArtifact(entries, target = {}) {
	if (!Array.isArray(entries) || entries.length === 0) {
		throw new ActionError(
			"MANIFEST_ERROR",
			"Cannot generate updater manifest: no built or bundled artifact files were found.",
		);
	}
	const platform = normalizeUpdaterPlatform(target.platform ?? process.platform);
	const candidates = entries.filter((e) => !isNonUpdaterMetadataFile(e.path));
	const pool = candidates.length > 0 ? candidates : entries;

	const scored = [...pool].sort((a, b) => {
		const sDiff = scoreUpdaterArtifact(a.path, platform) - scoreUpdaterArtifact(b.path, platform);
		if (sDiff !== 0) return sDiff;
		return a.path.localeCompare(b.path);
	});
	return scored[0];
}

function resolveBaseUrl(options, version) {
	let baseUrl = String(options.baseUrl ?? "").trim().replace(/\/+$/, "");
	if (!baseUrl && options.githubRepository) {
		baseUrl = `https://github.com/${options.githubRepository}/releases/download/v${version}`;
	}
	if (!baseUrl) {
		throw new ActionError(
			"MANIFEST_ERROR",
			"Cannot determine HTTPS download URL for updater manifest: set `updater-base-url` or run inside GitHub Actions with GITHUB_REPOSITORY.",
		);
	}
	if (!baseUrl.startsWith("https://") || baseUrl.length <= "https://".length) {
		throw new ActionError(
			"MANIFEST_ERROR",
			`Updater manifest URL "${baseUrl}" must use https:// (ADR-0008 fail-closed HTTPS requirement).`,
		);
	}
	return baseUrl;
}

function artifactDownloadUrl(entry, baseUrl) {
	if (typeof entry.url === "string" && entry.url.trim()) {
		return entry.url.trim();
	}
	const filename = path.posix.basename(String(entry.path).replace(/\\/g, "/"));
	return `${baseUrl}/${encodeURIComponent(filename)}`;
}

/**
 * Build (and optionally Ed25519-sign) an ADR-0008 v2 updater manifest.
 * Supports single-target artifacts and multi-target matrix builds (`platforms` map).
 * @param {{
 *   version: string,
 *   artifacts: Array<{ path: string, sha256: string, url?: string, platform?: string, arch?: string, size?: number }>,
 *   channel?: string,
 *   baseUrl?: string,
 *   githubRepository?: string,
 *   signingKeyHex?: string,
 *   platform?: string,
 *   arch?: string,
 *   formatVersion?: number,
 *   now?: number,
 *   ttlSec?: number,
 *   vulpiBinary?: string,
 *   spawnSyncFn?: typeof spawnSync,
 * }} options
 */
export function buildUpdaterManifest(options) {
	const version = String(options.version ?? "").replace(/^v/, "").trim();
	if (!SEMVER_RE.test(version)) {
		throw new ActionError(
			"MANIFEST_ERROR",
			`Update manifest version "${options.version}" is not valid SemVer (MAJOR.MINOR.PATCH).`,
		);
	}
	const channel = String(options.channel ?? "stable").trim() || "stable";
	const formatVersion = options.formatVersion ?? UPDATER_MANIFEST_FORMAT_V2;
	if (formatVersion !== UPDATER_MANIFEST_FORMAT_V1 && formatVersion !== UPDATER_MANIFEST_FORMAT_V2) {
		throw new ActionError("MANIFEST_ERROR", `Unsupported updater manifest format_version: ${formatVersion}.`);
	}

	const baseUrl = resolveBaseUrl(options, version);
	const defaultPlatform = normalizeUpdaterPlatform(options.platform ?? process.platform);
	const defaultArch = normalizeUpdaterArch(options.arch ?? process.arch);

	// Group artifacts by target when entries carry explicit target metadata or distinct target hints.
	const candidates = Array.isArray(options.artifacts) ? options.artifacts : [];
	if (candidates.length === 0) {
		throw new ActionError(
			"MANIFEST_ERROR",
			"Cannot generate updater manifest: no built or bundled artifact files were found.",
		);
	}

	const filtered = candidates.filter((e) => !isNonUpdaterMetadataFile(e.path));
	const pool = filtered.length > 0 ? filtered : candidates;

	const grouped = new Map();
	for (const entry of pool) {
		const target = inferArtifactTarget(entry, { platform: defaultPlatform, arch: defaultArch });
		const key = `${target.platform}-${target.arch}`;
		if (!grouped.has(key)) {
			grouped.set(key, []);
		}
		grouped.get(key).push(entry);
	}

	const issuedAt = Number.isInteger(options.now) && options.now > 0 ? options.now : Math.floor(Date.now() / 1000);
	const ttlSec = Number.isInteger(options.ttlSec) && options.ttlSec > 0 ? options.ttlSec : DEFAULT_UPDATER_TTL_SEC;
	const expiresAt = issuedAt + ttlSec;

	// Choose the primary target (prefer explicit platform-arch if present, else sorted first).
	const preferredKey = `${defaultPlatform}-${defaultArch}`;
	const sortedKeys = [...grouped.keys()].sort();
	const primaryKey = grouped.has(preferredKey) ? preferredKey : sortedKeys[0];
	const [primaryPlatform, primaryArch] = splitPlatformKey(primaryKey);
	const primary = selectPrimaryArtifact(grouped.get(primaryKey), {
		platform: primaryPlatform,
		arch: primaryArch,
	});

	const manifest = {
		version,
		url: artifactDownloadUrl(primary, baseUrl),
		sha256: String(primary.sha256).trim().toLowerCase(),
		channel,
		...(formatVersion === UPDATER_MANIFEST_FORMAT_V2
			? {
					format_version: UPDATER_MANIFEST_FORMAT_V2,
					platform: primaryPlatform,
					arch: primaryArch,
					issued_at: issuedAt,
					expires_at: expiresAt,
				}
			: {}),
	};

	if (sortedKeys.length > 1) {
		const platforms = {};
		for (const key of sortedKeys) {
			const [plat, arch] = splitPlatformKey(key);
			const chosen = selectPrimaryArtifact(grouped.get(key), { platform: plat, arch });
			platforms[key] = {
				url: artifactDownloadUrl(chosen, baseUrl),
				sha256: String(chosen.sha256).trim().toLowerCase(),
				channel,
				...(formatVersion === UPDATER_MANIFEST_FORMAT_V2
					? {
							platform: plat,
							arch,
							issued_at: issuedAt,
							expires_at: expiresAt,
						}
					: {}),
				...(Number.isInteger(chosen.size) ? { size: chosen.size } : {}),
			};
		}
		manifest.platforms = platforms;
	}

	if (options.signingKeyHex && options.signingKeyHex.trim()) {
		return signUpdaterManifestWithCli(manifest, options.signingKeyHex.trim(), {
			vulpiBinary: options.vulpiBinary,
			ttlSec,
			spawnSyncFn: options.spawnSyncFn,
		});
	}
	return manifest;
}

/**
 * Merge per-target v2 updater manifests (produced by separate matrix jobs) into a
 * single combined v2 manifest with a `platforms` table. Preserves existing valid
 * per-target signatures or re-signs with `options.signingKeyHex` when provided.
 * @param {Array<Record<string, any>>} manifests
 * @param {{ signingKeyHex?: string, vulpiBinary?: string, spawnSyncFn?: typeof spawnSync }} [options]
 */
export function mergeUpdaterManifests(manifests, options = {}) {
	if (!Array.isArray(manifests) || manifests.length === 0) {
		throw new ActionError("MANIFEST_ERROR", "Cannot merge updater manifests: input list is empty.");
	}
	const sorted = [...manifests].sort((a, b) => {
		const ka = `${a.platform ?? ""}-${a.arch ?? ""}`;
		const kb = `${b.platform ?? ""}-${b.arch ?? ""}`;
		return ka.localeCompare(kb);
	});
	const first = sorted[0];
	const version = String(first.version ?? "").trim();
	const channel = String(first.channel ?? "stable").trim();

	const platforms = {};
	for (const m of sorted) {
		if (m.version !== version) {
			throw new ActionError(
				"MANIFEST_ERROR",
				`Cannot merge updater manifests with mismatched versions ("${m.version}" vs "${version}").`,
			);
		}
		if (m.channel !== channel) {
			throw new ActionError(
				"MANIFEST_ERROR",
				`Cannot merge updater manifests with mismatched channels ("${m.channel}" vs "${channel}").`,
			);
		}
		if (m.format_version !== UPDATER_MANIFEST_FORMAT_V2) {
			throw new ActionError(
				"MANIFEST_ERROR",
				`Cannot merge non-v2 manifest (got format_version=${m.format_version}).`,
			);
		}
		const key = `${m.platform}-${m.arch}`;
		platforms[key] = {
			url: m.url,
			sha256: String(m.sha256).trim().toLowerCase(),
			channel: m.channel,
			platform: m.platform,
			arch: m.arch,
			issued_at: m.issued_at,
			expires_at: m.expires_at,
			...(m.key_id ? { key_id: m.key_id } : {}),
			...(m.signature ? { signature: m.signature } : {}),
		};
	}

	const combined = {
		version: first.version,
		url: first.url,
		sha256: String(first.sha256).trim().toLowerCase(),
		channel: first.channel,
		format_version: UPDATER_MANIFEST_FORMAT_V2,
		platform: first.platform,
		arch: first.arch,
		issued_at: first.issued_at,
		expires_at: first.expires_at,
		...(first.key_id ? { key_id: first.key_id } : {}),
		...(first.signature ? { signature: first.signature } : {}),
		platforms,
	};

	if (options.signingKeyHex && options.signingKeyHex.trim()) {
		return signUpdaterManifestWithCli(combined, options.signingKeyHex.trim(), {
			vulpiBinary: options.vulpiBinary,
			spawnSyncFn: options.spawnSyncFn,
		});
	}
	return combined;
}
