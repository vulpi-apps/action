import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { sha256Buffer } from "./checksums.mjs";
import { ActionError } from "./errors.mjs";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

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
 * Return the ADR-0008 canonical signed payload matching `vulpi/updater/updater.v`.
 * @param {{ version: string, sha256: string, channel: string }} manifest
 * @returns {string}
 */
export function canonicalUpdaterPayload(manifest) {
	const sha = String(manifest.sha256 ?? "").trim().toLowerCase();
	return `vulpi-update-manifest-v1\nversion=${manifest.version}\nsha256=${sha}\nchannel=${manifest.channel}\n`;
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

/**
 * Sign an ADR-0008 updater manifest with a hex-encoded 32-byte Ed25519 seed or 64-byte private key.
 * @param {{ version: string, url: string, sha256: string, channel: string }} manifest
 * @param {string} privateKeyHex
 */
export function signUpdaterManifest(manifest, privateKeyHex) {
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
	const payload = canonicalUpdaterPayload(manifest);
	const sig = crypto.sign(null, Buffer.from(payload, "utf8"), privateKey);

	return {
		...manifest,
		key_id: keyId,
		signature: sig.toString("base64"),
	};
}

/**
 * Verify an ADR-0008 updater manifest signature against a hex-encoded 32-byte raw Ed25519 public key.
 * @param {{ version: string, url: string, sha256: string, channel: string, key_id?: string, signature?: string }} manifest
 * @param {string} publicKeyHex
 * @returns {boolean}
 */
export function verifyUpdaterManifestSignature(manifest, publicKeyHex) {
	const cleanPubHex = String(publicKeyHex ?? "").trim();
	if (!/^[0-9a-fA-F]{64}$/.test(cleanPubHex)) {
		return false;
	}
	const rawPub = Buffer.from(cleanPubHex, "hex");
	const expectedKeyId = deriveKeyIdFromPublicKeyRaw(rawPub);
	if (manifest.key_id !== expectedKeyId || typeof manifest.signature !== "string") {
		return false;
	}
	const pubKey = crypto.createPublicKey({
		key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]),
		format: "der",
		type: "spki",
	});
	const sig = Buffer.from(manifest.signature, "base64");
	const payload = canonicalUpdaterPayload(manifest);
	return crypto.verify(null, Buffer.from(payload, "utf8"), pubKey, sig);
}

const ARTIFACT_PRIORITY = [".deb", ".appimage", ".rpm", ".dmg", ".pkg", ".msi", ".exe", ".apk", ".aab", ".ipa", ".tar.gz", ".zip"];

/**
 * Select the primary distributable artifact entry from checksums entries.
 * @param {Array<{ path: string, sha256: string, size?: number }>} entries
 */
export function selectPrimaryArtifact(entries) {
	if (!Array.isArray(entries) || entries.length === 0) {
		throw new ActionError(
			"MANIFEST_ERROR",
			"Cannot generate updater manifest: no built or bundled artifact files were found.",
		);
	}
	const scored = [...entries].sort((a, b) => {
		const score = (rel) => {
			const lower = rel.toLowerCase();
			for (let i = 0; i < ARTIFACT_PRIORITY.length; i += 1) {
				if (lower.endsWith(ARTIFACT_PRIORITY[i])) return i;
			}
			return ARTIFACT_PRIORITY.length;
		};
		const sDiff = score(a.path) - score(b.path);
		if (sDiff !== 0) return sDiff;
		return a.path.localeCompare(b.path);
	});
	return scored[0];
}

/**
 * Build (and optionally Ed25519-sign) an ADR-0008 updater manifest.
 * @param {{ version: string, artifacts: Array<{ path: string, sha256: string }>, channel?: string, baseUrl?: string, githubRepository?: string, signingKeyHex?: string }} options
 */
export function buildUpdaterManifest(options) {
	const version = String(options.version ?? "").replace(/^v/, "").trim();
	if (!SEMVER_RE.test(version)) {
		throw new ActionError(
			"MANIFEST_ERROR",
			`Update manifest version "${options.version}" is not valid SemVer (MAJOR.MINOR.PATCH).`,
		);
	}
	const channel = (options.channel ?? "stable").trim() || "stable";
	const primary = selectPrimaryArtifact(options.artifacts);

	let baseUrl = (options.baseUrl ?? "").trim().replace(/\/+$/, "");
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

	const filename = path.posix.basename(primary.path.replace(/\\/g, "/"));
	const manifest = {
		version,
		url: `${baseUrl}/${encodeURIComponent(filename)}`,
		sha256: primary.sha256.toLowerCase(),
		channel,
	};

	if (options.signingKeyHex && options.signingKeyHex.trim()) {
		return signUpdaterManifest(manifest, options.signingKeyHex.trim());
	}
	return manifest;
}
