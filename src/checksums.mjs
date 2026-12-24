import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { ActionError } from "./errors.mjs";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

/**
 * Compute lowercase hex SHA-256 of a Buffer/Uint8Array.
 * @param {Uint8Array} data
 * @returns {string}
 */
export function sha256Buffer(data) {
	return crypto.createHash("sha256").update(data).digest("hex");
}

/**
 * Compute lowercase hex SHA-256 of a file on disk.
 * @param {string} filePath
 * @returns {string}
 */
export function sha256File(filePath) {
	const hash = crypto.createHash("sha256");
	const fd = fs.openSync(filePath, "r");
	try {
		const buf = Buffer.allocUnsafe(64 * 1024);
		while (true) {
			const bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
			if (bytesRead === 0) break;
			hash.update(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead));
		}
		return hash.digest("hex");
	} finally {
		fs.closeSync(fd);
	}
}

/**
 * Parse a `SHA256SUMS` or `.sha256` file into a Map of filename -> lowercase SHA-256 hex.
 * Supports `<hex>  <path>`, `<hex> *<path>`, `<hex> <path>`, or a single bare `<hex>` line.
 * @param {string} text
 * @returns {Map<string, string>}
 */
export function parseChecksumsText(text) {
	const map = new Map();
	for (const rawLine of String(text ?? "").split(/\r?\n/)) {
		const line = rawLine.trim();
		if (!line || line.startsWith("#")) continue;
		const match = line.match(/^([0-9a-fA-F]{64})(?:\s+[*]?(.+))?$/);
		if (!match) continue;
		const digest = match[1].toLowerCase();
		if (!match[2]) {
			map.set("__default__", digest);
			continue;
		}
		const cleanName = match[2].trim().replace(/^\.\//, "");
		map.set(cleanName, digest);
		const base = path.posix.basename(cleanName.replace(/\\/g, "/"));
		if (!map.has(base)) {
			map.set(base, digest);
		}
	}
	return map;
}

/**
 * Extract lowercase 64-hex SHA-256 from GitHub Releases `asset.digest` (`"sha256:..."`).
 * @param {string | undefined | null} digestField
 * @returns {string | null}
 */
export function parseGitHubDigest(digestField) {
	if (typeof digestField !== "string") return null;
	const trimmed = digestField.trim();
	const match = trimmed.match(/^sha256:([0-9a-fA-F]{64})$/);
	return match ? match[1].toLowerCase() : null;
}

/**
 * Resolve the expected SHA-256 digest for a release asset using:
 *   1. Explicit user-supplied `explicitSha256`
 *   2. Sidecar `<asset.name>.sha256` / `<asset.name>.sha256sum`
 *   3. Release-wide `SHA256SUMS` / `SHA256SUMS.txt` / `checksums.txt`
 *   4. GitHub Releases API `asset.digest`
 * @param {{ asset: { name: string, digest?: string }, releaseAssets?: Array<{ name: string, browser_download_url: string }>, fetchTextFn?: (url: string) => Promise<string>, explicitSha256?: string }} options
 * @returns {Promise<{ sha256: string, source: string } | null>}
 */
export async function resolveExpectedSha256(options) {
	const { asset, releaseAssets = [], fetchTextFn, explicitSha256 } = options;

	if (explicitSha256 && explicitSha256.trim()) {
		const clean = explicitSha256.trim().toLowerCase();
		if (!SHA256_HEX_RE.test(clean)) {
			throw new ActionError(
				"INVALID_INPUT",
				`Invalid SHA-256 digest "${explicitSha256}": expected 64 hexadecimal characters.`,
			);
		}
		return { sha256: clean, source: "input" };
	}

	if (fetchTextFn && releaseAssets.length > 0) {
		const sidecarNames = [`${asset.name}.sha256`, `${asset.name}.sha256sum`];
		for (const sidecarName of sidecarNames) {
			const sidecar = releaseAssets.find((a) => a.name === sidecarName);
			if (sidecar) {
				const text = await fetchTextFn(sidecar.browser_download_url);
				const parsed = parseChecksumsText(text);
				const found = parsed.get(asset.name) ?? parsed.get("__default__");
				if (found) {
					return { sha256: found, source: sidecarName };
				}
			}
		}

		const sumNames = ["SHA256SUMS", "SHA256SUMS.txt", "checksums.txt"];
		for (const sumName of sumNames) {
			const sumAsset = releaseAssets.find((a) => a.name === sumName);
			if (sumAsset) {
				const text = await fetchTextFn(sumAsset.browser_download_url);
				const parsed = parseChecksumsText(text);
				const found = parsed.get(asset.name);
				if (found) {
					return { sha256: found, source: sumName };
				}
			}
		}
	}

	const apiDigest = parseGitHubDigest(asset?.digest);
	if (apiDigest) {
		return { sha256: apiDigest, source: "github-release-digest" };
	}

	return null;
}

/**
 * Verify that `filePath` matches `expectedHex` (SHA-256).
 * Uses constant-time equality and throws `ActionError("CHECKSUM_MISMATCH")` on mismatch.
 * @param {string} filePath
 * @param {string} expectedHex
 * @returns {string} Verified lowercase SHA-256 hex digest
 */
export function verifyFileSha256(filePath, expectedHex) {
	const normalizedExpected = String(expectedHex ?? "").trim().toLowerCase();
	if (!SHA256_HEX_RE.test(normalizedExpected)) {
		throw new ActionError(
			"CHECKSUM_UNAVAILABLE",
			`Expected SHA-256 digest for "${filePath}" is missing or malformed (${String(expectedHex)}).`,
		);
	}
	const actual = sha256File(filePath);
	const expectedBuf = Buffer.from(normalizedExpected, "hex");
	const actualBuf = Buffer.from(actual, "hex");
	if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
		throw new ActionError(
			"CHECKSUM_MISMATCH",
			`SHA-256 verification failed for "${path.basename(filePath)}": expected ${normalizedExpected}, got ${actual}.`,
			{ filePath, expected: normalizedExpected, actual },
		);
	}
	return actual;
}

function collectFilesRecursive(rootDir, currentDir, excludeNames, out) {
	const entries = fs.readdirSync(currentDir, { withFileTypes: true });
	for (const entry of entries) {
		const fullPath = path.join(currentDir, entry.name);
		if (entry.isDirectory()) {
			collectFilesRecursive(rootDir, fullPath, excludeNames, out);
		} else if (entry.isFile()) {
			const relPosix = path.relative(rootDir, fullPath).split(path.sep).join("/");
			if (
				!excludeNames.has(entry.name) &&
				!excludeNames.has(relPosix) &&
				!/^updater-manifest-[^/]+\.json$/.test(entry.name)
			) {
				out.push({ fullPath, relPosix });
			}
		}
	}
}

/**
 * Generate a deterministic `SHA256SUMS` file covering all files in `artifactsDir`.
 * @param {string} artifactsDir
 * @param {string} [outputPath]
 * @param {{ exclude?: string[] }} [options]
 */
export function generateChecksumsFile(artifactsDir, outputPath = path.join(artifactsDir, "SHA256SUMS"), options = {}) {
	if (!fs.existsSync(artifactsDir) || !fs.statSync(artifactsDir).isDirectory()) {
		throw new ActionError("MANIFEST_ERROR", `Artifacts directory does not exist: "${artifactsDir}".`);
	}
	const excludeNames = new Set([
		path.basename(outputPath),
		"SHA256SUMS",
		"updater-manifest.json",
		...(options.exclude ?? []),
	]);
	const files = [];
	collectFilesRecursive(artifactsDir, artifactsDir, excludeNames, files);
	files.sort((a, b) => a.relPosix.localeCompare(b.relPosix));

	const entries = files.map((file) => ({
		path: file.relPosix,
		fullPath: file.fullPath,
		sha256: sha256File(file.fullPath),
		size: fs.statSync(file.fullPath).size,
	}));

	const content = entries.map((e) => `${e.sha256}  ${e.path}\n`).join("");
	fs.mkdirSync(path.dirname(outputPath), { recursive: true });
	fs.writeFileSync(outputPath, content, "utf8");
	return { checksumsPath: outputPath, entries };
}
