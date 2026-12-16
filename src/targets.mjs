import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { ActionError } from "./errors.mjs";

export const VALID_ACTION_TARGETS = Object.freeze(["auto", "linux", "macos", "windows", "android", "ios", "ios-sim"]);

export const MOBILE_ACTION_TARGETS = Object.freeze(["android", "ios", "ios-sim"]);

/**
 * Normalize and validate the `target` action input (`auto`, desktop OS, or mobile target).
 * @param {string | undefined} rawTarget
 * @returns {string}
 */
export function normalizeActionTarget(rawTarget) {
	const clean = String(rawTarget ?? "auto").trim().toLowerCase();
	if (!clean || clean === "auto" || clean === "desktop") {
		return "auto";
	}
	if (!VALID_ACTION_TARGETS.includes(clean)) {
		throw new ActionError(
			"INVALID_INPUT",
			`Invalid target "${rawTarget}". Supported targets: ${VALID_ACTION_TARGETS.join(", ")}.`,
		);
	}
	return clean;
}

/**
 * Report whether `target` is a mobile build/bundle target (`android`, `ios`, `ios-sim`).
 * @param {string} target
 * @returns {boolean}
 */
export function isMobileTarget(target) {
	return MOBILE_ACTION_TARGETS.includes(target);
}

/**
 * Return the default `vulpi bundle --format` for `target`.
 * @param {string} target
 * @returns {string}
 */
export function defaultBundleFormatForTarget(target) {
	if (target === "android") return "apk";
	if (target === "ios-sim") return "ios-app";
	if (target === "ios") return "ipa";
	return "bundle";
}

export const SUPPORTED_TARGETS = Object.freeze({
	"linux-x86_64": Object.freeze({
		slug: "linux-x86_64",
		platform: "linux",
		arch: "x64",
		libc: "glibc",
		binaryName: "vulpi",
		aliases: ["linux-x86_64", "linux-x64", "linux-amd64", "x86_64-unknown-linux-gnu"],
		preferredArchiveExts: [".tar.gz", ".tgz", ".zip"],
	}),
	"linux-arm64": Object.freeze({
		slug: "linux-arm64",
		platform: "linux",
		arch: "arm64",
		libc: "glibc",
		binaryName: "vulpi",
		aliases: ["linux-arm64", "linux-aarch64", "aarch64-unknown-linux-gnu"],
		preferredArchiveExts: [".tar.gz", ".tgz", ".zip"],
	}),
	"darwin-x86_64": Object.freeze({
		slug: "darwin-x86_64",
		platform: "darwin",
		arch: "x64",
		libc: null,
		binaryName: "vulpi",
		aliases: ["darwin-x86_64", "darwin-x64", "macos-x86_64", "macos-x64", "x86_64-apple-darwin"],
		preferredArchiveExts: [".tar.gz", ".tgz", ".zip"],
	}),
	"darwin-arm64": Object.freeze({
		slug: "darwin-arm64",
		platform: "darwin",
		arch: "arm64",
		libc: null,
		binaryName: "vulpi",
		aliases: ["darwin-arm64", "macos-arm64", "macos-aarch64", "aarch64-apple-darwin"],
		preferredArchiveExts: [".tar.gz", ".tgz", ".zip"],
	}),
	"windows-x86_64": Object.freeze({
		slug: "windows-x86_64",
		platform: "win32",
		arch: "x64",
		libc: null,
		binaryName: "vulpi.exe",
		aliases: ["windows-x86_64", "win32-x64", "windows-x64", "windows-amd64", "x86_64-pc-windows-msvc"],
		preferredArchiveExts: [".zip", ".tar.gz", ".tgz"],
	}),
	"windows-arm64": Object.freeze({
		slug: "windows-arm64",
		platform: "win32",
		arch: "arm64",
		libc: null,
		binaryName: "vulpi.exe",
		aliases: ["windows-arm64", "win32-arm64", "windows-aarch64", "aarch64-pc-windows-msvc"],
		preferredArchiveExts: [".zip", ".tar.gz", ".tgz"],
	}),
});

const PLATFORM_ARCH_TO_TARGET = Object.freeze({
	"linux:x64": "linux-x86_64",
	"linux:arm64": "linux-arm64",
	"darwin:x64": "darwin-x86_64",
	"darwin:arm64": "darwin-arm64",
	"win32:x64": "windows-x86_64",
	"win32:arm64": "windows-arm64",
});

/**
 * Detect whether the Linux host uses glibc or musl.
 * @param {{ platform?: string, env?: Record<string, string | undefined>, fsImpl?: typeof fs, getReport?: () => unknown, spawnSyncFn?: typeof spawnSync | null }} [options]
 * @returns {"glibc" | "musl" | null}
 */
export function detectLinuxLibc(options = {}) {
	const platform = options.platform ?? process.platform;
	if (platform !== "linux") {
		return null;
	}
	const env = options.env ?? process.env;
	const override = env?.VULPI_LIBC?.trim().toLowerCase();
	if (override === "glibc" || override === "musl") {
		return override;
	}

	const getReport =
		options.getReport ??
		(() => {
			try {
				return process.report?.getReport?.();
			} catch {
				return null;
			}
		});
	const report = getReport?.();
	if (typeof report?.header?.glibcVersionRuntime === "string" && report.header.glibcVersionRuntime.length > 0) {
		return "glibc";
	}

	const fsImpl = options.fsImpl ?? fs;
	try {
		const entries = fsImpl.readdirSync("/lib");
		if (entries.some((entry) => entry.startsWith("ld-musl-"))) {
			return "musl";
		}
	} catch {
		// Ignore missing /lib
	}

	try {
		const osRelease = fsImpl.readFileSync("/etc/os-release", "utf8");
		if (/^ID=alpine$/m.test(osRelease)) {
			return "musl";
		}
	} catch {
		// Ignore missing /etc/os-release
	}

	if (options.spawnSyncFn !== null) {
		try {
			const runSync = options.spawnSyncFn ?? spawnSync;
			const ldd = runSync("ldd", ["--version"], { encoding: "utf8", timeout: 1500 });
			const out = `${ldd.stdout ?? ""}\n${ldd.stderr ?? ""}`.toLowerCase();
			if (out.includes("musl")) return "musl";
			if (out.includes("glibc") || out.includes("gnu libc")) return "glibc";
		} catch {
			// Ignore ldd failures
		}
	}

	return "glibc";
}

/**
 * Resolve the canonical target specification for a host or given platform/arch.
 * @param {{ platform?: string, arch?: string, libc?: "glibc" | "musl" | null, targetOverride?: string }} [options]
 */
export function resolveHostTarget(options = {}) {
	if (options.targetOverride) {
		const normalized = options.targetOverride.trim();
		if (SUPPORTED_TARGETS[normalized]) {
			return SUPPORTED_TARGETS[normalized];
		}
		for (const spec of Object.values(SUPPORTED_TARGETS)) {
			if (spec.aliases.includes(normalized)) {
				return spec;
			}
		}
		throw new ActionError(
			"UNSUPPORTED_TARGET",
			`Unsupported Vulpi target "${normalized}". Supported targets: ${Object.keys(SUPPORTED_TARGETS).join(", ")}.`,
			{ target: normalized },
		);
	}

	const platform = options.platform ?? process.platform;
	const arch = options.arch ?? process.arch;
	const key = `${platform}:${arch}`;
	const slug = PLATFORM_ARCH_TO_TARGET[key];
	if (!slug) {
		throw new ActionError(
			"UNSUPPORTED_TARGET",
			`Unsupported runner platform "${platform}/${arch}" for vulpi-apps/action. Supported targets: ${Object.keys(SUPPORTED_TARGETS).join(", ")}.`,
			{ platform, arch },
		);
	}
	const base = SUPPORTED_TARGETS[slug];
	const libc = platform === "linux" ? (options.libc !== undefined ? options.libc : detectLinuxLibc({ platform })) : null;
	const aliases =
		platform === "linux" && libc === "musl"
			? [`${slug}-musl`, `linux-${arch}-musl`, ...base.aliases]
			: base.aliases;
	return {
		...base,
		libc,
		aliases,
	};
}

/**
 * Normalize a requested Vulpi version string (`latest`, `X.Y.Z`, `vX.Y.Z`).
 * @param {string | undefined} rawVersion
 * @returns {string}
 */
export function normalizeVulpiTag(rawVersion) {
	const value = (rawVersion ?? "latest").trim();
	if (!value || value.toLowerCase() === "latest") {
		return "latest";
	}
	return value.startsWith("v") ? value : `v${value}`;
}

/**
 * Generate ordered candidate archive names for a release tag and target spec.
 * @param {string} tag
 * @param {{ slug: string, aliases: string[], preferredArchiveExts: string[] }} target
 * @returns {string[]}
 */
export function candidateAssetNames(tag, target) {
	const cleanTag = normalizeVulpiTag(tag);
	const bareVersion = cleanTag.startsWith("v") ? cleanTag.slice(1) : cleanTag;
	const names = [];
	const seen = new Set();

	const add = (name) => {
		if (!seen.has(name)) {
			seen.add(name);
			names.push(name);
		}
	};

	const slugs = [...new Set([target.slug, ...(target.aliases ?? [])])];
	for (const ext of target.preferredArchiveExts ?? [".tar.gz", ".tgz", ".zip"]) {
		for (const slug of slugs) {
			if (cleanTag !== "latest") {
				add(`vulpi-cli-${cleanTag}-${slug}${ext}`);
				add(`vulpi-cli-${bareVersion}-${slug}${ext}`);
				add(`vulpi-${cleanTag}-${slug}${ext}`);
				add(`vulpi-${bareVersion}-${slug}${ext}`);
			}
			add(`vulpi-cli-${slug}${ext}`);
			add(`vulpi-${slug}${ext}`);
		}
	}
	return names;
}

const NON_ARCHIVE_SUFFIXES = [".sha256", ".sha256sum", ".sig", ".asc", ".minisig", ".sbom", ".json"];

function isArchiveAssetName(name) {
	const lower = name.toLowerCase();
	if (NON_ARCHIVE_SUFFIXES.some((suffix) => lower.endsWith(suffix))) {
		return false;
	}
	return lower.endsWith(".tar.gz") || lower.endsWith(".tgz") || lower.endsWith(".zip");
}

/**
 * Select the matching release asset for `target` from a GitHub release object.
 * Returns `null` if no suitable archive asset exists for the target.
 * @param {{ tag_name?: string, assets?: Array<{ name: string, browser_download_url: string, digest?: string, size?: number }> }} release
 * @param {{ slug: string, aliases: string[], preferredArchiveExts: string[] }} target
 */
export function selectReleaseAsset(release, target) {
	const assets = Array.isArray(release?.assets) ? release.assets : [];
	if (assets.length === 0) {
		return null;
	}

	const tag = release?.tag_name || "latest";
	const candidates = candidateAssetNames(tag, target);
	const byExactName = new Map(assets.map((asset) => [asset.name, asset]));
	for (const candidate of candidates) {
		if (byExactName.has(candidate)) {
			return byExactName.get(candidate);
		}
	}

	const archiveAssets = assets.filter((asset) => isArchiveAssetName(asset.name));
	const slugs = [...new Set([target.slug, ...(target.aliases ?? [])])];
	for (const slug of slugs) {
		const lowerSlug = slug.toLowerCase();
		const matching = archiveAssets.filter((asset) => {
			const lowerName = asset.name.toLowerCase();
			return lowerName.includes(lowerSlug);
		});
		if (matching.length > 0) {
			for (const ext of target.preferredArchiveExts ?? [".tar.gz", ".tgz", ".zip"]) {
				const found = matching.find((asset) => asset.name.toLowerCase().endsWith(ext));
				if (found) return found;
			}
			return matching[0];
		}
	}

	return null;
}
