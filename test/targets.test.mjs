import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ActionError } from "../src/errors.mjs";
import {
	candidateAssetNames,
	defaultBundleFormatForTarget,
	detectLinuxLibc,
	isMobileTarget,
	normalizeActionTarget,
	normalizeVulpiTag,
	resolveHostTarget,
	selectReleaseAsset,
} from "../src/targets.mjs";

describe("targets", () => {
	it("resolves all 6 supported desktop targets", () => {
		const matrix = [
			["linux", "x64", "linux-x86_64", "vulpi"],
			["linux", "arm64", "linux-arm64", "vulpi"],
			["darwin", "x64", "darwin-x86_64", "vulpi"],
			["darwin", "arm64", "darwin-arm64", "vulpi"],
			["win32", "x64", "windows-x86_64", "vulpi.exe"],
			["win32", "arm64", "windows-arm64", "vulpi.exe"],
		];
		for (const [platform, arch, expectedSlug, expectedBin] of matrix) {
			const spec = resolveHostTarget({ platform, arch, libc: platform === "linux" ? "glibc" : null });
			assert.equal(spec.slug, expectedSlug);
			assert.equal(spec.binaryName, expectedBin);
		}
	});

	it("throws descriptive ActionError for unsupported platforms", () => {
		assert.throws(
			() => resolveHostTarget({ platform: "freebsd", arch: "x64" }),
			(err) => {
				assert.ok(err instanceof ActionError);
				assert.equal(err.code, "UNSUPPORTED_TARGET");
				assert.match(err.message, /freebsd\/x64/);
				assert.match(err.message, /linux-x86_64/);
				return true;
			},
		);
	});

	it("detects Linux musl vs glibc deterministically", () => {
		assert.equal(
			detectLinuxLibc({ platform: "darwin" }),
			null,
		);
		assert.equal(
			detectLinuxLibc({ platform: "linux", env: { VULPI_LIBC: "musl" } }),
			"musl",
		);
		assert.equal(
			detectLinuxLibc({
				platform: "linux",
				env: {},
				getReport: () => ({ header: { glibcVersionRuntime: "2.39" } }),
			}),
			"glibc",
		);
		assert.equal(
			detectLinuxLibc({
				platform: "linux",
				env: {},
				getReport: () => ({ header: {} }),
				fsImpl: {
					readdirSync: () => ["ld-musl-x86_64.so.1"],
					readFileSync: () => "",
				},
			}),
			"musl",
		);
	});

	it("normalizes vulpi version tags", () => {
		assert.equal(normalizeVulpiTag(undefined), "latest");
		assert.equal(normalizeVulpiTag("latest"), "latest");
		assert.equal(normalizeVulpiTag("0.13.0"), "v0.13.0");
		assert.equal(normalizeVulpiTag("v0.13.0"), "v0.13.0");
	});

	it("selects exact release asset and ignores non-archive sidecars", () => {
		const target = resolveHostTarget({ platform: "linux", arch: "x64", libc: "glibc" });
		const release = {
			tag_name: "v0.13.0",
			assets: [
				{ name: "vulpi-cli-v0.13.0-linux-x86_64.tar.gz.sha256", browser_download_url: "https://example/sha" },
				{ name: "vulpi-cli-v0.13.0-linux-x86_64.tar.gz", browser_download_url: "https://example/tgz" },
			],
		};
		const asset = selectReleaseAsset(release, target);
		assert.equal(asset?.name, "vulpi-cli-v0.13.0-linux-x86_64.tar.gz");
	});

	it("selects Windows .zip alias assets cleanly", () => {
		const target = resolveHostTarget({ platform: "win32", arch: "x64" });
		const release = {
			tag_name: "v0.14.0",
			assets: [
				{ name: "vulpi-cli-v0.14.0-linux-x86_64.tar.gz", browser_download_url: "https://example/linux" },
				{ name: "vulpi-cli-v0.14.0-win32-x64.zip", browser_download_url: "https://example/winzip" },
			],
		};
		const asset = selectReleaseAsset(release, target);
		assert.equal(asset?.name, "vulpi-cli-v0.14.0-win32-x64.zip");
	});

	it("returns null when no asset matches target", () => {
		const target = resolveHostTarget({ platform: "darwin", arch: "arm64" });
		const release = {
			tag_name: "v0.13.0",
			assets: [
				{ name: "vulpi-cli-v0.13.0-linux-x86_64.tar.gz", browser_download_url: "https://example/linux" },
			],
		};
		assert.equal(selectReleaseAsset(release, target), null);
		assert.ok(candidateAssetNames("v0.13.0", target).includes("vulpi-cli-v0.13.0-darwin-arm64.tar.gz"));
	});

	it("normalizes action targets and resolves mobile default bundle formats", () => {
		assert.equal(normalizeActionTarget(undefined), "auto");
		assert.equal(normalizeActionTarget("desktop"), "auto");
		assert.equal(normalizeActionTarget("ANDROID"), "android");
		assert.equal(normalizeActionTarget("ios-sim"), "ios-sim");
		assert.equal(isMobileTarget("android"), true);
		assert.equal(isMobileTarget("ios"), true);
		assert.equal(isMobileTarget("ios-sim"), true);
		assert.equal(isMobileTarget("auto"), false);
		assert.equal(defaultBundleFormatForTarget("android"), "apk");
		assert.equal(defaultBundleFormatForTarget("ios-sim"), "ios-app");
		assert.equal(defaultBundleFormatForTarget("ios"), "ipa");
		assert.equal(defaultBundleFormatForTarget("auto"), "bundle");
		assert.throws(
			() => normalizeActionTarget("xbox"),
			(err) => err instanceof ActionError && err.code === "INVALID_INPUT",
		);
	});
});
