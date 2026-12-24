import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { ActionError } from "../src/errors.mjs";
import {
	buildUpdaterManifest,
	canonicalUpdaterPayload,
	canonicalUpdaterPayloadV2,
	deriveKeyIdFromPublicKeyRaw,
	mergeUpdaterManifests,
	readProjectMeta,
	selectPrimaryArtifact,
	signUpdaterManifest,
	signUpdaterManifestWithCli,
	UPDATER_MANIFEST_FORMAT_V1,
	UPDATER_MANIFEST_FORMAT_V2,
	verifyUpdaterManifestSignature,
} from "../src/manifest.mjs";

const tempDirs = [];

function makeTempDir() {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vulpi-action-manifest-"));
	tempDirs.push(dir);
	return dir;
}

function makeEd25519Pair() {
	const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
	const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
	const spki = publicKey.export({ format: "der", type: "spki" });
	const seedHex = pkcs8.subarray(pkcs8.length - 32).toString("hex");
	const rawPub = spki.subarray(spki.length - 32);
	const pubHex = rawPub.toString("hex");
	return { seedHex, rawPub, pubHex };
}

afterEach(() => {
	while (tempDirs.length > 0) {
		fs.rmSync(tempDirs.pop(), { recursive: true, force: true });
	}
});

describe("manifest", () => {
	it("reads project metadata from vulpi.config.json and v.mod", () => {
		const dir = makeTempDir();
		fs.writeFileSync(
			path.join(dir, "v.mod"),
			"Module {\n\tname: 'demo_app'\n\tdescription: 'Demo'\n\tversion: '0.4.2'\n}\n",
		);
		assert.deepEqual(readProjectMeta(dir), {
			name: "demo_app",
			version: "0.4.2",
			description: "Demo",
		});

		fs.writeFileSync(
			path.join(dir, "vulpi.config.json"),
			JSON.stringify({ name: "desktop_demo", version: "1.2.3" }),
		);
		assert.equal(readProjectMeta(dir).name, "desktop_demo");
		assert.equal(readProjectMeta(dir).version, "1.2.3");
	});

	it("produces ADR-0008 v2 canonical payload and signs/verifies Ed25519 manifest by default", () => {
		const { seedHex, rawPub, pubHex } = makeEd25519Pair();
		const now = 1700000000;

		const manifest = buildUpdaterManifest({
			version: "v1.2.3",
			artifacts: [
				{ path: "release/demo", sha256: "b".repeat(64) },
				{ path: "demo_1.2.3_amd64.deb", sha256: "a".repeat(64) },
			],
			channel: "stable",
			platform: "linux",
			arch: "x64",
			now,
			ttlSec: 3600,
			githubRepository: "vulpi-apps/demo",
			signingKeyHex: seedHex,
		});

		assert.equal(manifest.format_version, UPDATER_MANIFEST_FORMAT_V2);
		assert.equal(manifest.version, "1.2.3");
		// Prefers directly swappable binary over .deb installer
		assert.equal(manifest.url, "https://github.com/vulpi-apps/demo/releases/download/v1.2.3/demo");
		assert.equal(manifest.sha256, "b".repeat(64));
		assert.equal(manifest.channel, "stable");
		assert.equal(manifest.platform, "linux");
		assert.equal(manifest.arch, "x86_64");
		assert.equal(manifest.issued_at, now);
		assert.equal(manifest.expires_at, now + 3600);
		assert.equal(manifest.key_id, deriveKeyIdFromPublicKeyRaw(rawPub));
		assert.equal(
			canonicalUpdaterPayload(manifest),
			`vulpi-update-manifest-v2\nversion=1.2.3\nsha256=${"b".repeat(64)}\nchannel=stable\nplatform=linux\narch=x86_64\nurl=https://github.com/vulpi-apps/demo/releases/download/v1.2.3/demo\nissued_at=${now}\nexpires_at=${now + 3600}\n`,
		);
		assert.equal(canonicalUpdaterPayload(manifest), canonicalUpdaterPayloadV2(manifest));
		assert.equal(
			verifyUpdaterManifestSignature(manifest, pubHex, {
				channel: "stable",
				platform: "linux",
				arch: "x86_64",
				now: now + 60,
			}),
			true,
		);

		// Also verify 64-byte private key (seed + pub) compatibility with vulpi/updater
		const signed64 = signUpdaterManifest(
			{
				format_version: UPDATER_MANIFEST_FORMAT_V2,
				version: "1.2.3",
				url: manifest.url,
				sha256: manifest.sha256,
				channel: "stable",
				platform: "linux",
				arch: "x86_64",
				issued_at: now,
				expires_at: now + 3600,
			},
			`${seedHex}${pubHex}`,
		);
		assert.equal(signed64.signature, manifest.signature);

		// Tampering any v2-bound field invalidates verification
		assert.equal(verifyUpdaterManifestSignature({ ...manifest, version: "9.9.9" }, pubHex, { now: now + 60 }), false);
		assert.equal(
			verifyUpdaterManifestSignature({ ...manifest, url: "https://evil.example.com/demo" }, pubHex, { now: now + 60 }),
			false,
		);
		assert.equal(verifyUpdaterManifestSignature({ ...manifest, platform: "darwin" }, pubHex, { now: now + 60 }), false);
		assert.equal(verifyUpdaterManifestSignature({ ...manifest, arch: "aarch64" }, pubHex, { now: now + 60 }), false);
		assert.equal(
			verifyUpdaterManifestSignature(manifest, pubHex, { now: now + 7200 }),
			false,
		);
	});

	it("rejects legacy v1 manifests by default unless allowLegacy is set", () => {
		const { seedHex, pubHex } = makeEd25519Pair();
		const legacy = buildUpdaterManifest({
			version: "1.2.3",
			artifacts: [{ path: "release/demo", sha256: "c".repeat(64) }],
			channel: "stable",
			formatVersion: UPDATER_MANIFEST_FORMAT_V1,
			baseUrl: "https://releases.example.com/v1.2.3",
			signingKeyHex: seedHex,
		});
		assert.equal(legacy.format_version, undefined);
		assert.equal(verifyUpdaterManifestSignature(legacy, pubHex), false);
		assert.equal(verifyUpdaterManifestSignature(legacy, pubHex, { allowLegacy: true }), true);
	});

	it("selects updater-installable artifacts over OS package installers on every platform", () => {
		const linuxPick = selectPrimaryArtifact(
			[
				{ path: "demo_1.0.0_amd64.deb", sha256: "1".repeat(64) },
				{ path: "demo-1.0.0-1.x86_64.rpm", sha256: "2".repeat(64) },
				{ path: "demo-1.0.0-x86_64.AppImage", sha256: "3".repeat(64) },
				{ path: "release/demo", sha256: "4".repeat(64) },
			],
			{ platform: "linux", arch: "x86_64" },
		);
		assert.equal(linuxPick.path, "demo-1.0.0-x86_64.AppImage");

		const macPick = selectPrimaryArtifact(
			[
				{ path: "demo-1.0.0.dmg", sha256: "1".repeat(64) },
				{ path: "demo-1.0.0.pkg", sha256: "2".repeat(64) },
				{ path: "Demo.app.tar.gz", sha256: "3".repeat(64) },
			],
			{ platform: "darwin", arch: "aarch64" },
		);
		assert.equal(macPick.path, "Demo.app.tar.gz");

		const winPick = selectPrimaryArtifact(
			[
				{ path: "demo-1.0.0.msi", sha256: "1".repeat(64) },
				{ path: "demo-1.0.0-setup.exe", sha256: "2".repeat(64) },
				{ path: "release/demo.exe", sha256: "3".repeat(64) },
				{ path: "bundle/WebView2Loader.dll", sha256: "4".repeat(64) },
			],
			{ platform: "windows", arch: "x86_64" },
		);
		assert.equal(winPick.path, "release/demo.exe");
	});

	it("builds and merges Linux/macOS/Windows matrix releases into a multi-platform v2 manifest", () => {
		const { seedHex, pubHex } = makeEd25519Pair();
		const now = 1700001000;

		// Direct multi-target build from matrix artifacts
		const combined = buildUpdaterManifest({
			version: "2.1.0",
			artifacts: [
				{ path: "demo-2.1.0-linux-x86_64.AppImage", sha256: "1".repeat(64), platform: "linux", arch: "x86_64" },
				{ path: "demo_2.1.0_amd64.deb", sha256: "9".repeat(64), platform: "linux", arch: "x86_64" },
				{ path: "demo-2.1.0-darwin-aarch64.app.tar.gz", sha256: "2".repeat(64), platform: "darwin", arch: "aarch64" },
				{ path: "demo-2.1.0-darwin-aarch64.dmg", sha256: "8".repeat(64), platform: "darwin", arch: "aarch64" },
				{ path: "release/demo-windows-x86_64.exe", sha256: "3".repeat(64), platform: "windows", arch: "x86_64" },
				{ path: "demo-2.1.0-windows-x86_64-setup.exe", sha256: "7".repeat(64), platform: "windows", arch: "x86_64" },
			],
			channel: "stable",
			platform: "linux",
			arch: "x86_64",
			now,
			ttlSec: 86400,
			baseUrl: "https://releases.example.com/v2.1.0",
			signingKeyHex: seedHex,
		});

		assert.equal(combined.format_version, UPDATER_MANIFEST_FORMAT_V2);
		assert.deepEqual(Object.keys(combined.platforms).sort(), [
			"darwin-aarch64",
			"linux-x86_64",
			"windows-x86_64",
		]);
		assert.match(combined.platforms["linux-x86_64"].url, /\.AppImage$/);
		assert.match(combined.platforms["darwin-aarch64"].url, /\.app\.tar\.gz$/);
		assert.match(combined.platforms["windows-x86_64"].url, /demo-windows-x86_64\.exe$/);

		for (const [platform, arch] of [
			["linux", "x86_64"],
			["darwin", "aarch64"],
			["windows", "x86_64"],
		]) {
			assert.equal(
				verifyUpdaterManifestSignature(combined, pubHex, {
					channel: "stable",
					platform,
					arch,
					now: now + 60,
				}),
				true,
				`expected ${platform}-${arch} entry to verify`,
			);
		}
		assert.equal(
			verifyUpdaterManifestSignature(combined, pubHex, {
				channel: "stable",
				platform: "linux",
				arch: "aarch64",
				now: now + 60,
			}),
			false,
		);

		// Separate per-target manifests merged into one combined v2 manifest
		const linuxM = buildUpdaterManifest({
			version: "2.1.0",
			artifacts: [{ path: "demo-2.1.0-x86_64.AppImage", sha256: "1".repeat(64) }],
			platform: "linux",
			arch: "x86_64",
			now,
			ttlSec: 86400,
			baseUrl: "https://releases.example.com/v2.1.0",
			signingKeyHex: seedHex,
		});
		const macM = buildUpdaterManifest({
			version: "2.1.0",
			artifacts: [{ path: "Demo.app.tar.gz", sha256: "2".repeat(64) }],
			platform: "darwin",
			arch: "aarch64",
			now,
			ttlSec: 86400,
			baseUrl: "https://releases.example.com/v2.1.0",
			signingKeyHex: seedHex,
		});
		const winM = buildUpdaterManifest({
			version: "2.1.0",
			artifacts: [{ path: "release/demo.exe", sha256: "3".repeat(64) }],
			platform: "windows",
			arch: "x86_64",
			now,
			ttlSec: 86400,
			baseUrl: "https://releases.example.com/v2.1.0",
			signingKeyHex: seedHex,
		});
		const merged = mergeUpdaterManifests([winM, linuxM, macM]);
		assert.deepEqual(Object.keys(merged.platforms).sort(), [
			"darwin-aarch64",
			"linux-x86_64",
			"windows-x86_64",
		]);
		assert.equal(verifyUpdaterManifestSignature(merged, pubHex, { now: now + 60 }), true);
	});

	it("delegates signing to vulpi update sign --manifest-format 2 when available and cleans up key file", () => {
		const { seedHex, pubHex } = makeEd25519Pair();
		const now = 1700002000;
		const unsigned = {
			format_version: UPDATER_MANIFEST_FORMAT_V2,
			version: "1.5.0",
			url: "https://releases.example.com/v1.5.0/demo",
			sha256: "d".repeat(64),
			channel: "stable",
			platform: "linux",
			arch: "x86_64",
			issued_at: now,
			expires_at: now + 3600,
		};

		let capturedKeyPath = "";
		let capturedArgs = [];
		const mockSpawn = (_cmd, args) => {
			capturedArgs = args;
			const inIdx = args.indexOf("--manifest");
			const keyIdx = args.indexOf("--key");
			const outIdx = args.indexOf("--out");
			capturedKeyPath = args[keyIdx + 1];
			const raw = JSON.parse(fs.readFileSync(args[inIdx + 1], "utf8"));
			const key = fs.readFileSync(capturedKeyPath, "utf8").trim();
			const signed = signUpdaterManifest(raw, key);
			fs.writeFileSync(args[outIdx + 1], JSON.stringify(signed), "utf8");
			return { status: 0, stdout: "", stderr: "" };
		};

		const signed = signUpdaterManifestWithCli(unsigned, seedHex, {
			vulpiBinary: "/usr/local/bin/vulpi",
			spawnSyncFn: mockSpawn,
		});

		assert.ok(capturedArgs.includes("--manifest-format"));
		assert.ok(capturedArgs.includes("2"));
		assert.ok(capturedKeyPath.length > 0);
		assert.equal(fs.existsSync(capturedKeyPath), false, "temporary key file must be removed after signing");
		assert.equal(verifyUpdaterManifestSignature(signed, pubHex, { now: now + 10 }), true);
	});

	it("rejects non-HTTPS updater base URLs and empty artifact lists", () => {
		assert.throws(
			() =>
				buildUpdaterManifest({
					version: "1.0.0",
					artifacts: [{ path: "app.deb", sha256: "a".repeat(64) }],
					baseUrl: "http://insecure.example.com/releases",
				}),
			(err) => err instanceof ActionError && err.code === "MANIFEST_ERROR",
		);
		assert.throws(
			() =>
				buildUpdaterManifest({
					version: "1.0.0",
					artifacts: [],
					baseUrl: "https://example.com/releases",
				}),
			(err) => err instanceof ActionError && err.code === "MANIFEST_ERROR",
		);
	});
});
