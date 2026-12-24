import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { sha256Buffer } from "../src/checksums.mjs";
import { ActionError } from "../src/errors.mjs";
import { installVulpiCli } from "../src/installer.mjs";
import { signUpdaterManifest, verifyUpdaterManifestSignature } from "../src/manifest.mjs";
import { runAction } from "../src/runner.mjs";

const tempDirs = [];

function makeTempDir(prefix = "vulpi-action-run-") {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
	tempDirs.push(dir);
	return dir;
}

afterEach(() => {
	while (tempDirs.length > 0) {
		fs.rmSync(tempDirs.pop(), { recursive: true, force: true });
	}
});

function createStubVulpiTarball(workDir, scriptBody) {
	const stage = path.join(workDir, "tar-stage");
	fs.mkdirSync(stage, { recursive: true });
	const binPath = path.join(stage, "vulpi");
	fs.writeFileSync(binPath, scriptBody, { mode: 0o755 });
	const tgzPath = path.join(workDir, "vulpi-cli-v0.13.0-linux-x86_64.tar.gz");
	const res = spawnSync("tar", ["-czf", tgzPath, "-C", stage, "vulpi"], { encoding: "utf8" });
	assert.equal(res.status, 0, res.stderr);
	const bytes = fs.readFileSync(tgzPath);
	return { tgzPath, bytes, sha256: sha256Buffer(bytes) };
}

describe("installer and runner", () => {
	it("downloads, SHA-256 verifies, and extracts vulpi CLI from GitHub release", async () => {
		const dir = makeTempDir();
		const { bytes, sha256 } = createStubVulpiTarball(dir, "#!/bin/sh\necho stub-vulpi\n");
		const cacheDir = path.join(dir, "cache");

		const mockFetch = async (url) => {
			if (url.endsWith("/releases/tags/v0.13.0")) {
				return new Response(
					JSON.stringify({
						tag_name: "v0.13.0",
						assets: [
							{
								name: "vulpi-cli-v0.13.0-linux-x86_64.tar.gz",
								browser_download_url: "https://downloads.test/vulpi.tar.gz",
								digest: `sha256:${sha256}`,
							},
						],
					}),
					{ status: 200 },
				);
			}
			if (url === "https://downloads.test/vulpi.tar.gz") {
				return new Response(bytes, { status: 200 });
			}
			return new Response("not found", { status: 404 });
		};

		const installed = await installVulpiCli({
			vulpiVersion: "0.13.0",
			platform: "linux",
			arch: "x64",
			libc: "glibc",
			cacheDir,
			fetchFn: mockFetch,
		});

		assert.equal(installed.source, "release");
		assert.equal(installed.version, "v0.13.0");
		assert.equal(installed.sha256, sha256);
		assert.equal(installed.checksumSource, "github-release-digest");
		assert.ok(fs.existsSync(installed.binaryPath));
	});

	it("fails closed on SHA-256 mismatch during download", async () => {
		const dir = makeTempDir();
		const { bytes } = createStubVulpiTarball(dir, "#!/bin/sh\necho ok\n");

		const mockFetch = async (url) => {
			if (url.endsWith("/releases/latest")) {
				return new Response(
					JSON.stringify({
						tag_name: "v0.13.0",
						assets: [
							{
								name: "vulpi-cli-v0.13.0-linux-x86_64.tar.gz",
								browser_download_url: "https://downloads.test/vulpi.tar.gz",
								digest: `sha256:${"f".repeat(64)}`,
							},
						],
					}),
					{ status: 200 },
				);
			}
			return new Response(bytes, { status: 200 });
		};

		await assert.rejects(
			() =>
				installVulpiCli({
					vulpiVersion: "latest",
					platform: "linux",
					arch: "x64",
					libc: "glibc",
					cacheDir: path.join(dir, "cache"),
					fetchFn: mockFetch,
				}),
			(err) => err instanceof ActionError && err.code === "CHECKSUM_MISMATCH",
		);
	});

	it("throws ASSET_NOT_FOUND when asset absent and fallbackOnMissingAsset is false", async () => {
		const dir = makeTempDir();
		const mockFetch = async () =>
			new Response(
				JSON.stringify({
					tag_name: "v0.13.0",
					assets: [{ name: "vulpi-cli-v0.13.0-linux-x86_64.tar.gz", browser_download_url: "https://x" }],
				}),
				{ status: 200 },
			);

		await assert.rejects(
			() =>
				installVulpiCli({
					vulpiVersion: "v0.13.0",
					platform: "darwin",
					arch: "arm64",
					fallbackOnMissingAsset: false,
					cacheDir: path.join(dir, "cache"),
					fetchFn: mockFetch,
				}),
			(err) => {
				assert.ok(err instanceof ActionError);
				assert.equal(err.code, "ASSET_NOT_FOUND");
				assert.match(err.message, /darwin-arm64/);
				assert.match(err.message, /vulpi-cli-v0\.13\.0-linux-x86_64\.tar\.gz/);
				return true;
			},
		);
	});

	it("falls back to build-from-source when release asset is absent for host target", async () => {
		const dir = makeTempDir();
		const cacheDir = path.join(dir, "cache");
		const homeDir = path.join(dir, "home");
		const calls = [];

		const mockFetch = async () =>
			new Response(
				JSON.stringify({
					tag_name: "v0.13.0",
					assets: [{ name: "vulpi-cli-v0.13.0-linux-x86_64.tar.gz", browser_download_url: "https://x" }],
				}),
				{ status: 200 },
			);

		const mockSpawn = (cmd, args) => {
			calls.push([cmd, ...args]);
			if (cmd === "git" && args[0] === "clone") {
				const repoDir = args[args.length - 1];
				fs.mkdirSync(path.join(repoDir, "cmd", "vulpi"), { recursive: true });
				return { status: 0, stdout: "", stderr: "" };
			}
			if (cmd === "v" && args[0] === "version") {
				return { status: 0, stdout: "V 0.5.3", stderr: "" };
			}
			if (cmd === "v") {
				const outIdx = args.indexOf("-o");
				const outBin = args[outIdx + 1];
				fs.mkdirSync(path.dirname(outBin), { recursive: true });
				fs.writeFileSync(outBin, "compiled-vulpi");
				return { status: 0, stdout: "", stderr: "" };
			}
			return { status: 1, stdout: "", stderr: "unexpected" };
		};

		const installed = await installVulpiCli({
			vulpiVersion: "v0.13.0",
			platform: "darwin",
			arch: "arm64",
			cacheDir,
			homeDir,
			fetchFn: mockFetch,
			spawnSyncFn: mockSpawn,
		});

		assert.equal(installed.source, "source");
		assert.equal(installed.target, "darwin-arm64");
		assert.ok(fs.existsSync(installed.binaryPath));
		assert.ok(fs.existsSync(path.join(homeDir, ".vmodules", "vulpi")));
		assert.ok(calls.some((c) => c[0] === "git" && c[1] === "clone"));
		assert.ok(calls.some((c) => c[0] === "v" && c.includes("-cc") && c.includes("clang")));
	});

	it("runs frontend build, vulpi bundle, generates SHA256SUMS, signed updater manifest, and GitHub outputs", async () => {
		const dir = makeTempDir();
		const projectDir = path.join(dir, "app");
		fs.mkdirSync(projectDir, { recursive: true });
		fs.writeFileSync(
			path.join(projectDir, "v.mod"),
			"Module {\n\tname: 'sample_app'\n\tversion: '0.5.0'\n\tdescription: 'Sample'\n}\n",
		);

		const outputFile = path.join(dir, "github_output.txt");
		const pathFile = path.join(dir, "github_path.txt");
		fs.writeFileSync(outputFile, "");
		fs.writeFileSync(pathFile, "");

		const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
		const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
		const spki = publicKey.export({ format: "der", type: "spki" });
		const seedHex = pkcs8.subarray(pkcs8.length - 32).toString("hex");
		const pubHex = spki.subarray(spki.length - 32).toString("hex");

		const binDir = path.join(dir, "bin");
		fs.mkdirSync(binDir, { recursive: true });
		const fakeVulpi = path.join(binDir, "vulpi");
		fs.writeFileSync(fakeVulpi, "stub");

		const executed = [];
		const mockSpawn = (cmd, args, opts) => {
			executed.push({ cmd, args, cwd: opts?.cwd });
			if (cmd === "echo frontend-ok") {
				fs.mkdirSync(path.join(projectDir, "dist"), { recursive: true });
				fs.writeFileSync(path.join(projectDir, "dist", "index.html"), "<h1>ok</h1>");
				return { status: 0 };
			}
			if (cmd === fakeVulpi && args[0] === "build") {
				fs.mkdirSync(path.join(projectDir, "target", "release"), { recursive: true });
				fs.writeFileSync(path.join(projectDir, "target", "release", "sample_app"), "bin-data");
				return { status: 0 };
			}
			if (cmd === fakeVulpi && args[0] === "bundle" && args.includes("deb")) {
				fs.mkdirSync(path.join(projectDir, "target", "package"), { recursive: true });
				fs.writeFileSync(path.join(projectDir, "target", "package", "sample-app_0.5.0_amd64.deb"), "deb-data");
				return { status: 0 };
			}
			if (cmd === fakeVulpi && args[0] === "bundle") {
				fs.mkdirSync(path.join(projectDir, "target", "bundle", "bin"), { recursive: true });
				fs.writeFileSync(path.join(projectDir, "target", "bundle", "bin", "sample_app"), "bundle-bin");
				return { status: 0 };
			}
			if (cmd === fakeVulpi && args[0] === "update" && args[1] === "sign") {
				const inPath = args[args.indexOf("--manifest") + 1];
				const keyPath = args[args.indexOf("--key") + 1];
				const outPath = args[args.indexOf("--out") + 1];
				const raw = JSON.parse(fs.readFileSync(inPath, "utf8"));
				const key = fs.readFileSync(keyPath, "utf8").trim();
				fs.writeFileSync(outPath, JSON.stringify(signUpdaterManifest(raw, key), null, 2), "utf8");
				return { status: 0, stdout: "", stderr: "" };
			}
			return { status: 1 };
		};

		const result = await runAction({
			projectPath: projectDir,
			mode: "bundle",
			bundleFormats: "bundle,deb",
			frontendBuildCommand: "echo frontend-ok",
			generateUpdaterManifest: "true",
			signingKeyEnv: "TEST_VULPI_SIGN_KEY",
			updaterChannel: "beta",
			platform: "linux",
			arch: "x64",
			env: {
				GITHUB_REPOSITORY: "vulpi-apps/sample",
				GITHUB_OUTPUT: outputFile,
				GITHUB_PATH: pathFile,
				TEST_VULPI_SIGN_KEY: seedHex,
			},
			installVulpiCliFn: async () => ({
				binaryPath: fakeVulpi,
				binDir,
				version: "v0.13.0",
				source: "release",
			}),
			spawnSyncFn: mockSpawn,
		});

		assert.equal(executed.length, 5);
		assert.ok(fs.existsSync(result.checksumsPath));
		assert.ok(fs.existsSync(result.updaterManifestPath));
		assert.ok(fs.existsSync(path.join(result.artifactsDir, "updater-manifest-linux-x86_64.json")));

		const manifest = JSON.parse(fs.readFileSync(result.updaterManifestPath, "utf8"));
		assert.equal(manifest.format_version, 2);
		assert.equal(manifest.version, "0.5.0");
		assert.equal(manifest.channel, "beta");
		assert.equal(manifest.platform, "linux");
		assert.equal(manifest.arch, "x86_64");
		assert.match(manifest.url, /\/sample_app$/);
		assert.equal(
			verifyUpdaterManifestSignature(manifest, pubHex, {
				channel: "beta",
				platform: "linux",
				arch: "x86_64",
			}),
			true,
		);

		const ghOut = fs.readFileSync(outputFile, "utf8");
		assert.match(ghOut, /artifacts-dir=/);
		assert.match(ghOut, /checksums-path=.*SHA256SUMS/);
		assert.match(ghOut, /updater-manifest-path=.*updater-manifest\.json/);
		assert.equal(fs.readFileSync(pathFile, "utf8").trim(), binDir);
	});

	it("errors clearly when signing-key-env points to an unset env variable", async () => {
		const dir = makeTempDir();
		const projectDir = path.join(dir, "app");
		fs.mkdirSync(projectDir, { recursive: true });
		fs.writeFileSync(path.join(projectDir, "v.mod"), "Module {\n\tname: 'a'\n\tversion: '0.1.0'\n}\n");

		await assert.rejects(
			() =>
				runAction({
					projectPath: projectDir,
					mode: "build",
					generateUpdaterManifest: "true",
					signingKeyEnv: "MISSING_KEY",
					env: { GITHUB_REPOSITORY: "vulpi-apps/a" },
					installVulpiCliFn: async () => ({ binaryPath: "vulpi", binDir: dir, version: "v0.13.0", source: "release" }),
					spawnSyncFn: () => {
						fs.mkdirSync(path.join(projectDir, "target", "release"), { recursive: true });
						fs.writeFileSync(path.join(projectDir, "target", "release", "a"), "bin");
						return { status: 0 };
					},
				}),
			(err) => err instanceof ActionError && err.code === "SIGNING_KEY_MISSING",
		);
	});

	it("fails closed when release asset has no checksum or digest", async () => {
		const dir = makeTempDir();
		const { bytes } = createStubVulpiTarball(dir, "#!/bin/sh\necho ok\n");
		const mockFetch = async (url) => {
			if (url.endsWith("/releases/latest")) {
				return new Response(
					JSON.stringify({
						tag_name: "v0.13.0",
						assets: [
							{
								name: "vulpi-cli-v0.13.0-linux-x86_64.tar.gz",
								browser_download_url: "https://downloads.test/vulpi.tar.gz",
							},
						],
					}),
					{ status: 200 },
				);
			}
			return new Response(bytes, { status: 200 });
		};

		await assert.rejects(
			() =>
				installVulpiCli({
					vulpiVersion: "latest",
					platform: "linux",
					arch: "x64",
					libc: "glibc",
					cacheDir: path.join(dir, "cache"),
					fetchFn: mockFetch,
				}),
			(err) => err instanceof ActionError && err.code === "CHECKSUM_UNAVAILABLE",
		);
	});

	it("supports mobile targets (android, ios-sim) and collects mobile bundle artifacts while skipping stage dirs", async () => {
		const dir = makeTempDir();
		const projectDir = path.join(dir, "mobile-app");
		fs.mkdirSync(projectDir, { recursive: true });
		fs.writeFileSync(
			path.join(projectDir, "v.mod"),
			"Module {\n\tname: 'mobile_app'\n\tversion: '0.1.0'\n}\n",
		);

		const binDir = path.join(dir, "bin");
		fs.mkdirSync(binDir, { recursive: true });
		const fakeVulpi = path.join(binDir, "vulpi");
		fs.writeFileSync(fakeVulpi, "stub");

		const calls = [];
		const res = await runAction({
			projectPath: projectDir,
			mode: "bundle",
			target: "android",
			bundleFormats: "apk,aab",
			env: { GITHUB_REPOSITORY: "vulpi-apps/mobile-app" },
			installVulpiCliFn: async () => ({
				binaryPath: fakeVulpi,
				binDir,
				version: "v0.18.0",
				source: "release",
			}),
			spawnSyncFn: (_cmd, args) => {
				calls.push(args);
				const androidDir = path.join(projectDir, "target", "mobile", "android");
				fs.mkdirSync(path.join(androidDir, "stage"), { recursive: true });
				fs.writeFileSync(path.join(androidDir, "stage", "vulpi_android.c"), "// temp");
				if (args.includes("apk")) {
					fs.writeFileSync(path.join(androidDir, "mobile_app-release.apk"), "apk-bytes");
				}
				if (args.includes("aab")) {
					fs.writeFileSync(path.join(androidDir, "mobile_app-release.aab"), "aab-bytes");
				}
				return { status: 0 };
			},
		});

		assert.deepEqual(calls, [
			["bundle", "--format", "apk", "."],
			["bundle", "--format", "aab", "."],
		]);
		const relPaths = res.artifacts.map((a) => a.path);
		assert.ok(relPaths.includes("mobile/android/mobile_app-release.apk"));
		assert.ok(relPaths.includes("mobile/android/mobile_app-release.aab"));
		assert.ok(!relPaths.some((p) => p.includes("stage")));
	});

	it("supports ios-sim default bundle format (ios-app) and collects .app bundle files", async () => {
		const dir = makeTempDir();
		const projectDir = path.join(dir, "ios-app");
		fs.mkdirSync(projectDir, { recursive: true });
		fs.writeFileSync(
			path.join(projectDir, "v.mod"),
			"Module {\n\tname: 'ios_app'\n\tversion: '0.1.0'\n}\n",
		);

		const calls = [];
		const res = await runAction({
			projectPath: projectDir,
			mode: "bundle",
			target: "ios-sim",
			env: { GITHUB_REPOSITORY: "vulpi-apps/ios-app" },
			installVulpiCliFn: async () => ({
				binaryPath: "vulpi",
				binDir: dir,
				version: "v0.18.0",
				source: "release",
			}),
			spawnSyncFn: (_cmd, args) => {
				calls.push(args);
				const appDir = path.join(projectDir, "target", "mobile", "ios-sim", "Ios_app.app");
				fs.mkdirSync(appDir, { recursive: true });
				fs.writeFileSync(path.join(appDir, "Info.plist"), "<plist/>");
				return { status: 0 };
			},
		});

		assert.deepEqual(calls, [["bundle", "--format", "ios-app", "."]]);
		assert.ok(res.artifacts.some((a) => a.path === "mobile/ios-sim/Ios_app.app/Info.plist"));
	});

	it("emits GitHub annotation error and exits 1 from cli.mjs on invalid mode", () => {
		const res = spawnSync(process.execPath, ["src/cli.mjs"], {
			cwd: path.resolve(import.meta.dirname, ".."),
			env: { ...process.env, INPUT_MODE: "deploy" },
			encoding: "utf8",
		});
		assert.equal(res.status, 1);
		assert.match(res.stderr, /::error title=Vulpi Action \(INVALID_INPUT\)::Invalid mode "deploy"/);
	});
});
