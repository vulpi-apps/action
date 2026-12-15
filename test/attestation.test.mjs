import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import {
	parseVerifyAttestationMode,
	releaseHasProvenance,
	shouldVerifyAttestation,
	verifyArchiveAttestation,
} from "../src/attestation.mjs";
import { sha256Buffer } from "../src/checksums.mjs";
import { ActionError } from "../src/errors.mjs";
import { installVulpiCli } from "../src/installer.mjs";

const tempDirs = [];
afterEach(() => {
	while (tempDirs.length > 0) fs.rmSync(tempDirs.pop(), { recursive: true, force: true });
});

function makeTempDir() {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vulpi-action-att-"));
	tempDirs.push(dir);
	return dir;
}

function stubTarball(dir) {
	const stage = path.join(dir, "stage");
	fs.mkdirSync(stage, { recursive: true });
	fs.writeFileSync(path.join(stage, "vulpi"), "#!/bin/sh\necho stub\n", { mode: 0o755 });
	const tgz = path.join(dir, "vulpi-cli-v0.16.11-linux-x86_64.tar.gz");
	const res = spawnSync("tar", ["-czf", tgz, "-C", stage, "vulpi"], { encoding: "utf8" });
	assert.equal(res.status, 0, res.stderr);
	return fs.readFileSync(tgz);
}

function releaseFetch(bytes, { provenance }) {
	const sha256 = sha256Buffer(bytes);
	return async (url) => {
		if (url.endsWith("/releases/latest")) {
			const assets = [
				{
					name: "vulpi-cli-v0.16.11-linux-x86_64.tar.gz",
					browser_download_url: "https://downloads.test/vulpi.tar.gz",
					digest: `sha256:${sha256}`,
				},
			];
			if (provenance) {
				assets.push({
					name: "vulpi-v0.16.11-provenance.intoto.jsonl",
					browser_download_url: "https://downloads.test/provenance.jsonl",
				});
			}
			return new Response(JSON.stringify({ tag_name: "v0.16.11", assets }), { status: 200 });
		}
		if (url === "https://downloads.test/vulpi.tar.gz") return new Response(bytes, { status: 200 });
		return new Response("not found", { status: 404 });
	};
}

const baseInstall = (dir, extra) => ({
	vulpiVersion: "latest",
	platform: "linux",
	arch: "x64",
	libc: "glibc",
	cacheDir: path.join(dir, "cache"),
	...extra,
});

describe("attestation verification", () => {
	it("parses modes and rejects unknown values", () => {
		assert.equal(parseVerifyAttestationMode(undefined), "auto");
		assert.equal(parseVerifyAttestationMode(" AUTO "), "auto");
		assert.equal(parseVerifyAttestationMode("true"), "true");
		assert.equal(parseVerifyAttestationMode("no"), "false");
		assert.throws(() => parseVerifyAttestationMode("maybe"), (e) => e.code === "INVALID_INPUT");
	});

	it("auto mode verifies only when the release publishes provenance", () => {
		const withProv = { assets: [{ name: "vulpi-v1.0.0-provenance.intoto.jsonl" }] };
		const without = { assets: [{ name: "vulpi-cli-v1.0.0-linux-x86_64.tar.gz" }] };
		assert.equal(releaseHasProvenance(withProv), true);
		assert.equal(shouldVerifyAttestation("auto", withProv), true);
		assert.equal(shouldVerifyAttestation("auto", without), false);
		assert.equal(shouldVerifyAttestation("true", without), true);
		assert.equal(shouldVerifyAttestation("false", withProv), false);
	});

	it("invokes gh attestation verify pinned to the release workflow", () => {
		let call;
		verifyArchiveAttestation({
			archivePath: "/work/vulpi.tar.gz",
			repo: "vulpi-apps/vulpi",
			token: "tok",
			env: {},
			spawnSyncFn: (cmd, args, opts) => {
				call = { cmd, args, opts };
				return { status: 0, stdout: "", stderr: "" };
			},
		});
		assert.equal(call.cmd, "gh");
		assert.deepEqual(call.args, [
			"attestation",
			"verify",
			"/work/vulpi.tar.gz",
			"--repo",
			"vulpi-apps/vulpi",
			"--signer-workflow",
			"vulpi-apps/vulpi/.github/workflows/release.yml",
		]);
		assert.equal(call.opts.env.GH_TOKEN, "tok");
	});

	it("fails closed when verification fails or gh is missing", () => {
		assert.throws(
			() =>
				verifyArchiveAttestation({
					archivePath: "a",
					repo: "o/r",
					spawnSyncFn: () => ({ status: 1, stdout: "", stderr: "no matching attestations" }),
				}),
			(e) => e instanceof ActionError && e.code === "ATTESTATION_FAILED" && /no matching/.test(e.message),
		);
		assert.throws(
			() =>
				verifyArchiveAttestation({
					archivePath: "a",
					repo: "o/r",
					spawnSyncFn: () => ({ error: Object.assign(new Error("spawn gh ENOENT"), { code: "ENOENT" }) }),
				}),
			(e) => e instanceof ActionError && e.code === "ATTESTATION_UNAVAILABLE",
		);
	});

	it("installer verifies provenance before extracting and reports it", async () => {
		const dir = makeTempDir();
		const bytes = stubTarball(dir);
		const calls = [];
		const installed = await installVulpiCli(
			baseInstall(dir, {
				fetchFn: releaseFetch(bytes, { provenance: true }),
				spawnSyncFn: (cmd, args) => {
					calls.push([cmd, args[0], args[1]]);
					return { status: 0, stdout: "", stderr: "" };
				},
			}),
		);
		assert.deepEqual(calls, [["gh", "attestation", "verify"]]);
		assert.equal(installed.attestationVerified, true);
	});

	it("installer refuses the archive when provenance verification fails", async () => {
		const dir = makeTempDir();
		const bytes = stubTarball(dir);
		await assert.rejects(
			() =>
				installVulpiCli(
					baseInstall(dir, {
						fetchFn: releaseFetch(bytes, { provenance: true }),
						spawnSyncFn: () => ({ status: 1, stdout: "", stderr: "verification failed" }),
					}),
				),
			(e) => e instanceof ActionError && e.code === "ATTESTATION_FAILED",
		);
		assert.equal(fs.existsSync(path.join(dir, "cache", "releases")), false);
	});

	it("installer skips provenance for releases without it unless required", async () => {
		const dir = makeTempDir();
		const bytes = stubTarball(dir);
		const installed = await installVulpiCli(
			baseInstall(dir, {
				fetchFn: releaseFetch(bytes, { provenance: false }),
				spawnSyncFn: () => assert.fail("gh must not run"),
			}),
		);
		assert.equal(installed.attestationVerified, false);

		const dir2 = makeTempDir();
		await assert.rejects(
			() =>
				installVulpiCli(
					baseInstall(dir2, {
						verifyAttestation: "true",
						fetchFn: releaseFetch(stubTarball(dir2), { provenance: false }),
						spawnSyncFn: () => ({ status: 1, stdout: "", stderr: "no attestations" }),
					}),
				),
			(e) => e.code === "ATTESTATION_FAILED",
		);
	});
});
