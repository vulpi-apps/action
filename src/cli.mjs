import { ActionError } from "./errors.mjs";
import { runAction } from "./runner.mjs";

function readInput(name) {
	const envKey = `INPUT_${name.replace(/[-\s]/g, "_").toUpperCase()}`;
	return process.env[envKey] ?? "";
}

async function main() {
	try {
		const result = await runAction({
			vulpiVersion: readInput("vulpi-version") || "latest",
			projectPath: readInput("project-path") || ".",
			mode: readInput("mode") || "build",
			target: readInput("target") || "auto",
			bundleFormats: readInput("bundle-formats") || "bundle",
			frontendBuildCommand: readInput("frontend-build-command"),
			generateUpdaterManifest: readInput("generate-updater-manifest") || "false",
			signingKeyEnv: readInput("signing-key-env"),
			updaterChannel: readInput("updater-channel") || "stable",
			updaterBaseUrl: readInput("updater-base-url"),
			updaterTtl: readInput("updater-ttl"),
			buildFromSource: readInput("build-from-source") || "false",
			verifyAttestation: readInput("verify-attestation") || "auto",
			githubToken: readInput("github-token") || process.env.GITHUB_TOKEN || "",
		});
		console.log(
			`[vulpi-action] Completed mode=${result.mode} vulpi=${result.installed.version} (${result.installed.source}) artifacts=${result.artifacts.length}`,
		);
	} catch (err) {
		const code = err instanceof ActionError ? err.code : "ACTION_ERROR";
		const msg = err instanceof Error ? err.message : String(err);
		console.error(`::error title=Vulpi Action (${code})::${msg}`);
		process.exitCode = 1;
	}
}

await main();
