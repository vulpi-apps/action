import { spawnSync } from "node:child_process";
import { ActionError } from "./errors.mjs";

const PROVENANCE_ASSET_RE = /-provenance\.intoto\.jsonl$/;
const RELEASE_WORKFLOW_PATH = ".github/workflows/release.yml";

/**
 * Parse the `verify-attestation` input.
 * - `"auto"` (default): verify when the release publishes a provenance asset.
 * - `"true"`: always verify; fail when the release has no attestation.
 * - `"false"`: skip verification.
 * @param {unknown} value
 * @returns {"auto" | "true" | "false"}
 */
export function parseVerifyAttestationMode(value) {
	const clean = String(value ?? "").trim().toLowerCase();
	if (!clean || clean === "auto") return "auto";
	if (clean === "true" || clean === "1" || clean === "yes") return "true";
	if (clean === "false" || clean === "0" || clean === "no") return "false";
	throw new ActionError(
		"INVALID_INPUT",
		`Invalid verify-attestation value "${value}". Expected "auto", "true", or "false".`,
	);
}

/**
 * Whether a release publishes SLSA build provenance for its assets.
 * @param {{ assets?: Array<{ name: string }> } | null | undefined} release
 * @returns {boolean}
 */
export function releaseHasProvenance(release) {
	return (release?.assets ?? []).some((a) => PROVENANCE_ASSET_RE.test(a?.name ?? ""));
}

/**
 * Decide whether the attestation check must run.
 * @param {"auto" | "true" | "false"} mode
 * @param {{ assets?: Array<{ name: string }> } | null | undefined} release
 * @returns {boolean}
 */
export function shouldVerifyAttestation(mode, release) {
	if (mode === "false") return false;
	if (mode === "true") return true;
	return releaseHasProvenance(release);
}

/**
 * Verify the SLSA build provenance of a downloaded archive with `gh attestation verify`,
 * requiring that it was produced by the release workflow of `repo`. Fails closed.
 * @param {{ archivePath: string, repo: string, token?: string, spawnSyncFn?: typeof spawnSync, env?: NodeJS.ProcessEnv }} options
 * @returns {{ verified: true }}
 */
export function verifyArchiveAttestation(options) {
	const { archivePath, repo, token } = options;
	const spawnSyncFn = options.spawnSyncFn ?? spawnSync;
	const env = { ...(options.env ?? process.env) };
	if (token) env.GH_TOKEN = token;

	const res = spawnSyncFn(
		"gh",
		[
			"attestation",
			"verify",
			archivePath,
			"--repo",
			repo,
			"--signer-workflow",
			`${repo}/${RELEASE_WORKFLOW_PATH}`,
		],
		{ encoding: "utf8", env },
	);

	if (res.error) {
		const missing = res.error.code === "ENOENT";
		throw new ActionError(
			"ATTESTATION_UNAVAILABLE",
			missing
				? 'The GitHub CLI ("gh") is required to verify release provenance but was not found. Install it or set verify-attestation: "false".'
				: `Could not run "gh attestation verify": ${res.error.message}`,
			{ archivePath },
		);
	}
	if (res.status !== 0) {
		const detail = `${res.stderr ?? ""}${res.stdout ?? ""}`.trim();
		throw new ActionError(
			"ATTESTATION_FAILED",
			`Build provenance verification failed for "${archivePath}" against ${repo}: ${detail || `exit ${res.status}`}`,
			{ archivePath, repo },
		);
	}
	return { verified: true };
}
