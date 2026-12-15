# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via
[GitHub Security Advisories](https://github.com/vulpi-apps/action/security/advisories/new)
rather than opening a public issue.

## Security Guarantees

- **SHA-256 Verification:** Downloaded `vulpi` CLI release archives are verified
  against `SHA256SUMS`, `.sha256` sidecars, or GitHub Release digests before
  extraction; unverified downloads fail closed.
- **Build Provenance:** When the release publishes SLSA provenance
  (`verify-attestation: auto`, the default) or `verify-attestation: "true"`, the
  archive is verified with `gh attestation verify` as built by the `vulpi`
  release workflow before extraction; a failure or a missing `gh` fails closed.
- **Archive Safety:** Archive entry paths are checked for directory traversal,
  NUL bytes, symlinks, and absolute paths prior to staging.
- **No Secret Exposure:** Signing keys are read exclusively by name from the
  environment variable specified by `signing-key-env` and never logged.
- **HTTPS-Only Manifests:** Generated updater manifests reject non-`https://`
  download URLs per ADR-0008.
