# Changelog

All notable changes to `vulpi-apps/action` are documented in this file.

## [1.2.0] - 2026-12-24

### Added

- ADR-0008 v2 signed updater manifest generation with per-target platform binding
  (`targets` map), `updater-ttl` validity window input (default 30 days), and
  multi-runner matrix manifest merge support (`#10`).

## [1.1.0] - 2026-12-16

### Added

- `target` input (`auto`, `linux`, `macos`, `windows`, `android`, `ios`, `ios-sim`)
  for `build` and `bundle` modes, plus recursive mobile bundle artifact
  collection (`.apk`, `.aab`, `.app`, `.ipa`) excluding `stage/` directories (`#9`).
- `verify-attestation` input (default `auto`): verify SLSA build provenance of
  the downloaded `vulpi` CLI archive with `gh attestation verify` and fail closed (`#7`).

### Changed

- Aligned default `v-version` input in `action.yml` and CI self-test to V 0.5.3
  commit `4446856e74ef128041009d756a0edbf8967a7130`.

## [1.0.2] - 2026-12-13

### Changed

- Updated `action.yml`, `README.md`, and CI self-test verification to target
  `vulpi` `v0.16.0` alongside `latest`.

## [1.0.1] - 2026-12-12

### Changed

- Updated `action.yml`, `README.md`, and CI self-test verification to target
  `vulpi` `v0.15.0` alongside `latest`.

## [1.0.0] - 2026-12-12

### Added

- Initial `vulpi-apps/action` (`@v1` / `@v1.0.0`) composite GitHub Action (`action.yml`).
- Cross-platform `vulpi` CLI release downloader with SHA-256 verification and
  safe archive extraction for `linux-x86_64`, `linux-arm64`, `darwin-x86_64`,
  `darwin-arm64`, `windows-x86_64`, and `windows-arm64` (verified against
  `vulpi` `v0.14.0`).
- Automatic fallback to building `cmd/vulpi` from `vulpi-apps/vulpi` source when
  `build-from-source: true` or when a release asset is absent for a target.
- Support for `check`, `build`, and `bundle` modes, optional
  `frontend-build-command`, deterministic `SHA256SUMS`, optional Ed25519-signed
  ADR-0008 `updater-manifest.json`, and `actions/upload-artifact` integration.
- Pure Node.js unit test suite (`node --test`) and multi-OS CI + MegaLinter.
