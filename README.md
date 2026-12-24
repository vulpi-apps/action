# Vulpi GitHub Action (`vulpi-apps/action`)

[![CI](https://github.com/vulpi-apps/action/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vulpi-apps/action/actions/workflows/ci.yml)
[![Action Release](https://img.shields.io/github/v/release/vulpi-apps/action?style=flat&label=action)](https://github.com/vulpi-apps/action/releases/latest)
[![Vulpi Release](https://img.shields.io/github/v/release/vulpi-apps/vulpi?include_prereleases&style=flat&color=EA580C&label=vulpi)](https://github.com/vulpi-apps/vulpi/releases/latest)

Official composite GitHub Action to install, SHA-256-verify, check, build, and
bundle [Vulpi](https://github.com/vulpi-apps/vulpi) desktop and mobile
applications on Linux, macOS, and Windows runners.

## Features

- **Verified CLI Resolution:** Downloads `vulpi` CLI release binaries from
  [`vulpi-apps/vulpi` Releases](https://github.com/vulpi-apps/vulpi/releases) and
  verifies SHA-256 digests (via `SHA256SUMS`, `.sha256` sidecars, or GitHub
  Release asset digests) with safe archive extraction.
- **Automatic Source Fallback:** Falls back to building `cmd/vulpi` from
  source when `build-from-source: 'true'` or when a release asset is not yet
  published for the host target.
- **Supported Targets:** Desktop (`linux-x86_64`, `linux-arm64`,
  `darwin-x86_64`, `darwin-arm64`, `windows-x86_64`, `windows-arm64`) and
  mobile (`android`, `ios`, `ios-sim` with `.apk`, `.aab`, `.app`, and `.ipa`
  bundle artifact collection).
- **Full Build Lifecycle:** Runs optional `frontend-build-command`, executes
  `vulpi check`, `vulpi build`, or `vulpi bundle` (across requested
  `bundle-formats`), collects artifacts, and generates deterministic
  `SHA256SUMS`.
- **Signed Updater Manifests:** Optionally emits an ADR-0008 compatible
  `updater-manifest.json` signed with Ed25519 via a secret environment variable.

## Quick Start

Use `@v1` for automatic minor/patch updates or pin an exact release tag (e.g.
`@v1.0.0`).

### Check & Test a Vulpi Project

```yaml
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
  - uses: vulpi-apps/action@v1
    with:
      mode: check
      project-path: .
```

### Build, Bundle & Sign Updater Manifest

```yaml
jobs:
  package:
    strategy:
      matrix:
        os: [ubuntu-24.04, macos-15, windows-2022]
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7

      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4
        with:
          node-version: "22"

      - name: Build and bundle Vulpi app
        id: vulpi
        uses: vulpi-apps/action@v1
        env:
          VULPI_SIGNING_KEY: ${{ secrets.VULPI_SIGNING_KEY }}
        with:
          vulpi-version: latest
          project-path: .
          mode: bundle
          bundle-formats: bundle,deb
          frontend-build-command: npm ci --ignore-scripts && npm run build
          generate-updater-manifest: "true"
          signing-key-env: VULPI_SIGNING_KEY
          updater-channel: stable
          upload-artifacts: "true"
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `vulpi-version` | `latest` | Vulpi CLI release tag (`latest`, or an explicit tag such as `vX.Y.Z` / `X.Y.Z`). |
| `v-version` | `4446856e74ef128041009d756a0edbf8967a7130` | V compiler version or SHA for `vlang/setup-v` (`none` to skip). |
| `project-path` | `.` | Path to the Vulpi project directory. |
| `mode` | `build` | Execution mode: `check`, `build`, or `bundle`. |
| `target` | `auto` | Build/bundle target (`auto`, `linux`, `macos`, `windows`, `android`, `ios`, `ios-sim`). |
| `bundle-formats` | `bundle` | Comma-separated formats for `mode: bundle` (e.g. `bundle,deb`, `apk,aab`, `ios-app`, `ipa`; defaults to `apk`/`ios-app`/`ipa` for mobile targets). |
| `frontend-build-command` | `""` | Optional shell command executed in `project-path` before `vulpi`. |
| `generate-updater-manifest` | `"false"` | Emit ADR-0008 `updater-manifest.json` in `artifacts-dir`. |
| `signing-key-env` | `""` | Env var name holding a hex Ed25519 32-byte seed or 64-byte key. |
| `updater-channel` | `stable` | Release channel written into `updater-manifest.json`. |
| `updater-base-url` | `""` | HTTPS base URL for download links (defaults to GitHub Releases). |
| `updater-ttl` | `""` | Validity window in seconds for signed v2 updater manifests (defaults to `2592000` / 30 days). |
| `upload-artifacts` | `"false"` | Upload `artifacts-dir` via `actions/upload-artifact`. |
| `artifact-name` | `vulpi-artifacts` | Artifact name used when `upload-artifacts` is `"true"`. |
| `build-from-source` | `"false"` | Build `vulpi` CLI from `vulpi-apps/vulpi` source. |
| `verify-attestation` | `auto` | Verify SLSA build provenance of the downloaded CLI archive with `gh attestation verify` (`auto`: when the release publishes provenance; `true`: always; `false`: never). Fails closed. |
| `github-token` | `${{ github.token }}` | Token for GitHub Releases API requests. |

## Outputs

| Output | Description |
|---|---|
| `artifacts-dir` | Directory containing collected binaries, bundles, and checksums. |
| `checksums-path` | Path to generated `SHA256SUMS`. |
| `updater-manifest-path` | Path to generated `updater-manifest.json` (empty if disabled). |
| `vulpi-binary` | Resolved path to the `vulpi` CLI executable. |
| `vulpi-version` | Resolved `vulpi` CLI release tag or source ref. |

## Development

```bash
npm run lint:syntax
npm test
```

## License

[MIT](LICENSE)
