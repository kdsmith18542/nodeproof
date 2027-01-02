# Development

## Layout

| Path | Contents |
|---|---|
| `crates/cli` | Commands, scoring, reports, redaction, exit codes and the executable |
| `crates/core` | Configuration, node identity, policies and run storage |
| `crates/nvidia` | `nvidia-smi` and `dcgmi` wrappers and parsers |
| `crates/report` | Markdown rendering |
| `crates/sign` | Ed25519 and ML-DSA-65 signing, canonical JSON and verification |
| `scripts/ci-gate.sh` | Unix conformance gate using stand-in NVIDIA tools |
| `docs` | Reference and development documentation |
| `examples` | Sample configuration and policy files |

## Building and testing

NodeProof uses Rust 2024. Build and test from the workspace root:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --release --locked
```

The tests need no GPU or network access once dependencies are downloaded. The end-to-end CLI tests use stand-in `nvidia-smi`, `dcgmi`, `journalctl`, `dmesg` and `docker` shell scripts and run on Unix platforms; unit tests, including signing and verification, run everywhere. The signing tests include the Project Wycheproof ML-DSA-65 vectors and a stored signed run that every version must accept.

## Conformance gate

The gate drives the real binary through every user-facing command with stand-in NVIDIA and kernel log tools and records canonical results for cross-platform comparison:

```sh
cargo build --locked -p nodeproof
NODEPROOF_GATE_OUT=artifacts/ci-gate bash scripts/ci-gate.sh
```

It needs Bash and Python 3 on Linux or macOS. It checks:

- Ready, Failed and Unknown verdicts and their exit codes
- commissioning with a telemetry window, and the missing-telemetry Unknown path
- skipped and error DCGM results, failed DCGM diagnostics and legacy inventory fallback
- missing DCGM and missing GPU paths
- GPU memory errors and faults: healthy, failing, pending repair, no ECC, ECC off, unreadable, older drivers, and a partial or unreadable kernel log
- commissioning with missing GPU memory or fault evidence, alone and together with a problem
- container GPU access: passing, failing, unavailable runtime and disabled
- `test nvidia dcgm`, `test nvidia container --input`, `telemetry-window`, `plugins`, `config` and `scan node`
- JSON, Markdown and HTML reports, `score latest`, `runs list` and `runs compare`
- `keys generate`, signed runs and `report verify`, including tampered runs, a missing signature, the wrong key and the wrong nonce

Output goes to `artifacts/ci-gate` by default: `cases.json`, `summary.json`, `report.json`, `report.md` and `plugins.json`. Set `NODEPROOF_BIN` to test an existing binary without building.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main` and pull requests:

| Job | What it checks |
|---|---|
| `test` | `rustfmt`, Clippy, tests and CLI build on Linux x64, Linux ARM64, macOS Intel and Windows; the conformance gate on the three Unix platforms |
| `package` | Builds and checks release archives for Linux x64/ARM64, macOS Intel and Windows; every archive is self-tested and checksummed |
| `sbom` | Generates and validates a CycloneDX 1.5 SBOM from `Cargo.lock` |
| `cross-verify` | Requires the conformance outputs of Linux x64, Linux ARM64 and macOS to be identical |
| `coverage` | Checks that every platform status, conformance gate, release archive, checksum and SBOM is present |

`.github/workflows/apple-silicon.yml` runs the Unix checks and conformance gate on an Apple silicon Mac nightly. GitHub Actions are pinned to full commit SHAs; Dependabot keeps them current.

## Release archives

Each archive contains the release binary, `README.md` and `LICENSE`:

```text
nodeproof_<version>_linux-amd64.tar.gz
nodeproof_<version>_linux-arm64.tar.gz
nodeproof_<version>_macos-amd64.tar.gz
nodeproof_<version>_windows-amd64.tar.gz
```

Each archive has a `.sha256` file beside it. CI builds these from the workspace version in `Cargo.toml`; no package registry is used. The Linux x64 archive is built for `x86_64-unknown-linux-musl` as a static binary; CI rejects it if it has a dynamic interpreter. The release also publishes `sbom.cdx.json`, a CycloneDX 1.5 SBOM generated from `Cargo.lock` by `scripts/release-sbom.py`.

## Releases

`.github/workflows/release.yml` creates GitHub releases manually. It only publishes the archives built and tested by CI for the newest push to `main`.

1. In a pull request, update the workspace `version` in `Cargo.toml`, add or update the section in [CHANGELOG.md](../CHANGELOG.md), and update the README install example if the version changed.
2. Merge, wait for CI to pass on `main`, then rehearse the release. This checks the version, CI run, packages, checksums, binary version and tag, and publishes nothing:

   ```sh
   gh workflow run release.yml -f version=0.1.0
   ```

3. Publish the same version:

   ```sh
   gh workflow run release.yml -f version=0.1.0 -f publish=true
   ```

The workflow creates tag `v<version>` and a GitHub release with the archives, checksum files and SBOM. A version with a suffix such as `-rc.1` is marked as a pre-release.

## Real GPU validation

CI cannot exercise NVIDIA drivers, DCGM or GPU hardware. Before relying on a release for a node, run `nodeproof check node` with the intended profile on that node and review the saved run and report, including the GPU memory and fault section. DCGM level 2 and higher run active diagnostics, so use an idle node.
