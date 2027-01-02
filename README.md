# NodeProof

[![CI](https://github.com/kdsmith18542/nodeproof/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kdsmith18542/nodeproof/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/kdsmith18542/nodeproof?color=blue)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-2024-orange)](Cargo.toml)
[![Security Policy](https://img.shields.io/badge/security-policy-blue.svg)](SECURITY.md)

Readiness checks for NVIDIA GPU nodes, with reports you can inspect and exit codes you can gate on.

NodeProof runs `nvidia-smi` and `dcgmi`, reads GPU faults from the kernel log, scores the results against a policy, and writes a Markdown or JSON report. It is a local command-line tool: it makes no network calls and does not change system configuration. DCGM level 2 and higher run active diagnostics on the GPUs, so run checks on idle nodes.

- **GPU inventory and identity.** Records GPU name, UUID, serial, PCI bus ID, VBIOS version, driver version and memory total.
- **Evidence-based DCGM checks.** A DCGM pass counts only when the output is JSON, `dcgmi` exited 0, the required level ran, and every required test completed.
- **GPU memory and fault checks.** Reads ECC error counts, retired pages, remapped rows, the driver's recovery action and the Xid faults logged since boot.
- **Container GPU access.** Runs `nvidia-smi -L` in a short-lived `docker run --gpus all` container using a local image, and reports missing runtimes as warnings rather than failures.
- **Policy-based scoring.** Reports a verdict of Ready, Degraded, Risky, Failed or Unknown, with a per-category score breakdown.
- **Signed runs.** Signs a run with Ed25519 and ML-DSA-65 (FIPS 204, post-quantum). Anyone with the signer's public key can check it offline.
- **Inspectable reports.** Markdown, JSON and standalone HTML output, redaction options, raw tool output hashes, policy pinning and run history.
- **Cross-platform CI.** Native tests and release archives on Linux x64, Linux ARM64, macOS Intel and Windows, plus Unix conformance gates and cross-platform result comparison.

## Status

Version 0.1.0, pre-release. There are no binary releases yet. CI tests the CLI with stand-in NVIDIA tools on Linux and macOS, and runs native tests and packaging on Windows, not on GPU hardware.

| Capability | Status |
|---|---|
| Host and GPU inventory, including GPU UUID, serial, PCI bus ID and VBIOS version | Available |
| DCGM diagnostics, levels 1–4 | Available |
| Temperature and power sampling | Available |
| Policy-based scoring and verdicts | Available |
| Markdown, JSON and HTML reports with redaction | Available |
| Local run history and comparison | Available |
| Signed runs and offline verification | Available |
| ECC, retired-page, row-remap and Xid checks | Available, tested only with stand-in tools |
| Container GPU access check | Available, tested only with stand-in tools |
| NCCL and multi-node checks | Not implemented |
| Kubernetes, Slurm and Prometheus integration | Not implemented |
| Server and agent modes | Not implemented |
| PDF reports | Not implemented |

Checks that are not implemented are reported as "not checked" and left out of the score.

## Quick start

Requires a current stable Rust toolchain. Checks also need the NVIDIA driver, and [DCGM](https://docs.nvidia.com/datacenter/dcgm/latest/user-guide/dcgm-diagnostics.html) for diagnostics. Reading GPU faults from the kernel log needs root, or membership of the `systemd-journal` or `adm` group on most distributions.

```sh
git clone https://github.com/kdsmith18542/nodeproof.git
cd nodeproof
cargo build --release

./target/release/nodeproof check node --profile nvidia-inference
./target/release/nodeproof report generate --run latest --format markdown --out report.md
```

On a machine without an NVIDIA GPU, `check node` returns `Failed` (exit code 3).

## Install from a release

Binary archives are published on the [releases page](https://github.com/kdsmith18542/nodeproof/releases) for each tagged version. There are no binary releases yet; the first release will be `0.1.0`. Each release has archives for Linux x64, Linux ARM64, macOS Intel and Windows x64, a `.sha256` checksum beside each archive, and `sbom.cdx.json`.

For a published version, download the archive and checksum, verify, extract and run:

```sh
version=0.1.0
curl -LO "https://github.com/kdsmith18542/nodeproof/releases/download/v${version}/nodeproof_${version}_linux-amd64.tar.gz"
curl -LO "https://github.com/kdsmith18542/nodeproof/releases/download/v${version}/nodeproof_${version}_linux-amd64.tar.gz.sha256"
sha256sum -c "nodeproof_${version}_linux-amd64.tar.gz.sha256"
tar -xzf "nodeproof_${version}_linux-amd64.tar.gz"
./nodeproof --version
```

Use `shasum -a 256 -c` on macOS. The Linux x64 archive is a static `x86_64-unknown-linux-musl` binary; the other platforms use `linux-arm64`, `macos-amd64` and `windows-amd64` archive names.

## Signed runs

Create a key pair once, then name the private key when you run a check:

```sh
nodeproof keys generate --out ./keys
nodeproof check node --profile nvidia-inference --sign-key ./keys/nodeproof-signing.key
```

The signed run is saved as `<data_dir>/signed/<run-id>.json`. Give that file to the recipient, and give them `nodeproof-signing.pub.json` through a channel they already trust. The recipient checks it without a GPU or network access:

```sh
nodeproof report verify --envelope <run-id>.json --public-key nodeproof-signing.pub.json
```

The result is `VALID` only if both signatures are valid. Signed runs are not redacted. See the [reference](docs/reference.md#signed-runs) for the format, key handling and limits.

## Profiles

| Profile | DCGM level | Telemetry window (`--duration`) | GPU memory and fault checks |
|---|---|---|---|
| `nvidia-inference` (default) | 2 | Optional | Optional |
| `nvidia-training` | 3 | Required | Optional |
| `nvidia-commissioning` | 3 | Required | Required |

Level 3 takes about 15–35 minutes. Without the evidence a profile requires, the verdict is `Unknown`.

Commissioning can return `Ready` only if every GPU has ECC turned on and the kernel log can be read back to boot. Nodes with GPUs that lack ECC cannot be `Ready` under this profile.

## Exit codes

`report verify` returns 0 for `VALID`, 3 for `INVALID` and 4 for `UNVERIFIABLE`. Other commands use this table:

| Code | Meaning |
|---|---|
| 0 | Ready |
| 1 | Degraded |
| 2 | Risky, or invalid command-line usage |
| 3 | Failed |
| 4 | Unknown: not enough evidence |
| 5 | Runtime error |
| 6 | Invalid configuration or policy |
| 7 | Permission denied |

## What a report shows

| A report shows | How it is checked |
|---|---|
| What the node and its GPUs are | `nvidia-smi` inventory and a node ID derived from the machine ID |
| What the vendor tools returned | Raw output is kept in the run file and indexed by SHA-256; provenance records the tool paths and binary hashes |
| Whether GPU memory or the driver reported errors | ECC counters, repair state and recovery action from `nvidia-smi`; Xid faults since boot from the kernel log |
| Whether containers can see the GPUs | `nvidia-smi -L` in a short-lived `docker run --gpus all` container; missing runtime or image is reported without points |
| Why a verdict was reached | Findings and the weighted category breakdown, scored with a pinned policy |
| Who signed the run, and that it has not changed since | `report verify` with the signer's public key, for runs signed with `--sign-key` |
| Whether the evidence is complete | Required categories must be measured; missing or skipped DCGM tests do not count as passes |

## Limitations

- A signature proves which key signed a run and that the run has not changed since. It does not show that a neutral party checked the machine: the operator who runs the check also holds the key.
- Signing is optional. Unsigned runs are plain JSON files that anyone with write access can edit. Markdown, JSON and HTML reports are not signed themselves; only the signed run file can be verified.
- There is no key revocation, expiry or trusted timestamp. The signing code has not had an independent security audit.
- Memory errors can be detected only on GPUs with ECC turned on. GPUs without ECC, with ECC off or with unreadable counters, and kernel logs that do not reach back to boot, are reported as such and get no points. They block a Ready verdict only under `nvidia-commissioning`.
- Faults from before the last boot are not checked, and NVSwitch faults (SXid) are not read. On Windows, GPU faults are not read.
- NCCL and the integrations listed above are not implemented yet; unimplemented checks are reported as "not checked" and left out of the score.
- The container GPU access check needs Docker, the NVIDIA Container Toolkit and a local image (the configured image is never pulled).
- CI uses stand-in `nvidia-smi`, `dcgmi`, `docker` and kernel log tools. Real GPU hardware, drivers, Docker, the NVIDIA Container Toolkit and DCGM installations must be validated on the target node.
- Redaction covers serials, usernames and IPv4 addresses by default; GPU UUIDs, PCI bus IDs and hardware fingerprints are not redacted. See the [reference](docs/reference.md#security) for details.
- NodeProof runs `nvidia-smi`, `dcgmi`, `journalctl`, `dmesg` and, when the container check is enabled, `docker` from `PATH` unless `dcgmi_path` or `docker_path` is set. Use a trusted `PATH`, especially when running as root.

## Documentation

| Page | Contents |
|---|---|
| [Reference](docs/reference.md) | Commands, configuration, policies, scoring, run records and security notes |
| [Development](docs/development.md) | Building, tests, the conformance gate, CI and releases |
| [Security policy](SECURITY.md) | Reporting vulnerabilities and scope |
| [Changelog](CHANGELOG.md) | Version history |
| [Examples](examples/README.md) | Sample configuration and policy files |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

No GPU or network access is needed to run the tests once dependencies are downloaded. CI also runs a Unix conformance gate with stand-in NVIDIA tools on Linux x64, Linux ARM64 and macOS, packages release archives for four platforms, and cross-verifies the results. See [Development](docs/development.md).

## Security

Please report vulnerabilities privately. The [security policy](SECURITY.md) explains how.

## License

Licensed under the [Apache License 2.0](LICENSE).
