# NodeProof

[![CI](https://img.shields.io/github/actions/workflow/status/kdsmith18542/nodeproof/ci.yml?branch=main&label=CI)](https://github.com/kdsmith18542/nodeproof/actions/workflows/ci.yml?query=branch%3Amain)
[![License](https://img.shields.io/github/license/kdsmith18542/nodeproof)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-2024-orange)](https://www.rust-lang.org/)

Readiness checks for NVIDIA GPU nodes, with reports you can inspect and exit codes you can gate on.

NodeProof runs `nvidia-smi` and `dcgmi`, scores the results against a policy, and writes a Markdown or JSON report. It is a local command-line tool: it makes no network calls and does not change system configuration. DCGM level 2 and higher run active diagnostics on the GPUs, so run checks on idle nodes.

- **GPU inventory and identity.** Records GPU name, UUID, serial, PCI bus ID, VBIOS version, driver version and memory total.
- **Evidence-based DCGM checks.** A DCGM pass counts only when the output is JSON, `dcgmi` exited 0, the required level ran, and every required test completed.
- **Policy-based scoring.** Reports a verdict of Ready, Degraded, Risky, Failed or Unknown, with a per-category score breakdown.
- **Inspectable reports.** Markdown and JSON output, redaction options, raw tool output hashes, policy pinning and run history.
- **Cross-platform CI.** Native tests and release archives on Linux x64, Linux ARM64, macOS Intel and Windows, plus Unix conformance gates and cross-platform result comparison.

## Status

Version 0.1.0, pre-release. There are no binary releases yet. CI tests the CLI with stand-in NVIDIA tools on Linux and macOS, and runs native tests and packaging on Windows, not on GPU hardware.

| Capability | Status |
|---|---|
| Host and GPU inventory, including GPU UUID, serial, PCI bus ID and VBIOS version | Available |
| DCGM diagnostics, levels 1–4 | Available |
| Temperature and power sampling | Available |
| Policy-based scoring and verdicts | Available |
| Markdown and JSON reports with redaction | Available |
| Local run history and comparison | Available |
| ECC, retired-page, row-remap and XID checks | Not implemented |
| Container GPU access check | Not implemented |
| NCCL and multi-node checks | Not implemented |
| Kubernetes, Slurm and Prometheus integration | Not implemented |
| Server and agent modes | Not implemented |
| HTML and PDF reports | Not implemented |

Checks that are not implemented are reported as "not checked" and left out of the score.

## Quick start

Requires a current stable Rust toolchain. Checks also need the NVIDIA driver, and [DCGM](https://docs.nvidia.com/datacenter/dcgm/latest/user-guide/dcgm-diagnostics.html) for diagnostics.

```sh
git clone https://github.com/kdsmith18542/nodeproof.git
cd nodeproof
cargo build --release

./target/release/nodeproof check node --profile nvidia-inference
./target/release/nodeproof report generate --run latest --format markdown --out report.md
```

On a machine without an NVIDIA GPU, `check node` returns `Failed` (exit code 3).

## Profiles

| Profile | DCGM level | Telemetry window (`--duration`) |
|---|---|---|
| `nvidia-inference` (default) | 2 | Optional |
| `nvidia-training` | 3 | Required |
| `nvidia-commissioning` | 3 | Required |

Level 3 takes about 15–35 minutes. Without the evidence a profile requires, the verdict is `Unknown`.

## Exit codes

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
| Why a verdict was reached | Findings and the weighted category breakdown, scored with a pinned policy |
| Whether the evidence is complete | Required categories must be measured; missing or skipped DCGM tests do not count as passes |

## Limitations

- Reports are not digitally signed. They carry a SHA-256 hash and, optionally, a keyed hash that only holders of the shared secret can check. Stored runs are plain JSON files that anyone with write access can edit.
- ECC, container GPU access, NCCL and the integrations listed above are not implemented yet; unimplemented checks are reported as "not checked" and left out of the score.
- CI uses stand-in `nvidia-smi` and `dcgmi` tools. Real GPU hardware, drivers and DCGM installations must be validated on the target node.
- Redaction covers serials, usernames and IPv4 addresses by default; GPU UUIDs, PCI bus IDs and hardware fingerprints are not redacted. See the [reference](docs/reference.md#security) for details.
- NodeProof runs `nvidia-smi` and `dcgmi` from `PATH` unless `dcgmi_path` is set. Use a trusted `PATH`, especially when running as root.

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
