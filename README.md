# NodeProof

Readiness checks for NVIDIA GPU nodes. NodeProof runs `nvidia-smi` and `dcgmi`, scores the
results against a policy, and writes a Markdown or JSON report. Exit codes make it usable in
CI and provisioning scripts.

NodeProof is a local command-line tool. It makes no network calls and does not change system
configuration. DCGM level 2 and higher run active diagnostics on the GPUs, so run checks on
idle nodes.

## Status

Version 0.1.0, pre-release. There are no binary releases yet, and the checks are tested with
stand-in NVIDIA tools, not on GPU hardware in CI.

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

Reports are not digitally signed. They carry a SHA-256 hash and, optionally, a keyed hash that
only holders of the shared secret can check. Stored runs are plain JSON files that anyone with
write access can edit.

## Quick start

Requires a current stable Rust toolchain. Checks also need the NVIDIA driver, and
[DCGM](https://docs.nvidia.com/datacenter/dcgm/latest/user-guide/dcgm-diagnostics.html) for
diagnostics.

```bash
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

Level 3 takes about 15–35 minutes. Without the evidence a profile requires, the verdict is
`Unknown`.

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

## Documentation

See the [reference](docs/reference.md) for commands, configuration, scoring, reports and
security notes. Sample configuration and policy files are in [`examples/`](examples).

## Development

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

No GPU or network access is needed to run the tests once dependencies are downloaded.

| Path | Contents |
|---|---|
| `crates/cli` | Commands, scoring, reports, redaction, exit codes |
| `crates/core` | Configuration, node identity, policies, run storage |
| `crates/nvidia` | `nvidia-smi` and `dcgmi` wrappers and parsers |
| `crates/report` | Markdown rendering |

## License

Licensed under the [Apache License 2.0](LICENSE).
