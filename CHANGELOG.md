# Changelog

## 0.1.0

Initial public release. Version 0.1.0 is pre-release; no binary archives have been published yet.

```sh
git clone https://github.com/kdsmith18542/nodeproof.git
cd nodeproof
cargo build --release --locked
```

### New

- NVIDIA node inventory and identity: GPU name, UUID, serial, PCI bus ID, VBIOS version, driver version and memory total, plus a stable node ID and hardware fingerprint.
- DCGM diagnostics levels 1–4, with a pass counted only for JSON output, exit status 0, the required level and every required test completed.
- GPU memory and fault checks: ECC error counts, retired pages, remapped rows, the driver's recovery action, and Xid faults since boot from the kernel log. Four hard-fail rules cover them: `gpu_memory_failure`, `uncorrected_memory_errors`, `gpu_recovery_required` and `critical_xid`. The `nvidia-commissioning` profile requires these checks to be complete.
- Container GPU access smoke test: `check node` runs `nvidia-smi -L` in a short-lived, offline `docker run --gpus all` container using a local image; `test nvidia container --input <FILE>` replays saved output offline for tests. Missing runtime, image or toolkit is a warning with no points; a container GPU failure scores 20.
- Telemetry windows for temperature, power and utilization sampling.
- Policy-based scoring for `nvidia-inference`, `nvidia-training` and `nvidia-commissioning`, with pinned policies, hard-fail rules and weighted category breakdowns.
- Signed runs: `keys generate`, `check node --sign-key` and offline `report verify`. Runs are signed with Ed25519 and ML-DSA-65, and verification requires both signatures.
- Markdown, JSON and standalone HTML reports with redaction options, raw tool output hashes and local run history and comparison.
- Cross-platform CI on Linux x64, Linux ARM64, macOS and Windows, including a Unix conformance gate with stand-in NVIDIA tools, cross-platform release archives with SHA-256 checksums, cross-platform conformance comparison, a nightly Apple silicon workflow and a manual release workflow.

### Limitations in this release

- NCCL and multi-node checks, Kubernetes/Slurm/Prometheus integration, server and agent modes, and PDF reports are not implemented.
- GPU memory, fault and container GPU access checks have been tested only with stand-in tools. They do not cover faults from before the last boot, NVSwitch faults or the Windows event log.
- CI uses stand-in `nvidia-smi`, `dcgmi` and kernel log tools rather than GPU hardware.
- Signing keys have no revocation, expiry or trusted timestamps. Reports are not signed themselves, and unsigned stored runs are plain JSON.
