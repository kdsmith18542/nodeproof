# Security policy

## Supported versions

NodeProof is in pre-release. Security fixes go into the `main` branch and the next published version. Older versions and commits don't get separate fixes.

## Reporting a vulnerability

Please don't report a vulnerability in a public issue, pull request or discussion. [Report it privately on GitHub](https://github.com/kdsmith18542/nodeproof/security/advisories/new) instead. You need a GitHub account, and only you and the maintainer can see the report.

Please include:

- the commit or version, the Rust version, and the operating system and processor type
- the commands, policy, configuration or stand-in tool output that show the problem
- what an attacker could do with it

Don't send real GPU serials, hostnames, production reports, credentials or other sensitive data. Use generated canary values and stand-in `nvidia-smi`, `dcgmi` and `journalctl` tools.

The maintainer will answer in the report, and you can work on the fix together there. Please keep the problem private until a fix is out. The published advisory can credit you if you like.

## What counts as a vulnerability

For example:

- a node reports Ready or Degraded when the evidence rules should produce Unknown or Failed
- a GPU memory error, pending repair or GPU fault that the tools reported is missing from the run or shown as clean
- kernel log text that is not about GPU faults, or a process name from a fault line, is saved in a run
- a failed, skipped or missing required DCGM test counts as a pass, or a failed DCGM exit is counted as a successful diagnostic
- a container GPU access failure is reported as a pass, or a container check runs when disabled
- `report verify` returns `VALID` for a run that was changed, signed by another key or missing a signature, or a private key file is created readable by other users
- a redaction, report hashing or keyed-hash flaw that leaks or silently corrupts a protected value
- a malformed tool output, policy, configuration or stored run that crashes NodeProof, runs a command it shouldn't, writes outside the chosen path, or uses disproportionate memory
- a release archive whose checksum or recorded version does not match the binary it contains

A verdict or score that differs from the documented rules is normally a bug, so open a [public issue](https://github.com/kdsmith18542/nodeproof/issues) for it. Report it privately if it could make a false Ready/Degraded verdict pass.

These limits are known and documented, so they aren't vulnerabilities by themselves:

- A signed run proves which key signed it and that it has not changed, not that the operator or machine was honest. Signing keys have [no revocation or expiry](docs/reference.md#keys).
- Unsigned [stored runs are plain JSON](docs/reference.md#run-records) that anyone with write access can edit. The optional keyed hash is a shared-secret check, not a public-key signature.
- Stored and signed runs are not redacted. The report-time redaction covers the fields listed in the [reference](docs/reference.md#security) and is not a guarantee that every secret is removed.
- Under the inference and training profiles, missing GPU memory or fault evidence earns no points but [does not block a Ready verdict](docs/reference.md#missing-evidence). The commissioning profile requires it.
- NCCL and other unimplemented checks are left out of the score rather than guessed.
- The container GPU access check needs Docker, the NVIDIA Container Toolkit and a local image; a missing runtime or image is a warning with no points, not a hardware failure.
- CI uses stand-in NVIDIA tools, not physical GPUs, drivers, Docker, the NVIDIA Container Toolkit or DCGM installations.
- NodeProof runs `nvidia-smi`, `dcgmi`, `journalctl`, `dmesg` and (when the container check is enabled) `docker` from `PATH` unless configured otherwise; a compromised tool or `PATH` is outside NodeProof's boundary.
