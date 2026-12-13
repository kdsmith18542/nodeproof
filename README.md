# NodeProof

Readiness evidence for GPU, HPC, and AI compute nodes. Open-source, single-binary, read-only-first CLI.

NodeProof wraps trusted tools (`nvidia-smi`, `dcgmi`), scores node readiness against a policy,
and produces hashed Markdown/JSON reports with CI-friendly exit codes. Runs can be signed
with hybrid Ed25519 + ML-DSA-65 and checked offline by anyone holding the public key.

## Status (December 2026) — honest snapshot

Single-node CLI MVP is **~65–70% real**. What exists works; large parts of the original
spec are stubs or not started. No hype — details below.

| Area | State | Notes |
|---|---|---|
| `scan node --json` | ✅ Real | Host facts (hostname, OS, arch, CPU count) as JSON |
| `check node --profile/--duration` | ✅ Mostly real | Policy-weighted scoring over the categories that were actually measured, required evidence per profile, hard-fail rules, persisted runs, exit codes 0–4/7 |
| `test nvidia dcgm [--level N]` | ✅ Real (wrapper) | Runs `dcgmi diag -r N -j` (default 2); a pass counts only with JSON output, exit status 0 and every test the level requires. Offline `--input` replay is not implemented yet |
| `test nvidia telemetry-window` | ✅ Real (wrapper) | Sampling via `nvidia-smi`, min/max/avg summary |
| `report generate` (md/json) | ✅ Real | SHA-256 hash, `--redact`, `latest`/`previous` selectors; renders from the signed run when there is one. `--signing-key-env` adds a shared-secret keyed hash, which is not a signature |
| `keys generate`, `check node --sign-key`, `report verify` | ✅ Real | Hybrid Ed25519 + ML-DSA-65 signatures, both required; offline verification with the public key only (see Signing below) |
| `score latest`, `runs list/compare` | ✅ Real | JSON-file run store under `.nodeproof/data/runs/` |
| `plugins`, `config` | ✅ Real | Capability listing, file-vs-default source attribution |
| ECC / retired-page / XID evidence | ❌ Not parsed | Category exists (`Memory/ECC/error indicators`) but no `nvidia-smi -q -x` or dmesg parsing yet; reported as not checked and left out of the score |
| Container GPU smoke test | ❌ Stub | Emits explicit `container-access-unchecked` finding; reported as not checked and left out of the score |
| `server` / `agent` commands | ❌ Stubs | Print "planned for a later milestone" and exit |
| SQLite / PostgreSQL | ❌ Not started | Runs persist as flat JSON files; no `rusqlite`/`sqlx` dependency |
| NCCL tests | ❌ Not started | `nccl.enabled: false` config key only; nothing executes |
| Kubernetes / Slurm adapters | ❌ Not started | Spec-only (§13) |
| Prometheus / DCGM Exporter ingest | ❌ Not started | Spec-only (§13.3) |
| HTML / PDF reports | ❌ Not started | Markdown + JSON only |

**Test coverage:** 72 tests pass (`cargo test`), including end-to-end `check node` runs with stand-in `nvidia-smi` and `dcgmi`, signing tamper and strip tests, and the Wycheproof ML-DSA-65 vectors; one golden DCGM sample in `testdata/`.
No hardware CI — GPU paths degrade gracefully on machines without NVIDIA tooling.

## Why this exists (competition is real and mostly free)

- **DCGM Exporter + Prometheus** — free metrics, but no verdicts, no scoring, no handoff reports. You still interpret graphs yourself.
- **CoreWeave Mission Control** — free fleet health, but locked to CoreWeave capacity.
- **`nvidia-smi` / `dcgmi` directly** — free and authoritative, but raw output, no policy, no history, no signatures.

NodeProof's wedge: **vendor-neutral, local-first, no-Prometheus-required** verdicts —
one binary, one command, one signed evidence pack you can hand to a customer or gate CI on.
That positioning only holds if the CLI stays boring, offline-capable, and trustworthy.

## Business direction: open core

- **Free forever (Apache-2.0):** the single-node CLI — scan, check, score, Markdown/JSON reports.
- **Paid later:** hosted fleet dashboard + report archive, signed/client-branded PDF evidence packs,
  private site-specific plugins, commissioning workflow templates, support contracts.
- Explicitly *not* building: DCIM replacement, scheduler, autonomous remediation, "AI datacenter OS".

See [PIVOT_PLAN.md](./PIVOT_PLAN.md) for the 2–4 week harden + 2–3 month SaaS path.

## Quick Start

```bash
cargo run -p nodeproof -- --version
cargo run -p nodeproof -- scan node --json
cargo run -p nodeproof -- check node --profile nvidia-inference
cargo run -p nodeproof -- test nvidia dcgm --level 2
cargo run -p nodeproof -- report generate --run latest --format markdown
```

Exit codes: `0` ready · `1` degraded · `2` risky · `3` failed · `4` unknown/insufficient evidence ·
`5` runtime error · `6` bad config · `7` permission denied.

## Build / Test

```bash
cargo build          # debug binary at ./target/debug/nodeproof
cargo test           # unit tests plus end-to-end `check node` tests with stand-in NVIDIA tools
cargo run -p nodeproof -- --help
```

Requires Rust stable (edition 2024). No GPU, no network, no database needed to build or test —
hardware-dependent paths degrade to warnings/unknown with a reason.

## Config

Default config file: `./nodeproof.yaml` (falls back to built-in defaults if absent).
Override per-invocation with `--config <PATH>`. Global flags: `--log-level`, `--log-format`.

See `nodeproof.yaml`, `examples/configs/nodeproof.yaml`,
`examples/policies/policy-nvidia-inference.yaml`.

Scoring policy: `check node` uses the built-in policy unless one is named with
`--policy <FILE>` or `scoring.policy` in the config (a file, or a directory holding
`policy-<profile>.yaml`). Nothing is read from the current directory unless named, and a
named policy that is missing or written for another profile is an error (exit 6). Every
run records the resolved policy, the profile weights and their SHA-256.

Each run also records a stable node ID (hashed `/etc/machine-id`; the hostname is only a
label), each GPU's UUID, serial, PCI bus ID and VBIOS version, a hardware fingerprint,
the NodeProof and vendor tool versions and binary hashes, and an optional buyer nonce
(`check node --nonce <HEX>`, 8 to 64 bytes).

No evidence, no points: a category with nothing measured is shown as "not checked" and
left out of the score, and each profile names the evidence it needs before it can return
Ready, Degraded or Risky. Without it the verdict is Unknown (exit 4).

| Profile | DCGM level needed | Telemetry window (`--duration`) |
|---|---|---|
| `commissioning`, `training` | 3 (about 15–35 minutes) | required |
| `inference` and others | 2 | optional |

A DCGM result counts only when `dcgmi` printed JSON, exited 0, ran at the profile's level
or higher, and every test that level requires ran and was not skipped. A failed test
always counts. `--dcgm-level <1-4>` overrides the level that is run, but a run below the
profile's level does not count. Raw `nvidia-smi` and `dcgmi` output is kept in the run
file with its own SHA-256 (redacted copies are marked and re-hashed), and each evidence
item carries the time it was captured.

## Signing and verification

```bash
nodeproof keys generate --out ./keys          # nodeproof-signing.key (0600) + nodeproof-signing.pub.json
nodeproof check node --profile nvidia-inference --nonce <HEX> --sign-key ./keys/nodeproof-signing.key
# prints signed_run: <data_dir>/signed/<run_id>.json and receipt_id: <sha256>

# On any other machine, with only the signed run and the public key:
nodeproof report verify --envelope <run_id>.json --public-key nodeproof-signing.pub.json --expect-nonce <HEX>
```

The run is signed at the end of `check node`, over the RFC 8785 canonical JSON of the whole
run (verdict, score, policy hash, node and GPU identity, evidence and raw-output hashes, tool
provenance, nonce, timestamps) plus the suite ID, a FIPS 204 context string, the key
fingerprint and the signing time. Both an Ed25519 and an ML-DSA-65 signature are required:
a missing half or an unknown suite is `UNVERIFIABLE` (exit 4), any mismatch is `INVALID`
(exit 3), and only both valid is `VALID` (exit 0). There is no Ed25519-only mode. The
receipt ID is the SHA-256 of the signed bytes, never of signature bytes. Get the signer's
public key from them directly; the copy inside a signed run is never trusted on its own.

Markdown and JSON reports are renderings: they name the signed run and its receipt ID, and
the signed run file is what verifies. A redacted report is not covered by the signature and
says so. `report generate --signing-key-env` still offers the older shared-secret keyed hash
(`keyed_hash_tag`), which only holders of the secret can check; it is not a signature.

## Layout

```text
crates/cli/      CLI surface, scoring orchestration, reports, redaction, exit codes
crates/core/     config, host scan, policy loader, JSON-file run store, verdict/score types
crates/nvidia/   nvidia-smi inventory, dcgmi detect/diagnose/parse, telemetry window
crates/report/   Markdown rendering (JSON reports are built in cli)
crates/sign/     hybrid Ed25519 + ML-DSA-65 signed envelopes, verification, Wycheproof vectors
docs/            technical spec + per-area notes (many still spec-only)
examples/        sample configs, scoring policies
testdata/        golden DCGM diagnostic sample for offline tests
```

## Docs

- `docs/nodeproof_technical_spec.md` — full spec; read **§0 Status Addendum (Dec 2026)** first,
  it marks what is real vs stub vs not started.
- [PIVOT_PLAN.md](./PIVOT_PLAN.md) — hardening + SaaS roadmap with effort/infra estimates.
- [AGENTS.md](./AGENTS.md) — how to build, test, and extend this repo.

## License

Apache-2.0. See `Cargo.toml` (`[workspace.package]`).
