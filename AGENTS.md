# AGENTS.md — working in this repo

## What this is

Rust 4-crate workspace (edition 2024): a read-only-first GPU node readiness CLI.
`crates/cli` (binary `nodeproof`) · `crates/core` · `crates/nvidia` · `crates/report`.
~3.4k lines total. License: Apache-2.0.

## Build / test / run

```bash
cargo build                    # debug binary -> ./target/debug/nodeproof
cargo test                     # 12 unit tests; must pass before any PR/diff
cargo run -p nodeproof -- --help
cargo run -p nodeproof -- check node --profile nvidia-inference
cargo run -p nodeproof -- test nvidia dcgm --input ./testdata/dcgm-diag-sample.json  # GPU-free
```

No GPU, network, or database needed to build or test. Hardware-dependent paths
(`nvidia-smi`, `dcgmi`) degrade to warnings / `Unknown` verdict — never panic on missing tooling.

Useful flags: `--config <PATH>` (default `./nodeproof.yaml`, else built-in defaults),
`--log-level`, `--log-format`. Config resolution with file-vs-default attribution:
`nodeproof config`.

## Structure

```text
crates/cli/src/main.rs    all subcommands, scoring orchestration, redaction,
                          report signing/hashing, exit-code mapping (~1900 lines)
crates/core/              config.rs (serde YAML), scan.rs (host facts),
                          policy.rs (thresholds/hard-fail/aliases + tests),
                          run.rs (Verdict 0-4, Finding, EvidenceItem, JSON-file store)
crates/nvidia/            nvidia-smi inventory, dcgm detect/diag/parse,
                          telemetry window sampler, permission-denied detection
crates/report/            Markdown rendering only (JSON reports are built in cli)
examples/policies/        policy-nvidia-inference/training/commissioning.yaml
testdata/                 dcgm-diag-sample.json — golden offline DCGM input (KEEP)
```

Run store: flat JSON files in `<data_dir>/runs/` (default `./.nodeproof/data/runs/`),
newest-first by `started_at`. `latest` / `previous` selectors in `report` and `runs compare`.

## Conventions

- **Read-only first.** Never add anything that mutates the host, phones home, or requires
  network without an explicit opt-in flag + config knob. `security.allow_network: false` default.
- **Wrap, don't replace.** Prefer shelling out to `nvidia-smi`/`dcgmi` and parsing their
  output (XML/JSON flags preferred over text scraping). Keep raw output in evidence summaries.
- **Every score maps to evidence.** New findings need: stable `id`, severity, category,
  remediation text. New evidence needs: `source`, trust level, SHA-256 hash
  (`EvidenceItem::new` + `refresh_hash()` do this automatically).
- **Exit codes are API** (`Verdict::exit_code` + `classify_error_code`): 0 ready · 1 degraded ·
  2 risky · 3 failed · 4 unknown/insufficient · 5 runtime · 6 config · 7 permission-denied.
  Keep them stable; scripts and CI depend on them.
- **Permission-denied is a first-class path** (exit 7), not an error string — see
  `contains_permission_denied` and its use in `check`/`test`.
- **Offline-testable.** Any new hardware parser must accept a `--input <PATH>` file and get a
  golden sample under `testdata/` plus a unit test (follow the `parse_dcgm_diagnostic_*` pattern).
- **Profiles:** canonical names are `nvidia-inference|training|commissioning` + host-only
  `cpu-baseline|host-baseline|host-only|cpu-only`; aliases live in `policy_aliases()` —
  extend there, not in ad-hoc matches. (Note: several match sites still use local
  `is_host_only_profile()`/`weights_for_profile()` in `cli/main.rs` — consolidate toward
  `core` when touching that code.)

## Do NOT

- Do not add SQLite/Postgres/K8s/NCCL/server/agent code without updating
  `docs/nodeproof_technical_spec.md §0` and the README status table — the honest-status docs
  are load-bearing for trust.
- Do not commit `target/`, `.nodeproof/`, `reports/`, `*.log` — all gitignored for a reason.
- Do not "fix" placeholder scores (container 80, ECC/memory) by deleting the category —
  replace with real collection (see PIVOT_PLAN.md Phase 1) so weights keep summing to 100.
- Do not invent URLs or upstream references; the spec's §34 links are the vetted set.
- Keep `Cargo.lock` committed (single-binary distribution depends on reproducible builds).

## Known stale spots (fix when adjacent, don't go hunting)

- `crates/report::render_scan_markdown` says "scoring not implemented yet" — stale; scoring
  lives in the `check` path. Hardening task in PIVOT_PLAN.md.
- `weights_for_profile` training weights (20/15/3/2 thermal/power/container/evidence) drift
  from spec §15.4 — intentional local tuning, but reconcile with spec before v0.1 tag.
- `HostFacts.kernel` reads env `OS` (Windows-ism); `memory_total_bytes` always `None` on Linux —
  both are real gaps queued in PIVOT_PLAN.md Phase 1.
