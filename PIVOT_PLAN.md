# PIVOT_PLAN.md — from working CLI to open-core business

Status baseline (Dec 2026): single-node CLI ~65–70% of MVP real. Scoring, DCGM wrapper,
telemetry window, hashed/signed Markdown+JSON reports, and exit-code contract are done and
tested (12 unit tests). `server`/`agent` are one-line stubs. No SQLite, no K8s, no NCCL,
no ECC/XID parsing, no container smoke test. See README status table and spec §0.

Thesis: the OSS CLI is the wedge (trust + distribution). Money lives in fleet-scale
evidence: dashboard, signed PDFs, private plugins, support. Do not build SaaS before the
single-node story is airtight — nobody pays for a fleet view of untrusted per-node data.

## Phase 1 — Harden the wedge (2–4 weeks, solo dev, ~$0 infra)

Goal: `nodeproof check node` tells the truth on any NVIDIA Linux box, GPU or not.
Ship a tagged `v0.1.0` binary + checksums.

1. **ECC / retired pages / XID evidence (3–5 days).**
   Parse `nvidia-smi -q -x` for ECC mode/error counts, retired pages, row-remap pending state;
   scrape `dmesg` for `NVRM: Xid` lines where readable (permission-denied → exit 7 path already
   exists). Replace the placeholder `Memory/ECC/error indicators` scores with real ones.
   Golden samples + unit tests per parser (follow `testdata/dcgm-diag-sample.json` pattern).
2. **Real container GPU smoke test (2–3 days).**
   Try `docker run --gpus all` (or `nvidia-container-toolkit` equivalent) `nvidia-smi -L`
   with a short timeout; replace the `container-access-unchecked` placeholder + fixed 80.
   Missing runtime → warning with remediation, not failure. Offline `--input` injection for tests.
3. **Golden-test expansion + stale-code sweep (2–3 days).**
   Golden samples for `nvidia-smi -q -x`, telemetry CSV, Xid dmesg lines. Fix stale
   `render_scan_markdown` text, reconcile `weights_for_profile` with spec §15.4, fix
   `HostFacts.kernel`/`memory_total_bytes` on Linux (AGENTS.md lists all three).
4. **Release hygiene (2–3 days).**
   `cargo fmt/clippy`, `cargo audit`, static Linux binary (`x86_64-unknown-linux-musl`),
   GitHub release with SHA-256 checksums + SBOM, README install instructions (curl binary,
   not `cargo run`). Man page or `--help` polish.

Exit criteria: clean `check` on (a) GPU workstation, (b) GPU-less CI runner (graceful Unknown),
all golden tests green, downloadable v0.1.0. **Do not start Phase 2 until this ships.**

## Phase 2 — Fleet SaaS (2–3 months, solo dev + design help as needed, ~$20–100/mo infra)

Goal: teams upload per-node reports, see fleet readiness, export customer evidence packs.

1. **Server crate + Postgres (3–4 weeks).**
   New `crates/server`: REST per spec §19 (`POST /runs`, `GET /nodes/{id}/runs`,
   findings/evidence/report endpoints), token auth, localhost-by-default. Storage: Postgres
   (spec §20 schema, JSONB columns) — skip SQLite entirely; flat JSON files stay as the
   local-mode store. `agent` subcommand becomes a thin `check` + `POST /runs` uploader.
2. **Multi-node dashboard, minimal (3–4 weeks).**
   Read-only fleet view: node list with verdict chips, score trend, per-node report viewer,
   `runs compare` across nodes. Server-rendered or tiny React app — no design system,
   Tailwind default. One-click signed PDF export per node / per fleet snapshot (paid-tier
   feature flag from day one, even if $0 initially).
3. **Hardening for other people's data (2–3 weeks).**
   Redaction profiles end-to-end, evidence retention policy (spec §23.3 defaults),
   report-archive auth/RBAC basics, backup story, abuse limits on ingest. Then private beta
   with 2–3 friendly GPU operators (homelab → small rental shops, per spec §4.1).

**Infra estimate ($20–100/mo):** $6–12 VPS (Hetzner/Fly) for API + dashboard, $0–25 managed
Postgres (Neon/Supabase free tier → $15–25 as data grows), $0 object storage free tier for
report artifacts, $10–15 domain + email. No GPU infra needed — testing stays on rented
spot GPU boxes by the hour plus the golden-file suite.

## Open-core line (what stays free vs paid)

- **Free (Apache-2.0, this repo):** single-node CLI, all current + Phase 1 checks, Markdown/JSON
  reports, local signing, exit-code contract.
- **Paid:** hosted fleet dashboard + report archive, signed/client-branded PDFs, private
  site-specific plugins, commissioning workflow templates, long-term history/compliance packs,
  support contracts.

## What we are explicitly NOT doing

NCCL multi-node orchestration before single-node is trusted; K8s operator/CRDs; Slurm REST
exposure beyond read-only; autonomous remediation; DCIM/billing/cooling control; any pivot
that requires the CLI to phone home (air-gap support is a feature, spec §7.2.6).

## Risks (blunt)

- DCGM Exporter + Mission Control are free and good enough for "are my GPUs hot?" —
  we win only on portable verdicts + handoff evidence, not on metrics.
- Single-node truth requires real GPU hardware access for validation; budget a few $10s
  for spot GPU hours in Phase 1, or partner with a friendly operator.
- Solo-dev SaaS scope creep is the #1 killer: if Phase 2 exceeds 3 months, cut the
  dashboard to server-rendered HTML and ship the PDF export first (it is the thing
  closest to money).
