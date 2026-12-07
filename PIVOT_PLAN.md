# PIVOT_PLAN.md — from working CLI to open-core business

Status baseline (Dec 2026): single-node CLI ~65–70% of MVP real. Scoring, DCGM wrapper,
telemetry window, hashed/signed Markdown+JSON reports, and exit-code contract are done and
tested (12 unit tests). `server`/`agent` are one-line stubs. No SQLite, no K8s, no NCCL,
no ECC/XID parsing, no container smoke test. See README status table and spec §0.

Thesis: the OSS CLI is the wedge (trust + distribution). Money lives in fleet-scale
evidence: dashboard, signed PDFs, private plugins, support. Do not build SaaS before the
single-node story is airtight — nobody pays for a fleet view of untrusted per-node data.

**Revision 2026-12-07 (review at HEAD aade92a):** three trust gaps verified in code and
folded into Phase 1 — the report "signature" is a symmetric keyed hash with no recipient
verification path; placeholder scores flow into verdicts; there is no CI. A demand
validation gate is inserted between Phase 1 and Phase 2 so the SaaS is built for proven
demand, not hoped-for demand. Platform integration (below) is made explicit. Status
source of truth: the README status table; this file and spec §0 link to it rather than
restating status.

## Phase 1 — Harden the wedge (2–4 weeks, solo dev, ~$0 infra)

Goal: `nodeproof check node` tells the truth on any NVIDIA Linux box, GPU or not.
Ship a tagged `v0.1.0` binary + checksums.

0. **Real signatures + recipient verification (2–3 days).** `compute_report_signature`
   is currently `SHA256(key ‖ payload)` — a symmetric keyed hash. Only the key holder can
   verify it, and no verify command exists, so the "signed evidence pack you can hand to a
   customer" wedge does not yet work: the customer cannot check anything. Replace with
   Ed25519 signing (hybrid Ed25519 + ML-DSA-65 preferred, matching the AgentProof receipt
   format so one signing/verification library serves both products), embed the public key
   + algorithm ID in the report, and add `nodeproof report verify` that checks hash +
   signature offline with only the report and public key. Acceptance: a report produced on
   machine A verifies on machine B with no shared secret; a tampered report fails.
   Until this lands, docs must call the current tag a keyed hash, not a signature.

   **Signing guardrails (7 Dec 2026 vulnerability research).** The 2025–26 failure
   mode for hybrid signing is not cryptanalysis — it is verifiers that accept one
   half, degenerate keys, or missing material. Item 0 ships with these rules, and
   the shared AgentProof receipt format inherits them:
   - **Hybrid = AND-composition.** The verifier requires both Ed25519 and ML-DSA-65
     valid over identical bytes; the signed payload names the algorithm suite and
     key fingerprint `SHA-256(ed25519_pk‖ml-dsa_pk)`. Stripping either half must
     fail verification — CI strip tests run both directions. Hybrid keys are
     dedicated: never reused in single-algorithm contexts; FIPS 204 context strings
     separate applications (nodeproof receipts ≠ AgentProof bundles ≠ releases).
   - **Strict verification, fail closed.** `verify_strict` semantics: reject
     small-order/non-canonical public keys (a small-order Ed25519 key lets
     forged signatures verify; ed25519-dalek's `verify_strict` rejects them).
     Keys validated at registration;
     negative tests cover degenerate keys and missing/empty signature material.
     If ML-DSA verification is unavailable, the result is UNVERIFIABLE, never
     Ed25519-only fallback.
   - **Canonical receipts.** Receipt IDs are hashes of canonical receipt bytes,
     never signature bytes (CVE-2026-24850: RustCrypto `ml-dsa` before
     0.1.0-rc.4 accepted repeated hint indices, so one signature had several
     valid encodings, which breaks signature-keyed dedup). Canonical
     re-encoding checks on verify;
     verify-after-sign on the signer; hedged signing; signing endpoints
     rate-limited.
   - **Version floors.** RustCrypto `ml-dsa` ≥0.1.0-rc.5 (or aws-lc-rs ML-DSA);
     when TLS lands, rustls ≥0.23.46, aws-lc-rs ≥1.18.1, rustls-webpki ≥0.103.17.
     `cargo audit` and Wycheproof vectors in CI. Floors are re-checked at bump
     time, not assumed from the lockfile.
   - **Transport verdicts come from negotiation.** Any future TLS surface reports
     negotiated groups, not configured ones — silent classical downgrade under a
     PQ label (RUSTSEC-2026-0349 key-share poisoning) is the failure this prevents.
0b. **Scoring integrity: no evidence, no points (1–2 days).** Placeholder scores
   (container = 80 hardcoded, memory/driver fallbacks) currently feed the weighted
   verdict. A category without evidence must cap the verdict at insufficient-evidence
   (exit 4) or be excluded with an explicit confidence reduction — never contribute a
   passing grade. Land this rule before items 1–2 replace the placeholders, so every
   future category inherits it. Acceptance: a run with an unchecked category cannot
   produce a "ready" verdict, proven by test.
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
4. **Release hygiene + CI (2–3 days).**
   Add the missing CI workflow first (`.github/workflows`: fmt, clippy `-D warnings`,
   `cargo test`, `cargo audit` on every push) — a trust tool with no CI is off-brand.
   Then: static Linux binary (`x86_64-unknown-linux-musl`), GitHub release with SHA-256
   checksums + SBOM, **minisign-signed release artifacts** (a tool that sells signed
   evidence ships signed binaries), README install instructions (curl binary, not
   `cargo run`). Man page or `--help` polish. Release signing follows the item 0
   guardrails: minisign is classical signing (PQ migration still owed, never
   labeled PQ-ready), signing runs in a separate environment-gated job — never the
   build job — with immutable releases and pinned-identity verification instructions.

Exit criteria: clean `check` on (a) GPU workstation, (b) GPU-less CI runner (graceful Unknown),
all golden tests green, downloadable v0.1.0. **Do not start Phase 2 until this ships.**

## Validation gate — between Phase 1 and Phase 2 (added 2026-12-07)

Phase 2 as originally sequenced builds 2–3 months of SaaS before the first external
user touches anything (the beta sat at step 2.3). That inverts the risk: the unproven
assumption is not "can we build a dashboard" but "will GPU operators run the CLI and
pay for evidence." Prove that first, cheaply:

1. **External operators (2–4 weeks, overlapping Phase 1 tail).** v0.1.0 in the hands of
   ≥5 external GPU operators (homelab → small rental shops). Success = they run `check`
   on real hardware and send back reports or issues without being chased.
2. **Concierge evidence packs.** Sell signed PDF packs manually — operator sends JSON
   reports, we return branded signed PDFs — before any dashboard exists. This tests
   willingness to pay for the exact artifact Phase 2 would automate.
3. **Pricing hypotheses to test:** fleet dashboard $X/node/month (test $2–5), evidence
   pack per fleet snapshot (test $49–199), support contract annual. Numbers are
   hypotheses until a concierge sale lands.

Gate: ≥5 external operators running the CLI **and** ≥1 paid concierge pack → Phase 2
proceeds. Operators won't run the free CLI → the SaaS has no funnel; fix distribution
or the CLI's value story before building a dashboard for nobody. CLI loved, packs
unpaid → the paid tier is support/plugins, not PDFs; re-cut Phase 2 accordingly.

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
   **Honesty constraint:** the fleet view aggregates *per-node* readiness. A fleet of
   individually-ready nodes can still fail multi-node workloads (NCCL/fabric) that
   single-node checks cannot see. Label the aggregate "per-node readiness" in the UI and
   in every exported pack until NCCL/fabric checks exist — a fleet "ready" claim the
   evidence cannot support is how a trust product dies.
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

## Platform integration (added 2026-12-07)

NodeProof is one layer of a verifiable-infrastructure platform; two integrations are
cheap now and expensive to retrofit:

- **GoEdgeInfer node onboarding.** GoEdgeInfer's plan accepts a NodeProof readiness
  report at node registration and flags/refuses nodes that fail policy. NodeProof's
  side: keep the JSON report schema stable and versioned as an integration contract,
  and treat "attestation consumed by another system" as a first-class use case in
  schema decisions (machine-verifiable fields over human-only prose).
- **Shared receipt format with AgentProof.** A NodeProof evidence pack and an
  AgentProof bundle are the same shape for different subjects (nodes vs agents):
  hashed content, asymmetric hybrid signature, offline verification. Converge on one
  signing/verification library and receipt envelope (Ed25519 + ML-DSA-65) so a
  customer learns one verification story across the platform. Phase 1 item 0 is where
  this convergence starts.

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
