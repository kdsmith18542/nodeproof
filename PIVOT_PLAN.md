# PIVOT_PLAN.md — from working CLI to open-core business

Status baseline (Dec 2026): single-node CLI ~65–70% of MVP real. Scoring, DCGM wrapper,
telemetry window, hashed/signed Markdown+JSON reports, and exit-code contract are done and
tested (9 unit tests at c391c6f; docs elsewhere still say 12). `server`/`agent` are
one-line stubs. No SQLite, no K8s, no NCCL, no ECC/XID parsing, no container smoke test. See README status table and spec §0.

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

**Revision 2026-12-12 (code review at HEAD c391c6f).** Five more
trust gaps, each checked in the code, change what Phase 1 must deliver before a signature
is worth anything:

1. **A report does not say which machine it is about.** `HostFacts.id` is a fresh random
   UUID on every scan (`scan.rs`), the hostname comes from the `HOSTNAME`/`COMPUTERNAME`
   environment variables (often unset under systemd/cron, and settable by anyone), and the
   inventory query collects no GPU UUID, serial or PCI bus ID. A good report from node A
   can be presented as node B. → new item **0a**.
2. **The hash and the future signature do not cover the file the customer receives.**
   `report_hash_sha256` is SHA-256 of compact `serde_json::to_vec(&run)` bytes, but the JSON
   report wraps the run in an envelope whose top-level `verdict`, `profile`,
   `schema_version`, `generated_at` and `redaction` sit outside the hash; the Markdown
   report's text is not covered at all; and there is no canonical form a verifier can
   rebuild. Reports are also generated later from editable run files in the local run
   store (`~/.local/share/nodeproof/runs/` with built-in defaults), so the tag attests to whatever the file says, not to what was
   measured. → item **0** now starts with a signed-bytes spec.
3. **The policy that produced the verdict is not pinned.** `load_policy` silently picks up
   `policy-<profile>.yaml` from the current directory; only its path is recorded, not its
   contents or hash. A lenient policy file beside the binary changes the verdict invisibly,
   and the same node gets different verdicts depending on where the command runs
   (commissioning: built-in ready threshold 90, example file 95). → item **0a**.
4. **A "ready" can come from almost no hardware evidence.** DCGM runs at `-r 1` only, which
   per NVIDIA's docs runs the software/deployment checks only — no memory, PCIe, stress or
   bandwidth tests — yet earns the full DCGM weight (25–30%). Without `--duration`, thermal
   (60) and power (70) get placeholder scores too, on top of the container 80 and the
   "memory > 0 MB → 100" ECC category. By hand-calculation, the commissioning profile with
   built-in thresholds scores ~92 and returns **Ready** with no telemetry, no stress test,
   no ECC data and no container check. `dcgmi`'s exit status is also ignored when its
   output parses as pass, and skipped tests never lower the verdict. → items **0b**, **1c**.
5. **Freshness and raw evidence are not real yet.** Every `EvidenceItem.captured_at` is
   the run's `started_at`, and the staleness check runs before `ended_at` is set, so
   `evidence-stale` cannot fire in `check`. Evidence hashes cover one-line summaries;
   DCGM's `raw_output` is dropped, so a recipient cannot re-check the tool's verdict.
   The evidence-completeness score counts items, including command strings, so it rewards
   volume over substance. → item **0b**.

**Confirmed by running it (same day).** Built at c391c6f; `cargo test` passes (9 tests),
`cargo fmt --check` is clean, and `cargo clippy --all-targets -- -D warnings` failed on
9 lints (3 derivable `impl Default`, 1 field assignment after `Default::default()`, 5
collapsible `if`; clippy reported only 5 until the first crates were fixed). All 9 were
fixed in #5 with no behaviour change, so clippy is now clean on main. With stand-in `nvidia-smi` and
`dcgmi` scripts reporting one healthy H100, each gap above reproduced:
- Two runs on the same box got different node IDs; hostname was `unknown-host`.
- `check node --profile commissioning` with no `--duration` returned **Ready, 92, exit 0**
  while DCGM reported 1 pass and 2 skipped tests; `dcgmi` was called with `-r 1` only.
  With `dcgmi` exiting 1 but printing pass, still Ready, 92.
- With DCGM reporting a failure, a `policy-commissioning.yaml` dropped in the current
  folder turned Failed into **Ready**; the run recorded only the file name.
- Editing a stored run (score 99, failed-DCGM finding deleted) and regenerating gave a
  report with a fresh hash and keyed tag. Changing the JSON report's top-level `verdict`
  left the hash unchanged, and the hash could not be recomputed from the report with
  standard JSON tools.
- With a 0-minute evidence age limit and a 3-second telemetry window, no
  `evidence-stale` finding appeared.

Smaller: the docs say 12 unit tests; the tree has 9 `#[test]` functions. `serde_yaml` 0.9
is deprecated and flagged unmaintained by RustSec, so `cargo audit` in item 4 will
report it — plan a replacement, chosen at that time after checking RustSec for the
candidate's own advisories. The competition and
post-quantum sections below were added in this revision.

## Phase 1 — Harden the wedge (2–4 weeks, solo dev, ~$0 infra)

Goal: `nodeproof check node` tells the truth on any NVIDIA Linux box, GPU or not.
Ship a tagged `v0.1.0` binary + checksums.

**Order (revised 2026-12-12):** 0a → 0b → 0 → 1 → 1c → 2 → 3 → 4. Signing first would
put a strong signature on a report that names no machine, pins no policy and can score
"ready" on placeholders; the signature would then be the most trustworthy part of an
untrustworthy artifact. 0a and 0b are what the signature is *about*.

0a. **Bind the report to the hardware and the rules (2–3 days).**
   - Stable node identity: `/etc/machine-id` (hashed), DMI system serial/UUID where
     readable, and per-GPU UUID, serial, PCI bus ID, VBIOS version and board part number
     (`nvidia-smi --query-gpu=uuid,serial,pci.bus_id,vbios_version,...` or `-q -x`).
     Hostname stays a label, never the identity.
   - Policy pinning: embed the full resolved policy and its SHA-256 in the run, plus the
     profile weights. Stop silently loading `policy-*.yaml` from the current directory;
     require `--policy` or the config key, and record "built-in vX" when none is given.
   - Tool provenance: NodeProof version + its own binary hash, `nvidia-smi`/`dcgmi`
     versions and paths, driver/CUDA versions.
   - Optional relying-party nonce (`check node --nonce <hex>`): a buyer supplies the
     nonce, it is embedded and signed, so an old report cannot be replayed as fresh.
   Acceptance: two runs on the same box share a node ID; a report from box A cannot be
   mistaken for box B; changing the policy changes the signed policy hash.
   *Status 2026-12-13: implemented on branch `fix/report-trust-0a`, with end-to-end tests
   for each acceptance line. Left for later: DMI serial/UUID are recorded only when
   readable (usually root); the board part number is not queried yet; the policy hash is
   over compact JSON until item 0 defines canonical signed bytes; the nonce is recorded
   but only becomes tamper-evident once item 0 signs the run.*
0. **Real signatures + recipient verification (2–3 days).** First write the signed-bytes
   spec: a versioned report envelope whose signature covers the canonical bytes (RFC 8785
   JSON Canonicalization) of everything except the signature block — verdict, score,
   policy hash, node identity, evidence hashes, tool provenance, nonce, timestamps.
   Markdown/PDF are renderings of that envelope, verified by verifying the JSON they were
   rendered from (ship the `.json` + detached `.sig` with every human-readable report).
   Sign at the end of `check`, not later from the editable run file, and store the signed
   envelope as the run. Then: `compute_report_signature`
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
   - **Version floors.** RustCrypto `ml-dsa` ≥0.1.2 (first stable line; the
     CVE-2026-24850 fix landed in 0.1.0-rc.4) or aws-lc-rs ML-DSA from the release
     that moved it out of `unstable`; when TLS lands, rustls ≥0.23.48 (always prefers
     X25519MLKEM768 with aws-lc-rs and deprecates the `ring` provider, which has no
     PQ support), aws-lc-rs ≥1.18.1, rustls-webpki ≥0.103.17. (Floors updated
     2026-12-12 from release notes; the aws-lc-rs and webpki floors were not
     re-checked in that pass.)
     `cargo audit` and Wycheproof vectors in CI. Floors are re-checked at bump
     time, not assumed from the lockfile.
   - **Transport verdicts come from negotiation.** Any future TLS surface reports
     negotiated groups, not configured ones — silent classical downgrade under a
     PQ label (RUSTSEC-2026-0349 key-share poisoning) is the failure this prevents.

   *Status 2026-12-13: implemented on branch `feat/hybrid-signing-0`. New crate
   `crates/sign` (suite `nodeproof/ed25519+ml-dsa-65/v1`, FIPS 204 context
   `nodeproof/run-report/v1`) on RustCrypto `ml-dsa` 0.1.3 and `ed25519-dalek` 3.0.0;
   signed bytes are RFC 8785 JCS (`serde_json_canonicalizer`) of the whole `signed`
   object (suite, context, key fingerprint, signed_at, payload type, the full run). The
   run is signed at the end of `check node --sign-key` and stored as
   `<data_dir>/signed/<run_id>.json`; `report generate` renders from that signed run, not
   the editable copy. `nodeproof keys generate` and `nodeproof report verify` (exit 0
   VALID / 3 INVALID / 4 UNVERIFIABLE, optional `--expect-nonce`) added. Every guardrail
   above has a test: strip tests both ways, swapped halves, wrong and swapped keys,
   small-order Ed25519 key, unknown suite and context, non-canonical encodings,
   receipt ID = hash of canonical bytes, hedged signing, verify-after-sign, suite
   not-before date, and all 210 Wycheproof ML-DSA-65 verify vectors. The old tag is now
   `keyed_hash_tag` and called a keyed hash everywhere. `cargo audit`: clean after
   updating serde_json (stack overflow on untrusted input), anyhow and pin-project-lite;
   humantime and unsafe-libyaml (via serde_yaml) are flagged unmaintained, no fix yet.
   Left for later: differential verification against aws-lc-rs in CI; a detached
   `.sig` beside Markdown/PDF (today the report names the signed run to verify);
   signed redacted views (a redacted report is not covered by the signature and says
   so); key rotation and revocation lists; `cargo audit` and the strip tests in CI
   (the repo has no CI yet); ML-DSA signing intermediates are not zeroized upstream
   (RustCrypto issue #1471), so keep the key on a host you control.*
0b. **Scoring integrity: no evidence, no points (2–3 days).** Placeholder scores
   (container = 80 hardcoded, thermal 60 / power 70 without telemetry, DCGM 55 when
   absent, "memory total > 0" scored as 100 for ECC) currently feed the weighted
   verdict. A category without evidence must cap the verdict at insufficient-evidence
   (exit 4) or be excluded with an explicit confidence reduction — never contribute a
   passing grade. Land this rule before items 1–2 replace the placeholders, so every
   future category inherits it. Same item:
   - Profiles declare *required* evidence. `commissioning` requires a telemetry window
     and DCGM `-r 3` (or higher) and cannot return Ready without them; `inference` may
     accept `-r 2`. Level 1 is a deployment check, labelled as such in the report.
   - DCGM: a non-zero `dcgmi` exit, a `skip`/`not run` result for a required test, or a
     text-fallback parse caps the DCGM category at Unknown, never Pass.
   - Evidence completeness scores required-evidence coverage, not item count; command
     strings are provenance, not evidence.
   - Real per-item `captured_at`, and the staleness check runs after collection ends.
   - Keep raw tool output (DCGM JSON, `nvidia-smi -q -x`) as evidence blobs with their own
     SHA-256, referenced from the report, so a recipient can re-check the verdict.
   Acceptance: a run with an unchecked or skipped required category cannot produce a
   "ready" verdict, proven by tests per profile; the commissioning profile with no
   `--duration` returns Unknown (exit 4).
   *Status 2026-12-13: implemented on branch `fix/scoring-integrity-0b` (stacked on 0a),
   with unit tests for the verdict rules and end-to-end tests per profile: commissioning
   without `--duration` is Unknown; a `dcgmi` error exit, a skipped required test or a
   run below the profile's level is never Ready; no DCGM is Unknown. Left for later:
   memory/ECC and container stay "not checked" until items 1 and 2; `nvidia-smi -q -x`
   is not captured yet (item 1 adds it); level 3 takes about 15–35 minutes, so
   commissioning runs are slower than before.*
1. **ECC / retired pages / XID evidence (3–5 days).**
   Parse `nvidia-smi -q -x` for ECC mode/error counts, retired pages, row-remap pending state;
   scrape `dmesg` for `NVRM: Xid` lines where readable (permission-denied → exit 7 path already
   exists). Replace the placeholder `Memory/ECC/error indicators` scores with real ones.
   Golden samples + unit tests per parser (follow `testdata/dcgm-diag-sample.json` pattern).
1c. **"Works at spec" evidence, not only "no faults" (3–4 days).** Buyers of capacity
   ask whether the box performs like the SKU it was sold as. Wrap NVIDIA's own tools,
   read-only and opt-in: `nvbandwidth` (host↔device and device↔device bandwidth), DCGM
   `memory_bandwidth`/`targeted_stress`/`targeted_power` (levels 2–3), and a GEMM
   throughput probe; single-node NCCL all-reduce on multi-GPU boxes only. Compare
   against per-SKU reference ranges kept as versioned data files in the repo (H100,
   H200, B200 first), and say which reference file the verdict used. Rivals already
   ship exactly this set (see Competition), so a readiness report without it loses on
   the first comparison.
2. **Real container GPU smoke test (2–3 days).**
   Try `docker run --gpus all` (or `nvidia-container-toolkit` equivalent) `nvidia-smi -L`
   with a short timeout; replace the `container-access-unchecked` placeholder + fixed 80.
   Missing runtime → warning with remediation, not failure. Offline `--input` injection for tests.
3. **Golden-test expansion + stale-code sweep (2–3 days).**
   Golden samples for `nvidia-smi -q -x`, telemetry CSV, Xid dmesg lines, and DCGM JSON
   with `skip`, `fail` and mixed results at levels 1–3. Correct the test count in the
   README, AGENTS.md and spec §0 (9 `#[test]` functions at c391c6f, not 12). Fix stale
   `render_scan_markdown` text, reconcile `weights_for_profile` with spec §15.4, fix
   `HostFacts.kernel`/`memory_total_bytes` on Linux (AGENTS.md lists all three).
4. **Release hygiene + CI (2–3 days).**
   Add the missing CI workflow first (`.github/workflows`: fmt, clippy `-D warnings`
   (clean on main since #5), `cargo test`, `cargo audit` on every push) — a trust tool with no CI is off-brand.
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

4. **Name the payer before pricing (added 2026-12-12).** The concept pitch is "neutral
   proof sold to AI clouds and data centers", but this gate recruits homelabs and small
   rental shops, and the plan never says who pays: the seller proving capacity, or the
   buyer, lessee or financier checking it. They want different things (seller: a badge;
   buyer: an independent check the seller cannot shape). Ask each concierge customer
   who would pay and who would rely on the pack; record it next to the price tested.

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

## Trust model: who signs, and why should a buyer believe it? (added 2026-12-12)

Today every report is self-attested: the node's operator runs the binary, controls the
machine, the policy file and the signing key. A signature then proves only "this operator
said so, and nobody edited it afterwards". That is useful for audit trails and CI gates,
but it is not the "neutral proof" a buyer pays for. Three ways to close the gap, cheapest
first; pick one before Phase 2 because it shapes the server and the price:

1. **Attended runs (concierge, no new tech).** NodeProof, not the operator, runs the
   check over SSH on an idle node and signs with NodeProof's key; the report names the
   run as attended. This is what the validation gate's concierge pack already implies,
   and what at least one rival already sells (see Competition).
2. **Hardware-rooted evidence where it exists.** On Hopper/Blackwell GPUs with
   confidential computing, the GPU signs an attestation report with a device-unique key
   fused at manufacture; NVIDIA's NRAS (or the local verifier, for air-gapped sites)
   checks it and returns a signed EAT token. Embedding that token proves the GPUs are
   genuine and running the measured firmware/driver. It does **not** prove the GPUs
   perform or are free of faults, and needs CC mode, so it is an add-on evidence item,
   not the core. A host TPM quote can likewise bind the NodeProof binary's measurement.
3. **Transparency log.** Submit each signed report's hash to an append-only log at
   signing time, so reports cannot be backdated or quietly withdrawn; this also keeps old
   reports anchored after the signing algorithm ages (see Post-quantum).

Report wording must say which of these applies to each report ("self-attested",
"attended", "hardware-attested"); a fleet pack must never imply more than its weakest
report.

## Competition check (added 2026-12-12, from vendors' own docs)

The README's rival list (DCGM Exporter, CoreWeave Mission Control, raw `nvidia-smi`)
misses the closest ones:

- **Liquid Compute GCAT** — GPU Cluster Acceptance Testing on nodes you manage, "report
  that can be shared", no account needed: SSHes in, runs DCGM diag, DCGM bandwidth/
  stress/power, CUTLASS GEMM, nvbandwidth, NCCL (single and multi-node), checks each
  result against reviewed per-SKU thresholds (A10, H100, H200, B200, B300), then removes
  its files. This is close to NodeProof's pitch, already shipping, and free to try. Its
  weak spots are NodeProof's opening: it is run by a GPU marketplace (not neutral), needs
  inbound SSH with root, and its reports are not described as signed or offline-verifiable.
- **NVIDIA DCGM** itself now spans level 1–4 diagnostics, passive health watches and
  multi-node diagnostics (`dcgmi mndiag`); **AMD's Cluster Validation Suite** bundles
  AGFHC, RVS, TransferBench, RCCL and training/inference workloads for ROCm clusters.
  Both are free and vendor-specific.
- **GPU clouds run acceptance tests themselves** (e.g. Lightning validates every node
  before handoff; Together offers DCGM, GPU Burn and NCCL acceptance tests at cluster
  creation). Their customers get "passed our tests", not a portable artifact.

Implication: "wrap DCGM and score it" is table stakes. The defensible parts are
neutrality (no capacity to sell), a stable signed report a third party can verify
offline, policy-as-contract (buyer and seller agree the policy file and its hash up
front), cross-vendor reports (AMD via RVS/AGFHC is the obvious second plugin), and the
trust levels above. Item 1c is required just to be comparable.

## Post-quantum cryptography (added 2026-12-12)

**What NodeProof relies on today.** Only hashing. SHA-256 for evidence and report hashes,
and the `--signing-key-env` tag `SHA256(key ‖ payload)`, a symmetric keyed hash (not a
signature; also not HMAC — replace it with HMAC-SHA256 if it is kept for internal
integrity at all). There is no public-key signature, no key exchange and no TLS in the
code (`security.allow_network: false`). SHA-256 keeps a comfortable margin against
quantum attack (Grover roughly halves preimage strength to ~128 bits), so nothing shipped
today is quantum-broken. Everything planned is where the exposure starts:

| Planned use | Scheme in plan | Quantum exposure |
|---|---|---|
| Report signatures (item 0) | Ed25519 + ML-DSA-65 hybrid | Ed25519 alone is forgeable by a future quantum computer; hybrid AND-composition holds while ML-DSA holds |
| Release signing (item 4) | minisign (Ed25519) | Forge-later risk on binaries; NIST deprecates EdDSA after 2030, disallows after 2035 (NIST IR 8547) |
| Server/agent upload (Phase 2) | TLS, not yet chosen | Harvest-now-decrypt-later on uploaded reports (hostnames, serials, IPs) if classical key exchange is used |
| AgentProof shared envelope | Ed25519 + ML-DSA-65 | Same as report signatures |

**Why it matters for signed reports specifically.** Signatures are not exposed to
harvest-now-decrypt-later, but they are exposed to *forge-later*: once a cryptographically
relevant quantum computer exists, anyone can produce an Ed25519-only report that verifies
and claims any date. Readiness reports are meant to be long-lived evidence (commissioning
records, lease handoffs, disputes, collateral files), often kept 3–7 years, which overlaps
NIST's 2030–2035 deprecation window. So: never ship an Ed25519-only report format, and
anchor reports in time (transparency log) so a later forgery cannot pass as an old report.

**Scheme choices.**
- *Per-report signing:* hybrid Ed25519 + ML-DSA-65 (FIPS 204, pure mode, not HashML-DSA),
  AND-composed, with a FIPS 204 context string unique to NodeProof reports — as in item 0.
  ML-DSA-65 is NIST category 3 and the RustCrypto-recommended balance.
- *Release and long-lived root keys:* SLH-DSA-SHA2-128s (FIPS 205, hash-based, the most
  conservative assumption; slow signing and ~7.8 KB signatures are irrelevant for a
  handful of releases). Ship it alongside minisign so existing verifiers keep working,
  then make it the required check. Avoid stateful LMS/XMSS: one reused state breaks them.
- *Key exchange (Phase 2):* hybrid X25519MLKEM768 (ML-KEM-768, FIPS 203) only. rustls
  ≥0.23.48 with the aws-lc-rs provider prefers it by default; do not use the `ring`
  provider (no PQ support, deprecated in that release). Record the negotiated group, as
  the item 0 guardrails already require.

**Size impact (standard parameter sizes, bytes).**

| Scheme | Public key | Signature |
|---|---|---|
| Ed25519 | 32 | 64 |
| ML-DSA-44 | 1,312 | 2,420 |
| ML-DSA-65 | 1,952 | 3,309 |
| ML-DSA-87 | 2,592 | 4,627 |
| SLH-DSA-SHA2-128s | 32 | 7,856 |
| SLH-DSA-SHA2-128f | 32 | 17,088 |
| SLH-DSA-SHA2-256s | 64 | 29,792 |
| Hybrid Ed25519 + ML-DSA-65 | 1,984 | 3,373 |

A hybrid-signed report grows by about 7.2 KB after base64 if the public key is embedded,
or about 4.5 KB with a key fingerprint and a separately published key. Next to a JSON
report with raw DCGM output (tens of KB) this is negligible. Put signatures in a detached
`.sig` file for Markdown/PDF renderings; for fleet packs, sign a manifest of report hashes
once rather than embedding a key per report.

**Rust library options.**
- *aws-lc-rs:* ML-DSA-44/65/87 signing APIs are now stable (out of `unstable`) and inside
  the AWS-LC FIPS 4.0 module; ML-KEM available; also backs rustls. Cost: a C/CMake build
  dependency, which can complicate the static musl release (item 4) — test that build in
  week one.
- *RustCrypto `ml-dsa` (0.1.2), `slh-dsa` (0.2.0), `ml-kem`:* pure Rust, easy static
  builds; their own READMEs say they have never been independently audited.
- *ed25519-dalek:* use `verify_strict` (item 0 guardrail).
- Suggested split: sign with one implementation, and in CI verify every test signature
  with the other plus Wycheproof vectors (differential testing catches bugs like
  CVE-2026-24850 that one library alone would accept).

**Crypto agility (designed into item 0, not added later).** The signed envelope names an
algorithm suite ID and key fingerprint; the verifier holds a table of accepted suites
with not-before/not-after dates, so retiring Ed25519 or moving to ML-DSA-87 is a config
change plus a new suite ID, not a format break. Verification output distinguishes VALID,
INVALID and UNVERIFIABLE (algorithm unknown or half missing), never silently downgrading.

**Migration path.**
1. Now (with item 0): rename the keyed hash in all docs and output; define the envelope
   with suite IDs; ship hybrid Ed25519 + ML-DSA-65 sign/verify with strip tests both
   directions, degenerate-key tests and Wycheproof vectors. No Ed25519-only mode, ever.
2. With item 4: release artifacts signed with minisign **and** SLH-DSA-SHA2-128s;
   publish both keys with pinned-identity verification steps.
3. Before Phase 2 ships: transparency-log anchoring of report hashes; server and agent
   TLS limited to hybrid ML-KEM groups, negotiated group recorded per upload.
4. Yearly review (and on any ML-DSA/ML-KEM cryptanalysis news): re-check version floors,
   RustSec advisories and NIST guidance; plan to stop accepting classical-only material
   anywhere before 2030, NIST's deprecation date.
5. Long-retention archives: re-sign or re-anchor packs under the current suite when a
   suite is retired, keeping the original signature for provenance.

## What we are explicitly NOT doing

NCCL multi-node orchestration before single-node is trusted; K8s operator/CRDs; Slurm REST
exposure beyond read-only; autonomous remediation; DCIM/billing/cooling control; any pivot
that requires the CLI to phone home (air-gap support is a feature, spec §7.2.6).

## Risks (blunt)

- DCGM Exporter + Mission Control are free and good enough for "are my GPUs hot?" —
  we win only on portable verdicts + handoff evidence, not on metrics.
- A near-twin already ships: Liquid Compute's GCAT produces shareable acceptance
  reports with per-SKU thresholds. If NodeProof cannot show neutrality plus offline
  verification plus a pinned policy in one demo, buyers will see it as the same thing
  with fewer tests.
- Self-attestation caps the price: an operator-signed report is a nice-to-have; an
  attended or hardware-attested one is what a third party pays to rely on.
- Single-node truth requires real GPU hardware access for validation; budget a few $10s
  for spot GPU hours in Phase 1, or partner with a friendly operator.
- Solo-dev SaaS scope creep is the #1 killer: if Phase 2 exceeds 3 months, cut the
  dashboard to server-rendered HTML and ship the PDF export first (it is the thing
  closest to money).
