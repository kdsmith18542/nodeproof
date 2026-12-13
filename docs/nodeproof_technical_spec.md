# NodeProof Technical Specification

**Version:** 0.1 draft  
**Date:** 2026-05-17  
**Project name:** NodeProof  
**Tagline:** Readiness evidence for GPU, HPC, and AI compute nodes.  
**Primary initial market:** NVIDIA GPU nodes and clusters used for AI, HPC, inference, and training workloads.  
**Long-term scope:** Vendor-neutral compute infrastructure readiness verification across GPU, CPU, accelerator, storage, network, edge, Slurm, and Kubernetes nodes.

---

## 0. Status Addendum — December 2026 (read this first)

This spec was written aspirationally (May 2026). The implementation is a **single-node CLI at
~65–70% of MVP**. §16.5 (CLI Gap Check) remains the closest tracker; this addendum
summarises reality so the spec is not misread as shipped.

### 0.1 What is real (works today, tested with `cargo test`, 12 unit tests)

- `scan`, `check`, `test`, `report`, `score`, `runs`, `plugins`, `config` command groups.
- Policy-weighted scoring with per-profile weights, hard-fail rules, evidence-freshness
  thresholds, and exit-code contract 0–7 (`crates/cli`, `crates/core/policy.rs`).
- DCGM wrapper: detect, `dcgmi diag -r 1`, JSON-aware verdict parsing + text fallback,
  offline parsing via `test nvidia dcgm --input` with golden sample
  (`testdata/dcgm-diag-sample.json`).
- `nvidia-smi` inventory + telemetry-window sampling (min/max/avg).
- Signing: hybrid Ed25519 + ML-DSA-65 signed runs (`keys generate`, `check node --sign-key`,
  `report verify`; both signatures required; see README "Signing and verification").
- Reports: Markdown + JSON, SHA-256 hash, optional shared-secret keyed-hash tag (not a signature)
  (`--signing-key-env`), redaction (`hostnames,serials,usernames,ips`),
  `latest`/`previous` selectors.
- Run persistence as **flat JSON files** (`.nodeproof/data/runs/`). There is no database.

### 0.2 What is stubbed or placeholder

- `server` and `agent` subcommands print "planned for a later milestone" and do nothing else.
- `Memory/ECC/error indicators` scoring category exists, but **no ECC, retired-page, row-remap,
  or XID parsing** is implemented — scores are placeholders.
- Container GPU access emits an explicit `container-access-unchecked` finding with a fixed
  placeholder score (80). **No real container smoke test is executed.**
- `render_scan_markdown` in `crates/report` still contains "scoring not implemented yet" text
  (stale; scoring lives in the `check` path).

### 0.3 What is not started (spec-only, no code, no dependencies)

- SQLite (§20, §25.6) and PostgreSQL (§8.2): no `rusqlite`/`sqlx` in the tree.
- NCCL single/multi-node tests (§11.5): config key only, nothing executes.
- Kubernetes and Slurm adapters (§13), Prometheus/DCGM Exporter ingest (§13.3),
  Redfish/IPMI, NVML direct integration.
- API server (§19), web dashboard (§7, §26.3), agent mode (§7.2).
- HTML/PDF report formats (§17.4); Markdown + JSON only.
- WASM/gRPC/Python external plugin SDK (§10.4): compile-time modules only, NVIDIA-only.

### 0.4 Competition note (added Dec 2026)

The free tier of the competitive landscape hardened since this spec was drafted: DCGM Exporter
gives away metrics, and CoreWeave Mission Control gives away fleet health to its own customers.
NodeProof does not compete on metrics collection — it competes on **portable verdicts**:
policy-weighted scores, deterministic exit codes, and signed evidence packs that work without a
Prometheus stack, without a cloud account, and air-gapped. If a feature does not serve that
wedge, it does not belong in the OSS core (see PIVOT_PLAN.md, open-core path: free CLI →
paid fleet dashboard + signed PDFs + private plugins + support).

---

## 1. Executive Summary

NodeProof is a lightweight, modular readiness verification and evidence-reporting platform for compute infrastructure. Its first release targets NVIDIA GPU nodes because NVIDIA has the strongest current datacenter AI footprint and the most mature low-level diagnostic and telemetry stack through DCGM, DCGM Exporter, nvidia-smi, NVML, NCCL, and related tooling.

The product is not a datacenter control plane, DCIM replacement, scheduler replacement, or autonomous remediation system. NodeProof should begin as a trusted read-only verifier that runs repeatable checks, collects evidence, computes readiness scores, and generates human-readable and machine-readable reports.

The core promise is:

> Prove whether a compute node is ready before important workloads depend on it.

The first useful version can be built by a solo developer because it wraps existing diagnostics instead of replacing them. The long-term opportunity is a vendor-neutral evidence engine that can validate nodes, racks, and clusters across NVIDIA, AMD, Intel Gaudi, CPU-only servers, storage nodes, and network-heavy HPC environments.

---

## 2. Product Positioning

### 2.1 One-line Description

NodeProof is an open-source readiness verification and evidence-reporting tool for GPU, HPC, and AI compute nodes.

### 2.2 Detailed Description

NodeProof scans a node or cluster, runs trusted diagnostics, captures telemetry snapshots, evaluates hardware/software/workload readiness, and produces a signed evidence report that operators, integrators, GPU cloud providers, labs, and customers can use during commissioning, troubleshooting, burn-in, and production handoff.

### 2.3 Primary Use Cases

1. Verify a newly installed NVIDIA GPU node before adding it to a Slurm or Kubernetes cluster.
2. Validate that a node is safe to run AI inference, fine-tuning, or distributed training workloads.
3. Create a before/after evidence pack after fixing firmware, cooling, driver, or network issues.
4. Compare readiness across nodes in a GPU rack or cluster block.
5. Help GPU cloud providers prove that rentable nodes are healthy.
6. Help colocation or AI infrastructure providers produce rack/node acceptance reports.
7. Give universities and research labs a practical Slurm/Kubernetes node validation tool.
8. Provide a later path to rack, cluster, power, cooling, and workload readiness scoring.

### 2.4 What NodeProof Is Not

NodeProof is not:

- A replacement for NVIDIA Mission Control, DCGM, Slurm, Kubernetes, Prometheus, Grafana, or DCIM tools.
- A tool that directly controls facility power, liquid cooling, UPS, or building management systems in v1.
- A full scheduler in v1.
- A cloud-only SaaS requirement.
- An AI agent that automatically changes production infrastructure by default.
- A certification authority.

---

## 3. Design Principles

### 3.1 Read-only First

The default mode must not mutate production systems. NodeProof should start by scanning, testing, scoring, and reporting. Any remediation or scheduler integration must be explicit, opt-in, and gated by policy.

### 3.2 Wrap Trusted Tools

NodeProof should reuse well-known tools such as NVIDIA DCGM Diagnostics, DCGM Exporter, nvidia-smi, NCCL tests, Prometheus, Redfish, IPMI, Slurm APIs, and Kubernetes APIs. The value is evidence normalization, correlation, scoring, reporting, and history.

### 3.3 Plugin-first Architecture

The core should not hardcode NVIDIA concepts. NVIDIA support should be implemented as the first plugin family. The internal model should describe generic accelerators, devices, tests, telemetry, evidence, findings, and readiness states.

### 3.4 Local-first and Air-gapped Friendly

Operators should be able to run NodeProof on secure networks without internet access. All cloud features should be optional.

### 3.5 Evidence over Opinions

Every score should map back to captured evidence. A failed score without supporting data is not useful to infrastructure teams.

### 3.6 Boring, Secure Infrastructure Software

Datacenter users will care more about predictable behavior than flashy AI. NodeProof should be auditable, scriptable, minimal, and easy to uninstall.

---

## 4. Target Users and Buyers

### 4.1 Early Users

- GPU cloud startups.
- Colocation GPU hosts.
- University Slurm/HPC teams.
- Enterprise AI labs.
- AI infrastructure startups.
- Independent cluster administrators.
- System integrators and commissioning contractors.
- Homelab and prosumer GPU cluster operators.

### 4.2 Later Users

- Large AI datacenter operators.
- OEM validation teams.
- Datacenter commissioning firms.
- Sovereign AI operators.
- Utilities and energy partners needing workload/power evidence.
- Insurance, warranty, and compliance stakeholders.

### 4.3 Buying Trigger

The buyer has expensive compute capacity that should not be trusted blindly. They need repeatable proof that a node or cluster block is healthy enough for production workloads.

---

## 5. Scope Strategy

### 5.1 Version 0.1 Scope

The v0.1 MVP should target a single Linux NVIDIA GPU node.

Minimum useful capabilities:

- Detect host OS, kernel, CPU, RAM, storage, NVIDIA GPU inventory, driver, CUDA compatibility, and container runtime basics.
- Run read-only nvidia-smi collection.
- Run NVIDIA DCGM Diagnostics if installed.
- Collect GPU temperature, power, memory, utilization, ECC, retired pages, XID-related evidence where available.
- Capture short telemetry windows during idle and synthetic load.
- Generate Markdown and JSON reports.
- Produce a Node Ready Score and clear pass/warn/fail verdict.

### 5.2 Version 0.2 Scope

- Prometheus/DCGM Exporter ingestion.
- Historical readiness snapshots.
- Improved scoring profiles for inference vs training.
- Optional local SQLite persistence.
- Node comparison report.
- Basic signed report hash.

### 5.3 Version 0.3 Scope

- Multi-node checks.
- NCCL test orchestration.
- Kubernetes read-only adapter.
- Slurm read-only adapter.
- PostgreSQL storage mode.
- Optional web dashboard.

### 5.4 Version 1.0 Scope

- Stable plugin SDK.
- NVIDIA plugin production-ready.
- Slurm and Kubernetes cluster inventory support.
- Evidence pack exports.
- Policy profiles.
- Signed reports.
- API server mode.
- Documentation for secure deployment.

---

## 6. Non-goals for Early Releases

NodeProof should not attempt these early:

- Direct liquid-cooling control.
- Building management system control.
- Utility/grid compliance certification.
- Autonomous remediation in production.
- Full DCIM asset management.
- General log analytics platform.
- Vendor warranty adjudication.
- Training workload optimizer.
- A complete scheduler replacement.
- Full datacenter digital twin.

These can be adjacent later, but they will slow early adoption if included too soon.

---

## 7. System Architecture

### 7.1 High-level Architecture

```text
+---------------------------------------------------------------+
|                         NodeProof UI                          |
|              Optional web dashboard and report viewer          |
+-------------------------------+-------------------------------+
                                |
+-------------------------------v-------------------------------+
|                       NodeProof Server                         |
| REST/gRPC API, auth, report archive, policy registry, scoring  |
+-------------------------------+-------------------------------+
                                |
+-------------------------------v-------------------------------+
|                        NodeProof Core                          |
| Evidence model, scoring engine, policy engine, report engine   |
+---------+-------------+-------------+-------------+-----------+
          |             |             |             |
+---------v--+  +-------v-----+ +-----v------+ +----v------------+
| Collectors |  | Test Runners| | Adapters   | | Report Exporters |
+------------+  +-------------+ +------------+ +-----------------+
          |             |             |             |
+---------v-------------v-------------v-------------v-----------+
| NVIDIA DCGM, nvidia-smi, Prometheus, Redfish, Slurm, K8s, etc. |
+---------------------------------------------------------------+
```

### 7.2 Deployment Modes

1. **CLI-only local mode**
   - Single binary.
   - No daemon required.
   - Writes reports to local disk.
   - Best for v0.1.

2. **Agent mode**
   - Lightweight node agent.
   - Runs checks on schedule or on demand.
   - Emits local files, Prometheus metrics, or sends results to server.

3. **Server mode**
   - Central API and report archive.
   - Stores nodes, test runs, evidence, findings, and reports.
   - Supports dashboard.

4. **Kubernetes mode**
   - DaemonSet agent.
   - Optional controller/operator later.
   - Read-only cluster inventory by default.

5. **Slurm mode**
   - CLI or daemon runs on admin/login node.
   - Pulls node/job state from Slurm where permitted.

6. **Air-gapped mode**
   - No external calls.
   - Offline reports.
   - Offline plugin bundles.

---

## 8. Recommended Technology Stack

### 8.1 Core Language

**Rust** is recommended for the initial CLI/core/agent because it is fast, memory-safe, portable, and suited to infrastructure tooling shipped as a single binary.

Recommended Rust crates:

- `clap` for CLI.
- `tokio` for async runtime.
- `serde` and `serde_json` for serialization.
- `sqlx` or `rusqlite` for persistence.
- `reqwest` for HTTP clients.
- `tracing` for structured logs.
- `thiserror` and `anyhow` for error handling.
- `tera` or `handlebars` for reports.
- `schemars` for JSON schema generation.
- `uuid`, `time`, and `sha2` for evidence identity and report hashing.

### 8.2 Storage

- **SQLite** for local mode.
- **PostgreSQL** for server mode.
- **TimescaleDB** optional for long-term telemetry windows.
- **Object storage** optional later for report artifacts.

### 8.3 UI

Do not build UI first. After CLI/reporting works:

- React + TypeScript.
- Vite or Next.js only if needed.
- Tailwind or a lightweight component system.
- API-driven dashboard.

### 8.4 API

- REST for easy adoption.
- gRPC optional later for agent-server streaming.
- OpenAPI spec generated from code or maintained manually.

### 8.5 Packaging

- Static Linux binaries where possible.
- Debian/RPM packages later.
- Docker image for server and Kubernetes mode.
- Helm chart later.

---

## 9. Core Domain Model

### 9.1 Main Objects

```text
Node
  id
  hostname
  labels
  platform
  os
  kernel
  architecture
  cpu
  memory
  devices[]
  network_interfaces[]
  storage_devices[]
  last_seen_at

Device
  id
  type: accelerator | cpu | memory | storage | nic | pdu | sensor
  vendor
  model
  serial
  firmware_version
  driver_version
  health_state
  parent_node_id

Accelerator
  device_id
  vendor: nvidia | amd | intel | other
  model
  memory_total_mb
  power_limit_watts
  max_power_watts
  temperature_celsius
  utilization_percent
  interconnects[]
  error_counters

Check
  id
  plugin
  name
  category
  severity_weight
  requires_privilege
  mutates_system: false by default
  timeout_seconds

TestRun
  id
  node_id
  profile
  started_at
  ended_at
  status
  checks[]
  evidence[]
  findings[]
  score

Evidence
  id
  source
  captured_at
  scope
  data_type
  data_hash
  raw_path
  redacted
  trust_level

Finding
  id
  severity: info | pass | warning | fail | critical
  category
  title
  detail
  evidence_refs[]
  remediation
  confidence

Report
  id
  test_run_id
  format
  hash
  signature
  generated_at
  verdict
  score
```

### 9.2 Readiness States

```text
ready
  Safe for the requested workload profile.

degraded
  Usable with warnings or limited workload class.

risky
  Significant instability or missing evidence; avoid critical workloads.

failed
  Not production-ready for the selected profile.

unknown
  Insufficient data to score.
```

---

## 10. Plugin Architecture

### 10.1 Plugin Types

1. **Collector plugins** collect facts or telemetry.
2. **Test runner plugins** execute diagnostics or synthetic workloads.
3. **Adapter plugins** connect to schedulers or infrastructure APIs.
4. **Scoring plugins** add vendor/workload-specific score logic.
5. **Report plugins** generate specialized report formats.
6. **Policy plugins** define readiness thresholds.

### 10.2 Plugin Contract

Each plugin should declare:

```yaml
id: nodeproof.nvidia.dcgm
name: NVIDIA DCGM Collector
version: 0.1.0
capabilities:
  - collect.gpu.inventory
  - collect.gpu.telemetry
  - test.gpu.diagnostics
requires:
  binaries:
    - dcgmi
    - nvidia-smi
  privileges:
    - optional-root
supports:
  operating_systems:
    - linux
  vendors:
    - nvidia
outputs:
  - evidence.gpu.inventory
  - evidence.gpu.telemetry
  - finding.gpu.health
```

### 10.3 Initial Plugin Loading Model

For a solo-dev MVP, avoid dynamic shared-library plugins at first. Use compile-time plugin modules with a stable internal trait. Add external plugin loading later.

Recommended Rust trait shape:

```rust
pub trait CollectorPlugin {
    fn id(&self) -> &'static str;
    fn capabilities(&self) -> Vec<Capability>;
    async fn collect(&self, ctx: &CollectionContext) -> Result<Vec<Evidence>>;
}

pub trait TestPlugin {
    fn id(&self) -> &'static str;
    fn check_definitions(&self) -> Vec<CheckDefinition>;
    async fn run(&self, ctx: &TestContext) -> Result<TestResult>;
}
```

### 10.4 Future External Plugin Options

- WASM plugins for sandboxed logic.
- Sidecar command plugins using stdin/stdout JSON.
- gRPC plugin process model.
- Python plugin SDK for labs and researchers.

Start simple. Add external plugins only after the core evidence schema is stable.

---

## 11. NVIDIA-first Plugin Specification

### 11.1 Goals

The NVIDIA plugin should verify whether a node with NVIDIA GPUs is healthy, correctly configured, thermally stable, and suitable for the requested AI/HPC workload profile.

### 11.2 Data Sources

- `nvidia-smi` for quick inventory and telemetry.
- NVML if direct library integration is added later.
- `dcgmi` for DCGM diagnostics and health.
- DCGM Exporter via Prometheus-compatible metrics.
- NCCL tests for multi-GPU and multi-node communication.
- Container runtime metadata where available.
- Linux kernel logs for XID-related evidence where permitted.

### 11.3 Required v0.1 Checks

1. NVIDIA driver installed.
2. NVIDIA GPUs detected.
3. Driver/CUDA compatibility evidence captured.
4. GPU memory capacity captured.
5. GPU temperature below warning threshold.
6. GPU power draw readable.
7. ECC mode/status captured where supported.
8. Retired pages and row-remap evidence captured where supported.
9. XID evidence captured if accessible.
10. DCGM Diagnostics runnable or marked unavailable with reason.
11. Basic synthetic load test optional and safe.
12. Markdown/JSON report generated.

### 11.4 Required v0.2 Checks

1. DCGM diagnostic result parsing.
2. Telemetry window collection before/during/after load.
3. Thermal ramp and recovery estimate.
4. Power stability estimate.
5. Software stack consistency check.
6. Container runtime GPU visibility check.
7. GPU persistence mode evidence.
8. MIG mode detection.
9. Prometheus/DCGM Exporter query support.

### 11.5 Required v0.3 Checks

1. NCCL single-node test support.
2. NCCL multi-node test support.
3. NVLink/NVSwitch evidence where available.
4. Kubernetes pod-to-GPU correlation where available.
5. Slurm job-to-node/GPU correlation where available.
6. Failure history correlation.

---

## 12. Future Vendor Plugins

### 12.1 AMD Plugin

Future AMD support should use AMD SMI, ROCm tooling, RCCL tests, and ROCm container/runtime compatibility checks. AMD should not be added until NVIDIA v0.2 or v0.3 is stable.

### 12.2 Intel Gaudi Plugin

Future Gaudi support should use `hl-smi`, Gaudi driver/firmware metadata, topology/NUMA checks, and Habana/Gaudi workload tests.

### 12.3 CPU-only Plugin

This expands NodeProof beyond GPUs:

- CPU topology.
- NUMA layout.
- memory bandwidth.
- thermal throttling.
- kernel and BIOS settings.
- virtualization/container runtime readiness.

### 12.4 Storage Node Plugin

- NVMe health.
- SMART data.
- filesystem status.
- IOPS/throughput benchmark.
- wear-leveling.
- storage controller health.

### 12.5 Network Node Plugin

- NIC firmware.
- link speed.
- packet errors.
- RDMA readiness.
- InfiniBand/RoCE checks.
- fabric health snapshot.

---

## 13. Scheduler and Cluster Integrations

### 13.1 Kubernetes Integration

Initial Kubernetes support should be read-only:

- List nodes.
- Read node labels and allocatable resources.
- Detect GPU resource exposure.
- Map pods to nodes.
- Map pods to GPU metrics where DCGM Exporter labels permit.
- Generate readiness reports per node.

Later Kubernetes support:

- DaemonSet agent.
- CRDs for `NodeProofReport`, `NodeProofCheck`, and `NodeProofPolicy`.
- Admission or scheduler hints only after trust is established.
- Optional taint/cordon recommendation, not automatic action by default.

Potential CRD sketch:

```yaml
apiVersion: nodeproof.io/v1alpha1
kind: NodeProofReport
metadata:
  name: node-gpu-07-20260517
spec:
  nodeName: node-gpu-07
  profile: nvidia-inference
status:
  verdict: degraded
  score: 78
  findings:
    critical: 0
    fail: 1
    warning: 3
```

### 13.2 Slurm Integration

Initial Slurm support should be read-only:

- Query node states.
- Pull job/node assignment data where permitted.
- Correlate failed jobs with node evidence.
- Generate a Slurm node readiness report.

Slurm's REST interface should be treated carefully because official documentation warns it is not designed to be directly internet-facing and should be placed only on trusted networks. NodeProof must document that clearly.

### 13.3 Prometheus Integration

NodeProof should ingest or query Prometheus-format metrics. This provides compatibility with DCGM Exporter and many datacenter monitoring systems.

Prometheus integration modes:

1. Scrape endpoint directly.
2. Query Prometheus API.
3. Accept local metrics snapshots.
4. Export NodeProof's own metrics in Prometheus format.

---

## 14. Test Profiles

A profile defines which checks matter and how findings are weighted.

### 14.1 Baseline Profile

For any compute node:

- OS/kernel capture.
- hardware inventory.
- time sync status.
- disk space.
- core services.
- basic thermal state.
- report generation.

### 14.2 NVIDIA Inference Profile

Optimized for model serving nodes:

- GPU availability.
- driver/CUDA readiness.
- DCGM health.
- power and thermal stability under burst load.
- memory availability.
- container GPU access.
- model-serving runtime compatibility optional.

### 14.3 NVIDIA Training Profile

Optimized for distributed training:

- all inference checks.
- NCCL health.
- NVLink/NVSwitch topology evidence.
- network/RDMA readiness where available.
- multi-node communication evidence.
- storage throughput signal.
- longer thermal stability window.

### 14.4 HPC Slurm Profile

- Slurm node state.
- job failure history.
- node drain reason.
- GPU/CPU utilization history.
- local scratch/storage evidence.
- scheduler compatibility signal.

### 14.5 Commissioning Profile

- full inventory.
- firmware/software consistency.
- extended diagnostics.
- thermal soak.
- power stability.
- before/after hashable evidence pack.
- sign-off checklist.

---

## 15. Scoring Model

### 15.1 Score Ranges

```text
90-100: Ready
75-89:  Degraded but usable with warnings
60-74:  Risky; avoid critical workloads
0-59:   Failed or insufficiently ready
Unknown: Not enough evidence
```

### 15.2 Scoring Inputs

- Hardware inventory completeness.
- Driver/runtime compatibility.
- Diagnostic pass/fail results.
- Error counters.
- thermal headroom.
- power stability.
- interconnect health.
- scheduler state.
- recent failure history.
- evidence freshness.
- data confidence.

### 15.3 Category Weights for NVIDIA Inference

```text
GPU detection and inventory:          10%
Driver/runtime compatibility:         15%
DCGM health/diagnostics:              25%
Thermal stability:                    15%
Power stability:                      10%
Memory/ECC/error indicators:          10%
Container/workload access:            10%
Evidence completeness/freshness:       5%
```

### 15.4 Category Weights for NVIDIA Training

```text
GPU detection and inventory:          10%
Driver/runtime compatibility:         10%
DCGM health/diagnostics:              20%
Thermal stability:                    10%
Power stability:                      10%
Memory/ECC/error indicators:          10%
NVLink/NVSwitch/NCCL readiness:        20%
Scheduler/failure correlation:         5%
Evidence completeness/freshness:       5%
```

### 15.5 Findings and Penalties

Each finding should include:

- severity.
- category.
- evidence references.
- explanation.
- remediation suggestion.
- confidence.

Severity effects:

```text
info:      no penalty
pass:      no penalty
warning:   small penalty; can still be ready
fail:      substantial penalty; likely degraded or risky
critical:  hard block for production-ready verdict
unknown:   confidence penalty
```

### 15.6 Hard Fail Rules

A node should be hard-failed for the selected profile if:

- no expected accelerator is detected.
- driver is missing or unusable.
- DCGM reports critical health failures.
- severe thermal throttling is observed.
- severe memory/ECC errors are detected.
- required NCCL/multi-GPU test fails for training profile.
- scheduler marks node drained/down for hardware reason.
- evidence is too incomplete to support a safe verdict.

---

## 16. CLI Specification

### 16.1 Command Overview

```bash
nodeproof scan node
nodeproof check node
nodeproof test nvidia dcgm
nodeproof test nvidia telemetry-window
nodeproof report generate
nodeproof score latest
nodeproof runs list
nodeproof runs compare
nodeproof plugins
nodeproof config
```

The command groups `server` and `agent` remain reserved names for later milestones and should not be required for MVP acceptance.

### 16.2 Global Flags (Required Contract)

All commands should accept:

```text
--config <PATH>          Config file path (default: ./nodeproof.yaml if present, otherwise built-in defaults)
--log-level <LEVEL>      trace | debug | info | warn | error
--log-format <FORMAT>    pretty | json
-h, --help
-V, --version
```

MVP output behavior:

- Human-readable text is default for operator use.
- JSON output should be available on machine-oriented paths (`scan`, `report`) and standardized in v0.2+.
- Global logging format controls diagnostics/event logs, not report payload schema.

### 16.3 Command and Flag Matrix

#### `scan`

```text
nodeproof scan node [--json]
```

Required behavior:

- Collect local host identity and platform facts.
- Emit JSON when `--json` is set.
- Non-zero exit only on runtime/config failure for MVP.

#### `check`

```text
nodeproof check node [--profile <PROFILE>] [--duration <DURATION>]
```

Required behavior:

- Run profile-selected readiness checks.
- Use effective config default profile when omitted (`nodeproof.default_profile`, defaulting to `nvidia-inference`).
- Map result to the exit code contract in 16.7.
- `--duration` controls long-running profiles (commissioning/burn-in patterns).

#### `test`

```text
nodeproof test nvidia dcgm [--input <PATH>]
nodeproof test nvidia telemetry-window [--duration <DURATION>]
```

Required behavior:

- Expose low-level check runners independently from full `check`.
- Keep telemetry window duration parseable (for example `60s`, `5m`, `30m`).
- Run a safe DCGM diagnostic level (`dcgmi diag -r 1`) when DCGM is available and convert result to pass/warn/fail style exit semantics.
- Persist low-level test evidence into local run artifacts.
- Support optional offline DCGM parsing from an input file (`--input`) for deterministic verification workflows.

#### `report`

```text
nodeproof report generate --format <markdown|json> [--run <RUN>] [--out <PATH>] [--redact <hostnames|serials|usernames|ips>] [--signing-key-env <ENV_VAR>]
```

Required behavior:

- Support Markdown and JSON in MVP.
- Default to latest run when `--run` is omitted.
- Accept run selectors such as explicit run id, `latest`, and `previous`.
- Write to stdout when `--out` is omitted.
- Support report-level redaction controls for sensitive fields (`--redact hostnames`, `--redact serials`, `--redact usernames`, `--redact ips`).
- Optionally include a local-key keyed-hash tag (`SHA-256(key ‖ payload)`, symmetric — only the key holder can check it) by reading a key from the provided environment variable.

#### `score`

```text
nodeproof score latest
```

Required behavior:

- Print category and overall score summary for the latest run.
- Return same verdict/exit-class mapping as `check` for automation parity.

#### `plugins`

```text
nodeproof plugins
```

Required behavior:

- List loaded plugins and capability groups (collector/test/scoring/report).
- Include plugin id, version, and enabled state.

#### `runs`

```text
nodeproof runs list [--limit <N>] [--json]
nodeproof runs compare [--run-a <RUN>] [--run-b <RUN>] [--json]
```

Required behavior:

- List persisted local runs in reverse chronological order.
- Support `latest` and `previous` selectors for quick local comparison.
- Emit machine-readable JSON when `--json` is set.

#### `config`

```text
nodeproof config
```

Required behavior:

- Print the resolved effective configuration.
- Identify whether values came from file or defaults.

### 16.4 MVP Commands (Acceptance-critical)

```bash
nodeproof --version
nodeproof scan node --json
nodeproof check node --profile nvidia-inference
nodeproof test nvidia dcgm
nodeproof test nvidia telemetry-window --duration 120s
nodeproof report generate --run latest --format markdown
nodeproof report generate --run latest --format json
nodeproof score latest
nodeproof runs list --limit 10
nodeproof runs compare --run-a latest --run-b previous --json
nodeproof plugins
nodeproof config
```

### 16.5 CLI Gap Check (Scaffold Snapshot: 2026-05-17)

Status legend:

- `implemented`: available now in CLI help and runnable.
- `partial`: command exists but behavior/output contract is still placeholder.
- `missing`: not implemented yet.

| Area | Status | Notes |
|---|---|---|
| Top-level command groups (`scan/check/test/report/score/runs/plugins/config`) | implemented | Present in CLI help. |
| Global flags (`--config`, `--log-level`, `--log-format`) | implemented | Works across subcommands. |
| `scan node --json` | implemented | Emits host-facts JSON payload. |
| `check node --profile/--duration` | partial | Policy-aware weighted scoring is implemented with persisted runs/evidence, permission-aware exits, profile defaults sourced from config, profile/policy alias handling (`training`/`nvidia-training`, `commissioning`/`nvidia-commissioning`), host-only non-NVIDIA profile coverage (`cpu-baseline`/`host-baseline`), policy-enforced hard-fail toggles, and evidence-freshness threshold handling. |
| `test nvidia dcgm` | partial | Runs DCGM availability + diagnostic verdict when tooling exists, supports configured DCGM binary path/enabled flags, includes JSON-aware status normalization plus text fallback parsing, persists test evidence as a run artifact, and supports offline diagnostic parsing via `--input`; live diagnostics still depend on host DCGM installation. |
| `test nvidia telemetry-window --duration` | implemented | Samples telemetry window and returns structured summary + exit code. |
| `report generate --format markdown|json --run --out` | partial | Run-store integration, structured report sections (including raw command summary appendix), SHA-256 hash metadata, redaction controls, schema metadata fields (`profile_family`, `report_type`, `sections`), support for `--run previous`, and an optional local-key keyed-hash tag (`--signing-key-env`; symmetric, not a signature) are implemented; full multi-profile report schema evolution remains pending. |
| Evidence metadata (hash/trust/parser/redaction flags) | implemented | Evidence items now carry trust level, parser version, SHA-256 summary hash, and redaction state in persisted run/report JSON. |
| `score latest` | implemented | Reads latest persisted run, prints verdict/score summary plus category breakdown, and returns mapped exit code. |
| `runs list` / `runs compare` | implemented | Local run inventory and latest/previous comparison are available with JSON output mode. |
| `plugins` | implemented | Returns plugin metadata with capability groups (`collector/test/scoring/report`). |
| `config` | implemented | Prints resolved config plus per-value source attribution (`file` vs `default`) and override paths. |
| Exit code contract (ready/degraded/risky/failed/unknown/error classes) | partial | Verdict codes 0-4 are wired in `check`/`score` and low-level tests; insufficient-evidence selectors (for example missing `latest`/`previous` run) map to 4, runtime/config failures map to 5/6 (including policy parse/read errors), and permission-denied paths return 7 (including command error-chain classification). |
| Reserved `server`/`agent` groups | missing by design | Keep out of MVP acceptance scope. |

### 16.6 Example Usage

```bash
# Scan the local machine
nodeproof scan node --json

# Run the default NVIDIA inference readiness checks
nodeproof check node --profile nvidia-inference

# Run a longer commissioning check
nodeproof check node --profile commissioning --duration 30m

# Run a host-only baseline profile (non-NVIDIA path)
nodeproof check node --profile cpu-baseline

# Parse saved DCGM output offline
nodeproof test nvidia dcgm --input ./testdata/dcgm-diag-sample.json

# Generate a Markdown report
nodeproof report generate --run latest --format markdown --out nodeproof-report.md

# Generate JSON for automation
nodeproof report generate --run latest --format json --out nodeproof-report.json

# Regenerate report for the previous run snapshot
nodeproof report generate --run previous --format markdown

# Generate a JSON report with a keyed-hash tag (reads key from env var)
nodeproof report generate --run latest --format json --signing-key-env NODEPROOF_SIGNING_KEY

# Generate a redacted report
nodeproof report generate --run latest --format markdown --redact hostnames,ips

# List the latest local runs
nodeproof runs list --limit 10

# Compare latest run to previous run
nodeproof runs compare --run-a latest --run-b previous --json
```

### 16.7 Exit Codes

```text
0: Ready
1: Degraded/warnings
2: Risky
3: Failed
4: Unknown/insufficient evidence
5: Tool/runtime error
6: Invalid configuration
7: Permission denied
```

This lets CI, provisioning scripts, and commissioning workflows use NodeProof directly.

---

## 17. Report Specification

### 17.1 Report Types

1. **Node Ready Report**
   - Single-node summary.
   - Best for MVP.

2. **GPU Evidence Report**
   - GPU-specific health, telemetry, and diagnostic evidence.

3. **Cluster Proof Report**
   - Multi-node rollup.

4. **Commissioning Evidence Pack**
   - Longer report with raw evidence archive hashes.

5. **Before/After Remediation Report**
   - Compares failed and fixed states.

### 17.2 Node Ready Report Layout

```text
1. Executive Verdict
2. Node Identity
3. Test Profile
4. Score Summary
5. Hardware Inventory
6. Accelerator Inventory
7. Software Stack
8. Diagnostics Results
9. Telemetry Window
10. Findings
11. Remediation Recommendations
12. Evidence Index
13. Hashes and Signatures
14. Appendix: Raw Command Summaries
```

### 17.3 Example Verdict Text

```text
Verdict: Degraded
Score: 78/100
Profile: nvidia-training

This node is not recommended for distributed training handoff because the NCCL
single-node test failed and GPU 3 reports unstable link behavior. It may be
usable for limited single-GPU inference workloads after operator review.
```

### 17.4 Report Formats

- Markdown for developer/operator workflows.
- JSON for automation.
- HTML for dashboard and portable viewing.
- PDF later for customer-facing evidence packs.
- SARIF-like export optional later for findings interoperability.

---

## 18. Evidence Handling

### 18.1 Evidence Requirements

Every report must preserve:

- what was checked.
- when it was checked.
- which tool produced the evidence.
- raw or summarized output.
- parser version.
- evidence hash.
- redaction status.

### 18.2 Evidence Trust Levels

```text
trusted-tool
  Output from an established diagnostic tool such as DCGM Diagnostics.

observed-telemetry
  Metrics collected from telemetry sources such as DCGM Exporter or nvidia-smi.

operator-provided
  Data supplied by user configuration.

inferred
  Derived result calculated by NodeProof.

unknown
  Evidence source not trusted or not verified.
```

### 18.3 Evidence Redaction

Reports may contain sensitive hostnames, serial numbers, internal IP addresses, job names, usernames, or topology information. NodeProof should provide:

- default safe public report.
- full private report.
- redaction profiles.
- `--redact hostnames`.
- `--redact serials`.
- `--redact usernames`.
- `--redact ips`.

### 18.4 Signing and Hashing

For v0.2+:

- Hash raw evidence files with SHA-256.
- Hash final reports.
- Include manifest JSON.
- Optional local signing key.
- Optional cosign/sigstore style integration later.

---

## 19. API Specification

### 19.1 REST Endpoints

Initial server-mode endpoints:

```text
GET  /health
GET  /version
GET  /nodes
GET  /nodes/{node_id}
GET  /nodes/{node_id}/runs
POST /runs
GET  /runs/{run_id}
GET  /runs/{run_id}/findings
GET  /runs/{run_id}/evidence
POST /reports
GET  /reports/{report_id}
GET  /plugins
GET  /policies
```

### 19.2 Example Run Submission

```json
{
  "node_id": "node-gpu-07",
  "profile": "nvidia-inference",
  "started_at": "2026-05-17T12:00:00Z",
  "status": "completed",
  "score": 86,
  "verdict": "degraded"
}
```

### 19.3 API Auth

For MVP local server:

- bind to localhost by default.
- token auth optional.
- no internet exposure by default.

For enterprise/server mode:

- OIDC/SAML optional later.
- API tokens.
- mTLS for agents.
- role-based access control.

---

## 20. Storage Schema

### 20.1 SQLite/PostgreSQL Tables

```sql
CREATE TABLE nodes (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  platform TEXT,
  os TEXT,
  kernel TEXT,
  architecture TEXT,
  labels JSONB,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);

CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  type TEXT NOT NULL,
  vendor TEXT,
  model TEXT,
  serial TEXT,
  firmware_version TEXT,
  driver_version TEXT,
  metadata JSONB,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);

CREATE TABLE test_runs (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  profile TEXT NOT NULL,
  status TEXT NOT NULL,
  score INTEGER,
  verdict TEXT,
  started_at TIMESTAMP NOT NULL,
  ended_at TIMESTAMP,
  metadata JSONB
);

CREATE TABLE findings (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT,
  remediation TEXT,
  confidence REAL,
  evidence_refs JSONB
);

CREATE TABLE evidence (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  source TEXT NOT NULL,
  captured_at TIMESTAMP NOT NULL,
  data_type TEXT NOT NULL,
  data_hash TEXT,
  raw_path TEXT,
  summary JSONB,
  redacted BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE reports (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  format TEXT NOT NULL,
  path TEXT,
  hash TEXT,
  signature TEXT,
  generated_at TIMESTAMP NOT NULL
);
```

For SQLite, use TEXT columns for JSON. For PostgreSQL, use JSONB.

---

## 21. Security Model

### 21.1 Default Security Posture

- No external network calls by default.
- No telemetry upload by default.
- No mutation by default.
- No scheduler action by default.
- Minimal privileges where possible.
- Clear privilege warnings.
- Secrets never included in reports.

### 21.2 Privilege Levels

```text
level 0: no privileged access
  Basic OS and user-space checks.

level 1: local command access
  nvidia-smi, dcgmi if user has permission.

level 2: elevated read access
  kernel logs, device metadata, hardware sensors.

level 3: controlled test execution
  synthetic workloads and diagnostics.

level 4: mutation/remediation
  Not enabled by default; future opt-in.
```

### 21.3 Sensitive Data Classes

NodeProof must treat these as sensitive:

- serial numbers.
- hostnames.
- internal IP addresses.
- rack IDs.
- topology maps.
- job names.
- usernames.
- customer names.
- firmware versions if considered sensitive by operator.
- command outputs containing paths or environment variables.

### 21.4 Supply Chain Security

Recommended practices:

- Reproducible builds where possible.
- SBOM generation.
- signed releases.
- container image signing.
- dependency audit in CI.
- no hidden cloud dependency.

---

## 22. Observability

### 22.1 NodeProof's Own Metrics

NodeProof should export its own metrics later:

```text
nodeproof_runs_total
nodeproof_run_duration_seconds
nodeproof_findings_total
nodeproof_node_ready_score
nodeproof_evidence_items_total
nodeproof_plugin_errors_total
nodeproof_last_successful_run_timestamp
```

### 22.2 Logs

Use structured logs:

```json
{
  "timestamp": "2026-05-17T12:00:00Z",
  "level": "info",
  "component": "nvidia.dcgm",
  "message": "dcgm diagnostic completed",
  "node": "node-gpu-07",
  "run_id": "..."
}
```

### 22.3 Tracing

OpenTelemetry can be added later for server/agent mode, but should not be required for MVP.

---

## 23. Performance and Scalability

### 23.1 MVP Performance Goals

- Single-node scan completes in under 30 seconds without deep diagnostics.
- Basic report generation completes in under 5 seconds.
- Long diagnostics run according to profile timeout.
- Memory usage under 200 MB for CLI-only mode.
- No long-running daemon required in local mode.

### 23.2 Cluster Mode Goals

- Support 100 nodes with central server mode.
- Support 1,000 nodes after storage and agent design matures.
- Avoid storing high-cardinality raw telemetry indefinitely by default.
- Store summaries and evidence hashes unless full telemetry retention is explicitly enabled.

### 23.3 Telemetry Retention

Recommended defaults:

```text
raw telemetry windows: 7 days
summaries: 180 days
evidence reports: indefinite or operator policy
large raw command outputs: configurable
```

---

## 24. Configuration

### 24.1 Config File

Example `nodeproof.yaml`:

```yaml
nodeproof:
  mode: local
  data_dir: /var/lib/nodeproof
  report_dir: ./reports
  default_profile: nvidia-inference

security:
  allow_network: false
  redact:
    hostnames: false
    serials: true
    ips: true
    usernames: true

plugins:
  nvidia:
    enabled: true
    dcgm:
      enabled: true
      dcgmi_path: auto
    nvidia_smi:
      enabled: true
    nccl:
      enabled: false

scoring:
  policy: default
  hard_fail_on_missing_dcgm: false

reports:
  formats:
    - markdown
    - json
  sign: false
```

### 24.2 Policy File

Example `policy-nvidia-inference.yaml`:

```yaml
profile: nvidia-inference
score_thresholds:
  ready: 90
  degraded: 75
  risky: 60
hard_fail:
  no_gpu_detected: true
  driver_unusable: true
  critical_dcgm_failure: true
  severe_thermal_throttle: true
warnings:
  high_idle_temp_celsius: 65
  high_load_temp_celsius: 85
  evidence_max_age_minutes: 60
```

---

## 25. MVP Implementation Plan

### 25.1 Milestone 1: Project Skeleton

Deliverables:

- Rust workspace.
- CLI skeleton.
- config loader.
- local data directory.
- JSON output mode.
- structured logging.

Acceptance criteria:

- `nodeproof --version` works.
- `nodeproof scan node --json` emits host facts.

### 25.2 Milestone 2: NVIDIA Inventory

Deliverables:

- `nvidia-smi` detection.
- GPU inventory parser.
- driver version capture.
- CUDA version capture where available.
- Markdown report skeleton.

Acceptance criteria:

- On a machine with NVIDIA GPUs, NodeProof lists GPUs and basic metadata.
- On a machine without NVIDIA GPUs, NodeProof reports unsupported or missing GPU cleanly.

### 25.3 Milestone 3: DCGM Diagnostics Wrapper

Deliverables:

- detect `dcgmi`.
- run safe diagnostic level.
- parse output.
- convert failures into findings.
- attach raw output as evidence.

Acceptance criteria:

- Diagnostic pass/warn/fail appears in report.
- Missing DCGM does not crash the tool.

### 25.4 Milestone 4: Telemetry Window

Deliverables:

- collect GPU temp/power/utilization every N seconds.
- summarize min/max/avg.
- detect missing data.
- save evidence snapshot.

Acceptance criteria:

- `nodeproof test telemetry-window --duration 60s` creates summary evidence.

### 25.5 Milestone 5: Scoring Engine

Deliverables:

- profile-based score categories.
- hard-fail rules.
- findings with remediation text.
- JSON and Markdown report output.

Acceptance criteria:

- `nodeproof check node --profile nvidia-inference` returns correct exit code and report.

### 25.6 Milestone 6: Local Persistence

Deliverables:

- SQLite schema.
- store runs/evidence/findings/reports.
- `nodeproof runs list`.
- `nodeproof report generate --run <id>`.

Acceptance criteria:

- User can compare latest and previous test run.

---

## 26. Future Roadmap

### 26.1 v0.2

- Prometheus/DCGM Exporter query support.
- signed report manifest.
- redaction profiles.
- before/after report.
- improved scoring.
- JSON schema docs.

### 26.2 v0.3

- NCCL single-node tests.
- Kubernetes read-only adapter.
- Slurm read-only adapter.
- multi-node inventory.
- PostgreSQL mode.

### 26.3 v0.4

- Web dashboard.
- API server.
- agent mode.
- report archive.
- team auth.

### 26.4 v1.0

- stable plugin SDK.
- production NVIDIA plugin.
- hardened security docs.
- Helm chart.
- enterprise support path.

### 26.5 v2.0+

- AMD plugin.
- Intel Gaudi plugin.
- storage/network plugins.
- rack/cluster rollups.
- policy marketplace.
- commissioning workflow engine.
- optional remediation recommendations.

---

## 27. Repository Layout

Recommended layout:

```text
nodeproof/
  crates/
    nodeproof-cli/
    nodeproof-core/
    nodeproof-config/
    nodeproof-evidence/
    nodeproof-scoring/
    nodeproof-report/
    nodeproof-storage/
    nodeproof-plugin-sdk/
    nodeproof-plugin-nvidia/
    nodeproof-plugin-prometheus/
    nodeproof-adapter-kubernetes/
    nodeproof-adapter-slurm/
    nodeproof-server/
  web/
    dashboard/
  docs/
    architecture/
    plugins/
    policies/
    reports/
    security/
    operations/
  examples/
    reports/
    policies/
    configs/
  scripts/
  testdata/
  .github/
    workflows/
```

For the first solo-dev phase, this can be simplified to:

```text
nodeproof/
  crates/
    cli/
    core/
    nvidia/
    report/
  docs/
  examples/
  testdata/
```

---

## 28. Testing Strategy

### 28.1 Unit Tests

- parsers for `nvidia-smi` output.
- parsers for DCGM output.
- scoring rules.
- policy loading.
- report rendering.
- redaction.

### 28.2 Golden File Tests

Store sample command outputs in `testdata/` and verify output JSON/findings do not unexpectedly change.

### 28.3 Integration Tests

- mock command runner.
- fake Prometheus endpoint.
- fake Redfish endpoint.
- local SQLite database.

### 28.4 Hardware Tests

Run manually or in a lab:

- single NVIDIA GPU workstation.
- multi-GPU NVIDIA server.
- Kubernetes GPU node.
- Slurm GPU node.

### 28.5 CI

- formatting.
- linting.
- unit tests.
- dependency audit.
- build release binaries.
- generate SBOM.

---

## 29. Adoption and Go-to-market Strategy

### 29.1 Open-source Wedge

Start open source to reduce trust friction. Infrastructure teams are unlikely to install a closed unknown binary for early evaluation.

### 29.2 Initial Audience

- GPU homelab users.
- GPU rental operators.
- small AI labs.
- universities.
- Slurm administrators.
- Kubernetes GPU operators.
- system integrators.

### 29.3 Monetization Later

Potential paid features:

- enterprise dashboard.
- team report archive.
- signed evidence packs.
- custom report branding.
- private plugins.
- support contracts.
- commissioning workflow templates.
- long-term historical analysis.
- compliance/export packs.

### 29.4 Positioning to Avoid

Avoid:

- "AI datacenter operating system."
- "NVIDIA Mission Control replacement."
- "Autonomous AI datacenter agent."
- "Certified utility compliance platform."

Use:

- "Readiness evidence for compute nodes."
- "Open-source NVIDIA GPU node verification."
- "Run checks, collect evidence, generate reports."

---

## 30. Key Risks and Mitigations

### 30.1 Risk: Too Broad Too Early

Mitigation: NVIDIA-only first implementation with generic internal model.

### 30.2 Risk: Datacenter Trust Barrier

Mitigation: open source, read-only default, no cloud dependency, clear security model, signed releases.

### 30.3 Risk: Existing Vendor Tools Overlap

Mitigation: wrap trusted tools; focus on evidence normalization, scoring, reporting, and handoff workflows.

### 30.4 Risk: Requires Hardware Access

Mitigation: support mocked/golden data; start with public sample outputs; test with small rented GPU servers.

### 30.5 Risk: Reports Contain Sensitive Data

Mitigation: redaction profiles, private/public report modes, evidence manifest controls.

### 30.6 Risk: Fragile Command Parsing

Mitigation: prefer XML/JSON output where available, golden tests, versioned parsers, raw evidence preservation.

### 30.7 Risk: Scheduler Integration Security

Mitigation: read-only adapters first; document trusted-network assumptions; never expose Slurm REST directly.

---

## 31. Licensing Recommendation

Recommended open-source license: **Apache License 2.0**.

Reasoning:

- It is enterprise-friendly.
- It includes an explicit patent grant.
- It is common for infrastructure software.
- It is permissive enough to encourage adoption.

MIT is simpler, but Apache-2.0 is stronger for enterprise infrastructure where patents and vendor adoption may matter.

Optional future business model:

- Apache-2.0 core.
- paid enterprise server/dashboard.
- paid support.
- paid private plugins.
- paid signed evidence/reporting workflows.

---

## 32. MVP Definition of Done

The first complete MVP is done when a user can run:

```bash
nodeproof check node --profile nvidia-inference --out ./report.md
```

And receive:

1. A clear verdict.
2. A Node Ready Score.
3. NVIDIA GPU inventory.
4. driver/runtime evidence.
5. DCGM diagnostic evidence if available.
6. telemetry window summary.
7. findings with remediation suggestions.
8. JSON output for automation.
9. Markdown report for humans.
10. deterministic exit code for scripts.

---

## 33. Example MVP Report Summary

```text
NodeProof Node Ready Report

Node: node-gpu-07
Profile: nvidia-inference
Verdict: Degraded
Score: 82/100
Generated: 2026-05-17T12:00:00Z

Summary:
- 8 NVIDIA GPUs detected.
- Driver detected and GPU telemetry readable.
- DCGM diagnostic completed with warnings.
- GPU 3 reported elevated load temperature during telemetry window.
- No critical XID evidence was detected in the accessible logs.

Recommendation:
This node is usable for limited inference workloads after operator review.
Do not mark it production-ready for high-density sustained workloads until GPU 3
thermal behavior is reviewed.
```

---

## 34. Research Basis and External Interfaces

This specification assumes integration with the following public interfaces and ecosystems:

- NVIDIA DCGM Diagnostics: https://docs.nvidia.com/datacenter/dcgm/latest/user-guide/dcgm-diagnostics.html
- NVIDIA DCGM Exporter: https://docs.nvidia.com/datacenter/dcgm/latest/gpu-telemetry/dcgm-exporter.html
- NVIDIA DCGM field identifiers: https://docs.nvidia.com/datacenter/dcgm/latest/dcgm-api/dcgm-api-field-ids.html
- DMTF Redfish standard: https://www.dmtf.org/standards/redfish
- Slurm REST API: https://slurm.schedmd.com/rest.html
- Kubernetes Device Plugins: https://kubernetes.io/docs/concepts/extend-kubernetes/compute-storage-net/device-plugins/
- Kubernetes Custom Resources: https://kubernetes.io/docs/concepts/extend-kubernetes/api-extension/
- Prometheus exposition formats: https://prometheus.io/docs/instrumenting/exposition_formats/

---

## 35. Final Recommendation

Build NodeProof as an NVIDIA-first, vendor-expandable, read-only readiness verifier.

The strongest initial identity is:

> **NodeProof - readiness evidence for GPU, HPC, and AI compute nodes.**

The first product should be a CLI that runs checks, collects evidence, scores readiness, and generates reports. Avoid dashboards, AI agents, automatic remediation, and datacenter-control features until the evidence engine is stable and trusted.
