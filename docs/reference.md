# NodeProof reference

## Commands

| Command | Purpose |
|---|---|
| `scan node [--json]` | Print host facts |
| `check node` | Run a profile's checks, score them and save the run |
| `test nvidia dcgm [--level 1-4]` | Run DCGM diagnostics only (default level 2) |
| `test nvidia telemetry-window [--duration 120s]` | Sample temperature, power and utilization every 5 seconds |
| `report generate` | Render a saved run as Markdown or JSON |
| `score latest` | Print the latest run's verdict and score |
| `runs list [--limit 20] [--json]` | List saved runs, newest first |
| `runs compare [--run-a latest] [--run-b previous] [--json]` | Compare two saved runs |
| `plugins` | Print the NVIDIA plugin's status and checks |
| `config` | Print the effective configuration and where each value came from |

`server` and `agent` are reserved and do nothing.

Global options are `--config <PATH>`, `--log-level <LEVEL>` and `--log-format <pretty|json>`.
Logs are written to standard output. Add `--log-level error` when parsing a command's output.

### `check node` options

| Option | Purpose |
|---|---|
| `--profile <NAME>` | Profile to check; defaults to `nodeproof.default_profile` |
| `--duration <TIME>` | Length of the telemetry window, such as `10m` |
| `--policy <FILE>` | Policy file to score with |
| `--dcgm-level <1-4>` | DCGM level to run; a level below the profile's requirement does not count |
| `--nonce <HEX>` | Value of 8 to 64 bytes supplied by the report's recipient and recorded in the run |

### `report generate` options

| Option | Purpose |
|---|---|
| `--run <RUN>` | Run ID, `latest` (default) or `previous`; includes runs saved by `test` commands |
| `--format <FORMAT>` | `markdown` (default) or `json` |
| `--out <PATH>` | Output file; defaults to standard output |
| `--redact <LIST>` | Comma-separated list of `hostnames`, `serials`, `usernames` and `ips` |
| `--signing-key-env <NAME>` | Environment variable holding the secret for a keyed hash |

## Configuration

NodeProof reads `./nodeproof.yaml` if it exists and otherwise uses built-in defaults. Use
`--config` to name another file. See [`examples/configs/nodeproof.yaml`](../examples/configs/nodeproof.yaml).

| Key | Default | Purpose |
|---|---|---|
| `nodeproof.data_dir` | User data directory, such as `~/.local/share/nodeproof` | Where runs are saved |
| `nodeproof.default_profile` | `nvidia-inference` | Profile used when `--profile` is omitted |
| `security.redact.*` | `hostnames: false`, others `true` | Redaction always applied to reports |
| `plugins.nvidia.enabled` | `true` | Enable NVIDIA checks |
| `plugins.nvidia.nvidia_smi.enabled` | `true` | Enable `nvidia-smi` checks |
| `plugins.nvidia.dcgm.enabled` | `true` | Enable DCGM checks |
| `plugins.nvidia.dcgm.dcgmi_path` | `auto` | Path to `dcgmi`; `auto` searches `PATH` |
| `scoring.policy` | `default` | Policy file, or a directory containing `policy-<profile>.yaml` |
| `scoring.hard_fail_on_missing_dcgm` | `false` | Return Failed when DCGM is unavailable |

These keys are accepted but have no effect: `nodeproof.mode`, `security.allow_network`,
`plugins.nvidia.nccl.enabled`, `reports.formats` and `reports.sign`. The directory in
`nodeproof.report_dir` is created, but reports are written only to the path given with `--out`.

## Policies

A policy sets score thresholds, hard-fail rules and warning limits for one profile. NodeProof
uses the first of these that is set:

1. The file named with `--policy`.
2. `scoring.policy` in the configuration.
3. The built-in policy.

A named policy that is missing or written for another profile is an error (exit code 6). See
[`examples/policies/`](../examples/policies) for samples. `high_idle_temp_celsius` is accepted
but has no effect.

## Scoring

Each category gets a score from 0 to 100, weighted by profile:

| Category | Inference | Training | Commissioning |
|---|---|---|---|
| GPU detection and inventory | 10% | 10% | 15% |
| Driver/runtime compatibility | 15% | 15% | 15% |
| DCGM health/diagnostics | 25% | 25% | 30% |
| Thermal stability | 15% | 20% | 10% |
| Power stability | 10% | 15% | 10% |
| Memory/ECC/error indicators | 10% | 10% | 10% |
| Container/workload access | 10% | 3% | 5% |
| Evidence completeness/freshness | 5% | 2% | 5% |

Unmeasured categories are left out and the remaining weights are rescaled. Memory/ECC and
container access are not implemented, so they are always left out.

The verdict is decided in this order:

1. **Failed** if a hard-fail rule applies.
2. **Unknown** if evidence the profile requires is missing.
3. **Ready**, **Degraded**, **Risky** or **Failed** from the policy's score thresholds. The
   built-in thresholds are 90, 75 and 60.

Every profile requires GPU inventory, driver and DCGM evidence. Training and commissioning also
require a telemetry window. An unrecognized profile name is scored as inference.

A DCGM pass counts only if `dcgmi` printed JSON, exited with status 0, ran at the required level
or higher, and completed every test that level requires. A failed test always counts.

## Run records

Each `check node` run is saved as `<data_dir>/runs/<run-id>.json` and records:

- a node ID derived from a hash of `/etc/machine-id`, or a random ID marked as not stable when
  that file cannot be read
- each GPU's UUID, serial, PCI bus ID and VBIOS version, and a hardware fingerprint computed from
  the node ID and GPU UUIDs
- the policy and weights used, with their SHA-256
- NodeProof, driver, CUDA and tool versions, and the SHA-256 of each binary
- findings, evidence items with capture times, and raw tool output with its SHA-256
- the nonce, if one was given

## Security

- **Integrity:** a report's SHA-256 hash is not proof of origin. `--signing-key-env` adds a keyed
  hash that only holders of the secret can check. The nonce is recorded but not protected against
  editing.
- **Redaction:** `serials`, `usernames` and `ips` (IPv4 only) are redacted from reports by default.
  Hostnames are not. GPU UUIDs, PCI bus IDs and the hardware fingerprint are never redacted.
  Review a report before sharing it.
- **Stored runs:** files in `data_dir` are not redacted. Restrict access to that directory.
- **External tools:** NodeProof runs `nvidia-smi` and `dcgmi` from `PATH` unless `dcgmi_path` is
  set. Use a trusted `PATH`, especially when running as root.
