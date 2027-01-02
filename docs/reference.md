# NodeProof reference

## Commands

| Command | Purpose |
|---|---|
| `scan node [--json]` | Print host facts |
| `check node` | Run a profile's checks, score them and save the run |
| `test nvidia dcgm [--level 1-4] [--input <FILE>]` | Run DCGM diagnostics only (default level 2), or replay saved JSON output offline |
| `test nvidia telemetry-window [--duration 120s]` | Sample temperature, power and utilization every 5 seconds |
| `test nvidia container [--input <FILE>]` | Run the container GPU access smoke test, or replay saved `nvidia-smi -L` output offline |
| `report generate` | Render a saved run as Markdown, JSON or standalone HTML |
| `report verify` | Check a signed run with the signer's public key |
| `keys generate --out <DIR>` | Create a signing key pair |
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
| `--sign-key <FILE>` | Sign the finished run with this private key |

### `test nvidia dcgm` options

| Option | Purpose |
|---|---|
| `--level <1-4>` | Diagnostic level to run or assess; defaults to 2 |
| `--input <FILE>` | Replay saved `dcgmi diag -j` output offline instead of running `dcgmi` |

A file has no exit status, so a replay never counts as a pass, but a failure in
the saved output still counts as a failure.

### `test nvidia container` options

| Option | Purpose |
|---|---|
| `--input <FILE>` | Replay saved `nvidia-smi -L` output offline instead of running a container |

A replay is a test helper and is never used as evidence by `check node`.

### `report generate` options

| Option | Purpose |
|---|---|
| `--run <RUN>` | Run ID, `latest` (default) or `previous`; includes runs saved by `test` commands |
| `--format <FORMAT>` | `markdown` (default), `json` or `html` |
| `--out <PATH>` | Output file; defaults to standard output |
| `--redact <LIST>` | Comma-separated list of `hostnames`, `serials`, `usernames` and `ips` |
| `--signing-key-env <NAME>` | Environment variable holding the secret for a keyed hash; unrelated to `--sign-key` |

### `report verify` options

| Option | Purpose |
|---|---|
| `--envelope <FILE>` | Signed run to check |
| `--public-key <FILE>` | The signer's public key file, obtained from a source you trust |
| `--expect-nonce <HEX>` | Nonce the run must contain |
| `--json` | Print the result as JSON |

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
| `plugins.nvidia.container.enabled` | `true` | Run the container GPU access smoke test |
| `plugins.nvidia.container.image` | `nvidia/cuda:12.4.0-base-ubuntu22.04` | Local image used for `nvidia-smi -L`; it is never pulled |
| `plugins.nvidia.container.timeout_seconds` | `30` | Timeout for the transient `docker run` |
| `plugins.nvidia.container.docker_path` | `auto` | Path to `docker`; `auto` searches `PATH` |
| `scoring.policy` | `default` | Policy file, or a directory containing `policy-<profile>.yaml` |
| `scoring.hard_fail_on_missing_dcgm` | `false` | Return Failed when DCGM is unavailable |
| `reports.sign` | `false` | Refuse to run `check node` without `--sign-key` (exit code 6) |

These keys are accepted but have no effect: `nodeproof.mode`, `security.allow_network`,
`plugins.nvidia.nccl.enabled` and `reports.formats`. The directory in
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

Unmeasured categories are left out and the remaining weights are rescaled. Container access is
left out when the runtime or image is unavailable, or when the check is disabled.

The verdict is decided in this order:

1. **Failed** if a hard-fail rule applies.
2. **Unknown** if evidence the profile requires is missing.
3. **Ready**, **Degraded**, **Risky** or **Failed** from the policy's score thresholds. The
   built-in thresholds are 90, 75 and 60.

Every profile requires GPU inventory, driver and DCGM evidence. Training and commissioning also
require a telemetry window, and commissioning requires complete
[GPU memory and fault checks](#gpu-memory-and-faults). An unrecognized profile name is scored as inference.

A DCGM pass counts only if `dcgmi` printed JSON, exited with status 0, ran at the required level
or higher, and completed every test that level requires. A failed test always counts.

## GPU memory and faults

After the diagnostics, `check node` reads the state of GPU memory from `nvidia-smi` and GPU faults
from the kernel log. It never resets a GPU or a counter.

| Result | Category score | Hard-fail rule | Basis |
|---|---|---|---|
| A row remap failed, the SRAM error threshold was exceeded, 60 or more pages are retired, or 512 or more rows are remapped for uncorrectable errors | 20 | `gpu_memory_failure` | NVIDIA's return criteria: [row remapping and SRAM][rma], [page retirement][pages] |
| Uncorrectable memory errors since the driver loaded | 20 | `uncorrected_memory_errors` | [DCGM's threshold][dcgm] is 0 |
| The driver asks for a recovery action, such as Reset or Drain and Reset | 20 | `gpu_recovery_required` | [`nvidia-smi` manual][smi] |
| A critical Xid since boot | 20 | `critical_xid` | [NVIDIA Xid catalog][xid] |
| A row remap or page retirement is waiting for a reset, or 15 to 59 pages are retired | 75 | None | [Row remapping flags][flags], [page retirement][pages] |
| A warning Xid since boot | 75 | None | [NVIDIA Xid catalog][xid] |
| No problem, and everything below was read | 100 | None | |

The worst result on any GPU sets the score. The scores themselves are NodeProof's. Each rule is on
unless the policy sets it to `false` under `hard_fail`; the result then lowers the score only.

Corrected errors, errors from before the driver was loaded, completed repairs and Xids usually
caused by applications are listed in the report without affecting the score.

### Missing evidence

A clean result counts only if, for every GPU, ECC is on and its uncorrectable error counts were
read, along with either its retired pages or its remapped rows, and the kernel log reaches back to
boot. Otherwise the category is left out of the score, and the report says why:

| Finding | Meaning |
|---|---|
| `memory-ecc-unsupported` | The GPU has no ECC, as with many consumer cards |
| `memory-ecc-disabled` | ECC is turned off |
| `memory-errors-unreadable` | The counters or repair state should exist but could not be read |
| `gpu-fault-log-partial` | The kernel log no longer reaches back to boot |
| `gpu-fault-log-unreadable` | The kernel log could not be read, or has no NVIDIA driver messages |

Problems count even when other evidence is missing, and the report lists what is missing next to the
score.

Under inference and training, missing evidence does not block a Ready verdict. Commissioning requires
this category, so any finding in the table gives Unknown (exit code 4) unless a hard-fail rule gives
Failed. This also applies when a problem gave the category a score. The `insufficient-evidence`
finding names what was missing. As a result, under commissioning:

- GPUs without ECC, or with ECC turned off, cannot be Ready.
- The user running the check needs access to the [kernel log](#kernel-log), and the log must reach
  back to boot.

Turing and earlier GPUs retire pages; Ampere and later remap rows. Drivers that do not report the
SRAM threshold or recovery action are noted as such, and the other checks still count. Counts since
driver load restart when the driver unloads, which can happen between jobs if persistence mode is
off.

### Kernel log

NodeProof runs `journalctl -k -b`, and `dmesg` if the journal does not cover the whole boot. Reading
them usually needs root, or membership of the `systemd-journal` or `adm` group. The report shows
how long ago the node booted, because faults from before that are not checked.

Only Xid lines are saved, up to 200 lines, with process names removed. Up to 10,000 occurrences of
each code are counted per GPU.

| Class | Xid codes |
|---|---|
| Critical | 46, 48, 54, 62, 64, 74, 79, 95, 110, 119, 120, 136, 140, 143, 155, 156, 158, 160, 161, 166–169, 171–173, 175, 177, 179–182, 184, 185 |
| Application | 8, 11, 13, 14, 25, 31, 32, 37–41, 43–45, 60, 66–72, 75–77, 80, 82–86, 88, 89, 96–108, 126–135, 137, 139, 141, 162, 164, 165, 170, 174, 183 |
| Warning | All others, including 63, 92, 94, 109, 144–150 and 154 |

Critical codes are those for which the catalog's immediate action is a GPU reset, support or return
to the provider, plus 74, which DCGM treats as a failure. Xid 64 for a remap that was already
pending is a warning, and Xid 172 for SYSLTC is listed as an application fault. A critical Xid
counts until the node is rebooted, even if the GPU was reset.

NVSwitch faults (SXid) and the Windows event log are not read.

[rma]: https://docs.nvidia.com/deploy/a100-gpu-mem-error-mgmt/rma-policy-thresholds-for-row-remapping.html
[pages]: https://docs.nvidia.com/deploy/dynamic-page-retirement/latest/faq.html
[flags]: https://docs.nvidia.com/deploy/a100-gpu-mem-error-mgmt/error-recovery-and-response-flags.html
[smi]: https://docs.nvidia.com/deploy/nvidia-smi/index.html
[xid]: https://docs.nvidia.com/deploy/xid-errors/analyzing-xid-catalog.html
[dcgm]: https://docs.nvidia.com/datacenter/dcgm/latest/reference/error-thresholds.html

## Container GPU access

`check node` runs `nvidia-smi -L` in a short-lived container with `docker run --rm --pull=never
--network none --gpus all --cap-drop ALL --security-opt no-new-privileges <image> nvidia-smi -L`.
The configured image must already exist locally; NodeProof never pulls an image and never changes
the host Docker configuration.

The pass criterion is that `nvidia-smi -L` exits 0, lists the same number of GPUs as the host
inventory, and (when the output includes UUIDs) reports every host GPU UUID.

| Result | Category score | Finding |
|---|---|---|
| Lists every host GPU | 100 | `container-gpu-access-pass` |
| Runs but cannot see all host GPUs, or `nvidia-smi` fails | 20 | `container-gpu-access-failed` |
| Missing `docker`, daemon, NVIDIA Container Toolkit, local image, permission denied or timeout | No points; category left out | `container-runtime-unavailable` |
| Disabled with `plugins.nvidia.container.enabled: false` | No points; category left out | `container-check-disabled` |

Missing runtime or image is a warning with remediation, not a failure. Container access is not
required by any profile. The raw output is kept in `raw_evidence` as `container.nvidia-smi-l` with
its SHA-256.

## HTML reports

`report generate --format html` writes one self-contained HTML document with inline CSS, no scripts
and no external resources. Run fields, evidence, raw tool output and metadata are HTML-escaped. The
document includes the verdict, score breakdown, GPU memory and container sections, findings,
evidence index, raw output and the report hash/signature metadata.

## Run records

Each `check node` run is saved as `<data_dir>/runs/<run-id>.json` and records:

- a node ID derived from a hash of `/etc/machine-id`, or a random ID marked as not stable when
  that file cannot be read
- each GPU's UUID, serial, PCI bus ID and VBIOS version, and a hardware fingerprint computed from
  the node ID and GPU UUIDs
- the policy and weights used, and whether GPU memory and fault checks were required, with their
  SHA-256
- NodeProof, driver, CUDA and tool versions, and the SHA-256 of each binary
- each GPU's memory error and repair state, and the Xid faults logged since boot
- the container GPU access result, image and raw `nvidia-smi -L` output when the check ran
- findings, evidence items with capture times, and raw tool output with its SHA-256
- the nonce, if one was given

## Signed runs

### Keys

`keys generate` writes two files and never replaces existing ones:

| File | Contents |
|---|---|
| `nodeproof-signing.key` | Private key, unencrypted. Keep it on the signing host. |
| `nodeproof-signing.pub.json` | Public key and its fingerprint. Give it to recipients. |

The private key file is created readable only by its owner: mode `0600` on Unix, an owner-only
access list on Windows. On Unix, NodeProof refuses a key that other users can access. Windows
permissions are not checked when a key is loaded.

Anyone with a copy of the private key can sign runs as you. There is no revocation or expiry. If a
key is exposed, create a new one in another directory and tell recipients to stop trusting the old
fingerprint.

### What is signed

`check node --sign-key` saves the run as usual and writes a signed copy to
`<data_dir>/signed/<run-id>.json`:

| Field | Contents |
|---|---|
| `format` | `nodeproof-signed-envelope/v1` |
| `signed` | Signature suite, context, key fingerprint, signing time, payload type and the complete run |
| `signed_sha256` | SHA-256 of the canonical `signed` object, shown as the receipt ID |
| `public_key` | Copy of the public key; never trusted by `report verify` |
| `signatures` | Ed25519 and ML-DSA-65 signatures, in base64 |

Both signatures cover the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical form of
`signed`, so whitespace and key order can change but values cannot. The signing time comes from the
signing host's clock.

Signed runs are not redacted. They contain the hostname, GPU serials and raw tool output.

### Verification

| Status | Exit code | Meaning |
|---|---|---|
| `VALID` | 0 | Both signatures are valid for the given key, and the nonce matches if one was expected |
| `INVALID` | 3 | The run was changed, a signature is wrong, another key signed it, or the nonce differs |
| `UNVERIFIABLE` | 4 | A signature is missing, the format or suite is unknown, or a file cannot be read |

Run details are printed only for `VALID`. To rule out an old run being sent again, choose a random
nonce, have the operator pass it to `check node --nonce`, and verify with `--expect-nonce`.

`report generate` uses the signed copy when one exists and stops if its signatures do not match. The
report names the signed run, receipt ID and key fingerprint, but the report itself is not signed.

## Security

- **Integrity:** a report's SHA-256 hash is not proof of origin. Use a signed run for that.
  `--signing-key-env` adds a keyed hash, SHA-256 of the secret followed by the run, that only holders
  of the secret can check. A nonce is protected against editing only in a signed run.
- **Trust in a signature:** it proves which key signed the run and that the run has not changed. It
  does not show that the machine, its tools or its operator were honest.
- **Redaction:** `serials`, `usernames` and `ips` (IPv4 only) are redacted from reports by default.
  Hostnames are not. GPU UUIDs, PCI bus IDs and the hardware fingerprint are never redacted.
  Review a report before sharing it.
- **Stored runs:** files in `data_dir`, including signed runs, are not redacted. Restrict access to that directory.
- **Kernel log:** only Xid lines are saved, without process names. Other kernel messages are counted
  and dropped.
- **External tools:** NodeProof runs `nvidia-smi`, `dcgmi`, `journalctl`, `dmesg` and (when
  the container check is enabled) `docker` from `PATH` unless `dcgmi_path` or `docker_path`
  is set. Use a trusted `PATH`, especially when running as root.
