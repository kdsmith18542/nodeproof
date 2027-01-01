# NodeProof reference

## Commands

| Command | Purpose |
|---|---|
| `scan node [--json]` | Print host facts |
| `check node` | Run a profile's checks, score them and save the run |
| `test nvidia dcgm [--level 1-4]` | Run DCGM diagnostics only (default level 2) |
| `test nvidia telemetry-window [--duration 120s]` | Sample temperature, power and utilization every 5 seconds |
| `report generate` | Render a saved run as Markdown or JSON |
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

### `report generate` options

| Option | Purpose |
|---|---|
| `--run <RUN>` | Run ID, `latest` (default) or `previous`; includes runs saved by `test` commands |
| `--format <FORMAT>` | `markdown` (default) or `json` |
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
- **External tools:** NodeProof runs `nvidia-smi` and `dcgmi` from `PATH` unless `dcgmi_path` is
  set. Use a trusted `PATH`, especially when running as root.
