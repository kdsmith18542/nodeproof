#!/usr/bin/env bash
# Unix conformance gate for NodeProof, using stand-in nvidia-smi and dcgmi tools.
#
# Drives every user-facing command through the real binary and records the
# behaviour that must be identical on Linux and macOS. It checks:
#   - Ready, Degraded/Unknown and Failed verdicts and their exit codes
#   - policy pinning, legacy inventory fallback, skipped/error DCGM results
#   - GPU memory errors and faults: failing, pending, unsupported, unreadable
#   - missing tools, dcgm/telemetry test commands
#   - JSON and Markdown reports, score, run listing and comparison
#   - signed runs: valid, tampered, one signature removed, wrong key, nonce
#
# Output:
#   cases.json    platform-independent results used by the cross-verify job
#   summary.json  cases.json plus a little platform metadata
#   report.json / report.md / plugins.json
#
# Environment:
#   NODEPROOF_BIN           existing binary (default: cargo build -p nodeproof)
#   NODEPROOF_GATE_OUT      output directory (default: artifacts/ci-gate)
#   NODEPROOF_GATE_PLATFORM label (default: uname -s-uname -m)
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/nodeproof-gate.XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT HUP INT TERM

fail() {
  echo "gate: $*" >&2
  exit 1
}

command -v python3 >/dev/null 2>&1 || fail "required tool 'python3' is not on PATH"

bin=${NODEPROOF_BIN:-}
if [ -z "$bin" ]; then
  command -v cargo >/dev/null 2>&1 || fail "required tool 'cargo' is not on PATH when NODEPROOF_BIN is unset"
  echo "gate: building nodeproof"
  (cd "$root" && cargo build --locked -p nodeproof) || fail "cargo build failed"
  bin="$root/target/debug/nodeproof"
else
  case "$bin" in
    /*) ;;
    *) bin="$(CDPATH= cd -- "$(dirname -- "$bin")" && pwd)/$(basename -- "$bin")" ;;
  esac
  [ -x "$bin" ] || fail "NODEPROOF_BIN=$bin is not executable"
fi

platform=${NODEPROOF_GATE_PLATFORM:-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)}
out=${NODEPROOF_GATE_OUT:-$root/artifacts/ci-gate}
commit=${GITHUB_SHA:-$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo local)}

rm -rf "$out"
mkdir -p "$out" "$work/bin" "$work/bin-nodcgm" "$work/empty-bin" "$work/work" "$work/data" "$work/out"

# Stand-in NVIDIA and kernel log tools, matching the integration tests.
cat > "$work/bin/nvidia-smi" <<'EOF'
#!/bin/sh
case "$1" in
  --query-gpu=index,name,driver_version,memory.total,uuid,serial,pci.bus_id,vbios_version)
    if [ -n "${FAKE_SMI_LEGACY:-}" ]; then
      echo "Field \"uuid\" is not a valid field to query." >&2
      exit 2
    fi
    echo "0, NVIDIA H100 80GB HBM3, 550.54.15, 81559, GPU-4f2c9e1a-0000-1111-2222-333344445555, 1650123456789, 00000000:18:00.0, 96.00.89.00.01"
    ;;
  --query-gpu=name,driver_version,memory.total)
    echo "NVIDIA H100 80GB HBM3, 550.54.15, 81559"
    ;;
  --query-gpu=temperature.gpu,power.draw,utilization.gpu)
    echo "45, 120.5, 3"
    ;;
  --query-gpu=index,ecc.mode.current,*)
    echo "${FAKE_ECC:-0, Enabled, 0, 0, 0, 0}"
    ;;
  --query-gpu=index,retired_pages.*)
    echo "${FAKE_RETIRED:-0, [N/A], [N/A], [N/A]}"
    ;;
  --query-gpu=index,remapped_rows.*)
    if [ -n "${FAKE_SMI_OLD_FIELDS:-}" ]; then
      echo "Field \"remapped_rows.correctable\" is not a valid field to query." >&2
      exit 2
    fi
    echo "${FAKE_REMAPPED:-0, 0, 0, No, No}"
    ;;
  --query-remapped-rows=*)
    echo "GPU-4f2c9e1a-0000-1111-2222-333344445555, 0, 0, No, No"
    ;;
  --query-gpu=index,ecc.errors.uncorrected.aggregate.sram.thresholdExceeded)
    if [ -n "${FAKE_SMI_OLD_FIELDS:-}" ]; then
      echo "Field \"ecc.errors.uncorrected.aggregate.sram.thresholdExceeded\" is not a valid field to query." >&2
      exit 2
    fi
    echo "0, No"
    ;;
  --query-gpu=index,gpu_recovery_action)
    if [ -n "${FAKE_SMI_OLD_FIELDS:-}" ]; then
      echo "Field \"gpu_recovery_action\" is not a valid field to query." >&2
      exit 2
    fi
    echo "0, ${FAKE_RECOVERY:-None}"
    ;;
  "")
    echo "| NVIDIA-SMI 550.54.15   Driver Version: 550.54.15   CUDA Version: 12.4 |"
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 9
    ;;
esac
EOF

cat > "$work/bin/dcgmi" <<'EOF'
#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "dcgmi version 3.3.5"
  exit 0
fi
if [ "$1" = "diag" ]; then
  level="$3"
  names="software"
  [ "$level" -ge 2 ] && names="$names memory pcie"
  [ "$level" -ge 3 ] && names="$names diagnostic memory_bandwidth targeted_stress targeted_power"
  out=""
  for n in $names; do
    s="${FAKE_DCGM_STATUS:-Pass}"
    [ "$n" = "${FAKE_DCGM_SKIP:-}" ] && s="Skip"
    out="$out{\"name\":\"$n\",\"results\":[{\"status\":\"$s\"}]},"
  done
  echo "{\"tests\":[${out%,}]}"
  exit "${FAKE_DCGM_EXIT:-0}"
fi
exit 2
EOF

cat > "$work/bin/journalctl" <<'EOF'
#!/bin/sh
# Kernel log: $FAKE_LOG is unset (reaches boot), partial or denied. $FAKE_XID is
# the text after the PCI address.
case "${FAKE_LOG:-}" in
  denied)
    echo "Hint: You are currently not seeing messages from other users and the system." >&2
    exit 0
    ;;
  partial) ;;
  *) echo '{"_SOURCE_MONOTONIC_TIMESTAMP":"0","MESSAGE":"Linux version 6.8.0 (build@host)"}' ;;
esac
echo '{"_SOURCE_MONOTONIC_TIMESTAMP":"9000000","MESSAGE":"NVRM: loading NVIDIA UNIX x86_64 Kernel Module  550.54.15"}'
echo '{"_SOURCE_MONOTONIC_TIMESTAMP":"9500000","MESSAGE":"audit: unrelated-kernel-line"}'
if [ -n "${FAKE_XID:-}" ]; then
  echo "{\"_SOURCE_MONOTONIC_TIMESTAMP\":\"90000001\",\"MESSAGE\":\"NVRM: Xid (PCI:0000:18:00): $FAKE_XID\"}"
fi
EOF

cat > "$work/bin/dmesg" <<'EOF'
#!/bin/sh
echo "dmesg: read kernel buffer failed: Operation not permitted" >&2
exit 1
EOF

cat > "$work/bin/docker" <<'EOF'
#!/bin/sh
case "${FAKE_CONTAINER:-unavailable}" in
  pass)
    echo "GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-4f2c9e1a-0000-1111-2222-333344445555)"
    exit 0
    ;;
  fail)
    echo "Failed to initialize NVML: Unknown Error" >&2
    exit 1
    ;;
  *)
    echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2
    exit 1
    ;;
esac
EOF

chmod +x "$work/bin/nvidia-smi" "$work/bin/dcgmi" "$work/bin/journalctl" "$work/bin/dmesg" "$work/bin/docker"
cp "$work/bin/nvidia-smi" "$work/bin/journalctl" "$work/bin/dmesg" "$work/bin/docker" "$work/bin-nodcgm/"

cat > "$work/nodeproof.yaml" <<EOF
nodeproof:
  data_dir: $work/data
security:
  redact:
    hostnames: false
    serials: false
    ips: false
    usernames: false
EOF

saved_path=$PATH
check_path="$work/bin:$saved_path"

run_check() {
  name=$1
  want=$2
  shift 2
  set +e
  (cd "$work/work" && PATH="$check_path" "$bin" --config "$work/nodeproof.yaml" --log-level error check node "$@") \
    > "$work/out/$name.out" 2> "$work/out/$name.err"
  got=$?
  set -e
  if [ "$got" -ne "$want" ]; then
    echo "gate: case $name: expected exit $want, got $got" >&2
    cat "$work/out/$name.err" >&2
    cat "$work/out/$name.out" >&2
    exit 1
  fi
  run_path=$(sed -n 's/^saved_run: //p' "$work/out/$name.out" | tail -n 1)
  [ -n "$run_path" ] || fail "case $name did not print a saved_run path"
  cp "$run_path" "$work/out/$name.run.json"
}

# Verdicts, evidence rules and stand-in tool variations.
run_check inference 0 --profile nvidia-inference
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error score latest) \
  > "$work/out/score.out" 2> "$work/out/score.err" || fail "score latest failed for a ready run"
grep -q '^verdict: Ready$' "$work/out/score.out" || fail "score latest did not report Ready"

run_check commissioning 0 --profile commissioning --duration 1s
run_check commissioning_no_telemetry 4 --profile commissioning

export FAKE_DCGM_SKIP=memory
run_check dcgm_skip 4 --profile nvidia-inference
unset FAKE_DCGM_SKIP

export FAKE_DCGM_EXIT=226
run_check dcgm_error 4 --profile nvidia-inference
unset FAKE_DCGM_EXIT

export FAKE_DCGM_STATUS=Fail
run_check dcgm_fail 3 --profile commissioning --duration 1s
unset FAKE_DCGM_STATUS

export FAKE_SMI_LEGACY=1
run_check legacy_inventory 0 --profile nvidia-inference
unset FAKE_SMI_LEGACY

check_path="$work/bin-nodcgm"
run_check missing_dcgm 4 --profile nvidia-inference

check_path="$work/empty-bin"
run_check no_gpu 3 --profile nvidia-inference
check_path="$work/bin:$saved_path"

# GPU memory errors and faults. Under inference only a problem changes the
# verdict; commissioning also needs every check to be complete.
health_profile="--profile nvidia-inference"
health_case() {
  name=$1
  want=$2
  shift 2
  for setting in "$@"; do export "${setting?}"; done
  # shellcheck disable=SC2086 # the profile arguments are separate words
  run_check "$name" "$want" $health_profile
  for setting in "$@"; do unset "${setting%%=*}"; done
}
health_case older_driver 0 "FAKE_SMI_OLD_FIELDS=1"
health_case ecc_uncorrected 3 "FAKE_ECC=0, Enabled, 0, 2, 0, 2"
health_case ecc_unsupported 0 "FAKE_ECC=0, [N/A], [N/A], [N/A], [N/A], [N/A]" "FAKE_REMAPPED=0, [N/A], [N/A], [N/A], [N/A]"
health_case ecc_disabled 0 "FAKE_ECC=0, Disabled, [N/A], [N/A], [N/A], [N/A]"
health_case ecc_unreadable 0 "FAKE_ECC=0, [Unknown Error], [Unknown Error], [Unknown Error], [Unknown Error], [Unknown Error]"
health_case remap_pending 0 "FAKE_REMAPPED=0, 0, 1, Yes, No"
health_case remap_failed 3 "FAKE_REMAPPED=0, 0, 8, No, Yes"
health_case retired_pages_limit 3 "FAKE_RETIRED=0, 40, 20, No" "FAKE_REMAPPED=0, [N/A], [N/A], [N/A], [N/A]"
health_case recovery_required 3 "FAKE_RECOVERY=Drain and Reset"
health_case xid_critical 3 "FAKE_XID=79, pid=1234, name=secret-job, GPU has fallen off the bus."
health_case xid_warning 0 "FAKE_XID=63, pid=1234, Row Remapper: New row marked for remapping"
health_case xid_application 0 "FAKE_XID=31, pid=1234, name=secret-job, Ch 00000010, MMU Fault"
health_case fault_log_partial 0 "FAKE_LOG=partial"
health_case fault_log_denied 0 "FAKE_LOG=denied"
health_case remap_pending_log_denied 0 "FAKE_REMAPPED=0, 0, 1, Yes, No" "FAKE_LOG=denied"
health_profile="--profile training --duration 1s"
health_case training_log_denied 0 "FAKE_LOG=denied"
health_profile="--profile commissioning --duration 1s"
health_case commissioning_ecc_unsupported 4 "FAKE_ECC=0, [N/A], [N/A], [N/A], [N/A], [N/A]" "FAKE_REMAPPED=0, [N/A], [N/A], [N/A], [N/A]"
health_case commissioning_ecc_disabled 4 "FAKE_ECC=0, Disabled, [N/A], [N/A], [N/A], [N/A]"
health_case commissioning_ecc_unreadable 4 "FAKE_ECC=0, [Unknown Error], [Unknown Error], [Unknown Error], [Unknown Error], [Unknown Error]"
health_case commissioning_log_partial 4 "FAKE_LOG=partial"
health_case commissioning_log_denied 4 "FAKE_LOG=denied"
health_case commissioning_remap_pending 0 "FAKE_REMAPPED=0, 0, 1, Yes, No"
health_case commissioning_remap_pending_log_denied 4 "FAKE_REMAPPED=0, 0, 1, Yes, No" "FAKE_LOG=denied"
health_case commissioning_remap_failed_log_denied 3 "FAKE_REMAPPED=0, 0, 8, No, Yes" "FAKE_LOG=denied"

# Container GPU access: pass, GPU error, and the default unavailable runtime.
export FAKE_CONTAINER=pass
run_check container_pass 0 --profile nvidia-inference
export FAKE_CONTAINER=fail
run_check container_fail 1 --profile nvidia-inference
unset FAKE_CONTAINER

if grep -l -e secret-job -e unrelated-kernel-line "$work"/out/*.run.json; then
  fail "a run kept kernel log text that is not about GPU faults"
fi

# Standalone diagnostic and telemetry commands.
(cd "$work/work" && PATH="$check_path" "$bin" --config "$work/nodeproof.yaml" --log-level error test nvidia dcgm --level 2) \
  > "$work/out/test_dcgm.json" 2> "$work/out/test_dcgm.err" || fail "test nvidia dcgm failed"
(cd "$work/work" && PATH="$check_path" "$bin" --config "$work/nodeproof.yaml" --log-level error test nvidia telemetry-window --duration 1s) \
  > "$work/out/test_telemetry.json" 2> "$work/out/test_telemetry.err" || fail "test nvidia telemetry-window failed"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error test nvidia container --input "$root/testdata/nvidia-smi-L-sample.txt") \
  > "$work/out/test_container.json" 2> "$work/out/test_container.err" || fail "test nvidia container replay failed"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error plugins) > "$work/out/plugins.json"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error config) > "$work/out/config.json"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error scan node --json) > "$work/out/scan.json"

# Reports and run history.
inference_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["id"])' "$work/out/inference.run.json")
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error report generate \
  --run "$inference_id" --format json --out "$out/report.json") > "$work/out/report_json.log"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error report generate \
  --run "$inference_id" --format markdown --out "$out/report.md") > "$work/out/report_md.log"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error report generate \
  --run "$inference_id" --format html --out "$out/report.html") > "$work/out/report_html.log"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error runs list --limit 50 --json) > "$work/out/runs.json"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error runs compare --json) > "$work/out/compare.json"

cp "$work/out/plugins.json" "$out/plugins.json"

# Signed runs. Keys and signatures differ on every run, so only the outcomes
# are recorded.
np() { (cd "$work/work" && PATH="$check_path" "$bin" --config "$work/nodeproof.yaml" --log-level error "$@"); }
np keys generate --out "$work/keys" > "$work/out/keys.out" || fail "keys generate failed"
np keys generate --out "$work/other-keys" > "$work/out/other_keys.out" || fail "keys generate failed"
nonce=00112233445566778899aabbccddeeff
run_check signed 0 --profile nvidia-inference --nonce "$nonce" --sign-key "$work/keys/nodeproof-signing.key"
signed_path=$(sed -n 's/^signed_run: //p' "$work/out/signed.out")
[ -f "$signed_path" ] || fail "check node did not write a signed run"
python3 - "$signed_path" "$work/out" <<'PY'
import json, pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out = pathlib.Path(sys.argv[2])
def write(name, edit):
    doc = json.loads(text)
    edit(doc)
    (out / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")
write("signed_rewritten", lambda d: None)
write("signed_tampered", lambda d: d["signed"]["payload"].update(score=42))
write("signed_no_ml_dsa", lambda d: d["signatures"].pop("ml_dsa_65"))
write("signed_no_ed25519", lambda d: d["signatures"].pop("ed25519"))
PY

verify_case() {
  name=$1
  want=$2
  keys=$3
  envelope=$4
  shift 4
  set +e
  np report verify --envelope "$envelope" --public-key "$keys/nodeproof-signing.pub.json" --json "$@" \
    > "$work/out/verify_$name.json"
  got=$?
  set -e
  [ "$got" -eq "$want" ] || fail "verify case $name: expected exit $want, got $got"
}
verify_case valid 0 "$work/keys" "$signed_path" --expect-nonce "$nonce"
verify_case rewritten 0 "$work/keys" "$work/out/signed_rewritten.json"
verify_case tampered 3 "$work/keys" "$work/out/signed_tampered.json"
verify_case wrong_key 3 "$work/other-keys" "$signed_path"
verify_case wrong_nonce 3 "$work/keys" "$signed_path" --expect-nonce ffeeddccbbaa99887766554433221100
verify_case no_ml_dsa 4 "$work/keys" "$work/out/signed_no_ml_dsa.json"
verify_case no_ed25519 4 "$work/keys" "$work/out/signed_no_ed25519.json"

python3 - "$work/out" "$out" "$platform" "$commit" <<'PY'
import json, pathlib, sys
src = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
platform, commit = sys.argv[3:5]

def load(path):
    return json.loads(path.read_text(encoding="utf-8"))

def summarise(name):
    run = load(src / f"{name}.run.json")
    categories = [
        {
            "category": c["category"],
            "weight_percent": c["weight_percent"],
            "category_score": c["category_score"],
            "weighted_points": c["weighted_points"],
            "evidenced": c["evidenced"],
            "required": c["required"],
        }
        for c in run.get("score_breakdown", [])
    ]
    gpus = [
        {"index": g["index"], "name": g["name"], "uuid": g["uuid"], "driver_version": g["driver_version"]}
        for g in run.get("gpus", [])
    ]
    return {
        "verdict": run["verdict"],
        "score": run["score"],
        "findings": sorted(f["id"] for f in run["findings"]),
        "categories": categories,
        "gpus": gpus,
        "policy_sha256": (run.get("policy") or {}).get("policy_sha256"),
        "raw_sources": [r["source"] for r in run.get("raw_evidence", [])],
    }

case_names = [
    "inference", "commissioning", "commissioning_no_telemetry",
    "dcgm_skip", "dcgm_error", "dcgm_fail", "legacy_inventory",
    "missing_dcgm", "no_gpu", "signed", "container_pass", "container_fail",
    "older_driver", "ecc_uncorrected", "ecc_unsupported", "ecc_disabled", "ecc_unreadable",
    "remap_pending", "remap_failed", "retired_pages_limit", "recovery_required",
    "xid_critical", "xid_warning", "xid_application",
    "fault_log_partial", "fault_log_denied", "remap_pending_log_denied",
    "training_log_denied",
    "commissioning_ecc_unsupported", "commissioning_ecc_disabled", "commissioning_ecc_unreadable",
    "commissioning_log_partial", "commissioning_log_denied", "commissioning_remap_pending",
    "commissioning_remap_pending_log_denied", "commissioning_remap_failed_log_denied",
]
cases = {name: summarise(name) for name in case_names}

def verification(name):
    result = load(src / f"verify_{name}.json")
    return {key: result[key] for key in ("status", "ed25519_valid", "ml_dsa_65_valid")}

signing = {
    name: verification(name)
    for name in ("valid", "rewritten", "tampered", "wrong_key", "wrong_nonce", "no_ml_dsa", "no_ed25519")
}

# Losing evidence must not raise the score of a node with a problem.
assert cases["remap_pending_log_denied"]["score"] == cases["remap_pending"]["score"]

# Extra checks that are not another run file.
assert load(out / "report.json")["run"]["verdict"] == "ready"
report = (out / "report.md").read_text(encoding="utf-8")
assert "- Verdict: Ready" in report
assert "- Fault log: covers the time since boot" in report
html = (out / "report.html").read_text(encoding="utf-8")
assert html.startswith("<!DOCTYPE html>")
assert "Executive Verdict" in html and "Container GPU Access" in html
assert "report_sha256" in html and "<script" not in html
assert load(src / "runs.json")
assert "score_delta" in load(src / "compare.json")
assert load(src / "test_dcgm.json")["diagnostic"]["verdict"] == "pass"
assert load(src / "test_telemetry.json")["summary"]["available"] is True
assert load(src / "test_container.json")["container_access"]["status"] == "passed"
assert cases["container_pass"]["categories"][-2]["category_score"] == 100
assert cases["container_fail"]["categories"][-2]["category_score"] == 20

canonical = {"schema_version": "nodeproof-ci-gate/2", "cases": cases, "signing": signing}
(out / "cases.json").write_text(json.dumps(canonical, indent=2, sort_keys=True) + "\n", encoding="utf-8")
summary = dict(canonical)
summary["platform"] = platform
summary["commit"] = commit
summary["commands"] = {
    "report_json": True,
    "report_markdown": True,
    "report_html": True,
    "runs_list": True,
    "runs_compare": True,
    "score_latest": True,
    "test_dcgm": True,
    "test_telemetry": True,
    "test_container": True,
    "keys_generate": True,
    "report_verify": True,
}
(out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

echo "gate: PASS on $platform (verdicts, reports, signing, diagnostics, telemetry, GPU health and failure paths)"
