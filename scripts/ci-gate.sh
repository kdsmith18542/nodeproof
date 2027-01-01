#!/usr/bin/env bash
# Unix conformance gate for NodeProof, using stand-in nvidia-smi and dcgmi tools.
#
# Drives every user-facing command through the real binary and records the
# behaviour that must be identical on Linux and macOS. It checks:
#   - Ready, Degraded/Unknown and Failed verdicts and their exit codes
#   - policy pinning, legacy inventory fallback, skipped/error DCGM results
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

# Stand-in NVIDIA tools, matching the integration tests.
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

chmod +x "$work/bin/nvidia-smi" "$work/bin/dcgmi"
cp "$work/bin/nvidia-smi" "$work/bin-nodcgm/nvidia-smi"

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

# Standalone diagnostic and telemetry commands.
(cd "$work/work" && PATH="$check_path" "$bin" --config "$work/nodeproof.yaml" --log-level error test nvidia dcgm --level 2) \
  > "$work/out/test_dcgm.json" 2> "$work/out/test_dcgm.err" || fail "test nvidia dcgm failed"
(cd "$work/work" && PATH="$check_path" "$bin" --config "$work/nodeproof.yaml" --log-level error test nvidia telemetry-window --duration 1s) \
  > "$work/out/test_telemetry.json" 2> "$work/out/test_telemetry.err" || fail "test nvidia telemetry-window failed"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error plugins) > "$work/out/plugins.json"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error config) > "$work/out/config.json"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error scan node --json) > "$work/out/scan.json"

# Reports and run history.
inference_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["id"])' "$work/out/inference.run.json")
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error report generate \
  --run "$inference_id" --format json --out "$out/report.json") > "$work/out/report_json.log"
(cd "$work/work" && "$bin" --config "$work/nodeproof.yaml" --log-level error report generate \
  --run "$inference_id" --format markdown --out "$out/report.md") > "$work/out/report_md.log"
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
    "missing_dcgm", "no_gpu", "signed",
]
cases = {name: summarise(name) for name in case_names}

def verification(name):
    result = load(src / f"verify_{name}.json")
    return {key: result[key] for key in ("status", "ed25519_valid", "ml_dsa_65_valid")}

signing = {
    name: verification(name)
    for name in ("valid", "rewritten", "tampered", "wrong_key", "wrong_nonce", "no_ml_dsa", "no_ed25519")
}

# Extra checks that are not another run file.
assert load(out / "report.json")["run"]["verdict"] == "ready"
assert "- Verdict: Ready" in (out / "report.md").read_text(encoding="utf-8")
assert load(src / "runs.json")
assert "score_delta" in load(src / "compare.json")
assert load(src / "test_dcgm.json")["diagnostic"]["verdict"] == "pass"
assert load(src / "test_telemetry.json")["summary"]["available"] is True

canonical = {"schema_version": "nodeproof-ci-gate/2", "cases": cases, "signing": signing}
(out / "cases.json").write_text(json.dumps(canonical, indent=2, sort_keys=True) + "\n", encoding="utf-8")
summary = dict(canonical)
summary["platform"] = platform
summary["commit"] = commit
summary["commands"] = {
    "report_json": True,
    "report_markdown": True,
    "runs_list": True,
    "runs_compare": True,
    "score_latest": True,
    "test_dcgm": True,
    "test_telemetry": True,
    "keys_generate": True,
    "report_verify": True,
}
(out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

echo "gate: PASS on $platform (verdicts, reports, signing, diagnostics, telemetry and failure paths)"
