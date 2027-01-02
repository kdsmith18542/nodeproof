//! End-to-end checks for `nodeproof check node` with stand-in `nvidia-smi` and
//! `dcgmi` scripts. Unix only, since the stand-ins are shell scripts.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const GPU_UUID: &str = "GPU-4f2c9e1a-0000-1111-2222-333344445555";

const FAKE_NVIDIA_SMI: &str = r#"#!/bin/sh
case "$1" in
  --query-gpu=index,name,driver_version,memory.total,uuid,serial,pci.bus_id,vbios_version)
    if [ -n "$FAKE_SMI_LEGACY" ]; then
      echo "Field \"uuid\" is not a valid field to query." >&2; exit 2
    fi
    echo "0, NVIDIA H100 80GB HBM3, 550.54.15, 81559, GPU-4f2c9e1a-0000-1111-2222-333344445555, 1650123456789, 00000000:18:00.0, 96.00.89.00.01";;
  --query-gpu=name,driver_version,memory.total) echo "NVIDIA H100 80GB HBM3, 550.54.15, 81559";;
  --query-gpu=temperature.gpu,power.draw,utilization.gpu) echo "45, 120.5, 3";;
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
  "") echo "| NVIDIA-SMI 550.54.15   Driver Version: 550.54.15   CUDA Version: 12.4 |";;
  *) echo "unexpected args: $*" >&2; exit 9;;
esac
"#;

/// Stand-in `dcgmi`. `diag -r N -j` prints the tests level N runs, each with
/// status `$FAKE_DCGM_STATUS` (default Pass), except `$FAKE_DCGM_SKIP`, which
/// is reported as skipped, and exits with `$FAKE_DCGM_EXIT` (default 0).
const FAKE_DCGMI: &str = r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "dcgmi version 3.3.5"; exit 0; fi
if [ "$1" = "diag" ]; then
  level="$3"
  names="software"
  [ "$level" -ge 2 ] && names="$names memory pcie"
  [ "$level" -ge 3 ] && names="$names diagnostic memory_bandwidth targeted_stress targeted_power"
  out=""
  for n in $names; do
    s="${FAKE_DCGM_STATUS:-Pass}"
    [ "$n" = "$FAKE_DCGM_SKIP" ] && s="Skip"
    out="$out{\"name\":\"$n\",\"results\":[{\"status\":\"$s\"}]},"
  done
  echo "{\"tests\":[${out%,}]}"
  exit "${FAKE_DCGM_EXIT:-0}"
fi
exit 2
"#;

/// Stand-in `journalctl`; see its own comment for the settings.
const FAKE_JOURNALCTL: &str = r#"#!/bin/sh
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
"#;

/// Stand-in `dmesg` that is never allowed to read the log.
const FAKE_DMESG: &str = r#"#!/bin/sh
echo "dmesg: read kernel buffer failed: Operation not permitted" >&2
exit 1
"#;

/// Stand-in `docker`. `$FAKE_CONTAINER` selects pass, fail or (default)
/// unavailable, so the result is deterministic on every platform.
const FAKE_DOCKER: &str = r#"#!/bin/sh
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
"#;

const LENIENT_POLICY: &str = "profile: commissioning
score_thresholds:
  ready: 50
  degraded: 40
  risky: 30
hard_fail:
  critical_dcgm_failure: false
warnings: {}
";

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("nodeproof-cli-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("work")).unwrap();
        write_script(&root.join("bin/nvidia-smi"), FAKE_NVIDIA_SMI);
        write_script(&root.join("bin/dcgmi"), FAKE_DCGMI);
        write_script(&root.join("bin/journalctl"), FAKE_JOURNALCTL);
        write_script(&root.join("bin/dmesg"), FAKE_DMESG);
        write_script(&root.join("bin/docker"), FAKE_DOCKER);
        std::fs::write(
            root.join("nodeproof.yaml"),
            format!(
                "nodeproof:\n  data_dir: {}\nsecurity:\n  redact:\n    hostnames: false\n    serials: false\n    ips: false\n    usernames: false\n",
                root.join("data").display()
            ),
        )
        .unwrap();
        Self { root }
    }

    fn work(&self) -> PathBuf {
        self.root.join("work")
    }

    fn check(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut full = vec!["check", "node"];
        full.extend_from_slice(args);
        self.nodeproof(&full, envs)
    }

    fn nodeproof(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let path = format!(
            "{}:{}",
            self.root.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nodeproof"));
        cmd.current_dir(self.work())
            .env("PATH", path)
            .arg("--config")
            .arg(self.root.join("nodeproof.yaml"))
            .args(["--log-level", "error"])
            .args(args);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.output().expect("nodeproof binary runs")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write_script(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn saved_run(output: &Output) -> Value {
    let text = stdout(output);
    let path = text
        .lines()
        .find_map(|line| line.strip_prefix("saved_run: "))
        .unwrap_or_else(|| {
            panic!(
                "no saved_run line in output:\n{text}\n{}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    serde_json::from_str(&std::fs::read_to_string(path.trim()).unwrap()).unwrap()
}

#[test]
fn policy_file_in_working_directory_is_ignored() {
    let sandbox = Sandbox::new("cwd-policy");
    std::fs::write(
        sandbox.work().join("policy-commissioning.yaml"),
        LENIENT_POLICY,
    )
    .unwrap();

    // DCGM reports a failure. The lenient file above sits in the working
    // directory but is not named, so it must not turn this into Ready.
    let output = sandbox.check(
        &["--profile", "commissioning"],
        &[("FAKE_DCGM_STATUS", "Fail")],
    );
    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
    let run = saved_run(&output);
    assert_eq!(run["verdict"], "failed");
    assert!(
        run["policy"]["source"]
            .as_str()
            .unwrap()
            .starts_with("built-in:")
    );
}

#[test]
fn named_policy_is_pinned_and_changes_the_hash() {
    let sandbox = Sandbox::new("named-policy");
    let policy_path = sandbox.root.join("lenient.yaml");
    std::fs::write(&policy_path, LENIENT_POLICY).unwrap();

    let built_in = saved_run(&sandbox.check(&["--profile", "commissioning"], &[]));
    let named = saved_run(&sandbox.check(
        &[
            "--profile",
            "commissioning",
            "--policy",
            policy_path.to_str().unwrap(),
        ],
        &[],
    ));

    assert_eq!(named["policy"]["source"], "file");
    assert_eq!(named["policy"]["policy"]["score_thresholds"]["ready"], 50);
    assert_eq!(named["policy"]["file_sha256"].as_str().unwrap().len(), 64);
    assert_ne!(
        built_in["policy"]["policy_sha256"],
        named["policy"]["policy_sha256"]
    );
}

#[test]
fn missing_named_policy_is_a_config_error() {
    let sandbox = Sandbox::new("missing-policy");
    let output = sandbox.check(&["--policy", "/nonexistent/policy.yaml"], &[]);
    assert_eq!(output.status.code(), Some(6));
}

#[test]
fn runs_on_one_box_share_identity_and_record_gpus() {
    let sandbox = Sandbox::new("identity");
    let first = saved_run(&sandbox.check(&[], &[]));
    let second = saved_run(&sandbox.check(&[], &[]));

    assert_eq!(first["gpus"][0]["uuid"], GPU_UUID);
    assert_eq!(first["gpus"][0]["pci_bus_id"], "00000000:18:00.0");
    assert_eq!(first["provenance"]["driver_version"], "550.54.15");
    assert_eq!(first["provenance"]["cuda_version"], "12.4");
    let tools = first["provenance"]["tools"].as_array().unwrap();
    let smi = tools.iter().find(|t| t["name"] == "nvidia-smi").unwrap();
    assert_eq!(smi["sha256"].as_str().unwrap().len(), 64);
    assert!(
        smi["resolved_path"]
            .as_str()
            .unwrap()
            .ends_with("bin/nvidia-smi")
    );
    assert_eq!(
        first["provenance"]["nodeproof_binary_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    // Only a machine with a readable machine ID can promise a stable node ID.
    if first["node"]["identity"]["stable"] == true {
        assert_eq!(first["node"]["id"], second["node"]["id"]);
        assert_eq!(
            first["hardware_fingerprint"],
            second["hardware_fingerprint"]
        );
    }
    assert_ne!(first["id"], second["id"], "run IDs stay unique");
}

#[test]
fn older_drivers_fall_back_to_the_legacy_inventory_query() {
    let sandbox = Sandbox::new("legacy-query");
    let run = saved_run(&sandbox.check(&[], &[("FAKE_SMI_LEGACY", "1")]));
    assert_eq!(run["gpus"].as_array().unwrap().len(), 1);
    assert!(run["gpus"][0]["uuid"].is_null());
    assert_eq!(run["gpus"][0]["name"], "NVIDIA H100 80GB HBM3");
}

#[test]
fn nonce_is_recorded_and_validated() {
    let sandbox = Sandbox::new("nonce");
    let run = saved_run(&sandbox.check(&["--nonce", "0xDEADBEEFCAFEF00D"], &[]));
    assert_eq!(run["nonce"], "deadbeefcafef00d");

    let bad = sandbox.check(&["--nonce", "not-hex"], &[]);
    assert_eq!(bad.status.code(), Some(6));
}

fn finding_ids(run: &Value) -> Vec<String> {
    run["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap().to_string())
        .collect()
}

fn category<'a>(run: &'a Value, name: &str) -> &'a Value {
    run["score_breakdown"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["category"] == name)
        .unwrap_or_else(|| panic!("no category {name}"))
}

#[test]
fn commissioning_without_a_telemetry_window_is_unknown() {
    let sandbox = Sandbox::new("no-telemetry");
    let output = sandbox.check(&["--profile", "commissioning"], &[]);
    assert_eq!(output.status.code(), Some(4), "{}", stdout(&output));
    let run = saved_run(&output);
    assert_eq!(run["verdict"], "unknown");
    assert!(run["score"].is_null());
    let ids = finding_ids(&run);
    assert!(ids.contains(&"insufficient-evidence".to_string()));
    assert!(ids.contains(&"telemetry-required".to_string()));
    assert_eq!(category(&run, "Thermal stability")["evidenced"], false);
}

#[test]
fn commissioning_with_full_level_3_and_telemetry_is_ready() {
    let sandbox = Sandbox::new("full-commissioning");
    let output = sandbox.check(&["--profile", "commissioning", "--duration", "1s"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let run = saved_run(&output);
    assert_eq!(run["verdict"], "ready");
    assert!(
        run["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["summary"].as_str().unwrap().contains("diag -r 3 -j"))
    );

    // Unchecked categories add no points; the rest still sum to the score.
    assert_eq!(
        category(&run, "Memory/ECC/error indicators")["evidenced"],
        true
    );
    let container = category(&run, "Container/workload access");
    assert_eq!(container["evidenced"], false);
    assert_eq!(container["weighted_points"], 0.0);
    let total: f64 = run["score_breakdown"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["weighted_points"].as_f64().unwrap())
        .sum();
    assert_eq!(total.round() as u64, run["score"].as_u64().unwrap());

    // The raw DCGM output is kept, with a hash that matches it.
    let raw = run["raw_evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["source"] == "dcgmi.diag")
        .expect("raw dcgmi output kept");
    assert!(raw["content"].as_str().unwrap().contains("targeted_power"));
    assert_eq!(raw["sha256"].as_str().unwrap().len(), 64);
}

#[test]
fn inference_at_dcgm_level_2_can_be_ready() {
    let sandbox = Sandbox::new("inference-ready");
    let output = sandbox.check(&["--profile", "nvidia-inference"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
}

#[test]
fn dcgm_error_exit_is_never_ready() {
    // 226 is DCGM's "the diagnostic ran and reported an error" status. The
    // JSON still says pass, which used to be enough for Ready.
    let sandbox = Sandbox::new("dcgm-exit");
    let output = sandbox.check(
        &["--profile", "nvidia-inference"],
        &[("FAKE_DCGM_EXIT", "226")],
    );
    assert_eq!(output.status.code(), Some(4), "{}", stdout(&output));
    let run = saved_run(&output);
    assert!(finding_ids(&run).contains(&"dcgm-diagnostic-insufficient".to_string()));
    assert_eq!(
        category(&run, "DCGM health/diagnostics")["evidenced"],
        false
    );
}

#[test]
fn skipped_required_dcgm_test_is_not_a_pass() {
    let sandbox = Sandbox::new("dcgm-skip");
    let output = sandbox.check(
        &["--profile", "nvidia-inference"],
        &[("FAKE_DCGM_SKIP", "memory")],
    );
    assert_eq!(output.status.code(), Some(4), "{}", stdout(&output));
}

#[test]
fn dcgm_level_below_the_profile_does_not_count() {
    let sandbox = Sandbox::new("dcgm-low-level");
    let output = sandbox.check(&["--profile", "nvidia-inference", "--dcgm-level", "1"], &[]);
    assert_eq!(output.status.code(), Some(4), "{}", stdout(&output));
}

#[test]
fn missing_dcgm_gives_unknown_not_a_partial_score() {
    let sandbox = Sandbox::new("no-dcgm");
    std::fs::remove_file(sandbox.root.join("bin/dcgmi")).unwrap();
    let output = sandbox.check(&["--profile", "nvidia-inference"], &[]);
    assert_eq!(output.status.code(), Some(4), "{}", stdout(&output));
    let run = saved_run(&output);
    assert_eq!(run["verdict"], "unknown");
}

#[test]
fn clean_memory_and_fault_checks_score_and_keep_raw_output() {
    let sandbox = Sandbox::new("health-clean");
    let output = sandbox.check(&["--profile", "nvidia-inference"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let run = saved_run(&output);
    assert_eq!(
        category(&run, "Memory/ECC/error indicators")["category_score"],
        100
    );
    let ids = finding_ids(&run);
    assert!(ids.contains(&"memory-errors-clean".to_string()), "{ids:?}");
    assert!(ids.contains(&"gpu-fault-log-clean".to_string()), "{ids:?}");
    for source in ["nvidia-smi.memory-errors", "kernel-log.xid"] {
        let raw = run["raw_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["source"] == source)
            .unwrap_or_else(|| panic!("no raw output from {source}"));
        assert!(
            run["evidence"].as_array().unwrap().iter().any(|e| {
                e["summary"]
                    .as_str()
                    .unwrap()
                    .contains(raw["sha256"].as_str().unwrap())
            }),
            "{source} hash is not in the evidence index"
        );
    }
    assert!(!run.to_string().contains("unrelated-kernel-line"));
}

#[test]
fn drivers_without_the_newer_fields_still_get_checked() {
    let sandbox = Sandbox::new("health-older");
    let run = saved_run(&sandbox.check(&[], &[("FAKE_SMI_OLD_FIELDS", "1")]));
    let gpu = &run["gpu_health"]["memory"][0];
    assert_eq!(gpu["recovery_action"], "unsupported-by-driver");
    assert_eq!(gpu["sram_threshold_exceeded"], "unsupported-by-driver");
    // Row remaps come from the older query, matched by UUID.
    assert_eq!(gpu["remap_failed"]["value"], false);
    assert_eq!(
        category(&run, "Memory/ECC/error indicators")["category_score"],
        100
    );
}

/// Loading and saving a run recorded before these checks existed must not add
/// anything to it, or its report would describe rules it was not scored with.
#[test]
fn older_runs_are_reproduced_unchanged() {
    let sandbox = Sandbox::new("health-old-run");
    let mut old = saved_run(&sandbox.check(&[], &[]));
    old.as_object_mut().unwrap().remove("gpu_health").unwrap();
    old.as_object_mut()
        .unwrap()
        .remove("container_access")
        .unwrap();
    let rules = old["policy"]["policy"]["hard_fail"]
        .as_object_mut()
        .unwrap();
    for rule in [
        "gpu_memory_failure",
        "uncorrected_memory_errors",
        "gpu_recovery_required",
        "critical_xid",
    ] {
        rules.remove(rule).unwrap();
    }
    let run: nodeproof_core::NodeCheckRun = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(serde_json::to_value(&run).unwrap(), old);
}

#[test]
fn a_fault_fails_the_node_unless_the_policy_turns_the_rule_off() {
    let sandbox = Sandbox::new("health-xid");
    let fault = [(
        "FAKE_XID",
        "79, pid=1, name=secret-job, GPU has fallen off the bus.",
    )];
    let output = sandbox.check(&["--profile", "nvidia-inference"], &fault);
    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
    let run = saved_run(&output);
    assert_eq!(run["gpu_health"]["fault_log"]["xids"][0]["gpu_index"], 0);
    assert!(!run.to_string().contains("secret-job"));

    let policy = sandbox.root.join("policy.yaml");
    std::fs::write(
        &policy,
        "profile: nvidia-inference\nscore_thresholds: {}\nhard_fail:\n  critical_xid: false\nwarnings: {}\n",
    )
    .unwrap();
    let output = sandbox.check(
        &[
            "--profile",
            "nvidia-inference",
            "--policy",
            policy.to_str().unwrap(),
        ],
        &fault,
    );
    // The fault still costs points: 20 of 100 in a category of weight 10.
    let run = saved_run(&output);
    assert_ne!(run["verdict"], "failed");
    assert_eq!(
        category(&run, "Memory/ECC/error indicators")["category_score"],
        20
    );
}

#[test]
fn an_unreadable_fault_log_is_reported_and_adds_no_points() {
    let sandbox = Sandbox::new("health-denied");
    let output = sandbox.check(
        &["--profile", "nvidia-inference"],
        &[("FAKE_LOG", "denied")],
    );
    // Inference does not require this category.
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    assert!(stdout(&output).contains("no points): the GPU fault log could not be read"));
    let run = saved_run(&output);
    assert_eq!(
        category(&run, "Memory/ECC/error indicators")["evidenced"],
        false
    );
    let problem = run["gpu_health"]["fault_log"]["problem"].as_str().unwrap();
    assert!(problem.contains("not permitted"), "{problem}");
}

#[test]
fn a_pending_repair_counts_when_the_fault_log_is_unreadable() {
    let sandbox = Sandbox::new("health-pending-denied");
    let output = sandbox.check(
        &["--profile", "nvidia-inference"],
        &[
            ("FAKE_REMAPPED", "0, 0, 1, Yes, No"),
            ("FAKE_LOG", "denied"),
        ],
    );
    let run = saved_run(&output);
    let memory = category(&run, "Memory/ECC/error indicators");
    assert_eq!(memory["category_score"], 75);
    assert_eq!(memory["evidenced"], true);
    let note = "; not checked: the GPU fault log could not be read";
    assert!(stdout(&output).contains(note), "{}", stdout(&output));
    let report = stdout(&sandbox.nodeproof(&["report", "generate"], &[]));
    assert!(report.contains(note), "{report}");
}

const COMMISSIONING: [&str; 4] = ["--profile", "commissioning", "--duration", "1s"];
const TRAINING: [&str; 4] = ["--profile", "training", "--duration", "1s"];
const NO_ECC: (&str, &str) = ("FAKE_ECC", "0, [N/A], [N/A], [N/A], [N/A], [N/A]");
const REPAIR_PENDING: (&str, &str) = ("FAKE_REMAPPED", "0, 0, 1, Yes, No");
const LOG_DENIED: (&str, &str) = ("FAKE_LOG", "denied");

fn finding<'a>(run: &'a Value, id: &str) -> &'a Value {
    run["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id)
        .unwrap_or_else(|| panic!("no finding {id}"))
}

/// Commissioning needs these checks complete. Each kind of missing evidence
/// gives Unknown and says what was missing; training still gives Ready.
#[test]
fn commissioning_is_unknown_when_memory_or_fault_evidence_is_missing() {
    let sandbox = Sandbox::new("health-required");
    for (env, gap) in [
        (NO_ECC, "no ECC support on GPU 0"),
        (
            ("FAKE_ECC", "0, Disabled, [N/A], [N/A], [N/A], [N/A]"),
            "ECC is off on GPU 0",
        ),
        (
            ("FAKE_ECC", "0, Enabled, 0, [Unknown Error], 0, 0"),
            "memory error state could not be read on GPU 0",
        ),
        (("FAKE_LOG", "partial"), "boot"),
        (LOG_DENIED, "the GPU fault log could not be read"),
    ] {
        let output = sandbox.check(&COMMISSIONING, &[env]);
        assert_eq!(output.status.code(), Some(4), "{gap}: {}", stdout(&output));
        let run = saved_run(&output);
        assert_eq!(run["verdict"], "unknown", "{gap}");
        assert!(run["score"].is_null(), "{gap}");
        let detail = finding(&run, "insufficient-evidence")["detail"]
            .as_str()
            .unwrap();
        assert!(
            detail.contains("Memory/ECC/error indicators (") && detail.contains(gap),
            "{detail}"
        );
        // Five of the six required categories were measured.
        assert_eq!(
            category(&run, "Evidence completeness/freshness")["category_score"],
            83
        );

        let output = sandbox.check(&TRAINING, &[env]);
        assert_eq!(output.status.code(), Some(0), "{gap}: {}", stdout(&output));
    }

    let run = saved_run(&sandbox.check(&COMMISSIONING, &[NO_ECC]));
    let advice = &finding(&run, "memory-ecc-unsupported")["remediation"];
    assert!(advice.as_str().unwrap().contains("requires ECC"));
    let run = saved_run(&sandbox.check(&TRAINING, &[NO_ECC]));
    assert!(finding(&run, "memory-ecc-unsupported")["remediation"].is_null());
}

/// A problem gives the category a score, which must not stand in for the
/// evidence that is still missing.
#[test]
fn a_problem_does_not_hide_missing_evidence_in_commissioning() {
    let sandbox = Sandbox::new("health-required-problem");
    let fault = ("FAKE_XID", "79, pid=1, GPU has fallen off the bus.");

    // With everything read, the pending repair only lowers the score.
    let output = sandbox.check(&COMMISSIONING, &[REPAIR_PENDING]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));

    let output = sandbox.check(&COMMISSIONING, &[REPAIR_PENDING, LOG_DENIED]);
    assert_eq!(output.status.code(), Some(4), "{}", stdout(&output));
    let run = saved_run(&output);
    let memory = category(&run, "Memory/ECC/error indicators");
    assert_eq!(memory["category_score"], 75);
    assert_eq!(memory["required"], true);

    // A hard failure stays Failed whatever else is missing.
    let output = sandbox.check(&COMMISSIONING, &[fault, NO_ECC]);
    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));

    // With its rule off, the same fault cannot turn Unknown into a verdict.
    let policy = sandbox.root.join("policy.yaml");
    std::fs::write(
        &policy,
        "profile: commissioning\nscore_thresholds:\n  ready: 50\nhard_fail:\n  critical_xid: false\nwarnings: {}\n",
    )
    .unwrap();
    let mut args = COMMISSIONING.to_vec();
    args.extend(["--policy", policy.to_str().unwrap()]);
    let output = sandbox.check(&args, &[fault, NO_ECC]);
    assert_eq!(output.status.code(), Some(4), "{}", stdout(&output));
}

#[test]
fn commissioning_without_gpu_checks_names_every_missing_category() {
    let sandbox = Sandbox::new("health-required-disabled");
    let config = sandbox.root.join("nodeproof.yaml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        format!("{text}plugins:\n  nvidia:\n    enabled: false\n"),
    )
    .unwrap();
    let output = sandbox.check(&["--profile", "commissioning"], &[]);
    assert_eq!(output.status.code(), Some(4), "{}", stdout(&output));
    let run = saved_run(&output);
    assert!(
        finding(&run, "insufficient-evidence")["detail"]
            .as_str()
            .unwrap()
            .contains("Memory/ECC/error indicators")
    );
}

#[test]
fn only_commissioning_records_the_gpu_health_requirement() {
    let sandbox = Sandbox::new("health-required-record");
    let run = saved_run(&sandbox.check(&["--profile", "commissioning"], &[]));
    assert_eq!(run["policy"]["gpu_health_required"], true);
    for profile in ["training", "nvidia-inference"] {
        let run = saved_run(&sandbox.check(&["--profile", profile], &[]));
        assert!(run["policy"].get("gpu_health_required").is_none());
    }
}

#[test]
fn container_gpu_access_passes_and_keeps_raw_output() {
    let sandbox = Sandbox::new("container-pass");
    let output = sandbox.check(&[], &[("FAKE_CONTAINER", "pass")]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let run = saved_run(&output);
    let container = category(&run, "Container/workload access");
    assert_eq!(container["evidenced"], true);
    assert_eq!(container["category_score"], 100);
    assert_eq!(run["container_access"]["status"], "passed");
    assert_eq!(
        run["container_access"]["gpu_lines"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let ids = finding_ids(&run);
    assert!(
        ids.contains(&"container-gpu-access-pass".to_string()),
        "{ids:?}"
    );
    let raw = run["raw_evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|raw| raw["source"] == "container.nvidia-smi-l")
        .unwrap();
    assert!(run["evidence"].as_array().unwrap().iter().any(|ev| {
        ev["summary"]
            .as_str()
            .unwrap()
            .contains(raw["sha256"].as_str().unwrap())
    }));
}

#[test]
fn container_gpu_access_failure_scores_low_without_being_unchecked() {
    let sandbox = Sandbox::new("container-fail");
    let output = sandbox.check(&[], &[("FAKE_CONTAINER", "fail")]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    let run = saved_run(&output);
    let container = category(&run, "Container/workload access");
    assert_eq!(container["evidenced"], true);
    assert_eq!(container["category_score"], 20);
    assert_eq!(run["verdict"], "degraded");
    assert_eq!(run["container_access"]["status"], "failed");
    assert!(finding_ids(&run).contains(&"container-gpu-access-failed".to_string()));
}

#[test]
fn missing_container_runtime_is_a_warning_with_no_points() {
    let sandbox = Sandbox::new("container-unavailable");
    let output = sandbox.check(&[], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let run = saved_run(&output);
    let container = category(&run, "Container/workload access");
    assert_eq!(container["evidenced"], false);
    assert_eq!(container["weighted_points"], 0.0);
    assert_eq!(run["container_access"]["status"], "unavailable");
    let finding = finding(&run, "container-runtime-unavailable");
    assert!(
        finding["remediation"]
            .as_str()
            .unwrap()
            .contains("Container Toolkit")
    );
}

#[test]
fn container_check_can_be_disabled_and_replays_offline() {
    let sandbox = Sandbox::new("container-disabled");
    let config = sandbox.root.join("nodeproof.yaml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        format!("{text}\nplugins:\n  nvidia:\n    container:\n      enabled: false\n"),
    )
    .unwrap();
    let output = sandbox.check(&[], &[("FAKE_CONTAINER", "pass")]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let run = saved_run(&output);
    assert!(finding_ids(&run).contains(&"container-check-disabled".to_string()));
    assert!(run["container_access"].is_null());

    let sample =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/nvidia-smi-L-sample.txt");
    let replay = sandbox.nodeproof(
        &[
            "test",
            "nvidia",
            "container",
            "--input",
            sample.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(replay.status.code(), Some(0), "{}", stdout(&replay));
    let payload: Value = serde_json::from_str(&stdout(&replay)).unwrap();
    assert_eq!(payload["container_access"]["status"], "passed");
    assert_eq!(
        payload["container_access"]["gpu_lines"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn html_report_is_standalone_and_escapes_untrusted_text() {
    let sandbox = Sandbox::new("html-report");
    let output = sandbox.check(&[], &[("FAKE_XID", "79, <script>alert(1)</script>")]);
    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
    let report = sandbox.nodeproof(&["report", "generate", "--format", "html"], &[]);
    assert_eq!(report.status.code(), Some(0), "{}", stdout(&report));
    let html = stdout(&report);
    assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
    assert!(html.contains("NodeProof Report"), "{html}");
    assert!(html.contains("1. Executive Verdict"), "{html}");
    assert!(html.contains("GPU Memory and Faults"), "{html}");
    assert!(html.contains("Container GPU Access"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(!html.contains("<script src"), "{html}");

    let out_path = sandbox.work().join("report.html");
    let written = sandbox.nodeproof(
        &[
            "report",
            "generate",
            "--format",
            "html",
            "--out",
            out_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(written.status.code(), Some(0), "{}", stdout(&written));
    let written_html = std::fs::read_to_string(&out_path).unwrap();
    assert!(written_html.contains("<!DOCTYPE html>"));
    assert!(written_html.contains("report_sha256"));
}

fn line_value(output: &Output, key: &str) -> String {
    let text = stdout(output);
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{key}: ")))
        .unwrap_or_else(|| {
            panic!(
                "no `{key}` line in:\n{text}\n{}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
        .to_string()
}

/// Signs a run on "machine A", then verifies it in a separate sandbox
/// ("machine B") that holds only the signed run and the public key file.
#[test]
fn signed_run_verifies_elsewhere_and_tampering_fails() {
    let a = Sandbox::new("sign-a");
    let keys = a.root.join("keys");
    let gen_out = a.nodeproof(&["keys", "generate", "--out", keys.to_str().unwrap()], &[]);
    assert!(
        gen_out.status.success(),
        "{}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let secret = keys.join("nodeproof-signing.key");
    assert_eq!(
        std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // A second generate must not replace the key.
    let again = a.nodeproof(&["keys", "generate", "--out", keys.to_str().unwrap()], &[]);
    assert!(!again.status.success());

    let nonce = "00112233445566778899aabbccddeeff";
    let output = a.check(
        &[
            "--profile",
            "nvidia-inference",
            "--nonce",
            nonce,
            "--sign-key",
            secret.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let signed_path = PathBuf::from(line_value(&output, "signed_run"));
    let receipt = line_value(&output, "receipt_id");

    // Machine B: copy only the envelope and the public key.
    let b = Sandbox::new("sign-b");
    let env_b = b.work().join("run.signed.json");
    let pub_b = b.work().join("signer.pub.json");
    std::fs::copy(&signed_path, &env_b).unwrap();
    std::fs::copy(keys.join("nodeproof-signing.pub.json"), &pub_b).unwrap();
    let verify = |envelope: &Path, extra: &[&str]| {
        let mut args = vec![
            "report",
            "verify",
            "--envelope",
            envelope.to_str().unwrap(),
            "--public-key",
            pub_b.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        b.nodeproof(&args, &[])
    };

    let ok = verify(&env_b, &["--expect-nonce", nonce]);
    assert_eq!(ok.status.code(), Some(0), "{}", stdout(&ok));
    assert_eq!(line_value(&ok, "status"), "VALID");
    assert_eq!(line_value(&ok, "receipt_id"), receipt);
    assert_eq!(line_value(&ok, "verdict"), "Ready");

    // A buyer expecting a different nonce sees a replay, not a pass.
    let replay = verify(
        &env_b,
        &["--expect-nonce", "ffeeddccbbaa99887766554433221100"],
    );
    assert_eq!(replay.status.code(), Some(3), "{}", stdout(&replay));

    // Change the verdict inside the signed run.
    let original = std::fs::read_to_string(&env_b).unwrap();
    let mut doc: Value = serde_json::from_str(&original).unwrap();
    doc["signed"]["payload"]["score"] = serde_json::json!(42);
    let tampered = b.work().join("tampered.json");
    std::fs::write(&tampered, doc.to_string()).unwrap();
    let bad = verify(&tampered, &["--json"]);
    assert_eq!(bad.status.code(), Some(3), "{}", stdout(&bad));
    let report: Value = serde_json::from_str(&stdout(&bad)).unwrap();
    assert_eq!(report["status"], "INVALID");
    assert!(
        report["run"].is_null(),
        "an invalid run's contents are not shown"
    );

    // Strip either half.
    for half in ["ml_dsa_65", "ed25519"] {
        let mut doc: Value = serde_json::from_str(&original).unwrap();
        doc["signatures"].as_object_mut().unwrap().remove(half);
        let stripped = b.work().join("stripped.json");
        std::fs::write(&stripped, doc.to_string()).unwrap();
        let strip = verify(&stripped, &[]);
        assert_eq!(strip.status.code(), Some(4), "{}", stdout(&strip));
        assert_eq!(line_value(&strip, "status"), "UNVERIFIABLE");
    }

    // Text in a file that does not verify cannot forge output lines.
    let mut doc: Value = serde_json::from_str(&original).unwrap();
    doc["signed"]["suite"] = serde_json::json!("x\nstatus: VALID");
    std::fs::write(&tampered, doc.to_string()).unwrap();
    let forged = verify(&tampered, &[]);
    assert_eq!(forged.status.code(), Some(4));
    assert!(!stdout(&forged).contains("\nstatus: VALID"));

    // A run signed by someone else's key fails against this signer's key.
    let other_keys = b.root.join("keys");
    b.nodeproof(
        &["keys", "generate", "--out", other_keys.to_str().unwrap()],
        &[],
    );
    let forged = b.check(
        &[
            "--profile",
            "nvidia-inference",
            "--sign-key",
            other_keys.join("nodeproof-signing.key").to_str().unwrap(),
        ],
        &[],
    );
    let forged_path = PathBuf::from(line_value(&forged, "signed_run"));
    let wrong = verify(&forged_path, &[]);
    assert_eq!(wrong.status.code(), Some(3), "{}", stdout(&wrong));
}

#[test]
fn report_renders_the_signed_run_not_the_editable_copy() {
    let sandbox = Sandbox::new("sign-report");
    let keys = sandbox.root.join("keys");
    sandbox.nodeproof(&["keys", "generate", "--out", keys.to_str().unwrap()], &[]);
    let output = sandbox.check(
        &[
            "--profile",
            "nvidia-inference",
            "--sign-key",
            keys.join("nodeproof-signing.key").to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let run_path = line_value(&output, "saved_run");
    let receipt = line_value(&output, "receipt_id");

    // Edit the unsigned copy in the run store.
    let mut run: Value =
        serde_json::from_str(&std::fs::read_to_string(&run_path).unwrap()).unwrap();
    run["score"] = serde_json::json!(1);
    std::fs::write(&run_path, run.to_string()).unwrap();

    let report = sandbox.nodeproof(&["report", "generate", "--format", "json"], &[]);
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let doc: Value = serde_json::from_str(&stdout(&report)).unwrap();
    assert_ne!(doc["run"]["score"], 1, "rendered from the signed run");
    assert_eq!(doc["signature"]["receipt_id"], receipt.as_str());
    assert_eq!(doc["signature"]["covers_this_report"], true);
    assert!(doc.get("report_signature").is_none());

    let md = sandbox.nodeproof(&["report", "generate"], &[]);
    let text = stdout(&md);
    assert!(
        text.contains("Ed25519 + ML-DSA-65, both required"),
        "{text}"
    );
    assert!(text.contains(&format!("receipt_id: {receipt}")));
    // Reports name the signed run without its directory.
    let signed_path = PathBuf::from(line_value(&output, "signed_run"));
    assert!(!text.contains(signed_path.to_str().unwrap()), "{text}");

    // A signed run edited with a recomputed receipt ID is not reported on.
    let mut envelope: nodeproof_sign::Envelope =
        serde_json::from_str(&std::fs::read_to_string(&signed_path).unwrap()).unwrap();
    envelope.signed["payload"]["score"] = serde_json::json!(1);
    envelope.signed_sha256 =
        nodeproof_sign::sha256_hex(&nodeproof_sign::canonical_bytes(&envelope.signed).unwrap());
    std::fs::write(&signed_path, envelope.to_json()).unwrap();
    let report = sandbox.nodeproof(&["report", "generate"], &[]);
    assert_eq!(report.status.code(), Some(5), "{}", stdout(&report));
}

#[test]
fn signing_problems_stop_a_check_before_diagnostics() {
    let sandbox = Sandbox::new("sign-early");
    let keys = sandbox.root.join("keys");
    sandbox.nodeproof(&["keys", "generate", "--out", keys.to_str().unwrap()], &[]);
    let secret = keys.join("nodeproof-signing.key");

    // `reports.sign: true` never falls back to an unsigned run.
    let config = sandbox.root.join("nodeproof.yaml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("{text}\nreports:\n  sign: true\n")).unwrap();
    let unsigned = sandbox.check(&["--profile", "nvidia-inference"], &[]);
    assert_eq!(unsigned.status.code(), Some(6), "{}", stdout(&unsigned));
    assert!(!stdout(&unsigned).contains("saved_run"));
    let signed = sandbox.check(
        &[
            "--profile",
            "nvidia-inference",
            "--sign-key",
            secret.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(signed.status.code(), Some(0), "{}", stdout(&signed));

    // A key other users can read is refused.
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    let exposed = sandbox.check(&["--sign-key", secret.to_str().unwrap()], &[]);
    assert_ne!(exposed.status.code(), Some(0));
    assert!(!stdout(&exposed).contains("saved_run"));
}

#[test]
fn keyed_hash_is_not_called_a_signature() {
    let sandbox = Sandbox::new("keyed-hash");
    let output = sandbox.check(&["--profile", "nvidia-inference"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let report = sandbox.nodeproof(
        &[
            "report",
            "generate",
            "--format",
            "json",
            "--signing-key-env",
            "NP_TEST_SECRET",
        ],
        &[("NP_TEST_SECRET", "s3cret")],
    );
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let doc: Value = serde_json::from_str(&stdout(&report)).unwrap();
    assert_eq!(doc["keyed_hash_tag"].as_str().unwrap().len(), 64);
    assert!(doc["signature"].is_null());

    let md = sandbox.nodeproof(&["report", "generate"], &[]);
    let text = stdout(&md);
    assert!(text.contains("signature: none"), "{text}");
}
