//! End-to-end checks for `nodeproof check node` with stand-in `nvidia-smi` and
//! `dcgmi` scripts (PIVOT_PLAN.md item 0a acceptance tests). Unix only, since
//! the stand-ins are shell scripts.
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
  "") echo "| NVIDIA-SMI 550.54.15   Driver Version: 550.54.15   CUDA Version: 12.4 |";;
  *) echo "unexpected args: $*" >&2; exit 9;;
esac
"#;

const FAKE_DCGMI: &str = r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "dcgmi version 3.3.5"; exit 0; fi
if [ "$1" = "diag" ]; then
  echo "{\"tests\":[{\"name\":\"software\",\"results\":[{\"status\":\"${FAKE_DCGM_STATUS:-Pass}\"}]}]}"
  exit 0
fi
exit 2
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
            .args(["--log-level", "error", "check", "node"])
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

    // DCGM reports a failure. Before item 0a the lenient file above, picked
    // up silently from the working directory, turned this into Ready.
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
