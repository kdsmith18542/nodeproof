//! Container GPU access smoke test: `docker run --gpus all ... nvidia-smi -L`.
//!
//! The container is transient, offline (`--pull=never`) and dropped after the
//! command. A missing runtime, daemon, toolkit or local image is reported as
//! unavailable, not as a hardware failure.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nodeproof_core::{ContainerAccessRecord, ContainerAccessStatus};

#[derive(Debug, Clone)]
pub struct ContainerAccessCollection {
    pub record: ContainerAccessRecord,
    /// stdout/stderr or the error that prevented the run.
    pub raw: String,
    /// Human-readable command, kept in the evidence index.
    pub command: String,
}

pub fn collect_container_access_with_bin(
    docker_bin: &str,
    image: &str,
    timeout_seconds: u64,
    expected_gpus: usize,
    expected_uuids: &[String],
) -> ContainerAccessCollection {
    let args = [
        "run",
        "--rm",
        "--pull=never",
        "--network",
        "none",
        "--gpus",
        "all",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        image,
        "nvidia-smi",
        "-L",
    ];
    let command = format!("{docker_bin} {}", args.join(" "));
    let mut command_runner = Command::new(docker_bin);
    command_runner.args(args);
    let outcome = run_with_timeout(command_runner, Duration::from_secs(timeout_seconds.max(1)));
    let raw = raw_output(&outcome);
    let record = if outcome.timed_out {
        ContainerAccessRecord {
            runtime: "docker".to_string(),
            image: image.to_string(),
            status: ContainerAccessStatus::Unavailable,
            gpu_lines: Vec::new(),
            problem: Some(format!(
                "docker run timed out after {} seconds",
                timeout_seconds.max(1)
            )),
        }
    } else if let Some(error) = &outcome.spawn_error {
        ContainerAccessRecord {
            runtime: "docker".to_string(),
            image: image.to_string(),
            status: ContainerAccessStatus::Unavailable,
            gpu_lines: Vec::new(),
            problem: Some(format!("cannot run {docker_bin}: {error}")),
        }
    } else {
        let exit_ok = outcome
            .status
            .as_ref()
            .map(|status| status.success())
            .unwrap_or(false);
        let exit_detail = outcome
            .status
            .as_ref()
            .map(|status| format!("docker run exited with {status}"))
            .unwrap_or_else(|| "docker run did not return an exit status".to_string());
        let (status, gpu_lines, problem) = evaluate_output(
            &outcome.stdout,
            &outcome.stderr,
            exit_ok,
            &exit_detail,
            expected_gpus,
            expected_uuids,
        );
        ContainerAccessRecord {
            runtime: "docker".to_string(),
            image: image.to_string(),
            status,
            gpu_lines,
            problem,
        }
    };
    ContainerAccessCollection {
        record,
        raw,
        command,
    }
}

/// Replay saved `nvidia-smi -L` output offline. Only the shape of the output
/// is checked; a replay is a test helper, never verdict evidence.
pub fn replay_container_output(raw: &str) -> ContainerAccessRecord {
    let gpu_lines = parse_container_gpu_lines(raw);
    let (status, problem) = if gpu_lines.is_empty() {
        (
            ContainerAccessStatus::Failed,
            Some("no GPU lines found in saved nvidia-smi -L output".to_string()),
        )
    } else {
        (ContainerAccessStatus::Passed, None)
    };
    ContainerAccessRecord {
        runtime: "replay".to_string(),
        image: "saved output".to_string(),
        status,
        gpu_lines,
        problem,
    }
}

/// Lines printed by `nvidia-smi -L`, e.g.
/// `GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-...)`.
pub fn parse_container_gpu_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| line.starts_with("GPU "))
        .map(str::to_string)
        .collect()
}

fn evaluate_output(
    stdout: &str,
    stderr: &str,
    exit_ok: bool,
    exit_detail: &str,
    expected_gpus: usize,
    expected_uuids: &[String],
) -> (ContainerAccessStatus, Vec<String>, Option<String>) {
    let combined = format!("{stdout}\n{stderr}");
    if !exit_ok {
        let detail = first_line(&combined).unwrap_or_else(|| exit_detail.to_string());
        if is_unavailable_error(&combined) {
            return (ContainerAccessStatus::Unavailable, Vec::new(), Some(detail));
        }
        return (ContainerAccessStatus::Failed, Vec::new(), Some(detail));
    }
    let gpu_lines = parse_container_gpu_lines(stdout);
    if gpu_lines.is_empty() {
        return (
            ContainerAccessStatus::Failed,
            gpu_lines,
            Some("container ran nvidia-smi -L but reported no GPUs".to_string()),
        );
    }
    if expected_gpus > 0 && gpu_lines.len() != expected_gpus {
        return (
            ContainerAccessStatus::Failed,
            gpu_lines.clone(),
            Some(format!(
                "container reported {} GPU(s); the host inventory has {}",
                gpu_lines.len(),
                expected_gpus
            )),
        );
    }
    let reports_uuids = gpu_lines
        .iter()
        .any(|line| line.to_ascii_lowercase().contains("(uuid:"));
    if reports_uuids && !expected_uuids.is_empty() {
        let lowered: Vec<String> = gpu_lines.iter().map(|line| line.to_lowercase()).collect();
        let missing: Vec<&String> = expected_uuids
            .iter()
            .filter(|uuid| {
                !lowered
                    .iter()
                    .any(|line| line.contains(&uuid.to_lowercase()))
            })
            .collect();
        if !missing.is_empty() {
            let missing: Vec<String> = missing.iter().map(|uuid| (*uuid).clone()).collect();
            return (
                ContainerAccessStatus::Failed,
                gpu_lines,
                Some(format!(
                    "container did not report host GPU UUID(s): {}",
                    missing.join(", ")
                )),
            );
        }
    }
    (ContainerAccessStatus::Passed, gpu_lines, None)
}

fn is_unavailable_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "cannot connect to the docker daemon",
        "is the docker daemon running",
        "permission denied",
        "unable to find image",
        "no such image",
        "pull access denied",
        "not found locally",
        "could not select device driver",
        "unknown flag",
        "unknown shorthand flag",
        "failed to connect to the docker api",
        "docker daemon is not running",
        "invalid reference format",
        "reference format",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern))
}

fn first_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.chars().take(400).collect())
}

struct RunOutcome {
    status: Option<std::process::ExitStatus>,
    timed_out: bool,
    spawn_error: Option<String>,
    stdout: String,
    stderr: String,
}

fn run_with_timeout(mut command: Command, timeout: Duration) -> RunOutcome {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            return RunOutcome {
                status: None,
                timed_out: false,
                spawn_error: Some(err.to_string()),
                stdout: String::new(),
                stderr: String::new(),
            };
        }
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_string(&mut text);
        }
        text
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_string(&mut text);
        }
        text
    });
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    RunOutcome {
        status,
        timed_out,
        spawn_error: None,
        stdout,
        stderr,
    }
}

fn raw_output(outcome: &RunOutcome) -> String {
    let mut raw = String::new();
    if let Some(error) = &outcome.spawn_error {
        raw.push_str(&format!("spawn error: {error}\n"));
    }
    if outcome.timed_out {
        raw.push_str("timed out\n");
    }
    for text in [&outcome.stdout, &outcome.stderr] {
        if !text.is_empty() {
            raw.push_str(text);
            if !text.ends_with('\n') {
                raw.push('\n');
            }
        }
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::{evaluate_output, parse_container_gpu_lines, replay_container_output};
    use nodeproof_core::ContainerAccessStatus;

    const GPU_UUID: &str = "GPU-4f2c9e1a-0000-1111-2222-333344445555";

    #[test]
    fn golden_container_sample_parses_offline() {
        let raw = include_str!("../../../testdata/nvidia-smi-L-sample.txt");
        let lines = parse_container_gpu_lines(raw);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("NVIDIA H100 80GB HBM3"));
        assert!(lines[0].contains(GPU_UUID));
        let replay = replay_container_output(raw);
        assert_eq!(replay.status, ContainerAccessStatus::Passed);
        assert_eq!(replay.gpu_lines.len(), 1);
        assert!(replay.problem.is_none());
    }

    #[test]
    fn empty_replay_is_not_a_pass() {
        let replay = replay_container_output("no gpu here");
        assert_eq!(replay.status, ContainerAccessStatus::Failed);
        assert!(replay.problem.is_some());
    }

    #[test]
    fn success_requires_every_host_gpu_and_uuid() {
        let out = format!("GPU 0: NVIDIA H100 80GB HBM3 (UUID: {GPU_UUID})\n");
        let (status, lines, problem) =
            evaluate_output(&out, "", true, "ok", 1, &[GPU_UUID.to_string()]);
        assert_eq!(status, ContainerAccessStatus::Passed);
        assert_eq!(lines.len(), 1);
        assert!(problem.is_none());

        let (status, _, problem) = evaluate_output(&out, "", true, "ok", 2, &[]);
        assert_eq!(status, ContainerAccessStatus::Failed);
        assert!(problem.unwrap().contains("1 GPU(s)"));

        let (status, _, problem) = evaluate_output(
            &out,
            "",
            true,
            "ok",
            1,
            &["GPU-00000000-0000-0000-0000-000000000000".to_string()],
        );
        assert_eq!(status, ContainerAccessStatus::Failed);
        assert!(problem.unwrap().contains("UUID"));
    }

    #[test]
    fn missing_runtime_is_unavailable_not_failed() {
        for error in [
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
            "docker: Error response from daemon: could not select device driver \"\" with capabilities: [[gpu]].",
            "Unable to find image 'nvidia/cuda:12.4.0-base-ubuntu22.04' locally",
            "permission denied while trying to connect to the Docker daemon socket",
        ] {
            let (status, _, problem) = evaluate_output("", error, false, "exit 1", 1, &[]);
            assert_eq!(status, ContainerAccessStatus::Unavailable, "{error}");
            assert!(problem.is_some());
        }
    }

    #[test]
    fn container_gpu_error_is_failed() {
        let (status, _, problem) = evaluate_output(
            "",
            "Failed to initialize NVML: Unknown Error",
            false,
            "exit 1",
            1,
            &[],
        );
        assert_eq!(status, ContainerAccessStatus::Failed);
        assert!(problem.unwrap().contains("NVML"));
    }
}
