use std::process::Command;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

mod container;
mod memory;
mod xid;

pub use container::{
    ContainerAccessCollection, collect_container_access_with_bin, replay_container_output,
};
pub use memory::{MemoryCollection, QueryOutput, collect_memory_health_with_bin};
pub use xid::{FaultLogCollection, collect_fault_log};

#[derive(Debug, Clone, Serialize)]
pub struct NvidiaPluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub capability_groups: Vec<String>,
    pub checks: Vec<String>,
}

pub fn plugin_info(enabled: bool) -> NvidiaPluginInfo {
    NvidiaPluginInfo {
        id: "nodeproof.nvidia".to_string(),
        name: "NVIDIA Plugin".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        enabled,
        capability_groups: vec![
            "collector".to_string(),
            "test".to_string(),
            "scoring".to_string(),
            "report".to_string(),
        ],
        checks: vec![
            "inventory".to_string(),
            "dcgm".to_string(),
            "telemetry-window".to_string(),
            "memory-errors".to_string(),
            "fault-log".to_string(),
            "container-access".to_string(),
        ],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuInfo {
    pub index: usize,
    pub name: String,
    pub driver_version: String,
    pub memory_total_mb: Option<u64>,
    /// GPU UUID (`GPU-…`), the identifier that binds a report to a board.
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub pci_bus_id: Option<String>,
    #[serde(default)]
    pub vbios_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NvidiaInventory {
    pub available: bool,
    pub gpus: Vec<GpuInfo>,
    pub cuda_version: Option<String>,
    pub error: Option<String>,
    /// The `--query-gpu` field list that produced `gpus`.
    #[serde(default)]
    pub query_fields: String,
    /// Raw CSV output behind `gpus`.
    #[serde(default)]
    pub raw_output: String,
}

/// Fields queried for inventory and identity. All are long-standing
/// `nvidia-smi --query-gpu` fields; if a driver rejects the list, inventory
/// falls back to [`LEGACY_INVENTORY_FIELDS`] and records which one it used.
pub const INVENTORY_FIELDS: &str =
    "index,name,driver_version,memory.total,uuid,serial,pci.bus_id,vbios_version";
pub const LEGACY_INVENTORY_FIELDS: &str = "name,driver_version,memory.total";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcgmStatus {
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DcgmDiagnosticVerdict {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcgmDiagnosticResult {
    pub executed: bool,
    pub verdict: DcgmDiagnosticVerdict,
    pub summary: String,
    pub raw_output: String,
    pub permission_denied: bool,
    /// Run level passed to `dcgmi diag -r`.
    #[serde(default)]
    pub level: u8,
    /// `dcgmi`'s exit status; `None` if it did not run or was killed.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Per-test outcome, from the JSON output.
    #[serde(default)]
    pub tests: Vec<DcgmTestResult>,
    /// False when the output was not JSON and the verdict is a text guess.
    #[serde(default)]
    pub parsed_json: bool,
}

/// One DCGM test and its worst status across all entities.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcgmTestResult {
    pub name: String,
    /// `pass`, `warn`, `fail`, `skip` or `unknown`.
    pub status: String,
}

/// What a DCGM run proves for a profile that needs `required_level`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DcgmAssessment {
    /// Category score, or `None` when the run is not evidence of health.
    pub score: Option<u32>,
    pub verdict: DcgmDiagnosticVerdict,
    /// Why the run does not count, when `score` is `None`.
    pub problems: Vec<String>,
    /// Tests that were skipped but are not required at this level.
    pub skipped_optional: Vec<String>,
}

/// Tests each DCGM run level must include, as (label, normalized names that
/// count). Level 2 adds `memory` and `pcie`; level 3 adds `diagnostic`,
/// `memory_bandwidth`, `targeted_stress` and `targeted_power` (NVIDIA DCGM
/// `dcgmi diag` reference). Older releases print display names such as
/// "GPU Memory" or "Targeted Stress", so both spellings match. Level 1's
/// deployment checks changed names across releases and are not listed.
pub fn required_dcgm_tests(level: u8) -> Vec<(&'static str, &'static [&'static str])> {
    let mut tests: Vec<(&'static str, &'static [&'static str])> = Vec::new();
    if level >= 2 {
        tests.push(("memory", &["memory", "gpu memory"]));
        tests.push(("pcie", &["pcie", "pcie + nvlink", "pcie nvlink"]));
    }
    if level >= 3 {
        tests.push(("diagnostic", &["diagnostic", "diagnostics"]));
        tests.push(("memory_bandwidth", &["memory bandwidth"]));
        tests.push(("targeted_stress", &["targeted stress"]));
        tests.push(("targeted_power", &["targeted power"]));
    }
    tests
}

fn normalize_test_name(name: &str) -> String {
    name.trim()
        .to_lowercase()
        .replace(['_', '-'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Decide what a DCGM run is worth for a profile. A pass only counts when
/// the output was JSON, `dcgmi` exited 0, the run level was high enough and
/// every required test ran and was not skipped. A failure always counts.
pub fn assess_dcgm(result: &DcgmDiagnosticResult, required_level: u8) -> DcgmAssessment {
    let mut problems = Vec::new();
    let any_fail = result.tests.iter().any(|t| t.status == "fail")
        || matches!(result.verdict, DcgmDiagnosticVerdict::Fail) && result.parsed_json;
    if any_fail {
        return DcgmAssessment {
            score: Some(20),
            verdict: DcgmDiagnosticVerdict::Fail,
            problems,
            skipped_optional: Vec::new(),
        };
    }

    if !result.parsed_json {
        problems.push(
            "dcgmi output was not JSON, so the result is a text guess and does not count"
                .to_string(),
        );
    }
    match result.exit_code {
        Some(0) => {}
        Some(code) => problems.push(format!("dcgmi exited with status {code}")),
        None => problems.push("dcgmi did not report an exit status".to_string()),
    }
    if result.level < required_level {
        problems.push(format!(
            "ran at level {} but this profile needs level {required_level} or higher",
            result.level
        ));
    }

    let required = required_dcgm_tests(required_level);
    let mut required_names: Vec<&str> = Vec::new();
    for (label, accepted) in &required {
        required_names.extend_from_slice(accepted);
        let matches: Vec<&DcgmTestResult> = result
            .tests
            .iter()
            .filter(|t| accepted.contains(&normalize_test_name(&t.name).as_str()))
            .collect();
        if matches.is_empty() {
            problems.push(format!("required test `{label}` did not run"));
        } else if matches
            .iter()
            .any(|t| t.status != "pass" && t.status != "warn")
        {
            problems.push(format!(
                "required test `{label}` was {}",
                matches
                    .iter()
                    .map(|t| t.status.as_str())
                    .find(|s| *s != "pass" && *s != "warn")
                    .unwrap_or("not completed")
            ));
        }
    }
    if result.tests.is_empty() && result.parsed_json {
        problems.push("dcgmi reported no tests".to_string());
    }

    let skipped_optional = result
        .tests
        .iter()
        .filter(|t| t.status == "skip" || t.status == "unknown")
        .filter(|t| !required_names.contains(&normalize_test_name(&t.name).as_str()))
        .map(|t| t.name.clone())
        .collect();

    if !problems.is_empty() {
        return DcgmAssessment {
            score: None,
            verdict: DcgmDiagnosticVerdict::Unknown,
            problems,
            skipped_optional,
        };
    }
    let warned = result.tests.iter().any(|t| t.status == "warn");
    DcgmAssessment {
        score: Some(if warned { 75 } else { 100 }),
        verdict: if warned {
            DcgmDiagnosticVerdict::Warn
        } else {
            DcgmDiagnosticVerdict::Pass
        },
        problems,
        skipped_optional,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySummary {
    pub available: bool,
    pub duration_seconds: u64,
    pub sample_count: usize,
    pub temperature_min_c: Option<f64>,
    pub temperature_max_c: Option<f64>,
    pub temperature_avg_c: Option<f64>,
    pub power_avg_w: Option<f64>,
    pub utilization_avg_pct: Option<f64>,
    pub error: Option<String>,
}

pub fn detect_inventory() -> NvidiaInventory {
    detect_inventory_with_bin("nvidia-smi")
}

pub fn detect_inventory_with_bin(nvidia_smi_bin: &str) -> NvidiaInventory {
    let extended = query_inventory(nvidia_smi_bin, INVENTORY_FIELDS);
    let (fields, result) = match extended {
        Ok(stdout) => (INVENTORY_FIELDS, Ok(stdout)),
        Err(QueryError::Rejected(_)) => (
            LEGACY_INVENTORY_FIELDS,
            query_inventory(nvidia_smi_bin, LEGACY_INVENTORY_FIELDS),
        ),
        Err(err) => (INVENTORY_FIELDS, Err(err)),
    };
    let stdout = match result {
        Ok(stdout) => stdout,
        Err(err) => {
            return NvidiaInventory {
                available: false,
                gpus: Vec::new(),
                cuda_version: None,
                error: Some(err.message()),
                query_fields: fields.to_string(),
                raw_output: String::new(),
            };
        }
    };

    let gpus = parse_inventory_csv(&stdout, fields == INVENTORY_FIELDS);
    let cuda_version = detect_cuda_version_with_bin(nvidia_smi_bin).ok();
    NvidiaInventory {
        available: !gpus.is_empty(),
        gpus,
        cuda_version,
        error: None,
        query_fields: fields.to_string(),
        raw_output: stdout,
    }
}

enum QueryError {
    /// The tool could not be started at all.
    Spawn(String),
    /// The tool ran but refused the query (e.g. an unknown field).
    Rejected(String),
}

impl QueryError {
    fn message(self) -> String {
        match self {
            QueryError::Spawn(msg) | QueryError::Rejected(msg) => msg,
        }
    }
}

fn query_inventory(nvidia_smi_bin: &str, fields: &str) -> Result<String, QueryError> {
    let output = Command::new(nvidia_smi_bin)
        .arg(format!("--query-gpu={fields}"))
        .arg("--format=csv,noheader,nounits")
        .output()
        .map_err(|err| QueryError::Spawn(err.to_string()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let message = if stderr.is_empty() { stdout } else { stderr };
        return Err(QueryError::Rejected(message));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Parse `nvidia-smi --query-gpu` CSV output. `extended` selects the
/// [`INVENTORY_FIELDS`] layout; otherwise the [`LEGACY_INVENTORY_FIELDS`] one.
pub fn parse_inventory_csv(stdout: &str, extended: bool) -> Vec<GpuInfo> {
    let mut gpus = Vec::new();
    for (line_no, raw_line) in stdout.lines().enumerate() {
        let parts: Vec<&str> = raw_line.split(',').map(|part| part.trim()).collect();
        if extended {
            if parts.len() < 8 {
                continue;
            }
            gpus.push(GpuInfo {
                index: parts[0].parse().unwrap_or(line_no),
                name: parts[1].to_string(),
                driver_version: parts[2].to_string(),
                memory_total_mb: parts[3].parse().ok(),
                uuid: reported(parts[4]),
                serial: reported(parts[5]),
                pci_bus_id: reported(parts[6]),
                vbios_version: reported(parts[7]),
            });
        } else {
            if parts.len() < 2 {
                continue;
            }
            gpus.push(GpuInfo {
                index: line_no,
                name: parts[0].to_string(),
                driver_version: parts[1].to_string(),
                memory_total_mb: parts.get(2).and_then(|v| v.parse::<u64>().ok()),
                uuid: None,
                serial: None,
                pci_bus_id: None,
                vbios_version: None,
            });
        }
    }
    gpus
}

/// `None` for the placeholders nvidia-smi prints when a field is unavailable.
fn reported(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty()
        || matches!(
            lower.as_str(),
            "[n/a]" | "n/a" | "[not supported]" | "not supported" | "[unknown error]"
        )
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn detect_dcgm() -> DcgmStatus {
    detect_dcgm_with_bin("dcgmi")
}

pub fn detect_dcgm_with_bin(dcgmi_bin: &str) -> DcgmStatus {
    let output = Command::new(dcgmi_bin).arg("--version").output();
    match output {
        Ok(output) if output.status.success() => DcgmStatus {
            available: true,
            detail: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        },
        Ok(output) => DcgmStatus {
            available: false,
            detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        },
        Err(err) => DcgmStatus {
            available: false,
            detail: err.to_string(),
        },
    }
}

pub fn run_dcgm_diagnostic(level: u8) -> DcgmDiagnosticResult {
    run_dcgm_diagnostic_with_bin("dcgmi", level)
}

/// Parse captured `dcgmi diag -j` output as if it had been run at `level`.
///
/// A file has no process exit status, so `exit_code` is `None` and
/// [`assess_dcgm`] can never call a replay a pass: this is for deterministic,
/// GPU-free parsing and golden tests, not for producing a verdict. A failure
/// found in the output still counts as a failure.
pub fn parse_dcgm_output(raw_output: &str, level: u8) -> DcgmDiagnosticResult {
    let level = level.clamp(1, 4);
    let permission_denied = contains_permission_denied(raw_output);
    let (verdict, parsed_summary) = parse_dcgm_diagnostic_result(raw_output);
    DcgmDiagnosticResult {
        executed: !raw_output.trim().is_empty(),
        verdict,
        summary: format!(
            "replayed dcgmi diag -r {level} output (no exit status available) - {parsed_summary}"
        ),
        raw_output: raw_output.to_string(),
        permission_denied,
        level,
        exit_code: None,
        tests: parse_dcgm_tests(raw_output),
        parsed_json: parse_embedded_json(raw_output).is_some(),
    }
}

pub fn run_dcgm_diagnostic_with_bin(dcgmi_bin: &str, level: u8) -> DcgmDiagnosticResult {
    let level = level.clamp(1, 4);
    let level_arg = level.to_string();
    let output = Command::new(dcgmi_bin)
        .args(["diag", "-r", level_arg.as_str(), "-j"])
        .output();
    let output = match output {
        Ok(output) => output,
        Err(err) => {
            let detail = err.to_string();
            return DcgmDiagnosticResult {
                executed: false,
                verdict: DcgmDiagnosticVerdict::Unknown,
                summary: detail.clone(),
                raw_output: String::new(),
                permission_denied: contains_permission_denied(&detail),
                level,
                exit_code: None,
                tests: Vec::new(),
                parsed_json: false,
            };
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let combined = if stdout.trim().is_empty() {
        stderr.clone()
    } else {
        format!("{stdout}\n{stderr}")
    };
    let permission_denied = contains_permission_denied(&combined);

    let (verdict, parsed_summary) = parse_dcgm_diagnostic_result(&combined);
    let tests = parse_dcgm_tests(&combined);
    let parsed_json = parse_embedded_json(&combined).is_some();
    let exit_code = output.status.code();
    let summary = if output.status.success() {
        format!(
            "{dcgmi_bin} diag -r {level} completed ({:?}) - {parsed_summary}",
            verdict,
        )
    } else if permission_denied {
        format!("{dcgmi_bin} diag -r {level} failed due to permission denied")
    } else {
        format!(
            "{dcgmi_bin} diag -r {level} exited with status {} ({:?}) - {parsed_summary}",
            exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            verdict
        )
    };

    DcgmDiagnosticResult {
        executed: output.status.success() || !combined.trim().is_empty(),
        verdict,
        summary,
        raw_output: combined,
        permission_denied,
        level,
        exit_code,
        tests,
        parsed_json,
    }
}

pub fn collect_telemetry_window(duration: Duration) -> Result<TelemetrySummary> {
    collect_telemetry_window_with_bin(duration, "nvidia-smi")
}

pub fn collect_telemetry_window_with_bin(
    duration: Duration,
    nvidia_smi_bin: &str,
) -> Result<TelemetrySummary> {
    let interval = Duration::from_secs(5);
    let mut temps = Vec::new();
    let mut powers = Vec::new();
    let mut utils = Vec::new();
    let start = SystemTime::now();

    loop {
        let sample = match telemetry_sample_once(nvidia_smi_bin) {
            Ok(sample) => sample,
            Err(err) => {
                return Ok(TelemetrySummary {
                    available: false,
                    duration_seconds: duration.as_secs(),
                    sample_count: 0,
                    temperature_min_c: None,
                    temperature_max_c: None,
                    temperature_avg_c: None,
                    power_avg_w: None,
                    utilization_avg_pct: None,
                    error: Some(err.to_string()),
                });
            }
        };
        if let Some(value) = sample.0 {
            temps.push(value);
        }
        if let Some(value) = sample.1 {
            powers.push(value);
        }
        if let Some(value) = sample.2 {
            utils.push(value);
        }

        let elapsed = start.elapsed().unwrap_or_default();
        if elapsed >= duration {
            break;
        }
        std::thread::sleep(std::cmp::min(interval, duration - elapsed));
    }

    Ok(TelemetrySummary {
        available: !(temps.is_empty() && powers.is_empty() && utils.is_empty()),
        duration_seconds: duration.as_secs(),
        sample_count: temps.len().max(powers.len()).max(utils.len()),
        temperature_min_c: min_value(&temps),
        temperature_max_c: max_value(&temps),
        temperature_avg_c: avg_value(&temps),
        power_avg_w: avg_value(&powers),
        utilization_avg_pct: avg_value(&utils),
        error: None,
    })
}

fn telemetry_sample_once(nvidia_smi_bin: &str) -> Result<(Option<f64>, Option<f64>, Option<f64>)> {
    let output = Command::new(nvidia_smi_bin)
        .args([
            "--query-gpu=temperature.gpu,power.draw,utilization.gpu",
            "--format=csv,noheader,nounits",
        ])
        .output();
    let output = match output {
        Ok(output) => output,
        Err(err) => {
            return Err(anyhow::anyhow!("nvidia-smi unavailable: {err}"));
        }
    };
    if !output.status.success() {
        return Ok((None, None, None));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_telemetry_csv(&stdout))
}

/// Average temperature, power and utilization from one
/// `nvidia-smi --query-gpu=temperature.gpu,power.draw,utilization.gpu` output.
fn parse_telemetry_csv(stdout: &str) -> (Option<f64>, Option<f64>, Option<f64>) {
    let mut temp_values = Vec::new();
    let mut power_values = Vec::new();
    let mut util_values = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split(',').map(|part| part.trim()).collect();
        if let Some(temp) = parts.first().and_then(|v| v.parse::<f64>().ok()) {
            temp_values.push(temp);
        }
        if let Some(power) = parts.get(1).and_then(|v| v.parse::<f64>().ok()) {
            power_values.push(power);
        }
        if let Some(util) = parts.get(2).and_then(|v| v.parse::<f64>().ok()) {
            util_values.push(util);
        }
    }
    (
        avg_value(&temp_values),
        avg_value(&power_values),
        avg_value(&util_values),
    )
}

fn detect_cuda_version_with_bin(nvidia_smi_bin: &str) -> Result<String> {
    let output = Command::new(nvidia_smi_bin).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(segment) = line.split("CUDA Version:").nth(1) {
            let cuda_version = segment.split_whitespace().next().unwrap_or("").trim();
            if !cuda_version.is_empty() {
                return Ok(cuda_version.to_string());
            }
        }
    }
    Err(anyhow::anyhow!("CUDA version not found"))
}

fn avg_value(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let sum: f64 = values.iter().sum();
    Some(sum / values.len() as f64)
}

fn min_value(values: &[f64]) -> Option<f64> {
    values.iter().copied().reduce(f64::min)
}

fn max_value(values: &[f64]) -> Option<f64> {
    values.iter().copied().reduce(f64::max)
}

pub fn contains_permission_denied(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("insufficient permissions")
        || lower.contains("requires elevated")
}

fn parse_dcgm_diagnostic_verdict(raw_output: &str) -> DcgmDiagnosticVerdict {
    let lower = raw_output.to_lowercase();
    if lower.contains("\"status\":\"fail\"")
        || lower.contains("\"status\": \"fail\"")
        || lower.contains("\nfail")
    {
        return DcgmDiagnosticVerdict::Fail;
    }
    if lower.contains("\"status\":\"warn\"")
        || lower.contains("\"status\": \"warn\"")
        || lower.contains("warning")
    {
        return DcgmDiagnosticVerdict::Warn;
    }
    if lower.contains("\"status\":\"pass\"")
        || lower.contains("\"status\": \"pass\"")
        || lower.contains("\npass")
    {
        return DcgmDiagnosticVerdict::Pass;
    }
    DcgmDiagnosticVerdict::Unknown
}

fn parse_dcgm_diagnostic_result(raw_output: &str) -> (DcgmDiagnosticVerdict, String) {
    if let Some(value) = parse_embedded_json(raw_output) {
        let mut statuses = Vec::new();
        collect_status_values(&value, &mut statuses);

        if !statuses.is_empty() {
            let mut pass = 0usize;
            let mut warn = 0usize;
            let mut fail = 0usize;
            let mut skip = 0usize;
            let mut unknown = 0usize;

            for status in &statuses {
                if is_fail_status(status) {
                    fail += 1;
                } else if is_warn_status(status) {
                    warn += 1;
                } else if is_pass_status(status) {
                    pass += 1;
                } else if is_skip_status(status) {
                    skip += 1;
                } else {
                    unknown += 1;
                }
            }

            let verdict = if fail > 0 {
                DcgmDiagnosticVerdict::Fail
            } else if warn > 0 {
                DcgmDiagnosticVerdict::Warn
            } else if pass > 0 {
                DcgmDiagnosticVerdict::Pass
            } else {
                DcgmDiagnosticVerdict::Unknown
            };

            let summary = format!(
                "status_counts(pass={pass}, warn={warn}, fail={fail}, skip={skip}, unknown={unknown})"
            );
            return (verdict, summary);
        }
    }

    (
        parse_dcgm_diagnostic_verdict(raw_output),
        "status_counts(unavailable; text-heuristic fallback)".to_string(),
    )
}

fn parse_embedded_json(raw_output: &str) -> Option<Value> {
    let start = raw_output.find('{')?;
    let end = raw_output.rfind('}')?;
    if end <= start {
        return None;
    }
    serde_json::from_str::<Value>(&raw_output[start..=end]).ok()
}

fn collect_status_values(value: &Value, statuses: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key.eq_ignore_ascii_case("status")
                    && let Some(status) = child.as_str()
                {
                    statuses.push(status.to_lowercase());
                }
                collect_status_values(child, statuses);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_status_values(item, statuses);
            }
        }
        _ => {}
    }
}

fn is_fail_status(status: &str) -> bool {
    status.contains("fail") || status.contains("error")
}

fn is_warn_status(status: &str) -> bool {
    status.contains("warn")
}

fn is_pass_status(status: &str) -> bool {
    status.contains("pass") || status.contains("success")
}

fn is_skip_status(status: &str) -> bool {
    status.contains("skip") || status.contains("not run") || status.contains("notrun")
}

fn classify_status(status: &str) -> &'static str {
    let lower = status.to_lowercase();
    if is_fail_status(&lower) {
        "fail"
    } else if is_warn_status(&lower) {
        "warn"
    } else if is_pass_status(&lower) {
        "pass"
    } else if is_skip_status(&lower) {
        "skip"
    } else {
        "unknown"
    }
}

/// Per-test results from `dcgmi diag -j` output: every object with a string
/// `name` and a `results` array is a test. Its status is the worst of its
/// per-entity results and `test_summary` (fail > warn > skip/unknown > pass),
/// so one skipped GPU means the test did not cover the whole node.
pub fn parse_dcgm_tests(raw_output: &str) -> Vec<DcgmTestResult> {
    let Some(value) = parse_embedded_json(raw_output) else {
        return Vec::new();
    };
    let mut tests = Vec::new();
    collect_tests(&value, &mut tests);
    tests
}

fn collect_tests(value: &Value, tests: &mut Vec<DcgmTestResult>) {
    match value {
        Value::Object(map) => {
            if let (Some(Value::String(name)), Some(Value::Array(results))) =
                (map.get("name"), map.get("results"))
            {
                let mut statuses: Vec<&'static str> = results
                    .iter()
                    .filter_map(|r| r.get("status").and_then(Value::as_str))
                    .map(classify_status)
                    .collect();
                if let Some(summary) = map
                    .get("test_summary")
                    .and_then(|s| s.get("status"))
                    .and_then(Value::as_str)
                {
                    statuses.push(classify_status(summary));
                }
                let rank = |s: &str| match s {
                    "fail" => 4,
                    "warn" => 3,
                    "skip" => 2,
                    "unknown" => 1,
                    _ => 0,
                };
                let status = if statuses.is_empty() {
                    "unknown"
                } else {
                    statuses.iter().copied().max_by_key(|s| rank(s)).unwrap()
                };
                tests.push(DcgmTestResult {
                    name: name.clone(),
                    status: status.to_string(),
                });
                return;
            }
            for child in map.values() {
                collect_tests(child, tests);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_tests(item, tests);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DcgmDiagnosticResult, DcgmDiagnosticVerdict, assess_dcgm, parse_dcgm_diagnostic_result,
        parse_dcgm_tests, parse_inventory_csv, parse_telemetry_csv,
    };

    fn diag(raw: &str, level: u8, exit_code: i32) -> DcgmDiagnosticResult {
        let (verdict, summary) = parse_dcgm_diagnostic_result(raw);
        DcgmDiagnosticResult {
            executed: true,
            verdict,
            summary,
            raw_output: raw.to_string(),
            permission_denied: false,
            level,
            exit_code: Some(exit_code),
            tests: parse_dcgm_tests(raw),
            parsed_json: super::parse_embedded_json(raw).is_some(),
        }
    }

    fn suite(statuses: &[(&str, &str)]) -> String {
        let tests: Vec<String> = statuses
            .iter()
            .map(|(name, status)| {
                format!(
                    r#"{{"name":"{name}","results":[{{"entity_id":0,"status":"{status}"}}],"test_summary":{{"status":"{status}"}}}}"#
                )
            })
            .collect();
        format!(r#"{{"category":"All","tests":[{}]}}"#, tests.join(","))
    }

    const LEVEL3_PASS: &[(&str, &str)] = &[
        ("software", "Pass"),
        ("memory", "Pass"),
        ("pcie", "Pass"),
        ("diagnostic", "Pass"),
        ("memory_bandwidth", "Pass"),
        ("targeted_stress", "Pass"),
        ("targeted_power", "Pass"),
    ];

    #[test]
    fn full_level3_pass_counts() {
        let a = assess_dcgm(&diag(&suite(LEVEL3_PASS), 3, 0), 3);
        assert_eq!(a.score, Some(100), "{:?}", a.problems);
        assert_eq!(a.verdict, DcgmDiagnosticVerdict::Pass);
    }

    #[test]
    fn older_display_names_match_required_tests() {
        let raw = suite(&[
            ("GPU Memory", "Pass"),
            ("PCIe", "Pass"),
            ("Diagnostic", "Pass"),
            ("Memory Bandwidth", "Pass"),
            ("Targeted Stress", "Pass"),
            ("Targeted Power", "Pass"),
        ]);
        assert_eq!(assess_dcgm(&diag(&raw, 3, 0), 3).score, Some(100));
    }

    #[test]
    fn level1_pass_does_not_count_for_a_level3_profile() {
        let a = assess_dcgm(&diag(&suite(&[("software", "Pass")]), 1, 0), 3);
        assert_eq!(a.score, None);
        assert!(a.problems.iter().any(|p| p.contains("needs level 3")));
        assert!(a.problems.iter().any(|p| p.contains("`diagnostic`")));
    }

    #[test]
    fn skipped_required_test_does_not_count() {
        let mut tests = LEVEL3_PASS.to_vec();
        tests[3] = ("diagnostic", "Skip");
        let a = assess_dcgm(&diag(&suite(&tests), 3, 0), 3);
        assert_eq!(a.score, None);
        assert!(a.problems.iter().any(|p| p.contains("was skip")));
    }

    #[test]
    fn one_skipped_gpu_makes_the_test_skipped() {
        let raw = r#"{"tests":[{"name":"pcie","results":[{"entity_id":0,"status":"Pass"},{"entity_id":1,"status":"Skip"}],"test_summary":{"status":"Pass"}}]}"#;
        assert_eq!(parse_dcgm_tests(raw)[0].status, "skip");
    }

    #[test]
    fn skipped_optional_test_is_noted_but_counts() {
        let mut tests = LEVEL3_PASS.to_vec();
        tests.push(("nvbandwidth", "Skip"));
        let a = assess_dcgm(&diag(&suite(&tests), 3, 0), 3);
        assert_eq!(a.score, Some(100));
        assert_eq!(a.skipped_optional, vec!["nvbandwidth".to_string()]);
    }

    #[test]
    fn nonzero_exit_with_pass_output_does_not_count() {
        let a = assess_dcgm(&diag(&suite(LEVEL3_PASS), 3, 1), 3);
        assert_eq!(a.score, None);
        assert!(
            a.problems
                .iter()
                .any(|p| p.contains("exited with status 1"))
        );
    }

    #[test]
    fn failure_counts_even_with_nonzero_exit() {
        let mut tests = LEVEL3_PASS.to_vec();
        tests[1] = ("memory", "Fail");
        let a = assess_dcgm(&diag(&suite(&tests), 3, 226), 3);
        assert_eq!(a.score, Some(20));
        assert_eq!(a.verdict, DcgmDiagnosticVerdict::Fail);
    }

    #[test]
    fn text_output_never_counts_as_a_pass() {
        let a = assess_dcgm(&diag("Diagnostic ... \npass", 3, 0), 1);
        assert_eq!(a.score, None);
        assert!(a.problems.iter().any(|p| p.contains("not JSON")));
    }

    #[test]
    fn parses_extended_inventory_with_identity_fields() {
        let stdout = "0, NVIDIA H100 80GB HBM3, 550.54.15, 81559, GPU-4f2c9e1a-0000-1111-2222-333344445555, 1650123456789, 00000000:18:00.0, 96.00.89.00.01\n\
                      1, NVIDIA GeForce RTX 4090, 550.54.15, 24564, GPU-aa11bb22-cc33-dd44-ee55-ff6677889900, [N/A], 00000000:3B:00.0, 95.02.3C.40.E5\n";
        let gpus = parse_inventory_csv(stdout, true);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].index, 0);
        assert_eq!(
            gpus[0].uuid.as_deref(),
            Some("GPU-4f2c9e1a-0000-1111-2222-333344445555")
        );
        assert_eq!(gpus[0].serial.as_deref(), Some("1650123456789"));
        assert_eq!(gpus[0].pci_bus_id.as_deref(), Some("00000000:18:00.0"));
        assert_eq!(gpus[0].memory_total_mb, Some(81559));
        assert_eq!(gpus[1].serial, None);
        assert_eq!(gpus[1].vbios_version.as_deref(), Some("95.02.3C.40.E5"));
    }

    #[test]
    fn parses_legacy_inventory_without_identity_fields() {
        let gpus = parse_inventory_csv("NVIDIA H100 80GB HBM3, 550.54.15, 81559\n", false);
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].name, "NVIDIA H100 80GB HBM3");
        assert!(gpus[0].uuid.is_none());
    }

    #[test]
    fn parses_dcgm_json_pass_status() {
        let input = r#"{
          "category": "Integration",
          "tests": [
            {
              "name": "pcie",
              "results": [{ "status": "Pass" }],
              "test_summary": { "status": "Pass" }
            }
          ]
        }"#;
        let (verdict, summary) = parse_dcgm_diagnostic_result(input);
        assert!(matches!(verdict, DcgmDiagnosticVerdict::Pass));
        assert!(summary.contains("pass="));
    }

    #[test]
    fn parses_dcgm_json_warn_status() {
        let input = r#"{
          "tests": [
            {
              "results": [{ "status": "Warn" }],
              "test_summary": { "status": "Warn" }
            }
          ]
        }"#;
        let (verdict, _) = parse_dcgm_diagnostic_result(input);
        assert!(matches!(verdict, DcgmDiagnosticVerdict::Warn));
    }

    #[test]
    fn parses_dcgm_json_fail_status() {
        let input = r#"{
          "tests": [
            {
              "results": [{ "status": "Fail" }],
              "test_summary": { "status": "Fail" }
            }
          ]
        }"#;
        let (verdict, _) = parse_dcgm_diagnostic_result(input);
        assert!(matches!(verdict, DcgmDiagnosticVerdict::Fail));
    }

    #[test]
    fn parses_replayed_dcgm_output_without_an_exit_status() {
        let replay = super::parse_dcgm_output(&suite(LEVEL3_PASS), 3);
        assert_eq!(replay.level, 3);
        assert_eq!(replay.exit_code, None);
        assert!(replay.parsed_json);
        assert_eq!(replay.tests.len(), LEVEL3_PASS.len());
        let a = assess_dcgm(&replay, 3);
        assert_eq!(a.verdict, DcgmDiagnosticVerdict::Unknown);
        assert!(a.problems.iter().any(|p| p.contains("exit status")));
    }

    #[test]
    fn replayed_failure_still_counts_as_a_failure() {
        let mut tests = LEVEL3_PASS.to_vec();
        tests[1] = ("memory", "Fail");
        let replay = super::parse_dcgm_output(&suite(&tests), 3);
        assert_eq!(assess_dcgm(&replay, 3).verdict, DcgmDiagnosticVerdict::Fail);
    }

    #[test]
    fn golden_dcgm_sample_parses_offline() {
        let raw = include_str!("../../../testdata/dcgm-diag-sample.json");
        let replay = super::parse_dcgm_output(raw, 2);
        assert!(replay.parsed_json);
        assert_eq!(replay.tests.len(), 1);
        assert_eq!(replay.tests[0].name, "pcie");
        assert_eq!(replay.tests[0].status, "pass");
        assert_eq!(replay.verdict, DcgmDiagnosticVerdict::Pass);
    }

    #[test]
    fn golden_dcgm_level1_sample_counts_and_notes_skipped_optional() {
        let raw = include_str!("../../../testdata/dcgm-diag-level1-sample.json");
        let assessment = assess_dcgm(&diag(raw, 1, 0), 1);
        assert_eq!(assessment.verdict, DcgmDiagnosticVerdict::Pass);
        assert_eq!(assessment.score, Some(100));
        assert_eq!(assessment.skipped_optional, vec!["nvbandwidth".to_string()]);
    }

    #[test]
    fn golden_dcgm_skip_sample_is_unknown_not_pass() {
        let raw = include_str!("../../../testdata/dcgm-diag-level3-skip.json");
        let assessment = assess_dcgm(&diag(raw, 3, 0), 3);
        assert_eq!(assessment.verdict, DcgmDiagnosticVerdict::Unknown);
        assert_eq!(assessment.score, None);
        assert!(
            assessment
                .problems
                .iter()
                .any(|p| p.contains("`memory` was skip"))
        );
        assert_eq!(assessment.skipped_optional, vec!["nvbandwidth".to_string()]);
    }

    #[test]
    fn golden_dcgm_fail_sample_still_counts_as_failure() {
        let raw = include_str!("../../../testdata/dcgm-diag-level3-fail.json");
        let assessment = assess_dcgm(&diag(raw, 3, 0), 3);
        assert_eq!(assessment.verdict, DcgmDiagnosticVerdict::Fail);
        assert_eq!(assessment.score, Some(20));
    }

    #[test]
    fn golden_telemetry_csv_sample_averages_and_skips_unreadable_cells() {
        let raw = include_str!("../../../testdata/telemetry-sample.csv");
        let (temp, power, util) = parse_telemetry_csv(raw);
        assert!((temp.unwrap() - 46.0).abs() < 1e-9);
        assert!((power.unwrap() - 121.166_666_666_666_67).abs() < 1e-9);
        assert!((util.unwrap() - 4.0).abs() < 1e-9);

        let (temp, power, util) = parse_telemetry_csv("N/A, 90.0, [N/A]\n45, 100.0, 2\n");
        assert_eq!(temp, Some(45.0));
        assert_eq!(power, Some(95.0));
        assert_eq!(util, Some(2.0));
    }

    #[test]
    fn falls_back_to_text_heuristics() {
        let input = "diag result: WARNING thermal headroom low";
        let (verdict, summary) = parse_dcgm_diagnostic_result(input);
        assert!(matches!(verdict, DcgmDiagnosticVerdict::Warn));
        assert!(summary.contains("fallback"));
    }
}
