use std::process::Command;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

pub fn run_dcgm_diagnostic() -> DcgmDiagnosticResult {
    run_dcgm_diagnostic_with_bin("dcgmi")
}

pub fn run_dcgm_diagnostic_with_bin(dcgmi_bin: &str) -> DcgmDiagnosticResult {
    let output = Command::new(dcgmi_bin)
        .args(["diag", "-r", "1", "-j"])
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
    let summary = if output.status.success() {
        format!(
            "{dcgmi_bin} diag -r 1 completed ({:?}) - {parsed_summary}",
            verdict,
        )
    } else if permission_denied {
        format!("{dcgmi_bin} diag -r 1 failed due to permission denied")
    } else {
        format!("{dcgmi_bin} diag -r 1 failed ({parsed_summary})")
    };

    DcgmDiagnosticResult {
        executed: output.status.success() || !combined.trim().is_empty(),
        verdict,
        summary,
        raw_output: combined,
        permission_denied,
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

    Ok((
        avg_value(&temp_values),
        avg_value(&power_values),
        avg_value(&util_values),
    ))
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
            let mut unknown = 0usize;

            for status in &statuses {
                if is_fail_status(status) {
                    fail += 1;
                } else if is_warn_status(status) {
                    warn += 1;
                } else if is_pass_status(status) {
                    pass += 1;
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

            let summary =
                format!("status_counts(pass={pass}, warn={warn}, fail={fail}, unknown={unknown})");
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

#[cfg(test)]
mod tests {
    use super::{DcgmDiagnosticVerdict, parse_dcgm_diagnostic_result, parse_inventory_csv};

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
    fn falls_back_to_text_heuristics() {
        let input = "diag result: WARNING thermal headroom low";
        let (verdict, summary) = parse_dcgm_diagnostic_result(input);
        assert!(matches!(verdict, DcgmDiagnosticVerdict::Warn));
        assert!(summary.contains("fallback"));
    }
}
