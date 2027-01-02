use std::path::PathBuf;

use anyhow::{Context, Result};
use humantime::format_rfc3339_seconds;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Config, ContainerAccessRecord, GpuHealthRecord, GpuIdentity, HostFacts, PolicyRecord};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Ready,
    Degraded,
    Risky,
    Failed,
    Unknown,
}

impl Verdict {
    pub fn exit_code(&self) -> i32 {
        match self {
            Verdict::Ready => 0,
            Verdict::Degraded => 1,
            Verdict::Risky => 2,
            Verdict::Failed => 3,
            Verdict::Unknown => 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Info,
    Pass,
    Warning,
    Fail,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: FindingSeverity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub source: String,
    pub summary: String,
    pub captured_at: String,
    #[serde(default)]
    pub data_hash: String,
    #[serde(default)]
    pub redacted: bool,
    #[serde(default = "default_trust_level")]
    pub trust_level: String,
    #[serde(default = "default_parser_version")]
    pub parser_version: String,
}

impl EvidenceItem {
    pub fn new(
        source: impl Into<String>,
        summary: impl Into<String>,
        captured_at: impl Into<String>,
        trust_level: impl Into<String>,
    ) -> Self {
        let summary = summary.into();
        let mut item = Self {
            source: source.into(),
            summary,
            captured_at: captured_at.into(),
            data_hash: String::new(),
            redacted: false,
            trust_level: trust_level.into(),
            parser_version: default_parser_version(),
        };
        item.refresh_hash();
        item
    }

    pub fn refresh_hash(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(self.summary.as_bytes());
        self.data_hash = format!("{:x}", hasher.finalize());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCheckRun {
    pub id: String,
    pub node: HostFacts,
    pub profile: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub status: String,
    pub score: Option<u32>,
    pub verdict: Verdict,
    #[serde(default)]
    pub score_breakdown: Vec<ScoreBreakdownItem>,
    pub findings: Vec<Finding>,
    pub evidence: Vec<EvidenceItem>,
    /// GPUs found by the vendor tool, with their hardware identifiers.
    #[serde(default)]
    pub gpus: Vec<GpuIdentity>,
    /// See [`crate::hardware_fingerprint`]: node ID plus sorted GPU UUIDs.
    #[serde(default)]
    pub hardware_fingerprint: Option<String>,
    /// The policy and weights this run was scored with.
    #[serde(default)]
    pub policy: Option<PolicyRecord>,
    /// Which NodeProof build and which vendor tools produced the evidence.
    #[serde(default)]
    pub provenance: Option<ToolProvenance>,
    /// Relying-party nonce (`check node --nonce`), lowercase hex. Lets a buyer
    /// tell a fresh run from a replayed old one once reports are signed.
    #[serde(default)]
    pub nonce: Option<String>,
    /// Raw tool output kept so a recipient can re-check the verdict.
    #[serde(default)]
    pub raw_evidence: Vec<RawEvidence>,
    /// GPU memory errors and driver faults. Absent in runs recorded before
    /// these checks existed and in runs that did not reach them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_health: Option<GpuHealthRecord>,
    /// Container GPU access smoke test. Absent in older runs and when the
    /// check did not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_access: Option<ContainerAccessRecord>,
}

/// Raw output of a tool, with its own SHA-256. Evidence items that summarize
/// it carry `raw_sha256=<hash>` in their summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawEvidence {
    pub source: String,
    pub captured_at: String,
    pub sha256: String,
    pub content: String,
    #[serde(default)]
    pub redacted: bool,
}

impl RawEvidence {
    pub fn new(source: impl Into<String>, content: impl Into<String>) -> Self {
        let content = content.into();
        let mut item = Self {
            source: source.into(),
            captured_at: now_timestamp(),
            sha256: String::new(),
            content,
            redacted: false,
        };
        item.refresh_hash();
        item
    }

    pub fn refresh_hash(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(self.content.as_bytes());
        self.sha256 = format!("{:x}", hasher.finalize());
    }
}

/// The NodeProof build and vendor tools behind a run's evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ToolProvenance {
    pub nodeproof_version: String,
    #[serde(default)]
    pub nodeproof_binary_path: Option<String>,
    #[serde(default)]
    pub nodeproof_binary_sha256: Option<String>,
    #[serde(default)]
    pub tools: Vec<ToolRecord>,
    #[serde(default)]
    pub driver_version: Option<String>,
    #[serde(default)]
    pub cuda_version: Option<String>,
}

/// One external program a run called.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolRecord {
    pub name: String,
    /// The name or path NodeProof asked for.
    pub requested: String,
    /// Where that resolved to, if it was found.
    #[serde(default)]
    pub resolved_path: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

impl ToolRecord {
    /// Resolve `requested` on `PATH` and hash the binary it points to.
    pub fn locate(name: impl Into<String>, requested: impl Into<String>) -> Self {
        let requested = requested.into();
        let resolved = crate::resolve_program(&requested);
        Self {
            name: name.into(),
            sha256: resolved.as_deref().and_then(crate::sha256_file),
            resolved_path: resolved.map(|p| p.display().to_string()),
            requested,
            version: None,
        }
    }
}

/// Minimum and maximum nonce length in bytes (hex is twice as long).
pub const NONCE_MIN_BYTES: usize = 8;
pub const NONCE_MAX_BYTES: usize = 64;

/// Validate a relying-party nonce: hex, 8 to 64 bytes. Returns lowercase hex.
pub fn normalize_nonce(raw: &str) -> Result<String> {
    let value = raw.trim();
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if value.is_empty() || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("nonce must be hex (0-9, a-f)");
    }
    if !value.len().is_multiple_of(2) {
        anyhow::bail!("nonce must have an even number of hex digits");
    }
    let bytes = value.len() / 2;
    if !(NONCE_MIN_BYTES..=NONCE_MAX_BYTES).contains(&bytes) {
        anyhow::bail!(
            "nonce must be {NONCE_MIN_BYTES} to {NONCE_MAX_BYTES} bytes ({} to {} hex digits), got {bytes} bytes",
            NONCE_MIN_BYTES * 2,
            NONCE_MAX_BYTES * 2
        );
    }
    Ok(value.to_ascii_lowercase())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreBreakdownItem {
    pub category: String,
    pub weight_percent: u32,
    /// 0 when `evidenced` is false; such a category adds no points.
    pub category_score: u32,
    pub weighted_points: f64,
    pub detail: String,
    /// False when nothing was measured for this category. It is left out of
    /// the score instead of getting a placeholder grade.
    #[serde(default = "default_true")]
    pub evidenced: bool,
    /// True when the profile cannot return a score-based verdict without it.
    #[serde(default)]
    pub required: bool,
}

pub fn new_run(node: HostFacts, profile: String) -> NodeCheckRun {
    NodeCheckRun {
        id: Uuid::new_v4().to_string(),
        node,
        profile,
        started_at: now_timestamp(),
        ended_at: None,
        status: "running".to_string(),
        score: None,
        verdict: Verdict::Unknown,
        score_breakdown: Vec::new(),
        findings: Vec::new(),
        evidence: Vec::new(),
        gpus: Vec::new(),
        hardware_fingerprint: None,
        policy: None,
        provenance: None,
        nonce: None,
        raw_evidence: Vec::new(),
        gpu_health: None,
        container_access: None,
    }
}

pub fn complete_run(run: &mut NodeCheckRun, score: Option<u32>, verdict: Verdict) {
    run.score = score;
    run.verdict = verdict;
    run.status = "completed".to_string();
    run.ended_at = Some(now_timestamp());
}

pub fn save_run(config: &Config, run: &NodeCheckRun) -> Result<PathBuf> {
    let dir = runs_dir(config);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("failed to create runs dir {}", dir.display()))?;
    let path = dir.join(format!("{}.json", run.id));
    let payload = serde_json::to_string_pretty(run)?;
    std::fs::write(&path, payload)
        .with_context(|| format!("failed to write run file {}", path.display()))?;
    Ok(path)
}

pub fn load_run(config: &Config, selector: &str) -> Result<Option<NodeCheckRun>> {
    if selector == "latest" {
        return load_latest_run(config);
    }
    let path = runs_dir(config).join(format!("{selector}.json"));
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read run file {}", path.display()))?;
    let run = serde_json::from_str::<NodeCheckRun>(&raw)
        .with_context(|| format!("failed to parse run file {}", path.display()))?;
    Ok(Some(run))
}

pub fn load_latest_run(config: &Config) -> Result<Option<NodeCheckRun>> {
    let mut runs = list_runs(config)?;
    Ok(runs.drain(..).next())
}

pub fn list_runs(config: &Config) -> Result<Vec<NodeCheckRun>> {
    let dir = runs_dir(config);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut runs = Vec::new();
    for entry in std::fs::read_dir(&dir)
        .with_context(|| format!("failed to list runs dir {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(_) => continue,
        };
        let run = match serde_json::from_str::<NodeCheckRun>(&raw) {
            Ok(run) => run,
            Err(_) => continue,
        };
        runs.push(run);
    }
    runs.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    Ok(runs)
}

fn runs_dir(config: &Config) -> PathBuf {
    config.nodeproof.data_dir.join("runs")
}

fn default_true() -> bool {
    true
}

/// Current time as RFC 3339 (seconds), the format used for all timestamps.
pub fn now_timestamp() -> String {
    format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

fn default_trust_level() -> String {
    "unknown".to_string()
}

fn default_parser_version() -> String {
    "nodeproof-parser/0.1.0".to_string()
}

#[cfg(test)]
mod tests {
    use super::normalize_nonce;

    #[test]
    fn nonce_accepts_hex_and_lowercases() {
        assert_eq!(
            normalize_nonce("0xDEADBEEFCAFEF00D").unwrap(),
            "deadbeefcafef00d"
        );
        assert_eq!(normalize_nonce(&"ab".repeat(64)).unwrap(), "ab".repeat(64));
    }

    #[test]
    fn nonce_rejects_bad_input() {
        for bad in [
            "",
            "xyz",
            "abc",
            "deadbeef",
            &"ab".repeat(65),
            "dead beef cafe f00d",
        ] {
            assert!(normalize_nonce(bad).is_err(), "accepted {bad:?}");
        }
    }
}
