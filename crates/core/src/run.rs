use std::path::PathBuf;

use anyhow::{Context, Result};
use humantime::format_rfc3339_seconds;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Config, HostFacts};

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreBreakdownItem {
    pub category: String,
    pub weight_percent: u32,
    pub category_score: u32,
    pub weighted_points: f64,
    pub detail: String,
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

fn now_timestamp() -> String {
    format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

fn default_trust_level() -> String {
    "unknown".to_string()
}

fn default_parser_version() -> String {
    "nodeproof-parser/0.1.0".to_string()
}
