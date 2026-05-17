use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::Config;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub profile: String,
    pub score_thresholds: ScoreThresholds,
    pub hard_fail: HardFailRules,
    pub warnings: WarningThresholds,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            profile: "nvidia-inference".to_string(),
            score_thresholds: ScoreThresholds::default(),
            hard_fail: HardFailRules::default(),
            warnings: WarningThresholds::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreThresholds {
    #[serde(default = "default_ready_threshold")]
    pub ready: u32,
    #[serde(default = "default_degraded_threshold")]
    pub degraded: u32,
    #[serde(default = "default_risky_threshold")]
    pub risky: u32,
}

impl Default for ScoreThresholds {
    fn default() -> Self {
        Self {
            ready: default_ready_threshold(),
            degraded: default_degraded_threshold(),
            risky: default_risky_threshold(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardFailRules {
    #[serde(default = "default_true")]
    pub no_gpu_detected: bool,
    #[serde(default = "default_true")]
    pub driver_unusable: bool,
    #[serde(default = "default_true")]
    pub critical_dcgm_failure: bool,
    #[serde(default = "default_true")]
    pub severe_thermal_throttle: bool,
}

impl Default for HardFailRules {
    fn default() -> Self {
        Self {
            no_gpu_detected: true,
            driver_unusable: true,
            critical_dcgm_failure: true,
            severe_thermal_throttle: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarningThresholds {
    #[serde(default = "default_high_idle_temp")]
    pub high_idle_temp_celsius: u32,
    #[serde(default = "default_high_load_temp")]
    pub high_load_temp_celsius: u32,
    #[serde(default = "default_evidence_max_age")]
    pub evidence_max_age_minutes: u32,
}

impl Default for WarningThresholds {
    fn default() -> Self {
        Self {
            high_idle_temp_celsius: default_high_idle_temp(),
            high_load_temp_celsius: default_high_load_temp(),
            evidence_max_age_minutes: default_evidence_max_age(),
        }
    }
}

pub fn load_policy(config: &Config, profile: &str) -> Result<(Policy, Option<PathBuf>)> {
    let candidate_paths = policy_candidates(config, profile);
    for path in &candidate_paths {
        if !path.exists() {
            continue;
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed reading policy {}", path.display()))?;
        let mut policy: Policy = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed parsing policy {}", path.display()))?;
        if policy.profile.is_empty() {
            policy.profile = profile.to_string();
        }
        return Ok((policy, Some(path.clone())));
    }

    let mut fallback = Policy::default();
    fallback.profile = profile.to_string();
    Ok((fallback, None))
}

fn policy_candidates(config: &Config, profile: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let policy = config.scoring.policy.trim();
    if policy.is_empty() || policy == "default" {
        paths.push(PathBuf::from(format!("policy-{profile}.yaml")));
        paths.push(PathBuf::from(format!(
            "examples/policies/policy-{profile}.yaml"
        )));
    } else {
        let candidate = PathBuf::from(policy);
        if candidate.extension().is_some() {
            paths.push(candidate);
        } else {
            paths.push(Path::new(policy).join(format!("policy-{profile}.yaml")));
            paths.push(PathBuf::from(format!("policy-{profile}.yaml")));
        }
    }
    paths
}

fn default_ready_threshold() -> u32 {
    90
}

fn default_degraded_threshold() -> u32 {
    75
}

fn default_risky_threshold() -> u32 {
    60
}

fn default_high_idle_temp() -> u32 {
    65
}

fn default_high_load_temp() -> u32 {
    85
}

fn default_evidence_max_age() -> u32 {
    60
}

fn default_true() -> bool {
    true
}
