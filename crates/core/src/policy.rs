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
    let candidate_profiles = profile_aliases(profile);
    let candidate_paths = policy_candidates(config, &candidate_profiles);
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

    let fallback = Policy {
        profile: profile.to_string(),
        ..Policy::default()
    };
    Ok((fallback, None))
}

fn policy_candidates(config: &Config, profiles: &[String]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let policy = config.scoring.policy.trim();
    if policy.is_empty() || policy == "default" {
        for profile in profiles {
            paths.push(PathBuf::from(format!("policy-{profile}.yaml")));
            paths.push(PathBuf::from(format!(
                "examples/policies/policy-{profile}.yaml"
            )));
        }
    } else {
        let candidate = PathBuf::from(policy);
        if candidate.extension().is_some() {
            paths.push(candidate);
        } else {
            for profile in profiles {
                paths.push(Path::new(policy).join(format!("policy-{profile}.yaml")));
                paths.push(PathBuf::from(format!("policy-{profile}.yaml")));
            }
        }
    }
    paths
}

fn profile_aliases(profile: &str) -> Vec<String> {
    let mut aliases = Vec::new();
    let normalized = profile.trim().to_lowercase();
    if normalized.is_empty() {
        return vec!["nvidia-inference".to_string()];
    }
    aliases.push(normalized.clone());
    if let Some(stripped) = normalized.strip_prefix("nvidia-") {
        aliases.push(stripped.to_string());
    } else if matches!(
        normalized.as_str(),
        "training" | "commissioning" | "inference"
    ) {
        aliases.push(format!("nvidia-{normalized}"));
    }
    aliases.sort();
    aliases.dedup();
    aliases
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

#[cfg(test)]
mod tests {
    use super::profile_aliases;

    #[test]
    fn profile_aliases_expand_short_names() {
        let aliases = profile_aliases("commissioning");
        assert!(aliases.contains(&"commissioning".to_string()));
        assert!(aliases.contains(&"nvidia-commissioning".to_string()));
    }

    #[test]
    fn profile_aliases_expand_nvidia_prefix() {
        let aliases = profile_aliases("nvidia-training");
        assert!(aliases.contains(&"nvidia-training".to_string()));
        assert!(aliases.contains(&"training".to_string()));
    }
}
