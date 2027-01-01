use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Config;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardFailRules {
    #[serde(default = "default_true")]
    pub no_gpu_detected: bool,
    #[serde(default = "default_true")]
    pub driver_unusable: bool,
    #[serde(default = "default_true")]
    pub critical_dcgm_failure: bool,
    #[serde(default = "default_true")]
    pub severe_thermal_throttle: bool,
    /// The rules below are `None` only in runs recorded before they existed.
    /// [`load_policy`] turns a rule the policy file leaves out into `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_memory_failure: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncorrected_memory_errors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_recovery_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_xid: Option<bool>,
}

impl HardFailRules {
    fn fill_defaults(&mut self) {
        for rule in [
            &mut self.gpu_memory_failure,
            &mut self.uncorrected_memory_errors,
            &mut self.gpu_recovery_required,
            &mut self.critical_xid,
        ] {
            rule.get_or_insert(true);
        }
    }
}

impl Default for HardFailRules {
    fn default() -> Self {
        Self {
            no_gpu_detected: true,
            driver_unusable: true,
            critical_dcgm_failure: true,
            severe_thermal_throttle: true,
            gpu_memory_failure: Some(true),
            uncorrected_memory_errors: Some(true),
            gpu_recovery_required: Some(true),
            critical_xid: Some(true),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

/// Version tag recorded when no policy file is given. Bump it whenever the
/// built-in thresholds or rules change, so old and new reports stay distinct.
pub const BUILT_IN_POLICY_VERSION: &str = "nodeproof-builtin-policy/v3";

const POLICY_HASH_DOMAIN: &str = "nodeproof/policy/v1";

/// A policy plus where it came from.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub policy: Policy,
    /// `built-in` or `file`.
    pub source: String,
    pub path: Option<PathBuf>,
    /// SHA-256 of the policy file's bytes, when loaded from a file.
    pub file_sha256: Option<String>,
}

/// The exact rules a run was scored with, pinned into the run so a reader
/// can see them and a changed rule changes `policy_sha256`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyRecord {
    /// `built-in:<version>` or `file`.
    pub source: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub file_sha256: Option<String>,
    /// The fully resolved policy, defaults filled in.
    pub policy: Policy,
    /// Category weights (percent) used by the scoring profile.
    pub weights: BTreeMap<String, u32>,
    /// Whether the profile needed complete GPU memory and fault checks. Left
    /// out when false, as in every run recorded before the rule existed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub gpu_health_required: bool,
    /// SHA-256 over the resolved policy, the weights and, when true,
    /// `gpu_health_required` (compact JSON, struct field order, weights
    /// sorted by name).
    pub policy_sha256: String,
}

/// Resolve the policy for a profile. Order: `explicit` (the `--policy` flag),
/// then `scoring.policy` in the config, then the built-in policy.
///
/// Nothing is read from the current directory unless it is named, and a named
/// policy that cannot be found is an error rather than a silent fallback, so
/// the same node gets the same verdict wherever the command runs.
pub fn load_policy(
    config: &Config,
    profile: &str,
    explicit: Option<&Path>,
) -> Result<LoadedPolicy> {
    let aliases = profile_aliases(profile);

    let path = if let Some(path) = explicit {
        if !path.is_file() {
            bail!("policy file {} does not exist", path.display());
        }
        Some(path.to_path_buf())
    } else {
        let configured = config.scoring.policy.trim();
        if configured.is_empty() || configured == "default" {
            None
        } else {
            let candidate = PathBuf::from(configured);
            if candidate.extension().is_some() {
                if !candidate.is_file() {
                    bail!(
                        "scoring.policy names {} but that file does not exist",
                        candidate.display()
                    );
                }
                Some(candidate)
            } else {
                let tried: Vec<PathBuf> = aliases
                    .iter()
                    .map(|alias| candidate.join(format!("policy-{alias}.yaml")))
                    .collect();
                match tried.iter().find(|path| path.is_file()) {
                    Some(found) => Some(found.clone()),
                    None => bail!(
                        "scoring.policy directory {} has no policy for profile `{profile}` (looked for {})",
                        candidate.display(),
                        tried
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                }
            }
        }
    };

    let Some(path) = path else {
        return Ok(LoadedPolicy {
            policy: Policy {
                profile: profile.to_string(),
                ..Policy::default()
            },
            source: "built-in".to_string(),
            path: None,
            file_sha256: None,
        });
    };

    let raw = std::fs::read(&path)
        .with_context(|| format!("failed reading policy {}", path.display()))?;
    let mut policy: Policy = serde_yaml::from_slice(&raw)
        .with_context(|| format!("failed parsing policy {}", path.display()))?;
    policy.hard_fail.fill_defaults();
    if policy.profile.trim().is_empty() {
        policy.profile = profile.to_string();
    } else if !aliases.contains(&policy.profile.trim().to_lowercase()) {
        bail!(
            "policy {} is for profile `{}`, not `{profile}`",
            path.display(),
            policy.profile
        );
    }
    let mut hasher = Sha256::new();
    hasher.update(&raw);
    Ok(LoadedPolicy {
        policy,
        source: "file".to_string(),
        path: Some(path),
        file_sha256: Some(format!("{:x}", hasher.finalize())),
    })
}

/// Pin a loaded policy and the profile's own rules into a record for the run.
pub fn pin_policy(
    loaded: &LoadedPolicy,
    weights: BTreeMap<String, u32>,
    gpu_health_required: bool,
) -> PolicyRecord {
    #[derive(Serialize)]
    struct Hashed<'a> {
        domain: &'static str,
        policy: &'a Policy,
        weights: &'a BTreeMap<String, u32>,
        #[serde(skip_serializing_if = "is_false")]
        gpu_health_required: bool,
    }
    let bytes = serde_json::to_vec(&Hashed {
        domain: POLICY_HASH_DOMAIN,
        policy: &loaded.policy,
        weights: &weights,
        gpu_health_required,
    })
    .expect("policy serializes to JSON");
    let mut hasher = Sha256::new();
    hasher.update(&bytes);

    let source = if loaded.source == "built-in" {
        format!("built-in:{BUILT_IN_POLICY_VERSION}")
    } else {
        loaded.source.clone()
    };
    PolicyRecord {
        source,
        path: loaded.path.as_ref().map(|p| p.display().to_string()),
        file_sha256: loaded.file_sha256.clone(),
        policy: loaded.policy.clone(),
        weights,
        gpu_health_required,
        policy_sha256: format!("{:x}", hasher.finalize()),
    }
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

fn is_false(value: &bool) -> bool {
    !value
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::{load_policy, pin_policy, profile_aliases};
    use crate::Config;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nodeproof-policy-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn weights() -> BTreeMap<String, u32> {
        BTreeMap::from([("dcgm".to_string(), 30), ("inventory".to_string(), 70)])
    }

    const LENIENT: &str = "profile: commissioning\nscore_thresholds:\n  ready: 50\n  degraded: 40\n  risky: 30\nhard_fail:\n  critical_dcgm_failure: false\nwarnings: {}\n";

    #[test]
    fn default_config_uses_built_in_policy_and_reads_no_file() {
        let loaded = load_policy(&Config::default(), "commissioning", None).unwrap();
        assert_eq!(loaded.source, "built-in");
        assert!(loaded.path.is_none());
        let record = pin_policy(&loaded, weights(), false);
        assert!(
            record
                .source
                .starts_with("built-in:nodeproof-builtin-policy/")
        );
        assert_eq!(record.policy.score_thresholds.ready, 90);
    }

    #[test]
    fn explicit_policy_is_loaded_and_hashed() {
        let dir = temp_dir("explicit");
        let path = dir.join("lenient.yaml");
        std::fs::write(&path, LENIENT).unwrap();
        let loaded = load_policy(&Config::default(), "commissioning", Some(&path)).unwrap();
        assert_eq!(loaded.source, "file");
        assert_eq!(loaded.policy.score_thresholds.ready, 50);
        assert!(!loaded.policy.hard_fail.critical_dcgm_failure);
        assert_eq!(loaded.file_sha256.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn changing_the_policy_changes_the_pinned_hash() {
        let dir = temp_dir("hash");
        let path = dir.join("lenient.yaml");
        std::fs::write(&path, LENIENT).unwrap();
        let built_in = pin_policy(
            &load_policy(&Config::default(), "commissioning", None).unwrap(),
            weights(),
            false,
        );
        let lenient = pin_policy(
            &load_policy(&Config::default(), "commissioning", Some(&path)).unwrap(),
            weights(),
            false,
        );
        assert_ne!(built_in.policy_sha256, lenient.policy_sha256);

        let mut other_weights = weights();
        other_weights.insert("dcgm".to_string(), 25);
        let reweighted = pin_policy(
            &load_policy(&Config::default(), "commissioning", None).unwrap(),
            other_weights,
            false,
        );
        assert_ne!(built_in.policy_sha256, reweighted.policy_sha256);

        let again = pin_policy(
            &load_policy(&Config::default(), "commissioning", None).unwrap(),
            weights(),
            false,
        );
        assert_eq!(built_in.policy_sha256, again.policy_sha256);
    }

    #[test]
    fn requiring_gpu_health_changes_the_record_only_when_on() {
        let loaded = load_policy(&Config::default(), "commissioning", None).unwrap();
        let off = pin_policy(&loaded, weights(), false);
        let on = pin_policy(&loaded, weights(), true);
        assert_ne!(off.policy_sha256, on.policy_sha256);
        assert_eq!(
            serde_json::to_value(&on).unwrap()["gpu_health_required"],
            true
        );
        let old = serde_json::to_string(&off).unwrap();
        assert!(!old.contains("gpu_health_required"));
        let parsed: super::PolicyRecord = serde_json::from_str(&old).unwrap();
        assert_eq!(parsed, off);
    }

    #[test]
    fn omitted_gpu_health_rules_are_on_and_old_records_stay_unchanged() {
        let dir = temp_dir("health-rules");
        let path = dir.join("policy.yaml");
        std::fs::write(
            &path,
            LENIENT.replace("hard_fail:\n", "hard_fail:\n  critical_xid: false\n"),
        )
        .unwrap();
        let rules = load_policy(&Config::default(), "commissioning", Some(&path))
            .unwrap()
            .policy
            .hard_fail;
        assert_eq!(rules.critical_xid, Some(false));
        assert_eq!(rules.gpu_memory_failure, Some(true));
        assert_eq!(rules.uncorrected_memory_errors, Some(true));
        assert_eq!(rules.gpu_recovery_required, Some(true));

        // A run scored before these rules existed must not seem to have had them.
        let old = r#"{"no_gpu_detected":true,"driver_unusable":true,"critical_dcgm_failure":true,"severe_thermal_throttle":true}"#;
        let parsed: super::HardFailRules = serde_json::from_str(old).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), old);
    }

    #[test]
    fn missing_named_policy_is_an_error_not_a_fallback() {
        let missing = temp_dir("missing").join("nope.yaml");
        assert!(load_policy(&Config::default(), "commissioning", Some(&missing)).is_err());

        let mut config = Config::default();
        config.scoring.policy = missing.display().to_string();
        assert!(load_policy(&config, "commissioning", None).is_err());

        config.scoring.policy = temp_dir("empty-dir").display().to_string();
        assert!(load_policy(&config, "commissioning", None).is_err());
    }

    #[test]
    fn config_policy_directory_is_searched_by_profile_alias() {
        let dir = temp_dir("dir");
        std::fs::write(dir.join("policy-nvidia-commissioning.yaml"), LENIENT).unwrap();
        let mut config = Config::default();
        config.scoring.policy = dir.display().to_string();
        let loaded = load_policy(&config, "commissioning", None).unwrap();
        assert_eq!(loaded.policy.score_thresholds.ready, 50);
    }

    #[test]
    fn policy_for_another_profile_is_rejected() {
        let dir = temp_dir("mismatch");
        let path = dir.join("lenient.yaml");
        std::fs::write(&path, LENIENT).unwrap();
        let err = load_policy(&Config::default(), "nvidia-inference", Some(&path)).unwrap_err();
        assert!(err.to_string().contains("is for profile"));
    }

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
