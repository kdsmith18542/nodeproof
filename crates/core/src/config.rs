use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const DEFAULT_CONFIG_FILE: &str = "nodeproof.yaml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub nodeproof: NodeProofConfig,
    #[serde(default)]
    pub security: SecuritySettings,
    #[serde(default)]
    pub plugins: PluginSettings,
    #[serde(default)]
    pub scoring: ScoringSettings,
    #[serde(default)]
    pub reports: ReportsSettings,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            nodeproof: NodeProofConfig::default(),
            security: SecuritySettings::default(),
            plugins: PluginSettings::default(),
            scoring: ScoringSettings::default(),
            reports: ReportsSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeProofConfig {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_report_dir")]
    pub report_dir: PathBuf,
    #[serde(default = "default_profile")]
    pub default_profile: String,
}

impl Default for NodeProofConfig {
    fn default() -> Self {
        Self {
            mode: default_mode(),
            data_dir: default_data_dir(),
            report_dir: default_report_dir(),
            default_profile: default_profile(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySettings {
    #[serde(default)]
    pub allow_network: bool,
    #[serde(default)]
    pub redact: RedactSettings,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            allow_network: false,
            redact: RedactSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactSettings {
    #[serde(default)]
    pub hostnames: bool,
    #[serde(default = "default_true")]
    pub serials: bool,
    #[serde(default = "default_true")]
    pub ips: bool,
    #[serde(default = "default_true")]
    pub usernames: bool,
}

impl Default for RedactSettings {
    fn default() -> Self {
        Self {
            hostnames: false,
            serials: true,
            ips: true,
            usernames: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginSettings {
    #[serde(default)]
    pub nvidia: NvidiaPluginSettings,
}

impl Default for PluginSettings {
    fn default() -> Self {
        Self {
            nvidia: NvidiaPluginSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NvidiaPluginSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub dcgm: DcgmSettings,
    #[serde(default)]
    pub nvidia_smi: NvidiaSmiSettings,
    #[serde(default)]
    pub nccl: NcclSettings,
}

impl Default for NvidiaPluginSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            dcgm: DcgmSettings::default(),
            nvidia_smi: NvidiaSmiSettings::default(),
            nccl: NcclSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcgmSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_auto")]
    pub dcgmi_path: String,
}

impl Default for DcgmSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            dcgmi_path: default_auto(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NvidiaSmiSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for NvidiaSmiSettings {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NcclSettings {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringSettings {
    #[serde(default = "default_policy")]
    pub policy: String,
    #[serde(default)]
    pub hard_fail_on_missing_dcgm: bool,
}

impl Default for ScoringSettings {
    fn default() -> Self {
        Self {
            policy: default_policy(),
            hard_fail_on_missing_dcgm: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportsSettings {
    #[serde(default = "default_report_formats")]
    pub formats: Vec<String>,
    #[serde(default)]
    pub sign: bool,
}

impl Default for ReportsSettings {
    fn default() -> Self {
        Self {
            formats: default_report_formats(),
            sign: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ConfigPath {
    Defaults,
    File(PathBuf),
}

pub fn load_config(path: Option<&Path>) -> Result<(Config, ConfigPath)> {
    let candidate = path
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_FILE));
    if candidate.exists() {
        let raw = std::fs::read_to_string(&candidate)
            .with_context(|| format!("failed to read config at {}", candidate.display()))?;
        let config: Config = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse YAML config at {}", candidate.display()))?;
        Ok((config, ConfigPath::File(candidate)))
    } else {
        Ok((Config::default(), ConfigPath::Defaults))
    }
}

pub fn ensure_local_dirs(config: &Config) -> Result<()> {
    std::fs::create_dir_all(&config.nodeproof.data_dir).with_context(|| {
        format!(
            "failed to create data dir {}",
            config.nodeproof.data_dir.display()
        )
    })?;
    std::fs::create_dir_all(&config.nodeproof.report_dir).with_context(|| {
        format!(
            "failed to create report dir {}",
            config.nodeproof.report_dir.display()
        )
    })?;
    Ok(())
}

fn default_mode() -> String {
    "local".to_string()
}

fn default_data_dir() -> PathBuf {
    if let Some(base) = dirs::data_local_dir() {
        return base.join("nodeproof");
    }
    PathBuf::from(".nodeproof/data")
}

fn default_report_dir() -> PathBuf {
    PathBuf::from("./reports")
}

fn default_profile() -> String {
    "nvidia-inference".to_string()
}

fn default_policy() -> String {
    "default".to_string()
}

fn default_report_formats() -> Vec<String> {
    vec!["markdown".to_string(), "json".to_string()]
}

fn default_true() -> bool {
    true
}

fn default_auto() -> String {
    "auto".to_string()
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn default_config_uses_local_mode() {
        let cfg = Config::default();
        assert_eq!(cfg.nodeproof.mode, "local");
        assert_eq!(cfg.nodeproof.default_profile, "nvidia-inference");
    }
}
