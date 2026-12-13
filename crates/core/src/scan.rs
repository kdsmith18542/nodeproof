use std::collections::BTreeMap;

use humantime::format_rfc3339_seconds;
use serde::{Deserialize, Serialize};

use crate::Config;
use crate::identity::{NodeIdentity, detect_hostname, detect_node_identity};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeScanResult {
    pub node: HostFacts,
    pub profile: String,
    pub collected_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostFacts {
    /// Stable node ID; equals `identity.node_id` for runs made by v0.1+.
    pub id: String,
    /// How `id` was derived. Missing in runs saved before item 0a.
    #[serde(default)]
    pub identity: Option<NodeIdentity>,
    pub hostname: String,
    pub labels: BTreeMap<String, String>,
    pub platform: String,
    pub os: String,
    pub kernel: Option<String>,
    pub architecture: String,
    pub cpu_logical_cores: usize,
    pub memory_total_bytes: Option<u64>,
    pub last_seen_at: String,
}

pub fn scan_local_node(config: &Config) -> NodeScanResult {
    let now = format_rfc3339_seconds(std::time::SystemTime::now()).to_string();
    let identity = detect_node_identity();
    NodeScanResult {
        node: HostFacts {
            id: identity.node_id.clone(),
            identity: Some(identity),
            hostname: detect_hostname(),
            labels: default_labels(),
            platform: std::env::consts::OS.to_string(),
            os: std::env::consts::OS.to_string(),
            kernel: std::env::var("OS").ok(),
            architecture: std::env::consts::ARCH.to_string(),
            cpu_logical_cores: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            memory_total_bytes: None,
            last_seen_at: now.clone(),
        },
        profile: config.nodeproof.default_profile.clone(),
        collected_at: now,
    }
}

fn default_labels() -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert("source".to_string(), "local-scan".to_string());
    labels
}
