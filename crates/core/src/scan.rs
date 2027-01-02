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
    /// How `id` was derived. Missing in older saved runs.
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
            kernel: detect_kernel(),
            architecture: std::env::consts::ARCH.to_string(),
            cpu_logical_cores: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            memory_total_bytes: detect_memory_total_bytes(),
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

/// Kernel release. On Linux this is the `uname -r` value from
/// `/proc/sys/kernel/osrelease`; elsewhere the `OS` environment variable is
/// the only portable hint, and it is a label, not a version.
fn detect_kernel() -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        let release = release.trim();
        if !release.is_empty() {
            return Some(release.to_string());
        }
    }
    std::env::var("OS")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Total physical memory. Linux exposes it in `/proc/meminfo`; other
/// platforms have no dependency-free source here, so the field stays `None`
/// rather than being guessed.
fn detect_memory_total_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_meminfo_total(&meminfo)
}

/// `MemTotal` from `/proc/meminfo`, in bytes (`MemTotal` is in KiB).
fn parse_meminfo_total(meminfo: &str) -> Option<u64> {
    meminfo.lines().find_map(|line| {
        let rest = line.strip_prefix("MemTotal:")?;
        let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
        Some(kib.saturating_mul(1024))
    })
}

#[cfg(test)]
mod tests {
    use super::parse_meminfo_total;

    #[test]
    fn parses_memtotal_from_meminfo() {
        let meminfo = "MemTotal:       16384000 kB\nMemFree:         1234 kB\n";
        assert_eq!(parse_meminfo_total(meminfo), Some(16_384_000 * 1024));
    }

    #[test]
    fn missing_or_malformed_memtotal_is_none() {
        assert_eq!(parse_meminfo_total("MemFree: 1234 kB\n"), None);
        assert_eq!(parse_meminfo_total("MemTotal: not-a-number kB\n"), None);
        assert_eq!(parse_meminfo_total(""), None);
    }
}
