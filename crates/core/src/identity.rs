//! Stable machine and GPU identity for runs (PIVOT_PLAN.md item 0a).
//!
//! A run must say which machine it is about. The node ID is derived from
//! `/etc/machine-id`, hashed with a NodeProof-specific prefix so the raw ID
//! (which systemd treats as confidential) never appears in a report. The
//! hostname is kept only as a label.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const NODE_ID_DOMAIN: &str = "nodeproof/node-id/v1";
const HARDWARE_FINGERPRINT_DOMAIN: &str = "nodeproof/hardware-fingerprint/v1";

const MACHINE_ID_PATHS: [&str; 2] = ["/etc/machine-id", "/var/lib/dbus/machine-id"];
const DMI_PRODUCT_UUID_PATH: &str = "/sys/class/dmi/id/product_uuid";
const DMI_PRODUCT_SERIAL_PATH: &str = "/sys/class/dmi/id/product_serial";

/// How the node ID was derived and the hashed identifiers behind it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeIdentity {
    /// Stable node ID (`node-` + 32 hex chars). Same machine, same ID.
    pub node_id: String,
    /// `machine-id` when derived from the OS machine ID, `random` when no
    /// stable source was readable.
    pub source: String,
    /// False when the ID is random for this run and cannot bind the report
    /// to a machine.
    pub stable: bool,
    /// SHA-256 of the domain-separated machine ID, if readable.
    #[serde(default)]
    pub machine_id_sha256: Option<String>,
    /// SHA-256 of the domain-separated DMI system UUID, if readable (usually
    /// root-only, so it is recorded but never used for the node ID).
    #[serde(default)]
    pub dmi_system_uuid_sha256: Option<String>,
    /// SHA-256 of the domain-separated DMI system serial, if readable.
    #[serde(default)]
    pub dmi_system_serial_sha256: Option<String>,
}

/// One GPU as reported by the vendor tool. Fields the tool could not report
/// are `None`, never guessed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GpuIdentity {
    pub index: usize,
    pub name: String,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub pci_bus_id: Option<String>,
    #[serde(default)]
    pub vbios_version: Option<String>,
    pub driver_version: String,
    #[serde(default)]
    pub memory_total_mb: Option<u64>,
}

/// Read the local machine's identity sources and derive the node identity.
pub fn detect_node_identity() -> NodeIdentity {
    let machine_id = MACHINE_ID_PATHS
        .iter()
        .find_map(|path| read_trimmed(Path::new(path)));
    let dmi_uuid = read_trimmed(Path::new(DMI_PRODUCT_UUID_PATH));
    let dmi_serial = read_trimmed(Path::new(DMI_PRODUCT_SERIAL_PATH));
    derive_node_identity(
        machine_id.as_deref(),
        dmi_uuid.as_deref(),
        dmi_serial.as_deref(),
    )
}

/// Derive the node identity from raw identifier values. Pure, for tests.
pub fn derive_node_identity(
    machine_id: Option<&str>,
    dmi_system_uuid: Option<&str>,
    dmi_system_serial: Option<&str>,
) -> NodeIdentity {
    let machine_id = machine_id.map(str::trim).filter(|v| is_usable_id(v));
    let dmi_system_uuid = dmi_system_uuid.map(str::trim).filter(|v| is_usable_id(v));
    let dmi_system_serial = dmi_system_serial.map(str::trim).filter(|v| is_usable_id(v));

    let machine_id_sha256 = machine_id.map(|v| domain_hash(NODE_ID_DOMAIN, "machine-id", v));
    let (node_id, source, stable) = match &machine_id_sha256 {
        Some(hash) => (format!("node-{}", &hash[..32]), "machine-id", true),
        None => (format!("node-{}", Uuid::new_v4().simple()), "random", false),
    };

    NodeIdentity {
        node_id,
        source: source.to_string(),
        stable,
        machine_id_sha256,
        dmi_system_uuid_sha256: dmi_system_uuid
            .map(|v| domain_hash(NODE_ID_DOMAIN, "dmi-system-uuid", v)),
        dmi_system_serial_sha256: dmi_system_serial
            .map(|v| domain_hash(NODE_ID_DOMAIN, "dmi-system-serial", v)),
    }
}

/// SHA-256 over the node ID and the sorted GPU UUIDs. Two reports with the
/// same fingerprint describe the same machine with the same GPUs installed;
/// it does not depend on GPU enumeration order.
pub fn hardware_fingerprint(node_id: &str, gpus: &[GpuIdentity]) -> String {
    let mut uuids: Vec<&str> = gpus
        .iter()
        .map(|gpu| gpu.uuid.as_deref().unwrap_or("unknown-uuid"))
        .collect();
    uuids.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(HARDWARE_FINGERPRINT_DOMAIN.as_bytes());
    hasher.update(b"\n");
    hasher.update(node_id.as_bytes());
    for uuid in uuids {
        hasher.update(b"\n");
        hasher.update(uuid.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

/// Kernel hostname on Linux, then the usual environment variables. The
/// hostname is a label for humans; it is never the node's identity.
pub fn detect_hostname() -> String {
    read_trimmed(Path::new("/proc/sys/kernel/hostname"))
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown-host".to_string())
}

/// Resolve a program name the way `Command` would: a value containing a path
/// separator is used as given, otherwise the first match on `PATH`.
pub fn resolve_program(program: &str) -> Option<PathBuf> {
    let candidate = Path::new(program);
    if candidate.components().count() > 1 {
        return candidate.is_file().then(|| candidate.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(program))
        .find(|path| path.is_file())
}

/// SHA-256 of a file's contents, as lowercase hex.
pub fn sha256_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Some(format!("{:x}", hasher.finalize()))
}

fn domain_hash(domain: &str, label: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\n");
    hasher.update(label.as_bytes());
    hasher.update(b"\n");
    hasher.update(value.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn read_trimmed(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let value = raw.trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// Reject empty values and the placeholders firmware ships when no real ID
/// was programmed (all zeros, all F's, "To Be Filled By O.E.M." and so on).
fn is_usable_id(value: &str) -> bool {
    let compact: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_lowercase();
    if compact.is_empty() {
        return false;
    }
    if compact.chars().all(|c| c == '0') || compact.chars().all(|c| c == 'f') {
        return false;
    }
    !matches!(
        compact.as_str(),
        "tobefilledbyoem" | "defaultstring" | "notspecified" | "none" | "na" | "systemserialnumber"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gpu(index: usize, uuid: &str) -> GpuIdentity {
        GpuIdentity {
            index,
            name: "NVIDIA H100 80GB HBM3".to_string(),
            uuid: Some(uuid.to_string()),
            serial: None,
            pci_bus_id: None,
            vbios_version: None,
            driver_version: "550.54.15".to_string(),
            memory_total_mb: Some(81559),
        }
    }

    #[test]
    fn same_machine_id_gives_same_node_id() {
        let a = derive_node_identity(Some("4c4c4544004d3610805ac2c04f4e4d32\n"), None, None);
        let b = derive_node_identity(Some("4c4c4544004d3610805ac2c04f4e4d32"), None, None);
        assert_eq!(a.node_id, b.node_id);
        assert!(a.stable);
        assert_eq!(a.source, "machine-id");
        assert!(a.node_id.starts_with("node-"));
        assert_eq!(a.node_id.len(), "node-".len() + 32);
    }

    #[test]
    fn different_machine_ids_give_different_node_ids() {
        let a = derive_node_identity(Some("4c4c4544004d3610805ac2c04f4e4d32"), None, None);
        let b = derive_node_identity(Some("9f1c0b7e2a6d4e8f9b3a1c5d7e9f0a2b"), None, None);
        assert_ne!(a.node_id, b.node_id);
    }

    #[test]
    fn raw_machine_id_never_appears_in_identity() {
        let raw = "4c4c4544004d3610805ac2c04f4e4d32";
        let identity = derive_node_identity(Some(raw), Some("ABCD-1234"), Some("SN123"));
        let json = serde_json::to_string(&identity).unwrap();
        assert!(!json.contains(raw));
        assert!(!json.contains("ABCD-1234"));
        assert!(!json.contains("SN123"));
    }

    #[test]
    fn missing_or_placeholder_machine_id_is_flagged_unstable() {
        for value in [None, Some(""), Some("00000000000000000000000000000000")] {
            let identity = derive_node_identity(value, None, None);
            assert!(!identity.stable);
            assert_eq!(identity.source, "random");
            assert!(identity.machine_id_sha256.is_none());
        }
    }

    #[test]
    fn dmi_placeholders_are_not_recorded() {
        let identity = derive_node_identity(
            Some("4c4c4544004d3610805ac2c04f4e4d32"),
            Some("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"),
            Some("To Be Filled By O.E.M."),
        );
        assert!(identity.dmi_system_uuid_sha256.is_none());
        assert!(identity.dmi_system_serial_sha256.is_none());
    }

    #[test]
    fn fingerprint_ignores_gpu_order_but_not_gpu_set() {
        let node = "node-0123456789abcdef0123456789abcdef";
        let ab = hardware_fingerprint(node, &[gpu(0, "GPU-a"), gpu(1, "GPU-b")]);
        let ba = hardware_fingerprint(node, &[gpu(0, "GPU-b"), gpu(1, "GPU-a")]);
        let ac = hardware_fingerprint(node, &[gpu(0, "GPU-a"), gpu(1, "GPU-c")]);
        assert_eq!(ab, ba);
        assert_ne!(ab, ac);
        let other_node = hardware_fingerprint(
            "node-fedcba9876543210fedcba9876543210",
            &[gpu(0, "GPU-a"), gpu(1, "GPU-b")],
        );
        assert_ne!(ab, other_node);
    }
}
