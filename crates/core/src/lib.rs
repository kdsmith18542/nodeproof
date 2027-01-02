pub mod config;
pub mod container;
pub mod health;
pub mod identity;
pub mod policy;
pub mod run;
pub mod scan;

pub use config::{
    Config, ConfigPath, NodeProofConfig, PluginSettings, RedactSettings, ReportsSettings,
    SecuritySettings, ensure_local_dirs, load_config,
};
pub use container::{ContainerAccessRecord, ContainerAccessStatus};
pub use health::{
    FaultLog, FaultLogStatus, GpuHealthRecord, GpuMemoryHealth, Reading, XidClass, XidRecord,
};
pub use identity::{
    GpuIdentity, NodeIdentity, derive_node_identity, detect_hostname, detect_node_identity,
    hardware_fingerprint, resolve_program, sha256_file,
};
pub use policy::{
    BUILT_IN_POLICY_VERSION, LoadedPolicy, Policy, PolicyRecord, load_policy, pin_policy,
};
pub use run::{
    EvidenceItem, Finding, FindingSeverity, NONCE_MAX_BYTES, NONCE_MIN_BYTES, NodeCheckRun,
    RawEvidence, ScoreBreakdownItem, ToolProvenance, ToolRecord, Verdict, complete_run, list_runs,
    load_latest_run, load_run, new_run, normalize_nonce, now_timestamp, save_run,
};
pub use scan::{HostFacts, NodeScanResult, scan_local_node};
