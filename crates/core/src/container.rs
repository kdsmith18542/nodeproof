//! Container GPU access smoke-test record.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerAccessStatus {
    Passed,
    Failed,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerAccessRecord {
    pub runtime: String,
    pub image: String,
    pub status: ContainerAccessStatus,
    /// Lines printed by `nvidia-smi -L` inside the container.
    #[serde(default)]
    pub gpu_lines: Vec<String>,
    /// Why access failed or could not be checked; absent on a pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}
