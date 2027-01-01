//! GPU memory error counters and driver fault (Xid) records kept in a run.

use serde::{Deserialize, Serialize};

/// One value read from a vendor tool. The three ways of having no value stay
/// apart, because only some of them are normal for the hardware.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Reading<T> {
    Value(T),
    /// The tool answered that this GPU does not have the feature.
    UnsupportedByGpu,
    /// The installed driver does not know the field.
    UnsupportedByDriver,
    /// The value should exist but could not be read.
    Unreadable,
}

impl<T> Reading<T> {
    pub fn value(&self) -> Option<&T> {
        match self {
            Reading::Value(value) => Some(value),
            _ => None,
        }
    }
}

impl<T: std::fmt::Display> std::fmt::Display for Reading<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reading::Value(value) => value.fmt(f),
            Reading::UnsupportedByGpu => f.write_str("not supported"),
            Reading::UnsupportedByDriver => f.write_str("not reported by this driver"),
            Reading::Unreadable => f.write_str("could not be read"),
        }
    }
}

/// Memory error state of one GPU, from `nvidia-smi`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GpuMemoryHealth {
    pub index: usize,
    /// `Enabled` or `Disabled`.
    pub ecc_mode: Reading<String>,
    /// Counters since the driver was last loaded ("volatile").
    pub corrected_since_load: Reading<u64>,
    pub uncorrected_since_load: Reading<u64>,
    /// Counters over the life of the board ("aggregate").
    pub corrected_lifetime: Reading<u64>,
    pub uncorrected_lifetime: Reading<u64>,
    pub sram_threshold_exceeded: Reading<bool>,
    /// Page retirement: Turing and earlier.
    pub retired_pages_single_bit: Reading<u64>,
    pub retired_pages_double_bit: Reading<u64>,
    pub retirement_pending: Reading<bool>,
    /// Row remapping: Ampere and later.
    pub remapped_rows_corrected: Reading<u64>,
    pub remapped_rows_uncorrected: Reading<u64>,
    pub remap_pending: Reading<bool>,
    pub remap_failed: Reading<bool>,
    /// The driver's recommended recovery action; `None` means healthy.
    pub recovery_action: Reading<String>,
}

/// How much the kernel log that was read can prove.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FaultLogStatus {
    /// Reaches back to the start of this boot and holds NVIDIA driver messages.
    SinceBoot,
    /// The start of this boot is no longer in the log.
    Partial,
    /// Reaches back to boot, but the NVIDIA driver never wrote to it.
    NoDriverMessages,
    Unreadable,
}

/// What an Xid code calls for.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum XidClass {
    /// The GPU needs a reset, repair or support.
    Critical,
    /// Needs attention, or the action depends on details.
    Warning,
    /// Usually caused by an application; no action on the GPU.
    Application,
}

/// All Xid messages of one code on one GPU since boot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XidRecord {
    pub code: u32,
    pub name: String,
    pub class: XidClass,
    /// PCI address as the driver logged it.
    pub pci: String,
    /// Index of the matching GPU, or `None` if the inventory has none there.
    pub gpu_index: Option<usize>,
    pub count: u64,
    /// Seconds after boot, when the log has timestamps.
    pub first_seconds: Option<u64>,
    pub last_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FaultLog {
    pub status: FaultLogStatus,
    /// Commands whose output was used.
    pub sources: Vec<String>,
    /// Why the log does not cover the whole boot, when it does not.
    pub problem: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub xids: Vec<XidRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GpuHealthRecord {
    pub memory: Vec<GpuMemoryHealth>,
    pub fault_log: FaultLog,
}
