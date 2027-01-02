//! ECC counters, page retirement, row remapping and the driver's recovery
//! action, from `nvidia-smi` queries.
//!
//! `nvidia-smi` rejects a whole query when the driver does not know one of
//! its fields, so fields introduced at different times are queried apart.

use std::process::Command;

use nodeproof_core::{GpuMemoryHealth, Reading};

use crate::GpuInfo;

/// Largest integer that survives in canonical JSON (RFC 8785). Larger counts
/// are error placeholders, not real values.
const MAX_COUNT: u64 = (1 << 53) - 1;

const ECC_FIELDS: &str = "index,ecc.mode.current,ecc.errors.corrected.volatile.total,ecc.errors.uncorrected.volatile.total,ecc.errors.corrected.aggregate.total,ecc.errors.uncorrected.aggregate.total";
const RETIRED_FIELDS: &str = "index,retired_pages.sbe,retired_pages.dbe,retired_pages.pending";
const REMAPPED_FIELDS: &str = "index,remapped_rows.correctable,remapped_rows.uncorrectable,remapped_rows.pending,remapped_rows.failure";
/// Same columns as [`REMAPPED_FIELDS`], keyed by UUID, for drivers that only
/// offer them through `--query-remapped-rows`.
const REMAPPED_ROWS_QUERY: &str = "gpu_uuid,remapped_rows.correctable,remapped_rows.uncorrectable,remapped_rows.pending,remapped_rows.failure";
const SRAM_FIELDS: &str = "index,ecc.errors.uncorrected.aggregate.sram.thresholdExceeded";
const RECOVERY_FIELDS: &str = "index,gpu_recovery_action";

/// One `nvidia-smi` call and what it printed.
#[derive(Debug, Clone)]
pub struct QueryOutput {
    pub command: String,
    pub output: String,
}

#[derive(Debug, Clone)]
pub struct MemoryCollection {
    pub gpus: Vec<GpuMemoryHealth>,
    pub queries: Vec<QueryOutput>,
}

enum Table {
    /// Rows of trimmed cells; the first cell identifies the GPU.
    Rows(Vec<Vec<String>>),
    UnknownField,
    Failed,
}

pub fn collect_memory_health_with_bin(bin: &str, gpus: &[GpuInfo]) -> MemoryCollection {
    let mut queries = Vec::new();
    let mut run = |option: &str, fields: &str| query(bin, option, fields, &mut queries);

    let ecc = run("--query-gpu", ECC_FIELDS);
    let retired = run("--query-gpu", RETIRED_FIELDS);
    let mut remapped = run("--query-gpu", REMAPPED_FIELDS);
    let mut remapped_by_uuid = false;
    if matches!(remapped, Table::UnknownField) {
        remapped = run("--query-remapped-rows", REMAPPED_ROWS_QUERY);
        remapped_by_uuid = true;
    }
    let sram = run("--query-gpu", SRAM_FIELDS);
    let recovery = run("--query-gpu", RECOVERY_FIELDS);

    let gpus = gpus
        .iter()
        .map(|gpu| {
            let index = gpu.index.to_string();
            let remap_key = if remapped_by_uuid {
                gpu.uuid.clone().unwrap_or_default()
            } else {
                index.clone()
            };
            GpuMemoryHealth {
                index: gpu.index,
                ecc_mode: cell(&ecc, &index, 1, parse_mode),
                corrected_since_load: cell(&ecc, &index, 2, parse_count),
                uncorrected_since_load: cell(&ecc, &index, 3, parse_count),
                corrected_lifetime: cell(&ecc, &index, 4, parse_count),
                uncorrected_lifetime: cell(&ecc, &index, 5, parse_count),
                sram_threshold_exceeded: cell(&sram, &index, 1, parse_flag),
                retired_pages_single_bit: cell(&retired, &index, 1, parse_count),
                retired_pages_double_bit: cell(&retired, &index, 2, parse_count),
                retirement_pending: cell(&retired, &index, 3, parse_flag),
                remapped_rows_corrected: cell(&remapped, &remap_key, 1, parse_count),
                remapped_rows_uncorrected: cell(&remapped, &remap_key, 2, parse_count),
                remap_pending: cell(&remapped, &remap_key, 3, parse_flag),
                remap_failed: cell(&remapped, &remap_key, 4, parse_flag),
                recovery_action: cell(&recovery, &index, 1, parse_text),
            }
        })
        .collect();
    MemoryCollection { gpus, queries }
}

fn query(bin: &str, option: &str, fields: &str, queries: &mut Vec<QueryOutput>) -> Table {
    let args = [
        format!("{option}={fields}"),
        "--format=csv,noheader,nounits".to_string(),
    ];
    let command = format!("nvidia-smi {}", args.join(" "));
    let output = match Command::new(bin).args(&args).output() {
        Ok(output) => output,
        Err(err) => {
            queries.push(QueryOutput {
                command,
                output: err.to_string(),
            });
            return Table::Failed;
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let text = if stdout.trim().is_empty() {
        stderr
    } else {
        stdout + &stderr
    };
    let table = if output.status.success() {
        Table::Rows(
            text.lines()
                .map(|line| {
                    line.split(',')
                        .map(|cell| cell.trim().to_string())
                        .collect()
                })
                .collect(),
        )
    } else if is_unknown_field(&text) {
        Table::UnknownField
    } else {
        Table::Failed
    };
    queries.push(QueryOutput {
        command,
        output: text,
    });
    table
}

/// `Field "x" is not a valid field to query.` for a field, and a complaint
/// about the option itself for `--query-remapped-rows` on older drivers.
fn is_unknown_field(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("not a valid field") || lower.contains("is not recognized")
}

fn cell<T>(table: &Table, key: &str, column: usize, parse: fn(&str) -> Option<T>) -> Reading<T> {
    let rows = match table {
        Table::Rows(rows) => rows,
        Table::UnknownField => return Reading::UnsupportedByDriver,
        Table::Failed => return Reading::Unreadable,
    };
    let Some(text) = rows
        .iter()
        .find(|row| !key.is_empty() && row[0] == key)
        .and_then(|row| row.get(column))
    else {
        return Reading::Unreadable;
    };
    let bare = text.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("n/a") || bare.eq_ignore_ascii_case("not supported") {
        return Reading::UnsupportedByGpu;
    }
    // Any other bracketed text is an error, such as `[Unknown Error]`.
    if text.starts_with('[') {
        return Reading::Unreadable;
    }
    parse(text).map_or(Reading::Unreadable, Reading::Value)
}

fn parse_count(text: &str) -> Option<u64> {
    text.parse().ok().filter(|count| *count <= MAX_COUNT)
}

fn parse_flag(text: &str) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "yes" | "1" => Some(true),
        "no" | "0" => Some(false),
        _ => None,
    }
}

fn parse_mode(text: &str) -> Option<String> {
    matches!(text, "Enabled" | "Disabled").then(|| text.to_string())
}

fn parse_text(text: &str) -> Option<String> {
    let known_shape = !text.is_empty()
        && text.len() <= 40
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == ' ');
    (known_shape && !text.to_ascii_lowercase().contains("err")).then(|| text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(text: &str) -> Table {
        Table::Rows(
            text.lines()
                .map(|l| l.split(',').map(|c| c.trim().to_string()).collect())
                .collect(),
        )
    }

    #[test]
    fn missing_values_keep_their_reason() {
        let table = rows("0, 5, [N/A], [Unknown Error], 18446744073709551615\n1, [Not Supported]");
        assert_eq!(cell(&table, "0", 1, parse_count), Reading::Value(5));
        assert_eq!(cell(&table, "0", 2, parse_count), Reading::UnsupportedByGpu);
        assert_eq!(cell(&table, "0", 3, parse_count), Reading::Unreadable);
        assert_eq!(cell(&table, "0", 4, parse_count), Reading::Unreadable);
        assert_eq!(cell(&table, "1", 1, parse_count), Reading::UnsupportedByGpu);
        assert_eq!(cell(&table, "1", 2, parse_count), Reading::Unreadable);
        assert_eq!(cell(&table, "2", 1, parse_count), Reading::Unreadable);
        assert_eq!(
            cell(&Table::UnknownField, "0", 1, parse_count),
            Reading::UnsupportedByDriver
        );
        assert_eq!(
            cell(&Table::Failed, "0", 1, parse_count),
            Reading::Unreadable
        );
    }

    #[test]
    fn golden_ecc_query_sample_reads_counters_and_unsupported_rows() {
        let table = rows(include_str!("../../../testdata/nvidia-smi-memory-ecc.csv"));
        assert_eq!(
            cell(&table, "0", 1, parse_mode),
            Reading::Value("Enabled".to_string())
        );
        assert_eq!(cell(&table, "0", 2, parse_count), Reading::Value(0));
        assert_eq!(cell(&table, "0", 4, parse_count), Reading::Value(12));
        assert_eq!(
            cell(&table, "1", 1, parse_mode),
            Reading::Value("Disabled".to_string())
        );
        assert_eq!(cell(&table, "1", 2, parse_count), Reading::UnsupportedByGpu);
    }

    #[test]
    fn flags_and_text_reject_anything_unexpected() {
        assert_eq!(parse_flag("Yes"), Some(true));
        assert_eq!(parse_flag("0"), Some(false));
        assert_eq!(parse_flag("Maybe"), None);
        assert_eq!(
            parse_text("Drain and Reset").as_deref(),
            Some("Drain and Reset")
        );
        assert_eq!(parse_text("ERR!"), None);
        assert_eq!(parse_text("Unknown Error"), None);
    }
}
