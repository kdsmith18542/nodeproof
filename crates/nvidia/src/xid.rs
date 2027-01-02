//! NVIDIA driver faults (Xid messages) from the kernel log.
//!
//! The log is read through `journalctl`, then `dmesg`. Only Xid lines are
//! kept; every other line is counted and dropped.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};

use nodeproof_core::{FaultLog, FaultLogStatus, XidClass, XidRecord};
use serde_json::Value;

use crate::GpuInfo;

/// Xid lines kept as raw output.
const MAX_KEPT_LINES: usize = 200;
const MAX_LINE_CHARS: usize = 400;
/// Lines counted per code and GPU, so a fault storm cannot use up memory.
const MAX_COUNTED: u64 = 10_000;

const JOURNAL_ARGS: &[&str] = &[
    "-k",
    "-b",
    "--no-pager",
    "-o",
    "json",
    "--output-fields=MESSAGE,_SOURCE_MONOTONIC_TIMESTAMP",
];

#[derive(Debug, Clone)]
pub struct FaultLogCollection {
    pub log: FaultLog,
    /// What was read, and the Xid lines in it.
    pub raw: String,
}

/// What one log source held.
#[derive(Debug, Default)]
struct Scan {
    command: String,
    messages: u64,
    reaches_boot: bool,
    driver_messages: bool,
    xids: Vec<XidLine>,
    counted: BTreeMap<(String, u32), u64>,
    error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct XidLine {
    /// Microseconds since boot.
    micros: Option<u64>,
    code: u32,
    pci: String,
    text: String,
}

impl Scan {
    fn add(&mut self, micros: Option<u64>, message: &str) {
        self.messages += 1;
        // The kernel prints its version banner once, at the start of boot.
        // Both logs drop their oldest entries first, so a log that still has
        // the banner still has everything after it.
        if message.starts_with("Linux version ") {
            self.reaches_boot = true;
        }
        if message.starts_with("NVRM:") {
            self.driver_messages = true;
            if let Some(mut line) = parse_xid(message) {
                line.micros = micros;
                let count = self
                    .counted
                    .entry((line.pci.clone(), line.code))
                    .or_default();
                *count += 1;
                if *count <= MAX_COUNTED {
                    self.xids.push(line);
                }
            }
        }
    }

    fn is_complete(&self) -> bool {
        self.reaches_boot && self.driver_messages
    }
}

pub fn collect_fault_log(gpus: &[GpuInfo]) -> FaultLogCollection {
    collect_fault_log_with_bins(gpus, "journalctl", "dmesg")
}

fn collect_fault_log_with_bins(
    gpus: &[GpuInfo],
    journalctl: &str,
    dmesg: &str,
) -> FaultLogCollection {
    let mut scans = vec![scan_command(
        journalctl,
        JOURNAL_ARGS,
        "journalctl -k -b -o json",
        scan_journal_line,
    )];
    if !scans[0].is_complete() {
        scans.push(scan_command(dmesg, &[], "dmesg", scan_dmesg_line));
    }
    build(scans, gpus, uptime_seconds())
}

fn scan_command(bin: &str, args: &[&str], shown: &str, line: fn(&mut Scan, &str)) -> Scan {
    let mut scan = Scan {
        command: shown.to_string(),
        ..Scan::default()
    };
    let child = Command::new(bin)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(err) => {
            scan.error = Some(err.to_string());
            return scan;
        }
    };
    let stderr = child.stderr.take().expect("stderr is piped");
    let stderr = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = BufReader::new(stderr).take(4096).read_to_end(&mut text);
        String::from_utf8_lossy(&text).to_string()
    });
    let mut reader = BufReader::new(child.stdout.take().expect("stdout is piped"));
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        match reader.read_until(b'\n', &mut buffer) {
            Ok(0) => break,
            Ok(_) => line(&mut scan, String::from_utf8_lossy(&buffer).trim_end()),
            Err(err) => {
                scan.error = Some(err.to_string());
                break;
            }
        }
    }
    drop(reader);
    let status = child.wait();
    let stderr = stderr.join().unwrap_or_default();
    match status {
        Ok(status) if status.success() => {}
        // Output that ends in a failure may be cut short.
        _ => {
            scan.reaches_boot = false;
            scan.error.get_or_insert_with(|| describe_failure(&stderr));
        }
    }
    if scan.messages == 0 {
        scan.error.get_or_insert_with(|| describe_failure(&stderr));
    }
    scan
}

/// Name the usual causes instead of copying the tool's text into the run.
fn describe_failure(stderr: &str) -> String {
    let lower = stderr.to_lowercase();
    if lower.contains("not permitted")
        || lower.contains("permission")
        || lower.contains("not seeing messages")
    {
        "not permitted for this user".to_string()
    } else {
        "returned no kernel messages".to_string()
    }
}

fn scan_journal_line(scan: &mut Scan, line: &str) {
    let Ok(entry) = serde_json::from_str::<Value>(line) else {
        return;
    };
    let message = match &entry["MESSAGE"] {
        Value::String(text) => text.clone(),
        // journalctl prints non-UTF-8 messages as an array of bytes.
        Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                .collect();
            String::from_utf8_lossy(&bytes).to_string()
        }
        _ => return,
    };
    let micros = entry["_SOURCE_MONOTONIC_TIMESTAMP"]
        .as_str()
        .and_then(|text| text.parse().ok());
    scan.add(micros, &message);
}

/// `[12345.678901] message`; the timestamp is missing when the kernel runs
/// with `printk.time=0`.
fn scan_dmesg_line(scan: &mut Scan, line: &str) {
    if line.is_empty() {
        return;
    }
    let stamped = line
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("] "))
        .and_then(|(stamp, message)| Some((parse_micros(stamp.trim())?, message)));
    match stamped {
        Some((micros, message)) => scan.add(Some(micros), message),
        None => scan.add(None, line),
    }
}

fn parse_micros(stamp: &str) -> Option<u64> {
    let (seconds, fraction) = stamp.split_once('.')?;
    if fraction.len() != 6 {
        return None;
    }
    let seconds: u64 = seconds.parse().ok()?;
    let fraction: u64 = fraction.parse().ok()?;
    seconds.checked_mul(1_000_000)?.checked_add(fraction)
}

/// `NVRM: Xid (PCI:0000:01:00): 79, pid=1234, name=python3, GPU has ...`
fn parse_xid(message: &str) -> Option<XidLine> {
    let rest = message.strip_prefix("NVRM: Xid (")?;
    let (device, rest) = rest.split_once("): ")?;
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let code = rest[..digits].parse().ok()?;
    let pci = device
        .strip_prefix("PCI:")
        .unwrap_or(device)
        .split_whitespace()
        .next()?
        .to_string();
    Some(XidLine {
        micros: None,
        code,
        pci,
        text: without_process_name(message)
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(MAX_LINE_CHARS)
            .collect(),
    })
}

/// Process names belong to the operator's or a tenant's workload, and runs
/// are shared with other parties.
fn without_process_name(message: &str) -> String {
    let Some((before, after)) = message.split_once("name=") else {
        return message.to_string();
    };
    let rest = after.find(", ").map_or("", |end| &after[end..]);
    format!("{before}name=[removed]{rest}")
}

fn build(scans: Vec<Scan>, gpus: &[GpuInfo], uptime: Option<u64>) -> FaultLogCollection {
    // The two logs overlap. The same line has the same kernel timestamp in
    // both, so a set removes repeats; lines without one cannot be matched and
    // are taken from the log that has more of them.
    let mut lines: BTreeSet<&XidLine> = BTreeSet::new();
    let mut unstamped: Vec<&XidLine> = Vec::new();
    for scan in &scans {
        lines.extend(scan.xids.iter().filter(|x| x.micros.is_some()));
        let without: Vec<&XidLine> = scan.xids.iter().filter(|x| x.micros.is_none()).collect();
        if without.len() > unstamped.len() {
            unstamped = without;
        }
    }
    let lines: Vec<&XidLine> = lines.into_iter().chain(unstamped).collect();

    let status = if scans.iter().any(Scan::is_complete) {
        FaultLogStatus::SinceBoot
    } else if scans.iter().any(|s| s.reaches_boot) {
        FaultLogStatus::NoDriverMessages
    } else if scans.iter().any(|s| s.messages > 0) {
        FaultLogStatus::Partial
    } else {
        FaultLogStatus::Unreadable
    };
    let problem = match status {
        FaultLogStatus::SinceBoot => None,
        FaultLogStatus::NoDriverMessages => Some(
            "the kernel log has no NVIDIA driver messages, so it cannot show faults".to_string(),
        ),
        FaultLogStatus::Partial => {
            Some("the kernel log no longer reaches back to the start of this boot".to_string())
        }
        FaultLogStatus::Unreadable => Some(
            scans
                .iter()
                .map(|s| {
                    let tool = s.command.split(' ').next().unwrap_or_default();
                    format!("{tool}: {}", s.error.as_deref().unwrap_or("no messages"))
                })
                .collect::<Vec<_>>()
                .join("; "),
        ),
    };

    let mut raw = String::new();
    for scan in &scans {
        raw.push_str(&format!(
            "# {}: kernel_messages={} reaches_boot={} driver_messages={} xid_lines={}{}\n",
            scan.command,
            scan.messages,
            scan.reaches_boot,
            scan.driver_messages,
            scan.xids.len(),
            scan.error
                .as_deref()
                .map(|e| format!(" error={e}"))
                .unwrap_or_default(),
        ));
    }
    for line in lines.iter().take(MAX_KEPT_LINES) {
        match line.micros {
            Some(us) => raw.push_str(&format!(
                "[{:>5}.{:06}] {}\n",
                us / 1_000_000,
                us % 1_000_000,
                line.text
            )),
            None => raw.push_str(&format!("{}\n", line.text)),
        }
    }
    if lines.len() > MAX_KEPT_LINES {
        raw.push_str(&format!(
            "# {} more Xid lines not kept\n",
            lines.len() - MAX_KEPT_LINES
        ));
    }

    FaultLogCollection {
        log: FaultLog {
            status,
            sources: scans
                .iter()
                .filter(|s| s.messages > 0)
                .map(|s| s.command.clone())
                .collect(),
            problem,
            uptime_seconds: uptime,
            xids: group(&lines, gpus),
        },
        raw,
    }
}

fn group(lines: &[&XidLine], gpus: &[GpuInfo]) -> Vec<XidRecord> {
    let mut records: BTreeMap<(String, u32, u8), XidRecord> = BTreeMap::new();
    for line in lines {
        let class = classify(line.code, &line.text);
        let seconds = line.micros.map(|us| us / 1_000_000);
        let record = records
            .entry((line.pci.clone(), line.code, class as u8))
            .or_insert_with(|| XidRecord {
                code: line.code,
                name: xid_name(line.code).to_string(),
                class,
                pci: line.pci.clone(),
                gpu_index: pci_address(&line.pci).and_then(|address| {
                    gpus.iter()
                        .find(|g| g.pci_bus_id.as_deref().and_then(pci_address) == Some(address))
                        .map(|g| g.index)
                }),
                count: 0,
                first_seconds: seconds,
                last_seconds: seconds,
            });
        record.count += 1;
        record.last_seconds = record.last_seconds.max(seconds);
    }
    records.into_values().collect()
}

/// Domain, bus and device. `nvidia-smi` prints `00000000:18:00.0` where the
/// driver logs `0000:18:00`.
fn pci_address(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split(':');
    let mut next = || u32::from_str_radix(parts.next()?.split('.').next()?, 16).ok();
    Some((next()?, next()?, next()?))
}

/// Codes for which NVIDIA's Xid catalog gives a GPU reset, support or return
/// to the provider as the immediate action, plus Xid 74, which DCGM's health
/// check treats as a failure.
const CRITICAL: &[u32] = &[
    46, 48, 54, 62, 64, 74, 79, 95, 110, 119, 120, 136, 140, 143, 155, 156, 158, 160, 161, 166,
    167, 168, 169, 171, 172, 173, 175, 177, 179, 180, 181, 182, 184, 185,
];

/// Codes for which the catalog says to restart the application or do nothing.
const APPLICATION: &[u32] = &[
    8, 11, 13, 14, 25, 31, 32, 37, 38, 39, 40, 41, 43, 44, 45, 60, 66, 67, 68, 69, 70, 71, 72, 75,
    76, 77, 80, 82, 83, 84, 85, 86, 88, 89, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107,
    108, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 137, 139, 141, 162, 164, 165, 170, 174,
    183,
];

/// Everything else, codes missing from the catalog included, is a warning.
fn classify(code: u32, text: &str) -> XidClass {
    let lower = text.to_lowercase();
    // The catalog's two exceptions: a remap that was already pending is not a
    // failed one, and SYSLTC errors need no action.
    if code == 64 && lower.contains("already pending") {
        return XidClass::Warning;
    }
    if code == 172 && lower.contains("sysltc") {
        return XidClass::Application;
    }
    if CRITICAL.contains(&code) {
        XidClass::Critical
    } else if APPLICATION.contains(&code) {
        XidClass::Application
    } else {
        XidClass::Warning
    }
}

fn xid_name(code: u32) -> &'static str {
    match code {
        8 | 43 | 46 => "GPU stopped processing",
        13 => "graphics engine exception",
        31 => "GPU memory page fault",
        32 => "corrupted push buffer stream",
        45 => "application channel removed",
        48 => "uncorrectable memory error",
        54 => "auxiliary power problem",
        62 => "internal micro-controller halt",
        63 => "memory retirement or remap recorded",
        64 => "memory retirement or remap failed",
        74 => "NVLink error",
        79 => "GPU has fallen off the bus",
        92 => "high corrected memory error rate",
        94 => "contained memory error",
        95 => "uncontained memory error",
        109 => "context switch timeout",
        110 => "security fault",
        119 => "GSP timeout",
        120 => "GSP error",
        121 => "corrected C2C link error",
        136 => "NVLink training failure",
        140 => "unrecovered memory error",
        143 => "GPU initialization error",
        144..=150 => "NVLink 5 error",
        154 => "recovery action changed",
        155 => "NVLink software-defined error",
        156 => "resource retirement",
        157 => "resource retirement failed",
        158 => "GPU fatal timeout",
        160 => "memory channel retirement",
        161 => "memory channel retirement failed",
        167 => "PCIe fatal timeout",
        168 => "reduced GPU memory capacity",
        169 => "security processor halt",
        171 => "uncorrectable DRAM error",
        172 => "uncorrectable SRAM error",
        173 => "C2C link failure",
        175 => "memory subsystem error",
        177 => "bank remap requested",
        _ => "see NVIDIA's Xid catalog",
    }
}

fn uptime_seconds() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/uptime").ok()?;
    text.split('.').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BANNER: &str = "[    0.000000] Linux version 6.8.0-45-generic (buildd@host)";
    const DRIVER: &str = "[   12.345678] NVRM: loading NVIDIA UNIX x86_64 Kernel Module  550.54.15";

    fn dmesg(lines: &[&str]) -> Scan {
        let mut scan = Scan {
            command: "dmesg".to_string(),
            ..Scan::default()
        };
        for line in lines {
            scan_dmesg_line(&mut scan, line);
        }
        scan
    }

    fn journal(entries: &[(u64, &str)]) -> Scan {
        let mut scan = Scan {
            command: "journalctl".to_string(),
            ..Scan::default()
        };
        for (micros, message) in entries {
            let entry = serde_json::json!({
                "MESSAGE": message,
                "_SOURCE_MONOTONIC_TIMESTAMP": micros.to_string(),
            });
            scan_journal_line(&mut scan, &entry.to_string());
        }
        scan
    }

    fn gpu(index: usize, pci: &str) -> GpuInfo {
        GpuInfo {
            index,
            name: "GPU".to_string(),
            driver_version: "1".to_string(),
            memory_total_mb: None,
            uuid: None,
            serial: None,
            pci_bus_id: Some(pci.to_string()),
            vbios_version: None,
        }
    }

    #[test]
    fn a_quiet_log_counts_only_if_it_reaches_boot_and_has_driver_messages() {
        let status = |lines: &[&str]| build(vec![dmesg(lines)], &[], None).log.status;
        assert_eq!(status(&[BANNER, DRIVER]), FaultLogStatus::SinceBoot);
        assert_eq!(status(&[BANNER]), FaultLogStatus::NoDriverMessages);
        assert_eq!(status(&[DRIVER]), FaultLogStatus::Partial);
        assert_eq!(status(&[]), FaultLogStatus::Unreadable);
    }

    #[test]
    fn xid_lines_are_matched_to_gpus_and_grouped() {
        let scan = dmesg(&[
            BANNER,
            DRIVER,
            "[  100.000001] NVRM: Xid (PCI:0000:18:00): 79, pid='<unknown>', name=<unknown>, GPU has fallen off the bus.",
            "[  200.000001] NVRM: Xid (PCI:0000:3b:00 GPU-I:05): 94, pid=7194, Contained: CE User Channel",
            "[  300.000001] NVRM: Xid (PCI:0000:3b:00 GPU-I:05): 94, pid=7194, Contained: CE User Channel",
            "[  400.000001] NVRM: Xid (0000:99:00): 14, Channel 00000001",
            "[  500.000001] usb 1-1: NVRM: Xid (PCI:0000:18:00): 48, not a driver line",
        ]);
        let gpus = [gpu(0, "00000000:18:00.0"), gpu(1, "00000000:3B:00.0")];
        let xids = build(vec![scan], &gpus, None).log.xids;
        assert_eq!(xids.len(), 3, "{xids:?}");
        assert_eq!((xids[0].code, xids[0].gpu_index), (79, Some(0)));
        assert_eq!(
            (xids[1].code, xids[1].gpu_index, xids[1].count),
            (94, Some(1), 2)
        );
        assert_eq!(
            (xids[1].first_seconds, xids[1].last_seconds),
            (Some(200), Some(300))
        );
        assert_eq!((xids[2].code, xids[2].gpu_index), (14, None));
    }

    #[test]
    fn overlapping_logs_do_not_count_a_line_twice() {
        let xid = "NVRM: Xid (PCI:0000:18:00): 31, pid=1, name=python3, MMU Fault";
        let collected = build(
            vec![
                journal(&[(5_000_001, xid), (6_000_001, xid)]),
                dmesg(&[
                    "[    6.000001] NVRM: Xid (PCI:0000:18:00): 31, pid=1, name=python3, MMU Fault",
                ]),
            ],
            &[],
            None,
        );
        assert_eq!(collected.log.status, FaultLogStatus::Partial);
        assert_eq!(collected.log.xids[0].count, 2);
    }

    #[test]
    fn raw_output_keeps_only_xid_lines_without_process_names() {
        let scan = dmesg(&[
            BANNER,
            DRIVER,
            "[   50.000001] audit: user=alice opened /home/alice/secret",
            "[   60.000001] NVRM: Xid (PCI:0000:18:00): 13, pid=42, name=secret-model, Graphics Exception",
        ]);
        let raw = build(vec![scan], &[], None).raw;
        assert!(raw.contains("name=[removed], Graphics Exception"), "{raw}");
        for leaked in ["alice", "secret", "buildd", "loading"] {
            assert!(!raw.contains(leaked), "{leaked} in {raw}");
        }
    }

    #[test]
    fn kept_lines_are_capped_but_counts_are_not() {
        let mut scan = dmesg(&[BANNER, DRIVER]);
        for i in 0..500 {
            scan_dmesg_line(
                &mut scan,
                &format!("[  {}.000001] NVRM: Xid (PCI:0000:18:00): 31, x", 100 + i),
            );
        }
        let collected = build(vec![scan], &[], None);
        assert_eq!(collected.log.xids[0].count, 500);
        assert!(collected.raw.lines().count() <= MAX_KEPT_LINES + 2);
        assert!(collected.raw.contains("300 more Xid lines not kept"));
    }

    #[test]
    fn codes_are_classified_once_and_unknown_codes_are_warnings() {
        for code in CRITICAL {
            assert!(!APPLICATION.contains(code), "{code} is in both lists");
        }
        assert_eq!(classify(79, ""), XidClass::Critical);
        assert_eq!(classify(31, ""), XidClass::Application);
        assert_eq!(classify(63, ""), XidClass::Warning);
        assert_eq!(classify(9999, ""), XidClass::Warning);
        assert_eq!(classify(64, "Row remap already pending"), XidClass::Warning);
        assert_eq!(classify(64, "Row remap failure"), XidClass::Critical);
    }

    #[test]
    fn golden_journal_and_dmesg_samples_parse_and_deduplicate() {
        let mut journal = Scan {
            command: "journalctl -k -b".to_string(),
            ..Scan::default()
        };
        for line in include_str!("../../../testdata/xid-journal-sample.jsonl").lines() {
            scan_journal_line(&mut journal, line);
        }
        assert!(journal.is_complete());
        let mut dmesg = Scan {
            command: "dmesg".to_string(),
            ..Scan::default()
        };
        for line in include_str!("../../../testdata/xid-dmesg-sample.txt").lines() {
            scan_dmesg_line(&mut dmesg, line);
        }
        assert!(dmesg.is_complete());

        let collected = build(
            vec![journal, dmesg],
            &[gpu(0, "00000000:18:00.0")],
            Some(1000),
        );
        assert_eq!(collected.log.status, FaultLogStatus::SinceBoot);
        let xids = collected.log.xids;
        assert_eq!(xids.len(), 3, "{xids:?}");
        let critical = xids.iter().find(|xid| xid.code == 79).unwrap();
        assert_eq!(critical.class, XidClass::Critical);
        assert_eq!(critical.gpu_index, Some(0));
        assert_eq!(critical.count, 1);
        let warning = xids.iter().find(|xid| xid.code == 63).unwrap();
        assert_eq!(warning.class, XidClass::Warning);
        let application = xids.iter().find(|xid| xid.code == 31).unwrap();
        assert_eq!(application.class, XidClass::Application);
        for leaked in [
            "secret-job",
            "python3",
            "unrelated-kernel-line",
            "build@host",
        ] {
            assert!(
                !collected.raw.contains(leaked),
                "{leaked} in {}",
                collected.raw
            );
        }
        assert!(collected.raw.contains("NVRM: Xid"));
    }

    #[test]
    fn missing_tools_are_unreadable() {
        let collected = collect_fault_log_with_bins(&[], "/nonexistent/a", "/nonexistent/b");
        assert_eq!(collected.log.status, FaultLogStatus::Unreadable);
        assert!(collected.log.problem.unwrap().contains("dmesg"));
    }
}
