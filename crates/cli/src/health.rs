//! What GPU memory errors and driver faults mean for the score and verdict.
//!
//! A problem always counts. A clean result counts only when every GPU has ECC
//! on, its counters and its page-retirement or row-remap state were read, and
//! the kernel log reaches back to boot.

use nodeproof_core::{
    FaultLog, FaultLogStatus, Finding, FindingSeverity, GpuHealthRecord, GpuMemoryHealth, Reading,
    XidClass, XidRecord, policy::HardFailRules,
};

/// Retired pages at which a board qualifies for return (NVIDIA Dynamic Page
/// Retirement, "RMA Eligibility"), and the count from which NVIDIA watches
/// the rate.
const RETIRED_PAGES_LIMIT: u64 = 60;
const RETIRED_PAGES_WATCH: u64 = 15;
/// Row remaps for uncorrectable errors that a GPU supports in total (NVIDIA
/// GPU Memory Error Management, "RMA Policy").
const REMAPPED_ROWS_LIMIT: u64 = 512;

const SCORE_FAILED: u32 = 20;
const SCORE_WARNING: u32 = 75;

#[derive(Debug)]
pub struct HealthAssessment {
    /// Category score, or `None` when the checks prove nothing either way.
    pub score: Option<u32>,
    pub hard_fail: bool,
    pub findings: Vec<Finding>,
    /// What is missing, for the score breakdown; empty when nothing is.
    pub detail: String,
}

struct Builder {
    findings: Vec<Finding>,
    failed: bool,
    warned: bool,
    hard_fail: bool,
    /// Why a clean result would not count.
    gaps: Vec<String>,
}

impl Builder {
    fn push(
        &mut self,
        id: &str,
        severity: FindingSeverity,
        category: &str,
        title: String,
        detail: String,
        remediation: Option<&str>,
    ) {
        self.findings.push(Finding {
            id: id.to_string(),
            severity,
            category: category.to_string(),
            title,
            detail,
            remediation: remediation.map(str::to_string),
        });
    }

    /// Record a failure. `rule` is `None` only in policies pinned before the
    /// rule existed, which are never used to score a new run.
    fn fail(&mut self, rule: Option<bool>) {
        self.failed = true;
        self.hard_fail |= rule.unwrap_or(true);
    }
}

pub fn assess(health: &GpuHealthRecord, rules: &HardFailRules) -> HealthAssessment {
    let mut b = Builder {
        findings: Vec::new(),
        failed: false,
        warned: false,
        hard_fail: false,
        gaps: Vec::new(),
    };
    assess_memory(&health.memory, rules, &mut b);
    assess_fault_log(&health.fault_log, rules, &mut b);

    let score = if b.failed {
        Some(SCORE_FAILED)
    } else if b.warned {
        Some(SCORE_WARNING)
    } else if !b.gaps.is_empty() {
        None
    } else {
        Some(100)
    };
    HealthAssessment {
        score,
        hard_fail: b.hard_fail,
        findings: b.findings,
        detail: b.gaps.join("; "),
    }
}

fn assess_memory(gpus: &[GpuMemoryHealth], rules: &HardFailRules, b: &mut Builder) {
    let before = b.findings.len();

    let failures = per_gpu(gpus, |g| {
        let mut reasons = Vec::new();
        if g.remap_failed == Reading::Value(true) {
            reasons.push("a row remap failed".to_string());
        }
        if g.sram_threshold_exceeded == Reading::Value(true) {
            reasons.push("the SRAM error threshold was exceeded".to_string());
        }
        if let Some(pages) = retired_pages(g).filter(|p| *p >= RETIRED_PAGES_LIMIT) {
            reasons.push(format!(
                "{pages} retired pages (limit {RETIRED_PAGES_LIMIT})"
            ));
        }
        if let Some(rows) = g
            .remapped_rows_uncorrected
            .value()
            .filter(|r| **r >= REMAPPED_ROWS_LIMIT)
        {
            reasons.push(format!(
                "{rows} remapped rows (limit {REMAPPED_ROWS_LIMIT})"
            ));
        }
        reasons
    });
    if let Some((list, detail)) = failures {
        b.fail(rules.gpu_memory_failure);
        b.push(
            "gpu-memory-failed",
            FindingSeverity::Critical,
            "memory",
            format!("GPU memory has reached a return condition on {list}"),
            detail,
            Some("Run NVIDIA's field diagnostic and ask the GPU vendor about a return."),
        );
    }

    let uncorrected = per_gpu(gpus, |g| {
        g.uncorrected_since_load
            .value()
            .filter(|n| **n > 0)
            .map(|n| vec![format!("{n} since the driver loaded")])
            .unwrap_or_default()
    });
    if let Some((list, detail)) = uncorrected {
        b.fail(rules.uncorrected_memory_errors);
        b.push(
            "memory-errors-uncorrected",
            FindingSeverity::Critical,
            "memory",
            format!("Uncorrectable memory errors on {list}"),
            detail,
            Some("Drain the node, reset the GPU and run the check again. Ask for support if the errors return."),
        );
    }

    let recovery = per_gpu(gpus, |g| {
        g.recovery_action
            .value()
            .filter(|a| !a.eq_ignore_ascii_case("none"))
            .map(|a| vec![format!("the driver asks for: {a}")])
            .unwrap_or_default()
    });
    if let Some((list, detail)) = recovery {
        b.fail(rules.gpu_recovery_required);
        b.push(
            "gpu-recovery-required",
            FindingSeverity::Critical,
            "memory",
            format!("The driver asks for a recovery action on {list}"),
            detail,
            Some("Carry out the recovery action and run the check again."),
        );
    }

    let pending = per_gpu(gpus, |g| {
        let mut reasons = Vec::new();
        if g.remap_pending == Reading::Value(true) {
            reasons.push("row remap".to_string());
        }
        if g.retirement_pending == Reading::Value(true) {
            reasons.push("page retirement".to_string());
        }
        reasons
    });
    if let Some((list, detail)) = pending {
        b.warned = true;
        b.push(
            "memory-repair-pending",
            FindingSeverity::Warning,
            "memory",
            format!("A memory repair is waiting for a reset on {list}"),
            detail,
            Some("Reset the GPU so that the repair takes effect, then run the check again."),
        );
    }

    let many_pages = per_gpu(gpus, |g| {
        retired_pages(g)
            .filter(|p| (RETIRED_PAGES_WATCH..RETIRED_PAGES_LIMIT).contains(p))
            .map(|p| vec![format!("{p} retired pages")])
            .unwrap_or_default()
    });
    if let Some((list, detail)) = many_pages {
        b.warned = true;
        b.push(
            "memory-retired-pages-high",
            FindingSeverity::Warning,
            "memory",
            format!("{RETIRED_PAGES_WATCH} or more retired memory pages on {list}"),
            detail,
            Some("Track the count. One or more new retired pages a week can qualify the board for return."),
        );
    }
    let found_problem = b.findings.len() > before;

    let history = per_gpu(gpus, |g| {
        let mut parts = Vec::new();
        for (reading, label) in [
            (
                &g.corrected_since_load,
                "corrected errors since the driver loaded",
            ),
            (
                &g.corrected_lifetime,
                "corrected errors over the board's life",
            ),
            (
                &g.uncorrected_lifetime,
                "uncorrectable errors over the board's life",
            ),
            (
                &g.retired_pages_single_bit,
                "pages retired for corrected errors",
            ),
            (
                &g.retired_pages_double_bit,
                "pages retired for uncorrectable errors",
            ),
            (
                &g.remapped_rows_corrected,
                "rows remapped for corrected errors",
            ),
            (
                &g.remapped_rows_uncorrected,
                "rows remapped for uncorrectable errors",
            ),
        ] {
            if let Some(count) = reading.value().filter(|n| **n > 0) {
                parts.push(format!("{count} {label}"));
            }
        }
        parts
    });
    if let Some((list, detail)) = history {
        b.push(
            "memory-error-history",
            FindingSeverity::Info,
            "memory",
            format!("Earlier or corrected memory errors on {list}"),
            detail,
            None,
        );
    }

    // Gaps: each GPU falls into the first group that fits.
    let mut unsupported = Vec::new();
    let mut disabled = Vec::new();
    let mut unreadable = Vec::new();
    for gpu in gpus {
        match &gpu.ecc_mode {
            Reading::UnsupportedByGpu => unsupported.push(gpu.index),
            Reading::Value(mode) if mode != "Enabled" => disabled.push(gpu.index),
            Reading::Value(_) if counters_read(gpu) && repairs_read(gpu) => {}
            _ => unreadable.push(gpu.index),
        }
    }
    if !unsupported.is_empty() {
        let list = gpu_list(&unsupported);
        b.gaps.push(format!("no ECC support on {list}"));
        b.push(
            "memory-ecc-unsupported",
            FindingSeverity::Info,
            "memory",
            format!("No ECC support on {list}"),
            "Memory errors on these GPUs are not detected, so their memory health is unknown."
                .to_string(),
            None,
        );
    }
    if !disabled.is_empty() {
        let list = gpu_list(&disabled);
        b.gaps.push(format!("ECC is off on {list}"));
        b.push(
            "memory-ecc-disabled",
            FindingSeverity::Warning,
            "memory",
            format!("ECC is off on {list}"),
            "Memory errors are not detected while ECC is off, so memory health is unknown."
                .to_string(),
            Some("Turn ECC on, reboot and run the check again."),
        );
    }
    if !unreadable.is_empty() {
        let list = gpu_list(&unreadable);
        b.gaps
            .push(format!("memory error state could not be read on {list}"));
        b.push(
            "memory-errors-unreadable",
            FindingSeverity::Warning,
            "memory",
            format!("Memory error state could not be read on {list}"),
            "nvidia-smi did not return the ECC counters, or neither retired pages nor remapped rows."
                .to_string(),
            Some("Run `nvidia-smi -q -d ECC,PAGE_RETIREMENT,ROW_REMAPPER` to see what the driver reports."),
        );
    }
    if !found_problem && unsupported.is_empty() && disabled.is_empty() && unreadable.is_empty() {
        b.push(
            "memory-errors-clean",
            FindingSeverity::Pass,
            "memory",
            "No uncorrectable memory errors or pending repairs".to_string(),
            format!(
                "ECC counters and repair state were read on {} GPU(s). Counters cover the time since the driver loaded.",
                gpus.len()
            ),
            None,
        );
    }
}

fn assess_fault_log(log: &FaultLog, rules: &HardFailRules, b: &mut Builder) {
    for (class, id, severity, title, remediation) in [
        (
            XidClass::Critical,
            "gpu-fault-critical",
            FindingSeverity::Critical,
            "GPU faults that need a reset, repair or support",
            Some(
                "Follow NVIDIA's Xid catalog for these codes. After the repair, reboot and run the check again.",
            ),
        ),
        (
            XidClass::Warning,
            "gpu-fault-warning",
            FindingSeverity::Warning,
            "GPU faults that need attention",
            Some("Look up these codes in NVIDIA's Xid catalog."),
        ),
        (
            XidClass::Application,
            "gpu-fault-application",
            FindingSeverity::Info,
            "GPU faults usually caused by applications",
            None,
        ),
    ] {
        let xids: Vec<&XidRecord> = log.xids.iter().filter(|x| x.class == class).collect();
        if xids.is_empty() {
            continue;
        }
        match class {
            XidClass::Critical => b.fail(rules.critical_xid),
            XidClass::Warning => b.warned = true,
            XidClass::Application => {}
        }
        let mut codes: Vec<u32> = xids.iter().map(|x| x.code).collect();
        codes.sort_unstable();
        codes.dedup();
        let codes: Vec<String> = codes.iter().map(u32::to_string).collect();
        b.push(
            id,
            severity,
            "faults",
            format!("{title}: Xid {}", codes.join(", ")),
            xids.iter()
                .map(|x| describe_xid(x))
                .collect::<Vec<_>>()
                .join("; "),
            remediation,
        );
    }

    let problem = log.problem.clone().unwrap_or_default();
    match log.status {
        FaultLogStatus::SinceBoot if log.xids.is_empty() => b.push(
            "gpu-fault-log-clean",
            FindingSeverity::Pass,
            "faults",
            format!("No GPU faults logged since boot{}", uptime_suffix(log)),
            "The kernel log reaches back to boot and has no Xid messages.".to_string(),
            None,
        ),
        FaultLogStatus::SinceBoot => {}
        FaultLogStatus::Partial => {
            b.gaps.push(problem.clone());
            b.push(
                "gpu-fault-log-partial",
                FindingSeverity::Warning,
                "faults",
                "The GPU fault log covers only part of the time since boot".to_string(),
                problem,
                Some("Reboot and run the check again, or keep more kernel log history."),
            );
        }
        FaultLogStatus::NoDriverMessages | FaultLogStatus::Unreadable => {
            b.gaps
                .push("the GPU fault log could not be read".to_string());
            b.push(
                "gpu-fault-log-unreadable",
                FindingSeverity::Warning,
                "faults",
                "The GPU fault log could not be read".to_string(),
                problem,
                Some("Run the check as root, or as a member of the `systemd-journal` or `adm` group."),
            );
        }
    }
}

fn retired_pages(gpu: &GpuMemoryHealth) -> Option<u64> {
    Some(
        gpu.retired_pages_single_bit
            .value()?
            .saturating_add(*gpu.retired_pages_double_bit.value()?),
    )
}

fn counters_read(gpu: &GpuMemoryHealth) -> bool {
    gpu.uncorrected_since_load.value().is_some() && gpu.uncorrected_lifetime.value().is_some()
}

fn repairs_read(gpu: &GpuMemoryHealth) -> bool {
    let retired = retired_pages(gpu).is_some() && gpu.retirement_pending.value().is_some();
    let remapped = gpu.remapped_rows_uncorrected.value().is_some()
        && gpu.remap_pending.value().is_some()
        && gpu.remap_failed.value().is_some();
    // An error while reading the recovery action can hide a needed reset.
    (retired || remapped) && gpu.recovery_action != Reading::Unreadable
}

/// Collect text for every GPU that has some: the list of GPUs for a title and
/// the details for each.
fn per_gpu(
    gpus: &[GpuMemoryHealth],
    describe: impl Fn(&GpuMemoryHealth) -> Vec<String>,
) -> Option<(String, String)> {
    let mut indexes = Vec::new();
    let mut details = Vec::new();
    for gpu in gpus {
        let parts = describe(gpu);
        if !parts.is_empty() {
            indexes.push(gpu.index);
            details.push(format!("GPU {}: {}", gpu.index, parts.join(", ")));
        }
    }
    (!indexes.is_empty()).then(|| (gpu_list(&indexes), details.join("; ")))
}

fn gpu_list(indexes: &[usize]) -> String {
    let numbers: Vec<String> = indexes.iter().map(usize::to_string).collect();
    format!("GPU {}", numbers.join(", "))
}

fn describe_xid(xid: &XidRecord) -> String {
    let place = match xid.gpu_index {
        Some(index) => format!("GPU {index}"),
        None => format!("PCI {} (not in the inventory)", xid.pci),
    };
    let last = xid
        .last_seconds
        .map(|s| format!(", last {} after boot", duration(s)))
        .unwrap_or_default();
    format!(
        "{place}: Xid {} ({}) x{}{last}",
        xid.code, xid.name, xid.count
    )
}

fn uptime_suffix(log: &FaultLog) -> String {
    log.uptime_seconds
        .map(|s| format!(" ({} ago)", duration(s)))
        .unwrap_or_default()
}

pub fn duration(seconds: u64) -> String {
    match seconds {
        0..=119 => format!("{seconds} seconds"),
        120..=7199 => format!("{} minutes", seconds / 60),
        7200..=172_799 => format!("{} hours", seconds / 3600),
        _ => format!("{} days", seconds / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Reading::{Unreadable, UnsupportedByDriver, UnsupportedByGpu, Value};

    fn healthy(index: usize) -> GpuMemoryHealth {
        GpuMemoryHealth {
            index,
            ecc_mode: Value("Enabled".to_string()),
            corrected_since_load: Value(0),
            uncorrected_since_load: Value(0),
            corrected_lifetime: Value(0),
            uncorrected_lifetime: Value(0),
            sram_threshold_exceeded: Value(false),
            retired_pages_single_bit: UnsupportedByGpu,
            retired_pages_double_bit: UnsupportedByGpu,
            retirement_pending: UnsupportedByGpu,
            remapped_rows_corrected: Value(0),
            remapped_rows_uncorrected: Value(0),
            remap_pending: Value(false),
            remap_failed: Value(false),
            recovery_action: Value("None".to_string()),
        }
    }

    fn quiet() -> FaultLog {
        FaultLog {
            status: FaultLogStatus::SinceBoot,
            sources: vec!["dmesg".to_string()],
            problem: None,
            uptime_seconds: Some(3600),
            xids: Vec::new(),
        }
    }

    fn xid(code: u32, class: XidClass) -> XidRecord {
        XidRecord {
            code,
            name: "fault".to_string(),
            class,
            pci: "0000:18:00".to_string(),
            gpu_index: Some(0),
            count: 1,
            first_seconds: Some(10),
            last_seconds: Some(10),
        }
    }

    fn run(memory: Vec<GpuMemoryHealth>, fault_log: FaultLog) -> HealthAssessment {
        assess(
            &GpuHealthRecord { memory, fault_log },
            &HardFailRules::default(),
        )
    }

    fn ids(a: &HealthAssessment) -> Vec<&str> {
        a.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn only_a_fully_read_clean_node_gets_full_points() {
        let a = run(vec![healthy(0), healthy(1)], quiet());
        assert_eq!((a.score, a.hard_fail), (Some(100), false));
        assert_eq!(ids(&a), ["memory-errors-clean", "gpu-fault-log-clean"]);

        // Older drivers lack the SRAM and recovery fields; that is no gap.
        let mut older = healthy(0);
        older.sram_threshold_exceeded = UnsupportedByDriver;
        older.recovery_action = UnsupportedByDriver;
        assert_eq!(run(vec![older], quiet()).score, Some(100));

        // Turing and earlier report retired pages instead of row remaps.
        let mut turing = healthy(0);
        turing.retired_pages_single_bit = Value(1);
        turing.retired_pages_double_bit = Value(0);
        turing.retirement_pending = Value(false);
        turing.remapped_rows_corrected = UnsupportedByGpu;
        turing.remapped_rows_uncorrected = UnsupportedByGpu;
        turing.remap_pending = UnsupportedByGpu;
        turing.remap_failed = UnsupportedByGpu;
        let a = run(vec![turing], quiet());
        assert_eq!(a.score, Some(100));
        assert!(ids(&a).contains(&"memory-error-history"));
    }

    #[test]
    fn missing_evidence_gets_no_points_and_says_which_kind() {
        let mut cases = Vec::new();
        let mut gpu = healthy(1);
        gpu.ecc_mode = UnsupportedByGpu;
        cases.push((gpu, quiet(), "memory-ecc-unsupported"));
        let mut gpu = healthy(1);
        gpu.ecc_mode = Value("Disabled".to_string());
        cases.push((gpu, quiet(), "memory-ecc-disabled"));
        for spoil in [
            (|g: &mut GpuMemoryHealth| g.ecc_mode = Unreadable) as fn(&mut GpuMemoryHealth),
            |g| g.uncorrected_since_load = Unreadable,
            |g| g.uncorrected_lifetime = UnsupportedByGpu,
            |g| g.remap_failed = Unreadable,
            |g| g.recovery_action = Unreadable,
        ] {
            let mut gpu = healthy(1);
            spoil(&mut gpu);
            cases.push((gpu, quiet(), "memory-errors-unreadable"));
        }
        for (status, id) in [
            (FaultLogStatus::Partial, "gpu-fault-log-partial"),
            (FaultLogStatus::NoDriverMessages, "gpu-fault-log-unreadable"),
            (FaultLogStatus::Unreadable, "gpu-fault-log-unreadable"),
        ] {
            let log = FaultLog {
                status,
                problem: Some("log problem".to_string()),
                ..quiet()
            };
            cases.push((healthy(1), log, id));
        }
        for (gpu, log, id) in cases {
            // The other GPU being healthy does not make up for it.
            let a = run(vec![healthy(0), gpu], log);
            assert_eq!((a.score, a.hard_fail), (None, false), "{id}");
            assert!(ids(&a).contains(&id), "{id} not in {:?}", ids(&a));
            assert!(!a.detail.is_empty());
        }
    }

    #[test]
    fn problems_count_even_when_other_evidence_is_missing() {
        for spoil in [
            (|g: &mut GpuMemoryHealth| g.remap_failed = Value(true)) as fn(&mut GpuMemoryHealth),
            |g| g.sram_threshold_exceeded = Value(true),
            |g| g.uncorrected_since_load = Value(1),
            |g| g.recovery_action = Value("Drain and Reset".to_string()),
            |g| g.remapped_rows_uncorrected = Value(512),
            |g| {
                g.retired_pages_single_bit = Value(30);
                g.retired_pages_double_bit = Value(30);
            },
        ] {
            let mut gpu = healthy(0);
            gpu.ecc_mode = Value("Disabled".to_string());
            spoil(&mut gpu);
            let log = FaultLog {
                status: FaultLogStatus::Unreadable,
                ..quiet()
            };
            let a = run(vec![gpu], log);
            assert_eq!((a.score, a.hard_fail), (Some(20), true), "{:?}", ids(&a));
        }
    }

    #[test]
    fn a_warning_counts_whatever_else_is_missing() {
        type Spoil = fn(&mut GpuMemoryHealth);
        let gaps: [(&str, Spoil, FaultLogStatus); 6] = [
            (
                "memory-ecc-unsupported",
                |g| g.ecc_mode = UnsupportedByGpu,
                FaultLogStatus::SinceBoot,
            ),
            (
                "memory-ecc-disabled",
                |g| g.ecc_mode = Value("Disabled".to_string()),
                FaultLogStatus::SinceBoot,
            ),
            (
                "memory-errors-unreadable",
                |g| g.uncorrected_since_load = Unreadable,
                FaultLogStatus::SinceBoot,
            ),
            ("gpu-fault-log-partial", |_| {}, FaultLogStatus::Partial),
            (
                "gpu-fault-log-unreadable",
                |_| {},
                FaultLogStatus::NoDriverMessages,
            ),
            (
                "gpu-fault-log-unreadable",
                |_| {},
                FaultLogStatus::Unreadable,
            ),
        ];
        for (gap, spoil, status) in gaps {
            let mut gpu = healthy(0);
            spoil(&mut gpu);
            let log = FaultLog {
                status,
                problem: Some("log problem".to_string()),
                ..quiet()
            };
            // The gap alone earns nothing.
            assert_eq!(run(vec![gpu.clone()], log.clone()).score, None, "{gap}");

            let mut pending = gpu.clone();
            pending.remap_pending = Value(true);
            let mut pages = gpu.clone();
            pages.retired_pages_single_bit = Value(15);
            pages.retired_pages_double_bit = Value(0);
            let mut fault = log.clone();
            fault.xids.push(xid(63, XidClass::Warning));
            for a in [
                run(vec![pending], log.clone()),
                run(vec![pages], log.clone()),
                run(vec![gpu], fault),
            ] {
                assert_eq!((a.score, a.hard_fail), (Some(75), false), "{gap}");
                assert!(ids(&a).contains(&gap), "{gap} not in {:?}", ids(&a));
                assert!(!a.detail.is_empty(), "{gap}");
            }
        }
    }

    #[test]
    fn each_hard_fail_rule_can_be_turned_off() {
        let off = HardFailRules {
            gpu_memory_failure: Some(false),
            uncorrected_memory_errors: Some(false),
            gpu_recovery_required: Some(false),
            critical_xid: Some(false),
            ..HardFailRules::default()
        };
        let mut gpu = healthy(0);
        gpu.remap_failed = Value(true);
        gpu.uncorrected_since_load = Value(3);
        gpu.recovery_action = Value("Reset".to_string());
        let mut log = quiet();
        log.xids.push(xid(79, XidClass::Critical));
        let a = assess(
            &GpuHealthRecord {
                memory: vec![gpu],
                fault_log: log,
            },
            &off,
        );
        assert_eq!((a.score, a.hard_fail), (Some(20), false));
    }

    #[test]
    fn repairs_waiting_for_a_reset_lower_the_score_without_failing() {
        let mut gpu = healthy(0);
        gpu.remap_pending = Value(true);
        let a = run(vec![gpu], quiet());
        assert_eq!((a.score, a.hard_fail), (Some(75), false));
        assert!(ids(&a).contains(&"memory-repair-pending"));
        assert!(!ids(&a).contains(&"memory-errors-clean"));
    }

    #[test]
    fn faults_count_by_class() {
        for (class, score, hard_fail) in [
            (XidClass::Critical, 20, true),
            (XidClass::Warning, 75, false),
            (XidClass::Application, 100, false),
        ] {
            let mut log = quiet();
            log.xids.push(xid(1, class));
            let a = run(vec![healthy(0)], log);
            assert_eq!((a.score, a.hard_fail), (Some(score), hard_fail));
            assert!(!ids(&a).contains(&"gpu-fault-log-clean"));
        }
    }
}
