use nodeproof_core::{
    ContainerAccessStatus, FaultLogStatus, NodeCheckRun, NodeScanResult, Reading,
    ScoreBreakdownItem,
};

pub const MEMORY_CATEGORY: &str = "Memory/ECC/error indicators";

/// What a category could not check, as the end of its score line. Memory can
/// have a score and missing evidence at once, because a problem always counts.
pub fn missing_note(category: &ScoreBreakdownItem) -> String {
    if category.detail.is_empty() {
        String::new()
    } else if !category.evidenced {
        format!(": {}", category.detail)
    } else if category.category == MEMORY_CATEGORY {
        format!("; not checked: {}", category.detail)
    } else {
        String::new()
    }
}

pub fn render_scan_markdown(scan: &NodeScanResult) -> String {
    format!(
        "# NodeProof Scan Report\n\n\
         - Verdict: n/a (a scan only collects host facts; `nodeproof check node` scores them)\n\
         - Profile: {}\n\
         - Collected At: {}\n\
         - Hostname: {}\n\
         - Platform: {}\n\
         - Architecture: {}\n\
         - CPU Logical Cores: {}\n",
        scan.profile,
        scan.collected_at,
        scan.node.hostname,
        scan.node.platform,
        scan.node.architecture,
        scan.node.cpu_logical_cores
    )
}

pub fn render_run_markdown(run: &NodeCheckRun) -> String {
    let mut findings_lines = String::new();
    if run.findings.is_empty() {
        findings_lines.push_str("- None\n");
    } else {
        for finding in &run.findings {
            findings_lines.push_str(&format!(
                "- [{}] {}: {}\n",
                format!("{:?}", finding.severity).to_lowercase(),
                finding.category,
                finding.title
            ));
        }
    }

    let mut score_lines = String::new();
    if run.score_breakdown.is_empty() {
        score_lines.push_str("- No score breakdown available\n");
    } else {
        for category in &run.score_breakdown {
            let required = if category.required { ", required" } else { "" };
            if category.evidenced {
                score_lines.push_str(&format!(
                    "- {}: {} (weight {}%{required}, weighted {:.1}){}\n",
                    category.category,
                    category.category_score,
                    category.weight_percent,
                    category.weighted_points,
                    missing_note(category)
                ));
            } else {
                score_lines.push_str(&format!(
                    "- {}: not checked (weight {}%{required}, no points){}\n",
                    category.category,
                    category.weight_percent,
                    missing_note(category)
                ));
            }
        }
    }

    let mut raw_lines = String::new();
    if run.raw_evidence.is_empty() {
        raw_lines.push_str("- None\n");
    } else {
        for raw in &run.raw_evidence {
            raw_lines.push_str(&format!(
                "- {} @ {}: sha256 {}{} ({} bytes kept in the run file)\n",
                raw.source,
                raw.captured_at,
                raw.sha256,
                if raw.redacted { ", redacted" } else { "" },
                raw.content.len()
            ));
        }
    }

    let mut evidence_lines = String::new();
    if run.evidence.is_empty() {
        evidence_lines.push_str("- None\n");
    } else {
        for ev in &run.evidence {
            evidence_lines.push_str(&format!(
                "- {} @ {}: {}\n",
                ev.source, ev.captured_at, ev.summary
            ));
        }
    }

    let mut command_lines = String::new();
    let command_evidence: Vec<_> = run
        .evidence
        .iter()
        .filter(|ev| ev.source.starts_with("command."))
        .collect();
    if command_evidence.is_empty() {
        command_lines.push_str("- None\n");
    } else {
        for ev in command_evidence {
            command_lines.push_str(&format!(
                "- {} @ {}: {}\n",
                ev.source, ev.captured_at, ev.summary
            ));
        }
    }

    let identity_lines = render_identity_lines(run);
    let policy_lines = render_policy_lines(run);
    let provenance_lines = render_provenance_lines(run);
    let health_lines = render_health_lines(run);
    let container_lines = render_container_lines(run);

    format!(
        "# NodeProof Report\n\n\
         ## 1. Executive Verdict\n\
         - Verdict: {:?}\n\
         - Score: {}\n\
         - Run ID: {}\n\n\
         ## 2. Node Identity\n\
         - Hostname: {} (label only, not the identity)\n\
         - Platform: {}\n\
         - Architecture: {}\n\
         {}\n\
         ## 3. Test Profile\n\
         - Profile: {}\n\
         - Started At: {}\n\
         - Ended At: {}\n\
         - Nonce: {}\n\n\
         ## 3a. Policy\n{}\n\
         ## 3b. Tool Provenance\n{}\n\
         ## 4. Score Summary\n{}\n\
         ## 5. GPU Memory and Faults\n{}\n\
         ## 5a. Container GPU Access\n{}\n\
         ## 10. Findings\n{}\n\
         ## 12. Evidence Index\n{}\n\
         ## 14. Appendix: Raw Command Summaries\n{}\n\
         ## 15. Appendix: Raw Tool Output\n{}\n",
        run.verdict,
        run.score
            .map(|score| score.to_string())
            .unwrap_or_else(|| "n/a".to_string()),
        run.id,
        run.node.hostname,
        run.node.platform,
        run.node.architecture,
        identity_lines,
        run.profile,
        run.started_at,
        run.ended_at.clone().unwrap_or_else(|| "n/a".to_string()),
        run.nonce.as_deref().unwrap_or("none"),
        policy_lines,
        provenance_lines,
        score_lines,
        health_lines,
        container_lines,
        findings_lines,
        evidence_lines,
        command_lines,
        raw_lines
    )
}

fn render_identity_lines(run: &NodeCheckRun) -> String {
    let mut out = format!("- Node ID: {}\n", run.node.id);
    match &run.node.identity {
        Some(identity) => {
            out.push_str(&format!(
                "- Node ID Source: {}{}\n",
                identity.source,
                if identity.stable {
                    ""
                } else {
                    " (not stable: this run cannot be tied to a machine)"
                }
            ));
        }
        None => out.push_str("- Node ID Source: unknown (run predates stable node IDs)\n"),
    }
    out.push_str(&format!(
        "- Hardware Fingerprint: {}\n",
        run.hardware_fingerprint.as_deref().unwrap_or("n/a")
    ));
    if run.gpus.is_empty() {
        out.push_str("- GPUs: none recorded\n");
    } else {
        out.push_str(&format!("- GPUs: {}\n", run.gpus.len()));
        for gpu in &run.gpus {
            out.push_str(&format!(
                "  - [{}] {} | UUID {} | serial {} | PCI {} | VBIOS {}\n",
                gpu.index,
                gpu.name,
                gpu.uuid.as_deref().unwrap_or("n/a"),
                gpu.serial.as_deref().unwrap_or("n/a"),
                gpu.pci_bus_id.as_deref().unwrap_or("n/a"),
                gpu.vbios_version.as_deref().unwrap_or("n/a"),
            ));
        }
    }
    out
}

fn render_health_lines(run: &NodeCheckRun) -> String {
    let Some(health) = &run.gpu_health else {
        return "- Not checked in this run\n".to_string();
    };
    let mut out = String::new();
    for gpu in &health.memory {
        out.push_str(&format!(
            "- GPU {}: ECC {}; recovery action {}\n",
            gpu.index, gpu.ecc_mode, gpu.recovery_action
        ));
        out.push_str(&format!(
            "  - Uncorrectable errors: {} since driver load, {} over the board's life\n",
            gpu.uncorrected_since_load, gpu.uncorrected_lifetime
        ));
        out.push_str(&format!(
            "  - Corrected errors: {} since driver load, {} over the board's life\n",
            gpu.corrected_since_load, gpu.corrected_lifetime
        ));
        out.push_str(&format!(
            "  - SRAM error threshold exceeded: {}\n",
            yes_no(&gpu.sram_threshold_exceeded)
        ));
        // A GPU has page retirement or row remapping, not both.
        if gpu.retired_pages_double_bit != Reading::UnsupportedByGpu {
            out.push_str(&format!(
                "  - Retired pages: {} single-bit, {} double-bit; pending: {}\n",
                gpu.retired_pages_single_bit,
                gpu.retired_pages_double_bit,
                yes_no(&gpu.retirement_pending)
            ));
        }
        if gpu.remapped_rows_uncorrected != Reading::UnsupportedByGpu {
            out.push_str(&format!(
                "  - Remapped rows: {} corrected, {} uncorrectable; pending: {}; failed: {}\n",
                gpu.remapped_rows_corrected,
                gpu.remapped_rows_uncorrected,
                yes_no(&gpu.remap_pending),
                yes_no(&gpu.remap_failed)
            ));
        }
    }

    let log = &health.fault_log;
    out.push_str(&format!(
        "- Fault log: {}\n",
        match log.status {
            FaultLogStatus::SinceBoot => "covers the time since boot".to_string(),
            _ => log.problem.clone().unwrap_or_default(),
        }
    ));
    if let Some(seconds) = log.uptime_seconds {
        out.push_str(&format!(
            "- Time since boot: {:.1} hours\n",
            seconds as f64 / 3600.0
        ));
    }
    for xid in &log.xids {
        out.push_str(&format!(
            "- Xid {} ({}) x{} on {}\n",
            xid.code,
            xid.name,
            xid.count,
            xid.gpu_index.map_or_else(
                || format!("PCI {} (not in the inventory)", xid.pci),
                |index| format!("GPU {index}")
            )
        ));
    }
    out
}

fn render_container_lines(run: &NodeCheckRun) -> String {
    let Some(record) = &run.container_access else {
        return "- Not checked in this run\n".to_string();
    };
    let status = match record.status {
        ContainerAccessStatus::Passed => "passed",
        ContainerAccessStatus::Failed => "failed",
        ContainerAccessStatus::Unavailable => "not checked",
    };
    let mut out = format!(
        "- Runtime: {} | Image: {} | Status: {}\n",
        record.runtime, record.image, status
    );
    for line in &record.gpu_lines {
        out.push_str(&format!("  - {line}\n"));
    }
    if let Some(problem) = &record.problem {
        out.push_str(&format!("- Problem: {problem}\n"));
    }
    out
}

fn yes_no(reading: &Reading<bool>) -> String {
    match reading.value() {
        Some(true) => "yes".to_string(),
        Some(false) => "no".to_string(),
        None => reading.to_string(),
    }
}

fn render_policy_lines(run: &NodeCheckRun) -> String {
    let Some(record) = &run.policy else {
        return "- Not recorded (run predates policy pinning)\n".to_string();
    };
    let thresholds = &record.policy.score_thresholds;
    let weights = record
        .weights
        .iter()
        .map(|(name, weight)| format!("{name}={weight}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "- Source: {}{}\n- Policy SHA-256: {}\n- Thresholds: ready>={} degraded>={} risky>={}\n- Weights: {}\n",
        record.source,
        record
            .path
            .as_deref()
            .map(|path| format!(" ({path})"))
            .unwrap_or_default(),
        record.policy_sha256,
        thresholds.ready,
        thresholds.degraded,
        thresholds.risky,
        weights
    )
}

fn render_provenance_lines(run: &NodeCheckRun) -> String {
    let Some(provenance) = &run.provenance else {
        return "- Not recorded (run predates tool provenance)\n".to_string();
    };
    let mut out = format!(
        "- NodeProof: {} (binary sha256 {})\n- Driver: {}\n- CUDA: {}\n",
        provenance.nodeproof_version,
        provenance
            .nodeproof_binary_sha256
            .as_deref()
            .unwrap_or("unknown"),
        provenance.driver_version.as_deref().unwrap_or("unknown"),
        provenance.cuda_version.as_deref().unwrap_or("unknown"),
    );
    for tool in &provenance.tools {
        out.push_str(&format!(
            "- {}: {} -> {} (sha256 {}){}\n",
            tool.name,
            tool.requested,
            tool.resolved_path.as_deref().unwrap_or("not found"),
            tool.sha256.as_deref().unwrap_or("unknown"),
            tool.version
                .as_deref()
                .map(|v| format!(", {v}"))
                .unwrap_or_default(),
        ));
    }
    out
}
