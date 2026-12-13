use nodeproof_core::{NodeCheckRun, NodeScanResult};

pub fn render_scan_markdown(scan: &NodeScanResult) -> String {
    format!(
        "# NodeProof Scan Report\n\n\
         - Verdict: unknown (scoring not implemented yet)\n\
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
                    "- {}: {} (weight {}%{required}, weighted {:.1})\n",
                    category.category,
                    category.category_score,
                    category.weight_percent,
                    category.weighted_points
                ));
            } else {
                score_lines.push_str(&format!(
                    "- {}: not checked (weight {}%{required}, no points)\n",
                    category.category, category.weight_percent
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
