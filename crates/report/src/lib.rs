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
            score_lines.push_str(&format!(
                "- {}: {} (weight {}%, weighted {:.1})\n",
                category.category,
                category.category_score,
                category.weight_percent,
                category.weighted_points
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

    format!(
        "# NodeProof Report\n\n\
         ## 1. Executive Verdict\n\
         - Verdict: {:?}\n\
         - Score: {}\n\
         - Run ID: {}\n\n\
         ## 2. Node Identity\n\
         - Hostname: {}\n\
         - Platform: {}\n\
         - Architecture: {}\n\n\
         ## 3. Test Profile\n\
         - Profile: {}\n\
         - Started At: {}\n\
         - Ended At: {}\n\n\
         ## 4. Score Summary\n{}\n\
         ## 10. Findings\n{}\n\
         ## 12. Evidence Index\n{}\n\
         ## 14. Appendix: Raw Command Summaries\n{}\n",
        run.verdict,
        run.score
            .map(|score| score.to_string())
            .unwrap_or_else(|| "n/a".to_string()),
        run.id,
        run.node.hostname,
        run.node.platform,
        run.node.architecture,
        run.profile,
        run.started_at,
        run.ended_at.clone().unwrap_or_else(|| "n/a".to_string()),
        score_lines,
        findings_lines,
        evidence_lines,
        command_lines
    )
}
