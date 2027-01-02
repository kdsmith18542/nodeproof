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

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// A standalone HTML report with inline CSS and no scripts or external
/// resources. All run and metadata text is escaped.
pub fn render_run_html(run: &NodeCheckRun, metadata: &[(String, String)]) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>NodeProof Report - {}</title>",
        escape_html(&run.id)
    );
    out.push_str(
        "<style>\nbody{font-family:system-ui,-apple-system,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;line-height:1.45;color:#1f2328;background:#fff}\nh1,h2{line-height:1.2}h2{margin-top:2rem;border-bottom:1px solid #d0d7de;padding-bottom:.25rem}\ntable{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.9rem}\nth,td{border:1px solid #d0d7de;padding:.35rem .5rem;text-align:left;vertical-align:top}\nth{background:#f6f8fa}\npre{background:#f6f8fa;padding:.75rem;overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:.85rem}\ncode{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}\n.muted{color:#57606a}\n.severity-critical,.verdict-failed{color:#b42318;font-weight:600}\n.severity-warning,.verdict-risky{color:#9a6700;font-weight:600}\n.severity-pass,.verdict-ready{color:#1a7f37;font-weight:600}\n.severity-info,.verdict-unknown{color:#0969da}\n</style>\n</head>\n<body>\n<main>\n",
    );
    let _ = writeln!(
        out,
        "<h1>NodeProof Report</h1>\n<p class=\"muted\">Run <code>{}</code> &middot; Profile <code>{}</code></p>",
        escape_html(&run.id),
        escape_html(&run.profile)
    );

    let verdict = format!("{:?}", run.verdict);
    let _ = writeln!(
        out,
        "<section id=\"verdict\"><h2>1. Executive Verdict</h2><dl><dt>Verdict</dt><dd class=\"verdict-{}\">{}</dd><dt>Score</dt><dd>{}</dd><dt>Run ID</dt><dd><code>{}</code></dd></dl></section>",
        verdict.to_lowercase(),
        escape_html(&verdict),
        run.score
            .map(|score| score.to_string())
            .unwrap_or_else(|| "n/a".to_string()),
        escape_html(&run.id)
    );

    out.push_str("<section id=\"identity\"><h2>2. Node Identity</h2><dl>");
    let _ = writeln!(
        out,
        "<dt>Node ID</dt><dd><code>{}</code></dd><dt>Hostname</dt><dd>{}</dd><dt>Platform</dt><dd>{} {}</dd><dt>OS / kernel</dt><dd>{} / {}</dd><dt>CPU logical cores</dt><dd>{}</dd><dt>Memory bytes</dt><dd>{}</dd><dt>Hardware fingerprint</dt><dd><code>{}</code></dd></dl>",
        escape_html(&run.node.id),
        escape_html(&run.node.hostname),
        escape_html(&run.node.platform),
        escape_html(&run.node.architecture),
        escape_html(&run.node.os),
        escape_html(run.node.kernel.as_deref().unwrap_or("unknown")),
        run.node.cpu_logical_cores,
        run.node
            .memory_total_bytes
            .map(|bytes| bytes.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        escape_html(run.hardware_fingerprint.as_deref().unwrap_or("n/a"))
    );
    if !run.gpus.is_empty() {
        out.push_str("<table><thead><tr><th>#</th><th>GPU</th><th>UUID</th><th>Serial</th><th>PCI bus</th><th>VBIOS</th></tr></thead><tbody>");
        for gpu in &run.gpus {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                gpu.index,
                escape_html(&gpu.name),
                escape_html(gpu.uuid.as_deref().unwrap_or("n/a")),
                escape_html(gpu.serial.as_deref().unwrap_or("n/a")),
                escape_html(gpu.pci_bus_id.as_deref().unwrap_or("n/a")),
                escape_html(gpu.vbios_version.as_deref().unwrap_or("n/a"))
            );
        }
        out.push_str("</tbody></table>");
    }
    out.push_str("</section>\n");

    out.push_str("<section id=\"profile\"><h2>3. Test Profile</h2><dl>");
    let _ = writeln!(
        out,
        "<dt>Profile</dt><dd>{}</dd><dt>Started</dt><dd>{}</dd><dt>Ended</dt><dd>{}</dd><dt>Nonce</dt><dd><code>{}</code></dd>",
        escape_html(&run.profile),
        escape_html(&run.started_at),
        escape_html(run.ended_at.as_deref().unwrap_or("n/a")),
        escape_html(run.nonce.as_deref().unwrap_or("none"))
    );
    if let Some(policy) = &run.policy {
        let _ = writeln!(
            out,
            "<dt>Policy</dt><dd>{} (sha256 <code>{}</code>)</dd>",
            escape_html(&policy.source),
            escape_html(&policy.policy_sha256)
        );
    }
    out.push_str("</dl></section>\n");

    out.push_str("<section id=\"scores\"><h2>4. Score Summary</h2>");
    if run.score_breakdown.is_empty() {
        out.push_str("<p class=\"muted\">No score breakdown recorded.</p>");
    } else {
        out.push_str("<table><thead><tr><th>Category</th><th>Score</th><th>Weight</th><th>Weighted</th><th>Required</th><th>Note</th></tr></thead><tbody>");
        for category in &run.score_breakdown {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}%</td><td>{:.1}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&category.category),
                if category.evidenced {
                    category.category_score.to_string()
                } else {
                    "not checked".to_string()
                },
                category.weight_percent,
                category.weighted_points,
                if category.required { "yes" } else { "no" },
                escape_html(&category.detail)
            );
        }
        out.push_str("</tbody></table>");
    }
    out.push_str("</section>\n");

    let _ = writeln!(
        out,
        "<section id=\"gpu-health\"><h2>5. GPU Memory and Faults</h2><pre>{}</pre></section>",
        escape_html(&render_health_lines(run))
    );
    let _ = writeln!(
        out,
        "<section id=\"container-access\"><h2>5a. Container GPU Access</h2><pre>{}</pre></section>",
        escape_html(&render_container_lines(run))
    );

    out.push_str("<section id=\"findings\"><h2>10. Findings</h2>");
    if run.findings.is_empty() {
        out.push_str("<p class=\"muted\">No findings recorded.</p>");
    } else {
        out.push_str("<table><thead><tr><th>Severity</th><th>ID</th><th>Category</th><th>Title</th><th>Detail</th><th>Remediation</th></tr></thead><tbody>");
        for finding in &run.findings {
            let severity = format!("{:?}", finding.severity);
            let _ = writeln!(
                out,
                "<tr><td class=\"severity-{}\">{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                severity.to_lowercase(),
                escape_html(&severity),
                escape_html(&finding.id),
                escape_html(&finding.category),
                escape_html(&finding.title),
                escape_html(&finding.detail),
                escape_html(finding.remediation.as_deref().unwrap_or(""))
            );
        }
        out.push_str("</tbody></table>");
    }
    out.push_str("</section>\n");

    out.push_str("<section id=\"evidence\"><h2>12. Evidence Index</h2>");
    if run.evidence.is_empty() {
        out.push_str("<p class=\"muted\">No evidence recorded.</p>");
    } else {
        out.push_str("<table><thead><tr><th>Source</th><th>Summary</th><th>Captured</th><th>Trust</th><th>SHA-256</th></tr></thead><tbody>");
        for evidence in &run.evidence {
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                escape_html(&evidence.source),
                escape_html(&evidence.summary),
                escape_html(&evidence.captured_at),
                escape_html(&evidence.trust_level),
                escape_html(&evidence.data_hash)
            );
        }
        out.push_str("</tbody></table>");
    }
    out.push_str("</section>\n");

    if !run.raw_evidence.is_empty() {
        out.push_str("<section id=\"raw-output\"><h2>15. Appendix: Raw Tool Output</h2>");
        for raw in &run.raw_evidence {
            let _ = writeln!(
                out,
                "<details><summary><code>{}</code> (sha256 <code>{}</code>, captured {})</summary><pre>{}</pre></details>",
                escape_html(&raw.source),
                escape_html(&raw.sha256),
                escape_html(&raw.captured_at),
                escape_html(&raw.content)
            );
        }
        out.push_str("</section>\n");
    }

    if !metadata.is_empty() {
        out.push_str("<section id=\"metadata\"><h2>13. Hashes and Signatures</h2><dl>");
        for (key, value) in metadata {
            let _ = writeln!(
                out,
                "<dt>{}</dt><dd><code>{}</code></dd>",
                escape_html(key),
                escape_html(value)
            );
        }
        out.push_str("</dl></section>\n");
    }

    out.push_str("</main>\n</body>\n</html>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::escape_html;

    #[test]
    fn html_escaping_covers_markup_and_quotes() {
        assert_eq!(
            escape_html("<script>alert(\"x&y\")</script> '"),
            "&lt;script&gt;alert(&quot;x&amp;y&quot;)&lt;/script&gt; &#39;"
        );
    }
}
