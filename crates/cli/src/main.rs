use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use humantime::{format_rfc3339_seconds, parse_duration, parse_rfc3339};
use nodeproof_core::{
    ConfigPath, EvidenceItem, Finding, FindingSeverity, GpuIdentity, NodeCheckRun,
    ScoreBreakdownItem, ToolProvenance, ToolRecord, Verdict, complete_run, ensure_local_dirs,
    hardware_fingerprint, list_runs, load_config, load_latest_run, load_policy, load_run, new_run,
    normalize_nonce, pin_policy, save_run, scan_local_node, sha256_file,
};
use nodeproof_nvidia::{
    DcgmDiagnosticVerdict, NvidiaInventory, TelemetrySummary, collect_telemetry_window_with_bin,
    contains_permission_denied, detect_dcgm_with_bin, detect_inventory_with_bin, plugin_info,
    run_dcgm_diagnostic_with_bin,
};
use nodeproof_report::render_run_markdown;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tracing_subscriber::{EnvFilter, fmt};

#[derive(Debug, Parser)]
#[command(name = "nodeproof")]
#[command(
    author,
    version,
    about = "Node readiness checks for GPU infrastructure"
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, default_value = "info", global = true)]
    log_level: String,
    #[arg(long, value_enum, default_value_t = LogFormat::Pretty, global = true)]
    log_format: LogFormat,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormat {
    Pretty,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RedactTarget {
    Hostnames,
    Serials,
    Usernames,
    Ips,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Scan {
        #[command(subcommand)]
        target: ScanCommands,
    },
    Check {
        #[command(subcommand)]
        target: CheckCommands,
    },
    Test {
        #[command(subcommand)]
        target: TestCommands,
    },
    Report {
        #[command(subcommand)]
        target: ReportCommands,
    },
    Score {
        #[command(subcommand)]
        target: ScoreCommands,
    },
    Runs {
        #[command(subcommand)]
        target: RunsCommands,
    },
    Plugins,
    Config,
    Server,
    Agent,
}

#[derive(Debug, Subcommand)]
enum ScanCommands {
    Node {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CheckCommands {
    Node {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        duration: Option<String>,
        /// Policy file to score with. Overrides `scoring.policy` in the config;
        /// without either, the built-in policy is used. Nothing is read from
        /// the current directory unless named here or in the config.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Relying-party nonce (hex, 8 to 64 bytes), embedded in the run so a
        /// buyer can tell this run from a replayed older one.
        #[arg(long)]
        nonce: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum TestCommands {
    Nvidia {
        #[command(subcommand)]
        target: NvidiaTestCommands,
    },
}

#[derive(Debug, Subcommand)]
enum NvidiaTestCommands {
    Dcgm,
    TelemetryWindow {
        #[arg(long, default_value = "120s")]
        duration: String,
    },
}

#[derive(Debug, Subcommand)]
enum ReportCommands {
    Generate {
        #[arg(long, default_value = "markdown")]
        format: String,
        #[arg(long)]
        run: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, value_enum, value_delimiter = ',')]
        redact: Vec<RedactTarget>,
        #[arg(long)]
        signing_key_env: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ScoreCommands {
    Latest,
}

#[derive(Debug, Subcommand)]
enum RunsCommands {
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    Compare {
        #[arg(long, default_value = "latest")]
        run_a: String,
        #[arg(long, default_value = "previous")]
        run_b: String,
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(classify_error_code(&err));
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(&cli.log_level, cli.log_format)?;

    let (config, config_path) = load_config(cli.config.as_deref())?;
    ensure_local_dirs(&config)?;

    tracing::info!(
        config_source = %describe_config_path(&config_path),
        data_dir = %config.nodeproof.data_dir.display(),
        report_dir = %config.nodeproof.report_dir.display(),
        "configuration loaded"
    );

    match cli.command {
        Commands::Scan { target } => match target {
            ScanCommands::Node { json } => {
                let scan = scan_local_node(&config);
                if json {
                    println!("{}", serde_json::to_string_pretty(&scan)?);
                } else {
                    println!("NodeProof local scan");
                    println!("hostname: {}", scan.node.hostname);
                    println!("platform: {}", scan.node.platform);
                    println!("architecture: {}", scan.node.architecture);
                    println!("profile: {}", scan.profile);
                    println!("collected_at: {}", scan.collected_at);
                }
            }
        },
        Commands::Check { target } => match target {
            CheckCommands::Node {
                profile,
                duration,
                policy: policy_arg,
                nonce,
            } => {
                let nonce = nonce
                    .as_deref()
                    .map(normalize_nonce)
                    .transpose()
                    .map_err(|err| anyhow::anyhow!("invalid --nonce: {err}"))?;
                let profile = profile.unwrap_or_else(|| config.nodeproof.default_profile.clone());
                let nvidia_smi_enabled = config.plugins.nvidia.nvidia_smi.enabled;
                let dcgm_enabled = config.plugins.nvidia.dcgm.enabled;
                let dcgmi_bin = resolve_dcgmi_path(&config);
                let scan = scan_local_node(&config);
                let mut run = new_run(scan.node, profile.clone());
                run.nonce = nonce;
                let loaded_policy = load_policy(&config, &profile, policy_arg.as_deref())?;
                let profile_weights = weights_for_profile(&profile);
                let policy_record = pin_policy(&loaded_policy, profile_weights.as_map());
                let policy = loaded_policy.policy;
                if let Some(path) = &policy_record.path {
                    run.evidence.push(EvidenceItem::new(
                        "policy.file",
                        format!(
                            "{path} (file_sha256={}, policy_sha256={})",
                            policy_record.file_sha256.as_deref().unwrap_or("unknown"),
                            policy_record.policy_sha256
                        ),
                        run.started_at.clone(),
                        "operator-provided",
                    ));
                } else {
                    run.evidence.push(EvidenceItem::new(
                        "policy.default",
                        format!(
                            "using {} (policy_sha256={})",
                            policy_record.source, policy_record.policy_sha256
                        ),
                        run.started_at.clone(),
                        "inferred",
                    ));
                }
                run.policy = Some(policy_record);
                run.evidence.push(EvidenceItem::new(
                    "profile.weights",
                    format!(
                        "inventory={} driver={} dcgm={} thermal={} power={} memory={} container={} evidence={}",
                        profile_weights.inventory,
                        profile_weights.driver,
                        profile_weights.dcgm,
                        profile_weights.thermal,
                        profile_weights.power,
                        profile_weights.memory,
                        profile_weights.container,
                        profile_weights.evidence
                    ),
                    run.started_at.clone(),
                    "inferred",
                ));
                run.evidence.push(EvidenceItem::new(
                    "command.nvidia-smi.inventory",
                    "nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader,nounits",
                    run.started_at.clone(),
                    "inferred",
                ));

                let mut hard_fail = false;
                let mut permission_denied = false;
                let mut telemetry_summary: Option<TelemetrySummary> = None;
                let mut inventory_seen: Option<NvidiaInventory> = None;
                let mut dcgm_version: Option<String> = None;
                if let Some(duration) = duration {
                    let parsed_duration = parse_duration(&duration)
                        .with_context(|| "invalid --duration format (example: 120s, 5m)")?;
                    run.evidence.push(EvidenceItem::new(
                        "command.nvidia-smi.telemetry",
                        "nvidia-smi --query-gpu=temperature.gpu,power.draw,utilization.gpu --format=csv,noheader,nounits",
                        run.started_at.clone(),
                        "inferred",
                    ));
                    let telemetry = if nvidia_smi_enabled {
                        collect_telemetry_window_with_bin(parsed_duration, "nvidia-smi")?
                    } else {
                        TelemetrySummary {
                            available: false,
                            duration_seconds: parsed_duration.as_secs(),
                            sample_count: 0,
                            temperature_min_c: None,
                            temperature_max_c: None,
                            temperature_avg_c: None,
                            power_avg_w: None,
                            utilization_avg_pct: None,
                            error: Some("nvidia-smi collection disabled by config".to_string()),
                        }
                    };
                    telemetry_summary = Some(telemetry.clone());
                    run.evidence.push(EvidenceItem::new(
                        "nvidia.telemetry-window",
                        format!(
                            "available={}, samples={}, duration_seconds={}",
                            telemetry.available, telemetry.sample_count, telemetry.duration_seconds
                        ),
                        run.started_at.clone(),
                        "observed-telemetry",
                    ));
                    if !telemetry.available {
                        if telemetry
                            .error
                            .as_ref()
                            .map(|message| contains_permission_denied(message))
                            .unwrap_or(false)
                        {
                            permission_denied = true;
                            run.findings.push(Finding {
                                id: "telemetry-permission-denied".to_string(),
                                severity: FindingSeverity::Critical,
                                category: "permissions".to_string(),
                                title: "Telemetry collection blocked by permissions".to_string(),
                                detail: telemetry.error.clone().unwrap_or_default(),
                                remediation: Some(
                                    "Run with permissions that allow telemetry collection from NVIDIA tools."
                                        .to_string(),
                                ),
                            });
                        }
                        run.findings.push(Finding {
                            id: "telemetry-missing".to_string(),
                            severity: FindingSeverity::Warning,
                            category: "telemetry".to_string(),
                            title: "Telemetry window missing or incomplete".to_string(),
                            detail: telemetry
                                .error
                                .unwrap_or_else(|| "no telemetry samples collected".to_string()),
                            remediation: Some(
                                "Verify nvidia-smi access and rerun telemetry-window checks."
                                    .to_string(),
                            ),
                        });
                    } else if telemetry.temperature_max_c
                        >= Some(policy.warnings.high_load_temp_celsius as f64)
                    {
                        run.findings.push(Finding {
                            id: "high-load-temperature".to_string(),
                            severity: FindingSeverity::Warning,
                            category: "telemetry".to_string(),
                            title: "GPU temperature exceeded high-load threshold".to_string(),
                            detail: format!(
                                "max temperature reached {:.1}C (threshold {}C)",
                                telemetry.temperature_max_c.unwrap_or_default(),
                                policy.warnings.high_load_temp_celsius
                            ),
                            remediation: Some(
                                "Check cooling, airflow, and power caps before production workloads."
                                    .to_string(),
                            ),
                        });
                        if policy.hard_fail.severe_thermal_throttle {
                            hard_fail = true;
                        }
                    }

                    run.evidence.push(EvidenceItem::new(
                        "operator.duration",
                        duration,
                        run.started_at.clone(),
                        "operator-provided",
                    ));
                }

                let verdict = if !config.plugins.nvidia.enabled {
                    run.findings.push(Finding {
                        id: "plugin-disabled".to_string(),
                        severity: FindingSeverity::Warning,
                        category: "plugins".to_string(),
                        title: "NVIDIA plugin disabled".to_string(),
                        detail: "No NVIDIA checks were executed.".to_string(),
                        remediation: Some("Enable plugins.nvidia in nodeproof.yaml".to_string()),
                    });
                    Verdict::Unknown
                } else if !nvidia_smi_enabled {
                    run.findings.push(Finding {
                        id: "nvidia-smi-disabled".to_string(),
                        severity: FindingSeverity::Warning,
                        category: "plugins".to_string(),
                        title: "NVIDIA inventory collector disabled".to_string(),
                        detail: "plugins.nvidia.nvidia_smi.enabled=false; inventory checks were skipped."
                            .to_string(),
                        remediation: Some(
                            "Enable plugins.nvidia.nvidia_smi.enabled to run inventory and telemetry checks."
                                .to_string(),
                        ),
                    });
                    run.score_breakdown = vec![
                        build_category("GPU detection and inventory", profile_weights.inventory, 0),
                        build_category("Driver/runtime compatibility", profile_weights.driver, 0),
                        build_category("DCGM health/diagnostics", profile_weights.dcgm, 0),
                        build_category("Thermal stability", profile_weights.thermal, 0),
                        build_category("Power stability", profile_weights.power, 0),
                        build_category("Memory/ECC/error indicators", profile_weights.memory, 0),
                        build_category("Container/workload access", profile_weights.container, 0),
                        build_category(
                            "Evidence completeness/freshness",
                            profile_weights.evidence,
                            evidence_category_score(run.evidence.len()),
                        ),
                    ];
                    Verdict::Unknown
                } else {
                    let inventory = detect_inventory_with_bin("nvidia-smi");
                    inventory_seen = Some(inventory.clone());
                    run.gpus = gpu_identities(&inventory);
                    let gpu_available = inventory.available;
                    let driver_ok = gpu_available
                        && inventory
                            .gpus
                            .iter()
                            .all(|gpu| !gpu.driver_version.trim().is_empty());
                    let memory_ok = gpu_available
                        && inventory
                            .gpus
                            .iter()
                            .all(|gpu| gpu.memory_total_mb.unwrap_or_default() > 0);

                    run.evidence.push(EvidenceItem::new(
                        "nvidia.inventory",
                        format!(
                            "available={}, gpu_count={}",
                            inventory.available,
                            inventory.gpus.len()
                        ),
                        run.started_at.clone(),
                        "observed-telemetry",
                    ));

                    if !inventory.available {
                        if inventory
                            .error
                            .as_ref()
                            .map(|message| contains_permission_denied(message))
                            .unwrap_or(false)
                        {
                            permission_denied = true;
                            run.findings.push(Finding {
                                id: "gpu-inventory-permission-denied".to_string(),
                                severity: FindingSeverity::Critical,
                                category: "permissions".to_string(),
                                title: "GPU inventory blocked by permissions".to_string(),
                                detail: inventory.error.clone().unwrap_or_default(),
                                remediation: Some(
                                    "Run with elevated permissions or adjust device access controls."
                                        .to_string(),
                                ),
                            });
                        }
                        run.findings.push(Finding {
                            id: "no-gpu-detected".to_string(),
                            severity: FindingSeverity::Critical,
                            category: "inventory".to_string(),
                            title: "No NVIDIA GPU detected".to_string(),
                            detail: inventory.error.unwrap_or_else(|| {
                                "nvidia-smi did not return GPU inventory".to_string()
                            }),
                            remediation: Some(
                                "Install/verify NVIDIA drivers and nvidia-smi availability."
                                    .to_string(),
                            ),
                        });
                        run.score_breakdown = vec![
                            build_category(
                                "GPU detection and inventory",
                                profile_weights.inventory,
                                0,
                            ),
                            build_category(
                                "Driver/runtime compatibility",
                                profile_weights.driver,
                                0,
                            ),
                            build_category("DCGM health/diagnostics", profile_weights.dcgm, 0),
                            build_category("Thermal stability", profile_weights.thermal, 0),
                            build_category("Power stability", profile_weights.power, 0),
                            build_category(
                                "Memory/ECC/error indicators",
                                profile_weights.memory,
                                0,
                            ),
                            build_category(
                                "Container/workload access",
                                profile_weights.container,
                                0,
                            ),
                            build_category(
                                "Evidence completeness/freshness",
                                profile_weights.evidence,
                                40,
                            ),
                        ];
                        if policy.hard_fail.no_gpu_detected {
                            Verdict::Failed
                        } else {
                            Verdict::Unknown
                        }
                    } else {
                        run.findings.push(Finding {
                            id: "gpu-detected".to_string(),
                            severity: FindingSeverity::Pass,
                            category: "inventory".to_string(),
                            title: "NVIDIA GPU inventory collected".to_string(),
                            detail: format!("Detected {} GPU(s).", inventory.gpus.len()),
                            remediation: None,
                        });

                        if !driver_ok {
                            run.findings.push(Finding {
                                id: "driver-version-missing".to_string(),
                                severity: FindingSeverity::Warning,
                                category: "inventory".to_string(),
                                title: "Driver version was not reported for at least one GPU".to_string(),
                                detail: "nvidia-smi output did not include a driver version for all devices.".to_string(),
                                remediation: Some("Verify driver installation and nvidia-smi output format.".to_string()),
                            });
                            if policy.hard_fail.driver_unusable {
                                hard_fail = true;
                            }
                        }

                        let dcgm = if dcgm_enabled {
                            detect_dcgm_with_bin(&dcgmi_bin)
                        } else {
                            nodeproof_nvidia::DcgmStatus {
                                available: false,
                                detail: "dcgm checks disabled by config".to_string(),
                            }
                        };
                        let dcgm_available = dcgm.available;
                        if dcgm_available {
                            dcgm_version = dcgm
                                .detail
                                .lines()
                                .map(str::trim)
                                .find(|line| !line.is_empty())
                                .map(str::to_string);
                        }
                        let mut dcgm_score = if dcgm_available {
                            100
                        } else if config.scoring.hard_fail_on_missing_dcgm {
                            0
                        } else {
                            55
                        };
                        run.evidence.push(EvidenceItem::new(
                            "nvidia.dcgm",
                            format!("available={}", dcgm.available),
                            run.started_at.clone(),
                            "trusted-tool",
                        ));
                        run.evidence.push(EvidenceItem::new(
                            "command.dcgmi.version",
                            format!("{dcgmi_bin} --version"),
                            run.started_at.clone(),
                            "inferred",
                        ));

                        if dcgm.available {
                            run.findings.push(Finding {
                                id: "dcgm-available".to_string(),
                                severity: FindingSeverity::Pass,
                                category: "diagnostics".to_string(),
                                title: "DCGM detected".to_string(),
                                detail: dcgm.detail,
                                remediation: None,
                            });
                            let dcgm_diag = run_dcgm_diagnostic_with_bin(&dcgmi_bin);
                            run.evidence.push(EvidenceItem::new(
                                "nvidia.dcgm.diagnostic",
                                dcgm_diag.summary.clone(),
                                run.started_at.clone(),
                                "trusted-tool",
                            ));
                            run.evidence.push(EvidenceItem::new(
                                "command.dcgmi.diag",
                                format!("{dcgmi_bin} diag -r 1 -j"),
                                run.started_at.clone(),
                                "inferred",
                            ));
                            if dcgm_diag.permission_denied {
                                permission_denied = true;
                            }
                            match dcgm_diag.verdict {
                                DcgmDiagnosticVerdict::Pass => {
                                    dcgm_score = 100;
                                    run.findings.push(Finding {
                                        id: "dcgm-diagnostic-pass".to_string(),
                                        severity: FindingSeverity::Pass,
                                        category: "diagnostics".to_string(),
                                        title: "DCGM diagnostic passed".to_string(),
                                        detail: dcgm_diag.summary,
                                        remediation: None,
                                    });
                                }
                                DcgmDiagnosticVerdict::Warn => {
                                    dcgm_score = 75;
                                    run.findings.push(Finding {
                                        id: "dcgm-diagnostic-warning".to_string(),
                                        severity: FindingSeverity::Warning,
                                        category: "diagnostics".to_string(),
                                        title: "DCGM diagnostic returned warnings".to_string(),
                                        detail: dcgm_diag.summary,
                                        remediation: Some(
                                            "Review DCGM diagnostic warnings before production workload handoff.".to_string(),
                                        ),
                                    });
                                }
                                DcgmDiagnosticVerdict::Fail => {
                                    dcgm_score = 20;
                                    if policy.hard_fail.critical_dcgm_failure {
                                        hard_fail = true;
                                    }
                                    run.findings.push(Finding {
                                        id: "dcgm-diagnostic-failed".to_string(),
                                        severity: FindingSeverity::Critical,
                                        category: "diagnostics".to_string(),
                                        title: "DCGM diagnostic failed".to_string(),
                                        detail: dcgm_diag.summary,
                                        remediation: Some(
                                            "Resolve DCGM-reported failures before production workloads.".to_string(),
                                        ),
                                    });
                                }
                                DcgmDiagnosticVerdict::Unknown => {
                                    dcgm_score = 60;
                                    run.findings.push(Finding {
                                        id: "dcgm-diagnostic-unknown".to_string(),
                                        severity: FindingSeverity::Warning,
                                        category: "diagnostics".to_string(),
                                        title: "DCGM diagnostic verdict unknown".to_string(),
                                        detail: dcgm_diag.summary,
                                        remediation: Some(
                                            "Re-run diagnostics and inspect raw DCGM output."
                                                .to_string(),
                                        ),
                                    });
                                }
                            }
                        } else if config.scoring.hard_fail_on_missing_dcgm {
                            if contains_permission_denied(&dcgm.detail) {
                                permission_denied = true;
                                dcgm_score = 20;
                            }
                            run.findings.push(Finding {
                                id: "dcgm-missing-hard-fail".to_string(),
                                severity: FindingSeverity::Critical,
                                category: "diagnostics".to_string(),
                                title: "DCGM missing (hard fail policy)".to_string(),
                                detail: dcgm.detail,
                                remediation: Some(
                                    "Install DCGM and ensure `dcgmi` is in PATH.".to_string(),
                                ),
                            });
                            if policy.hard_fail.critical_dcgm_failure {
                                hard_fail = true;
                            }
                        } else {
                            if contains_permission_denied(&dcgm.detail) {
                                permission_denied = true;
                                dcgm_score = 35;
                            }
                            run.findings.push(Finding {
                                id: "dcgm-missing-warning".to_string(),
                                severity: FindingSeverity::Warning,
                                category: "diagnostics".to_string(),
                                title: "DCGM not detected".to_string(),
                                detail: dcgm.detail,
                                remediation: Some(
                                    "Install DCGM to increase evidence quality for readiness checks."
                                        .to_string(),
                                ),
                            });
                        }

                        if !memory_ok {
                            run.findings.push(Finding {
                                id: "memory-metadata-missing".to_string(),
                                severity: FindingSeverity::Warning,
                                category: "memory".to_string(),
                                title: "GPU memory metadata incomplete".to_string(),
                                detail: "One or more GPUs reported missing memory totals."
                                    .to_string(),
                                remediation: Some(
                                    "Verify nvidia-smi query output and GPU visibility."
                                        .to_string(),
                                ),
                            });
                        }

                        run.findings.push(Finding {
                            id: "container-access-unchecked".to_string(),
                            severity: FindingSeverity::Info,
                            category: "container-access".to_string(),
                            title: "Container runtime GPU access not validated in MVP".to_string(),
                            detail: "NodeProof scaffolding does not yet execute a container GPU smoke test.".to_string(),
                            remediation: Some(
                                "Add runtime-specific GPU container checks in a later milestone.".to_string(),
                            ),
                        });

                        let thermal_score = thermal_category_score(
                            telemetry_summary.as_ref(),
                            policy.warnings.high_load_temp_celsius,
                        );
                        let power_score = power_category_score(telemetry_summary.as_ref());
                        let mut evidence_score = evidence_category_score(run.evidence.len());
                        if let Some(staleness) = evaluate_evidence_staleness(
                            &run,
                            policy.warnings.evidence_max_age_minutes,
                        ) {
                            evidence_score = evidence_score.min(60);
                            run.findings.push(Finding {
                                id: "evidence-stale".to_string(),
                                severity: FindingSeverity::Warning,
                                category: "evidence".to_string(),
                                title: "Evidence freshness threshold exceeded".to_string(),
                                detail: format!(
                                    "{} evidence item(s) exceeded {} minutes max age (oldest={}m).",
                                    staleness.stale_count,
                                    policy.warnings.evidence_max_age_minutes,
                                    staleness.oldest_age_minutes
                                ),
                                remediation: Some(
                                    "Rerun the check closer to handoff time or lower evidence collection latency."
                                        .to_string(),
                                ),
                            });
                        }
                        let inventory_score = if gpu_available { 100 } else { 0 };
                        let driver_score = if driver_ok {
                            100
                        } else if gpu_available {
                            40
                        } else {
                            0
                        };
                        let memory_score = if memory_ok { 100 } else { 60 };
                        let container_score = 80;

                        run.score_breakdown = vec![
                            build_category(
                                "GPU detection and inventory",
                                profile_weights.inventory,
                                inventory_score,
                            ),
                            build_category(
                                "Driver/runtime compatibility",
                                profile_weights.driver,
                                driver_score,
                            ),
                            build_category(
                                "DCGM health/diagnostics",
                                profile_weights.dcgm,
                                dcgm_score,
                            ),
                            build_category(
                                "Thermal stability",
                                profile_weights.thermal,
                                thermal_score,
                            ),
                            build_category("Power stability", profile_weights.power, power_score),
                            build_category(
                                "Memory/ECC/error indicators",
                                profile_weights.memory,
                                memory_score,
                            ),
                            build_category(
                                "Container/workload access",
                                profile_weights.container,
                                container_score,
                            ),
                            build_category(
                                "Evidence completeness/freshness",
                                profile_weights.evidence,
                                evidence_score,
                            ),
                        ];

                        let weighted_total = run
                            .score_breakdown
                            .iter()
                            .map(|item| item.weighted_points)
                            .sum::<f64>()
                            .round() as u32;

                        if hard_fail {
                            Verdict::Failed
                        } else if weighted_total >= policy.score_thresholds.ready {
                            Verdict::Ready
                        } else if weighted_total >= policy.score_thresholds.degraded {
                            Verdict::Degraded
                        } else if weighted_total >= policy.score_thresholds.risky {
                            Verdict::Risky
                        } else {
                            Verdict::Failed
                        }
                    }
                };

                let normalized_score = run
                    .score_breakdown
                    .iter()
                    .map(|item| item.weighted_points)
                    .sum::<f64>()
                    .round() as u32;
                let run_score = match verdict {
                    Verdict::Unknown => None,
                    _ => Some(normalized_score),
                };
                run.hardware_fingerprint = Some(hardware_fingerprint(&run.node.id, &run.gpus));
                run.provenance = Some(build_provenance(
                    &config,
                    &dcgmi_bin,
                    inventory_seen.as_ref(),
                    dcgm_version,
                ));
                complete_run(&mut run, run_score, verdict);
                let run_path = save_run(&config, &run)?;

                println!("run_id: {}", run.id);
                println!("node_id: {}", run.node.id);
                if let Some(identity) = run.node.identity.as_ref().filter(|i| !i.stable) {
                    println!(
                        "node_id_warning: no stable machine ID found (source={}); this run cannot be tied to a machine",
                        identity.source
                    );
                }
                println!("gpus: {}", run.gpus.len());
                if let Some(fingerprint) = &run.hardware_fingerprint {
                    println!("hardware_fingerprint: {fingerprint}");
                }
                if let Some(record) = &run.policy {
                    println!(
                        "policy: {} (sha256 {})",
                        record.source, record.policy_sha256
                    );
                }
                if let Some(nonce) = &run.nonce {
                    println!("nonce: {nonce}");
                }
                println!("profile: {}", run.profile);
                println!("verdict: {:?}", run.verdict);
                if let Some(score) = run.score {
                    println!("score: {score}");
                } else {
                    println!("score: n/a");
                }
                println!("findings: {}", run.findings.len());
                if !run.score_breakdown.is_empty() {
                    println!("score_categories:");
                    for cat in &run.score_breakdown {
                        println!(
                            "- {} => {} (weight {}%, weighted {:.1})",
                            cat.category,
                            cat.category_score,
                            cat.weight_percent,
                            cat.weighted_points
                        );
                    }
                }
                println!("saved_run: {}", run_path.display());

                if permission_denied {
                    std::process::exit(7);
                }
                std::process::exit(run.verdict.exit_code());
            }
        },
        Commands::Test { target } => match target {
            TestCommands::Nvidia { target } => match target {
                NvidiaTestCommands::Dcgm => {
                    let dcgmi_bin = resolve_dcgmi_path(&config);
                    let dcgm =
                        if config.plugins.nvidia.enabled && config.plugins.nvidia.dcgm.enabled {
                            detect_dcgm_with_bin(&dcgmi_bin)
                        } else {
                            nodeproof_nvidia::DcgmStatus {
                                available: false,
                                detail: "dcgm test disabled by config".to_string(),
                            }
                        };
                    let diag_result = if dcgm.available {
                        Some(run_dcgm_diagnostic_with_bin(&dcgmi_bin))
                    } else {
                        None
                    };
                    let scan = scan_local_node(&config);
                    let mut run = new_run(scan.node, "test-nvidia-dcgm".to_string());
                    run.evidence.push(EvidenceItem::new(
                        "command.dcgmi.version",
                        format!("{dcgmi_bin} --version"),
                        run.started_at.clone(),
                        "inferred",
                    ));
                    run.evidence.push(EvidenceItem::new(
                        "nvidia.dcgm",
                        format!("available={}", dcgm.available),
                        run.started_at.clone(),
                        "trusted-tool",
                    ));
                    if let Some(diag) = &diag_result {
                        run.evidence.push(EvidenceItem::new(
                            "command.dcgmi.diag",
                            format!("{dcgmi_bin} diag -r 1 -j"),
                            run.started_at.clone(),
                            "inferred",
                        ));
                        run.evidence.push(EvidenceItem::new(
                            "nvidia.dcgm.diagnostic",
                            diag.summary.clone(),
                            run.started_at.clone(),
                            "trusted-tool",
                        ));
                    }

                    let run_verdict = if let Some(diag) = &diag_result {
                        match diag.verdict {
                            DcgmDiagnosticVerdict::Pass => Verdict::Ready,
                            DcgmDiagnosticVerdict::Warn => Verdict::Degraded,
                            DcgmDiagnosticVerdict::Fail => Verdict::Failed,
                            DcgmDiagnosticVerdict::Unknown => Verdict::Unknown,
                        }
                    } else if dcgm.available {
                        Verdict::Ready
                    } else {
                        Verdict::Unknown
                    };

                    complete_run(&mut run, None, run_verdict.clone());
                    let run_path = save_run(&config, &run)?;

                    let payload = json!({
                        "dcgm_status": &dcgm,
                        "diagnostic": &diag_result,
                        "run_id": run.id,
                        "saved_run": run_path.display().to_string(),
                    });
                    println!("{}", serde_json::to_string_pretty(&payload)?);

                    if let Some(diag) = &diag_result {
                        if diag.permission_denied {
                            std::process::exit(7);
                        }
                        match diag.verdict {
                            DcgmDiagnosticVerdict::Pass => std::process::exit(0),
                            DcgmDiagnosticVerdict::Warn => std::process::exit(1),
                            DcgmDiagnosticVerdict::Fail => std::process::exit(3),
                            DcgmDiagnosticVerdict::Unknown => std::process::exit(4),
                        }
                    };

                    if payload["dcgm_status"]["detail"]
                        .as_str()
                        .map(contains_permission_denied)
                        .unwrap_or(false)
                    {
                        std::process::exit(7);
                    }

                    if payload["dcgm_status"]["available"]
                        .as_bool()
                        .unwrap_or(false)
                    {
                        std::process::exit(0);
                    }
                    std::process::exit(4);
                }
                NvidiaTestCommands::TelemetryWindow { duration } => {
                    let duration = parse_duration(&duration)
                        .with_context(|| "invalid --duration format (example: 120s, 5m)")?;
                    let summary = if config.plugins.nvidia.enabled
                        && config.plugins.nvidia.nvidia_smi.enabled
                    {
                        collect_telemetry_window_with_bin(duration, "nvidia-smi")?
                    } else {
                        TelemetrySummary {
                            available: false,
                            duration_seconds: duration.as_secs(),
                            sample_count: 0,
                            temperature_min_c: None,
                            temperature_max_c: None,
                            temperature_avg_c: None,
                            power_avg_w: None,
                            utilization_avg_pct: None,
                            error: Some("telemetry test disabled by config".to_string()),
                        }
                    };
                    let scan = scan_local_node(&config);
                    let mut run = new_run(scan.node, "test-nvidia-telemetry-window".to_string());
                    run.evidence.push(EvidenceItem::new(
                        "command.nvidia-smi.telemetry",
                        "nvidia-smi --query-gpu=temperature.gpu,power.draw,utilization.gpu --format=csv,noheader,nounits",
                        run.started_at.clone(),
                        "inferred",
                    ));
                    run.evidence.push(EvidenceItem::new(
                        "nvidia.telemetry-window",
                        format!(
                            "available={}, samples={}, duration_seconds={}",
                            summary.available, summary.sample_count, summary.duration_seconds
                        ),
                        run.started_at.clone(),
                        "observed-telemetry",
                    ));
                    complete_run(
                        &mut run,
                        None,
                        if summary.available {
                            Verdict::Ready
                        } else {
                            Verdict::Unknown
                        },
                    );
                    let run_path = save_run(&config, &run)?;

                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "summary": &summary,
                            "run_id": run.id,
                            "saved_run": run_path.display().to_string(),
                        }))?
                    );
                    if summary
                        .error
                        .as_ref()
                        .map(|message| contains_permission_denied(message))
                        .unwrap_or(false)
                    {
                        std::process::exit(7);
                    }
                    if summary.available {
                        std::process::exit(0);
                    }
                    std::process::exit(4);
                }
            },
        },
        Commands::Report { target } => match target {
            ReportCommands::Generate {
                format,
                run,
                out,
                redact,
                signing_key_env,
            } => {
                let selector = run.unwrap_or_else(|| "latest".to_string());
                let run = load_run_with_previous_support(&config, &selector)?
                    .with_context(|| format!("run not found for selector `{selector}`"))?;
                let redaction = build_redaction_plan(&config, &redact);
                let run = apply_redaction(run, &redaction);
                let report_body = serde_json::to_vec(&run)?;
                let report_hash = sha256_hex(&report_body);
                let report_signature =
                    compute_report_signature(signing_key_env.as_deref(), &report_body)?;

                match format.as_str() {
                    "json" => {
                        let payload = serde_json::to_string_pretty(&json!({
                            "schema_version": "nodeproof-report/v0.1",
                            "generated_at": format_rfc3339_seconds(std::time::SystemTime::now()).to_string(),
                            "format": "json",
                            "run_id": run.id,
                            "profile": run.profile,
                            "verdict": format!("{:?}", run.verdict),
                            "report_hash_sha256": report_hash,
                            "report_signature": report_signature,
                            "signing_key_env": signing_key_env,
                            "redaction": redaction.enabled_targets(),
                            "run": run
                        }))?;
                        if let Some(out) = out {
                            std::fs::write(&out, payload)?;
                            println!("wrote JSON report to {}", out.display());
                        } else {
                            println!("{payload}");
                        }
                    }
                    "markdown" => {
                        let md = format!(
                            "{}\n## Redaction\n- enabled: {}\n\n## 13. Hashes and Signatures\n- report_sha256: {}\n- signature: {}\n",
                            render_run_markdown(&run),
                            if redaction.enabled_targets().is_empty() {
                                "none".to_string()
                            } else {
                                redaction.enabled_targets().join(", ")
                            },
                            report_hash,
                            report_signature.unwrap_or_else(|| "not-signed".to_string())
                        );
                        if let Some(out) = out {
                            std::fs::write(&out, md)?;
                            println!("wrote Markdown report to {}", out.display());
                        } else {
                            println!("{md}");
                        }
                    }
                    other => {
                        anyhow::bail!("unsupported report format: {other}");
                    }
                }
            }
        },
        Commands::Score { target } => match target {
            ScoreCommands::Latest => {
                let run = load_latest_run(&config)?
                    .with_context(|| "no runs found; execute `nodeproof check node` first")?;
                println!("run_id: {}", run.id);
                println!("verdict: {:?}", run.verdict);
                println!(
                    "score: {}",
                    run.score
                        .map(|score| score.to_string())
                        .unwrap_or_else(|| "n/a".to_string())
                );
                println!("profile: {}", run.profile);
                println!("findings: {}", run.findings.len());
                if !run.score_breakdown.is_empty() {
                    println!("score_categories:");
                    for cat in &run.score_breakdown {
                        println!(
                            "- {} => {} (weight {}%, weighted {:.1})",
                            cat.category,
                            cat.category_score,
                            cat.weight_percent,
                            cat.weighted_points
                        );
                    }
                }
                std::process::exit(run.verdict.exit_code());
            }
        },
        Commands::Runs { target } => match target {
            RunsCommands::List { limit, json } => {
                let runs = list_runs(&config)?;
                let selected: Vec<_> = runs.into_iter().take(limit).collect();
                if json {
                    println!("{}", serde_json::to_string_pretty(&selected)?);
                } else if selected.is_empty() {
                    println!("no runs found");
                } else {
                    for run in selected {
                        println!(
                            "{} {} {:?} score={}",
                            run.id,
                            run.started_at,
                            run.verdict,
                            run.score
                                .map(|score| score.to_string())
                                .unwrap_or_else(|| "n/a".to_string())
                        );
                    }
                }
            }
            RunsCommands::Compare { run_a, run_b, json } => {
                let first = load_run_with_previous_support(&config, &run_a)?
                    .with_context(|| format!("run not found for selector `{run_a}`"))?;
                let second = load_run_with_previous_support(&config, &run_b)?
                    .with_context(|| format!("run not found for selector `{run_b}`"))?;
                let delta = match (first.score, second.score) {
                    (Some(a), Some(b)) => a as i32 - b as i32,
                    _ => 0,
                };
                let payload = json!({
                    "run_a": {
                        "id": first.id,
                        "verdict": format!("{:?}", first.verdict),
                        "score": first.score,
                        "started_at": first.started_at,
                    },
                    "run_b": {
                        "id": second.id,
                        "verdict": format!("{:?}", second.verdict),
                        "score": second.score,
                        "started_at": second.started_at,
                    },
                    "score_delta": delta,
                    "finding_count_delta": first.findings.len() as i32 - second.findings.len() as i32
                });
                if json {
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!(
                        "run_a: {}",
                        payload["run_a"]["id"].as_str().unwrap_or_default()
                    );
                    println!(
                        "run_b: {}",
                        payload["run_b"]["id"].as_str().unwrap_or_default()
                    );
                    println!("score_delta: {delta}");
                    println!(
                        "finding_count_delta: {}",
                        payload["finding_count_delta"].as_i64().unwrap_or(0)
                    );
                }
            }
        },
        Commands::Plugins => {
            let info = plugin_info(config.plugins.nvidia.enabled);
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        Commands::Config => {
            let (value_sources, overrides) = config_value_sources(&config, &config_path)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "source": describe_config_path(&config_path),
                    "config": config,
                    "value_sources": value_sources,
                    "file_overrides": overrides,
                }))?
            );
        }
        Commands::Server => {
            println!("server mode is planned for a later milestone");
        }
        Commands::Agent => {
            println!("agent mode is planned for a later milestone");
        }
    }

    Ok(())
}

fn describe_config_path(path: &ConfigPath) -> String {
    match path {
        ConfigPath::Defaults => "defaults".to_string(),
        ConfigPath::File(path) => path.display().to_string(),
    }
}

fn resolve_dcgmi_path(config: &nodeproof_core::Config) -> String {
    let configured = config.plugins.nvidia.dcgm.dcgmi_path.trim();
    if configured.is_empty() || configured.eq_ignore_ascii_case("auto") {
        "dcgmi".to_string()
    } else {
        configured.to_string()
    }
}

fn config_value_sources(
    config: &nodeproof_core::Config,
    path: &ConfigPath,
) -> Result<(Value, Vec<String>)> {
    let effective = serde_json::to_value(config)?;
    let default_value = serde_json::to_value(nodeproof_core::Config::default())?;
    let source_value = match path {
        ConfigPath::Defaults => Value::Object(Map::new()),
        ConfigPath::File(config_path) => {
            let raw = std::fs::read_to_string(config_path)
                .with_context(|| format!("failed to read config at {}", config_path.display()))?;
            let yaml_value: serde_yaml::Value = serde_yaml::from_str(&raw).with_context(|| {
                format!("failed to parse YAML config at {}", config_path.display())
            })?;
            serde_json::to_value(yaml_value)?
        }
    };

    let mut overrides = Vec::new();
    let sources = annotate_value_sources(
        &effective,
        &default_value,
        Some(&source_value),
        String::new(),
        &mut overrides,
    );
    Ok((sources, overrides))
}

fn annotate_value_sources(
    effective: &Value,
    default_value: &Value,
    file_value: Option<&Value>,
    path: String,
    overrides: &mut Vec<String>,
) -> Value {
    match effective {
        Value::Object(object) => {
            let mut result = Map::new();
            for (key, child_effective) in object {
                let child_default = default_value
                    .as_object()
                    .and_then(|obj| obj.get(key))
                    .unwrap_or(&Value::Null);
                let child_file = file_value
                    .and_then(Value::as_object)
                    .and_then(|obj| obj.get(key));
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                result.insert(
                    key.clone(),
                    annotate_value_sources(
                        child_effective,
                        child_default,
                        child_file,
                        child_path,
                        overrides,
                    ),
                );
            }
            Value::Object(result)
        }
        Value::Array(values) => {
            let mut result = Vec::new();
            for (index, child_effective) in values.iter().enumerate() {
                let child_default = default_value
                    .as_array()
                    .and_then(|arr| arr.get(index))
                    .unwrap_or(&Value::Null);
                let child_file = file_value
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.get(index));
                let child_path = format!("{path}[{index}]");
                result.push(annotate_value_sources(
                    child_effective,
                    child_default,
                    child_file,
                    child_path,
                    overrides,
                ));
            }
            Value::Array(result)
        }
        _ => {
            if file_value.is_some() {
                overrides.push(path);
                Value::String("file".to_string())
            } else {
                let source = if effective == default_value {
                    "default"
                } else {
                    "resolved"
                };
                Value::String(source.to_string())
            }
        }
    }
}

fn init_tracing(level: &str, format: LogFormat) -> Result<()> {
    let filter = EnvFilter::try_new(level).or_else(|_| EnvFilter::try_new("info"))?;
    match format {
        LogFormat::Pretty => {
            fmt().with_env_filter(filter).compact().init();
        }
        LogFormat::Json => {
            fmt().json().with_env_filter(filter).init();
        }
    }
    Ok(())
}

fn build_category(category: &str, weight_percent: u32, category_score: u32) -> ScoreBreakdownItem {
    ScoreBreakdownItem {
        category: category.to_string(),
        weight_percent,
        category_score,
        weighted_points: category_score as f64 * (weight_percent as f64 / 100.0),
        detail: String::new(),
    }
}

#[derive(Debug, Clone, Copy)]
struct ProfileWeights {
    inventory: u32,
    driver: u32,
    dcgm: u32,
    thermal: u32,
    power: u32,
    memory: u32,
    container: u32,
    evidence: u32,
}

fn weights_for_profile(profile: &str) -> ProfileWeights {
    let normalized = profile.to_lowercase();
    match normalized.as_str() {
        "nvidia-training" | "training" => ProfileWeights {
            inventory: 10,
            driver: 15,
            dcgm: 25,
            thermal: 20,
            power: 15,
            memory: 10,
            container: 3,
            evidence: 2,
        },
        "nvidia-commissioning" | "commissioning" => ProfileWeights {
            inventory: 15,
            driver: 15,
            dcgm: 30,
            thermal: 10,
            power: 10,
            memory: 10,
            container: 5,
            evidence: 5,
        },
        _ => ProfileWeights {
            inventory: 10,
            driver: 15,
            dcgm: 25,
            thermal: 15,
            power: 10,
            memory: 10,
            container: 10,
            evidence: 5,
        },
    }
}

impl ProfileWeights {
    fn as_map(&self) -> std::collections::BTreeMap<String, u32> {
        std::collections::BTreeMap::from([
            ("inventory".to_string(), self.inventory),
            ("driver".to_string(), self.driver),
            ("dcgm".to_string(), self.dcgm),
            ("thermal".to_string(), self.thermal),
            ("power".to_string(), self.power),
            ("memory".to_string(), self.memory),
            ("container".to_string(), self.container),
            ("evidence".to_string(), self.evidence),
        ])
    }
}

fn gpu_identities(inventory: &NvidiaInventory) -> Vec<GpuIdentity> {
    inventory
        .gpus
        .iter()
        .map(|gpu| GpuIdentity {
            index: gpu.index,
            name: gpu.name.clone(),
            uuid: gpu.uuid.clone(),
            serial: gpu.serial.clone(),
            pci_bus_id: gpu.pci_bus_id.clone(),
            vbios_version: gpu.vbios_version.clone(),
            driver_version: gpu.driver_version.clone(),
            memory_total_mb: gpu.memory_total_mb,
        })
        .collect()
}

fn build_provenance(
    config: &nodeproof_core::Config,
    dcgmi_bin: &str,
    inventory: Option<&NvidiaInventory>,
    dcgm_version: Option<String>,
) -> ToolProvenance {
    let current_exe = std::env::current_exe().ok();
    let mut tools = Vec::new();
    if config.plugins.nvidia.enabled && config.plugins.nvidia.nvidia_smi.enabled {
        let mut record = ToolRecord::locate("nvidia-smi", "nvidia-smi");
        record.version = inventory
            .and_then(|inv| inv.gpus.first())
            .map(|gpu| format!("driver {}", gpu.driver_version));
        tools.push(record);
    }
    if config.plugins.nvidia.enabled && config.plugins.nvidia.dcgm.enabled {
        let mut record = ToolRecord::locate("dcgmi", dcgmi_bin);
        record.version = dcgm_version;
        tools.push(record);
    }
    ToolProvenance {
        nodeproof_version: env!("CARGO_PKG_VERSION").to_string(),
        nodeproof_binary_sha256: current_exe.as_deref().and_then(sha256_file),
        nodeproof_binary_path: current_exe.map(|p| p.display().to_string()),
        tools,
        driver_version: inventory
            .and_then(|inv| inv.gpus.first())
            .map(|gpu| gpu.driver_version.clone()),
        cuda_version: inventory.and_then(|inv| inv.cuda_version.clone()),
    }
}

fn thermal_category_score(telemetry: Option<&TelemetrySummary>, high_load_threshold: u32) -> u32 {
    let Some(telemetry) = telemetry else {
        return 60;
    };
    if !telemetry.available {
        return 50;
    }
    let Some(max_temp) = telemetry.temperature_max_c else {
        return 60;
    };
    if max_temp <= (high_load_threshold.saturating_sub(10)) as f64 {
        95
    } else if max_temp <= high_load_threshold as f64 {
        85
    } else if max_temp <= (high_load_threshold + 5) as f64 {
        70
    } else {
        40
    }
}

fn power_category_score(telemetry: Option<&TelemetrySummary>) -> u32 {
    let Some(telemetry) = telemetry else {
        return 70;
    };
    if !telemetry.available {
        return 60;
    }
    match telemetry.power_avg_w {
        Some(watts) if watts <= 250.0 => 90,
        Some(watts) if watts <= 350.0 => 80,
        Some(_) => 65,
        None => 70,
    }
}

fn evidence_category_score(evidence_count: usize) -> u32 {
    match evidence_count {
        0..=1 => 40,
        2..=3 => 70,
        4..=5 => 85,
        _ => 95,
    }
}

struct EvidenceStaleness {
    stale_count: usize,
    oldest_age_minutes: u64,
}

fn evaluate_evidence_staleness(
    run: &NodeCheckRun,
    max_age_minutes: u32,
) -> Option<EvidenceStaleness> {
    let reference_at = run
        .ended_at
        .as_deref()
        .and_then(parse_rfc3339_to_system_time)
        .or_else(|| parse_rfc3339_to_system_time(&run.started_at))?;
    let max_age_seconds = (max_age_minutes as u64) * 60;

    let mut stale_count = 0usize;
    let mut oldest_age_seconds = 0u64;

    for item in &run.evidence {
        let Some(captured_at) = parse_rfc3339_to_system_time(&item.captured_at) else {
            continue;
        };
        let Ok(age) = reference_at.duration_since(captured_at) else {
            continue;
        };
        let age_seconds = age.as_secs();
        if age_seconds > max_age_seconds {
            stale_count += 1;
            oldest_age_seconds = oldest_age_seconds.max(age_seconds);
        }
    }

    if stale_count == 0 {
        return None;
    }

    Some(EvidenceStaleness {
        stale_count,
        oldest_age_minutes: oldest_age_seconds / 60,
    })
}

fn parse_rfc3339_to_system_time(value: &str) -> Option<std::time::SystemTime> {
    parse_rfc3339(value).ok()
}

fn sha256_hex(payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    format!("{:x}", hasher.finalize())
}

fn compute_report_signature(
    signing_key_env: Option<&str>,
    report_payload: &[u8],
) -> Result<Option<String>> {
    let Some(env_name) = signing_key_env else {
        return Ok(None);
    };
    let key = std::env::var(env_name)
        .with_context(|| format!("signing key env var `{env_name}` is not set"))?;
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher.update(report_payload);
    Ok(Some(format!("{:x}", hasher.finalize())))
}

#[derive(Debug, Clone, Copy, Default)]
struct RedactionPlan {
    hostnames: bool,
    serials: bool,
    usernames: bool,
    ips: bool,
}

impl RedactionPlan {
    fn enabled_targets(&self) -> Vec<String> {
        let mut items = Vec::new();
        if self.hostnames {
            items.push("hostnames".to_string());
        }
        if self.serials {
            items.push("serials".to_string());
        }
        if self.usernames {
            items.push("usernames".to_string());
        }
        if self.ips {
            items.push("ips".to_string());
        }
        items
    }
}

fn build_redaction_plan(
    config: &nodeproof_core::Config,
    cli_targets: &[RedactTarget],
) -> RedactionPlan {
    let mut plan = RedactionPlan {
        hostnames: config.security.redact.hostnames,
        serials: config.security.redact.serials,
        usernames: config.security.redact.usernames,
        ips: config.security.redact.ips,
    };
    for target in cli_targets {
        match target {
            RedactTarget::Hostnames => plan.hostnames = true,
            RedactTarget::Serials => plan.serials = true,
            RedactTarget::Usernames => plan.usernames = true,
            RedactTarget::Ips => plan.ips = true,
        }
    }
    plan
}

fn apply_redaction(mut run: NodeCheckRun, plan: &RedactionPlan) -> NodeCheckRun {
    if plan.enabled_targets().is_empty() {
        return run;
    }

    let hostname_before = run.node.hostname.clone();
    if plan.hostnames {
        run.node.hostname = "[redacted-hostname]".to_string();
        run.node.id = "[redacted-node-id]".to_string();
        if let Some(identity) = run.node.identity.as_mut() {
            identity.node_id = "[redacted-node-id]".to_string();
            identity.machine_id_sha256 = None;
            identity.dmi_system_uuid_sha256 = None;
            identity.dmi_system_serial_sha256 = None;
        }
    }

    if plan.serials {
        for gpu in &mut run.gpus {
            if gpu.serial.is_some() {
                gpu.serial = Some("[redacted-serial]".to_string());
            }
        }
        if let Some(identity) = run.node.identity.as_mut() {
            identity.dmi_system_serial_sha256 = None;
        }
    }

    if let Some(provenance) = run.provenance.as_mut() {
        provenance.nodeproof_binary_path = provenance
            .nodeproof_binary_path
            .as_ref()
            .map(|path| redact_text(path, plan, &hostname_before));
        for tool in &mut provenance.tools {
            tool.resolved_path = tool
                .resolved_path
                .as_ref()
                .map(|path| redact_text(path, plan, &hostname_before));
        }
    }
    if let Some(record) = run.policy.as_mut() {
        record.path = record
            .path
            .as_ref()
            .map(|path| redact_text(path, plan, &hostname_before));
    }

    for value in run.node.labels.values_mut() {
        let redacted = redact_text(value, plan, &hostname_before);
        *value = redacted;
    }

    for finding in &mut run.findings {
        finding.title = redact_text(&finding.title, plan, &hostname_before);
        finding.detail = redact_text(&finding.detail, plan, &hostname_before);
        finding.remediation = finding
            .remediation
            .as_ref()
            .map(|text| redact_text(text, plan, &hostname_before));
    }

    for ev in &mut run.evidence {
        let before = ev.summary.clone();
        ev.summary = redact_text(&ev.summary, plan, &hostname_before);
        if plan.hostnames {
            ev.source = redact_text(&ev.source, plan, &hostname_before);
        }
        if ev.summary != before {
            ev.redacted = true;
            ev.trust_level = "inferred".to_string();
        }
        ev.refresh_hash();
    }

    run
}

fn redact_text(text: &str, plan: &RedactionPlan, hostname: &str) -> String {
    let mut out = text.to_string();

    if plan.hostnames {
        out = out.replace(hostname, "[redacted-hostname]");
        if let Ok(env_hostname) = std::env::var("COMPUTERNAME")
            && !env_hostname.is_empty()
        {
            out = out.replace(&env_hostname, "[redacted-hostname]");
        }
        if let Ok(env_hostname) = std::env::var("HOSTNAME")
            && !env_hostname.is_empty()
        {
            out = out.replace(&env_hostname, "[redacted-hostname]");
        }
    }

    if plan.usernames {
        if let Ok(username) = std::env::var("USERNAME")
            && !username.is_empty()
        {
            out = out.replace(&username, "[redacted-user]");
            out = out.replace(&format!("\\Users\\{username}"), "\\Users\\[redacted-user]");
            out = out.replace(&format!("/Users/{username}"), "/Users/[redacted-user]");
        }
        if let Ok(username) = std::env::var("USER")
            && !username.is_empty()
        {
            out = out.replace(&username, "[redacted-user]");
        }
    }

    if plan.serials {
        out = redact_serial_keywords(&out);
    }

    if plan.ips {
        out = redact_ipv4_sequences(&out);
    }

    out
}

fn redact_serial_keywords(text: &str) -> String {
    let mut out = text.to_string();
    for marker in ["serial:", "serial=", "serial_number:", "serialnumber:"] {
        out = redact_value_after_marker(&out, marker, "[redacted-serial]");
    }
    out
}

fn redact_value_after_marker(input: &str, marker: &str, replacement: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    loop {
        let Some(idx) = rest.to_lowercase().find(&marker.to_lowercase()) else {
            out.push_str(rest);
            break;
        };
        let (before, after_marker_start) = rest.split_at(idx);
        out.push_str(before);
        out.push_str(&after_marker_start[..marker.len()]);
        let tail = &after_marker_start[marker.len()..];
        let redacted_until = tail
            .find(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';')
            .unwrap_or(tail.len());
        out.push_str(replacement);
        rest = &tail[redacted_until..];
    }
    out
}

fn redact_ipv4_sequences(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_digit() {
            let start = i;
            let mut end = i;
            while end < bytes.len() {
                let c = bytes[end] as char;
                if c.is_ascii_digit() || c == '.' {
                    end += 1;
                } else {
                    break;
                }
            }
            let segment = &text[start..end];
            if segment.parse::<std::net::Ipv4Addr>().is_ok() {
                out.push_str("[redacted-ip]");
            } else {
                out.push_str(segment);
            }
            i = end;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn classify_error_code(err: &anyhow::Error) -> i32 {
    let message = format!("{err:#}").to_lowercase();
    if message.contains("permission denied")
        || message.contains("access is denied")
        || contains_permission_denied(&message)
    {
        return 7;
    }
    if message.contains("failed to parse yaml config")
        || message.contains("failed to read config")
        || message.contains("failed reading policy")
        || message.contains("failed parsing policy")
        || message.contains("invalid --duration format")
        || message.contains("invalid --nonce")
        || message.contains("policy file")
        || message.contains("scoring.policy")
        || message.contains("is for profile")
    {
        return 6;
    }
    5
}

fn load_run_with_previous_support(
    config: &nodeproof_core::Config,
    selector: &str,
) -> Result<Option<nodeproof_core::NodeCheckRun>> {
    if selector != "previous" {
        return load_run(config, selector);
    }
    let mut runs = list_runs(config)?;
    if runs.len() < 2 {
        return Ok(None);
    }
    Ok(Some(runs.swap_remove(1)))
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, time::SystemTime};

    use humantime::format_rfc3339_seconds;
    use nodeproof_core::{EvidenceItem, NodeCheckRun, Verdict};

    use super::{ConfigPath, config_value_sources, evaluate_evidence_staleness};

    #[test]
    fn config_sources_mark_defaults_when_no_file() {
        let config = nodeproof_core::Config::default();
        let (sources, overrides) = config_value_sources(&config, &ConfigPath::Defaults)
            .expect("config source mapping should succeed");
        assert!(overrides.is_empty());
        assert_eq!(sources["nodeproof"]["mode"].as_str(), Some("default"));
    }

    #[test]
    fn detects_stale_evidence_against_threshold() {
        let now = SystemTime::now();
        let old = now - std::time::Duration::from_secs(125);
        let run = NodeCheckRun {
            id: "run-1".to_string(),
            node: nodeproof_core::HostFacts {
                id: "node-1".to_string(),
                identity: None,
                hostname: "test-host".to_string(),
                labels: BTreeMap::new(),
                platform: "linux".to_string(),
                os: "linux".to_string(),
                kernel: Some("linux".to_string()),
                architecture: "x86_64".to_string(),
                cpu_logical_cores: 4,
                memory_total_bytes: None,
                last_seen_at: format_rfc3339_seconds(now).to_string(),
            },
            profile: "nvidia-inference".to_string(),
            started_at: format_rfc3339_seconds(now).to_string(),
            ended_at: Some(format_rfc3339_seconds(now).to_string()),
            status: "completed".to_string(),
            score: Some(80),
            verdict: Verdict::Degraded,
            score_breakdown: Vec::new(),
            findings: Vec::new(),
            evidence: vec![EvidenceItem::new(
                "sample.source",
                "sample summary",
                format_rfc3339_seconds(old).to_string(),
                "inferred",
            )],
            gpus: Vec::new(),
            hardware_fingerprint: None,
            policy: None,
            provenance: None,
            nonce: None,
        };

        let stale = evaluate_evidence_staleness(&run, 1).expect("should detect stale evidence");
        assert_eq!(stale.stale_count, 1);
        assert!(stale.oldest_age_minutes >= 2);
    }
}
