use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use humantime::{parse_duration, parse_rfc3339};
use nodeproof_core::{
    ConfigPath, EvidenceItem, Finding, FindingSeverity, GpuHealthRecord, GpuIdentity, NodeCheckRun,
    RawEvidence, ToolProvenance, ToolRecord, Verdict, complete_run, ensure_local_dirs,
    hardware_fingerprint, list_runs, load_config, load_latest_run, load_policy, load_run, new_run,
    normalize_nonce, now_timestamp, pin_policy, save_run, scan_local_node, sha256_file,
};
use nodeproof_nvidia::{
    DcgmDiagnosticVerdict, NvidiaInventory, TelemetrySummary, assess_dcgm,
    collect_container_access_with_bin, collect_fault_log, collect_memory_health_with_bin,
    collect_telemetry_window_with_bin, contains_permission_denied, detect_dcgm_with_bin,
    detect_inventory_with_bin, parse_dcgm_output, plugin_info, replay_container_output,
    run_dcgm_diagnostic_with_bin,
};
use nodeproof_report::{MEMORY_CATEGORY, missing_note, render_run_html, render_run_markdown};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tracing_subscriber::{EnvFilter, fmt};

mod container;
mod health;
mod scoring;
mod signing;

use scoring::{CategoryInput, decide, requirements_for_profile};

#[derive(Debug, Parser)]
#[command(name = "nodeproof")]
#[command(
    author,
    version,
    about = "Node readiness checks for GPU infrastructure",
    long_about = "Read-only NVIDIA GPU node readiness checks: inventory, DCGM diagnostics, GPU memory and fault checks, container GPU access, policy scoring, signed runs and reports.",
    after_help = "Examples:\n  nodeproof check node --profile nvidia-inference\n  nodeproof test nvidia dcgm --input testdata/dcgm-diag-sample.json\n  nodeproof report generate --run latest --format html --out report.html\n  nodeproof report verify --envelope run.json --public-key nodeproof-signing.pub.json"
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
    /// Collect host facts.
    Scan {
        #[command(subcommand)]
        target: ScanCommands,
    },
    /// Run checks, score the node and save the run.
    Check {
        #[command(subcommand)]
        target: CheckCommands,
    },
    /// Run diagnostic tools only.
    Test {
        #[command(subcommand)]
        target: TestCommands,
    },
    /// Generate or verify reports.
    Report {
        #[command(subcommand)]
        target: ReportCommands,
    },
    /// Print the latest run's verdict and score.
    Score {
        #[command(subcommand)]
        target: ScoreCommands,
    },
    /// List or compare stored runs.
    Runs {
        #[command(subcommand)]
        target: RunsCommands,
    },
    /// Hybrid Ed25519 + ML-DSA-65 signing keys.
    Keys {
        #[command(subcommand)]
        target: KeysCommands,
    },
    /// Print NVIDIA plugin status and checks.
    Plugins,
    /// Print the effective configuration and value sources.
    Config,
    /// Reserved for a later milestone.
    Server,
    /// Reserved for a later milestone.
    Agent,
}

#[derive(Debug, Subcommand)]
enum KeysCommands {
    /// Create a signing key pair: `nodeproof-signing.key` (secret, readable
    /// only by its owner) and `nodeproof-signing.pub.json` (for verifiers).
    Generate {
        #[arg(long)]
        out: PathBuf,
    },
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
        /// DCGM diagnostic level to run (1-4). Defaults to the level the
        /// profile requires: 3 for commissioning and training, 2 otherwise.
        /// A run below the profile's level does not count as evidence.
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=4))]
        dcgm_level: Option<u8>,
        /// Signing key file from `nodeproof keys generate`. The finished run
        /// is signed with Ed25519 + ML-DSA-65 and stored under
        /// `<data_dir>/signed/<run_id>.json`.
        #[arg(long)]
        sign_key: Option<PathBuf>,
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
    Dcgm {
        /// DCGM diagnostic level (1-4). A pass counts only if every test
        /// that level requires ran and `dcgmi` exited 0.
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=4))]
        level: u8,
        /// Replay saved `dcgmi diag -j` output from a file instead of running
        /// the diagnostic (GPU-free and deterministic). A file has no exit
        /// status, so a replay can never count as a pass; a failure in the
        /// output still counts as a failure.
        #[arg(long)]
        input: Option<PathBuf>,
    },
    TelemetryWindow {
        #[arg(long, default_value = "120s")]
        duration: String,
    },
    Container {
        /// Replay saved `nvidia-smi -L` output from a file instead of running
        /// a container (GPU-free and deterministic).
        #[arg(long)]
        input: Option<PathBuf>,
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
        /// Name of an environment variable holding a shared secret. Adds a
        /// keyed hash, SHA-256(secret || run), which only holders of the
        /// secret can check. It is not a signature; use `check node
        /// --sign-key` and `report verify` for that.
        #[arg(long)]
        signing_key_env: Option<String>,
    },
    /// Check a signed run offline with the signer's public key. Exits 0 for
    /// VALID, 3 for INVALID and 4 for UNVERIFIABLE.
    Verify {
        /// Signed run (`<data_dir>/signed/<run_id>.json`).
        #[arg(long)]
        envelope: PathBuf,
        /// The signer's `nodeproof-signing.pub.json`, obtained from the signer
        /// out of band. The copy inside the envelope is never trusted alone.
        #[arg(long)]
        public_key: PathBuf,
        /// Nonce you gave the operator for this run; the run must carry it.
        #[arg(long)]
        expect_nonce: Option<String>,
        #[arg(long)]
        json: bool,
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
                dcgm_level,
                sign_key,
            } => {
                // Load the key before the long checks so a bad key fails fast.
                let signing_key = sign_key
                    .as_deref()
                    .map(signing::load_signing_key)
                    .transpose()?;
                match &signing_key {
                    Some(key) => signing::preflight(&config, key, &now_timestamp())?,
                    None if config.reports.sign => anyhow::bail!(
                        "reports.sign is true, so `check node` needs --sign-key <FILE>"
                    ),
                    None => {}
                }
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
                let policy_record = pin_policy(
                    &loaded_policy,
                    profile_weights.as_map(),
                    requirements_for_profile(&profile).gpu_health,
                );
                let policy = loaded_policy.policy;
                if let Some(path) = &policy_record.path {
                    run.evidence.push(EvidenceItem::new(
                        "policy.file",
                        format!(
                            "{path} (file_sha256={}, policy_sha256={})",
                            policy_record.file_sha256.as_deref().unwrap_or("unknown"),
                            policy_record.policy_sha256
                        ),
                        now_timestamp(),
                        "operator-provided",
                    ));
                } else {
                    run.evidence.push(EvidenceItem::new(
                        "policy.default",
                        format!(
                            "using {} (policy_sha256={})",
                            policy_record.source, policy_record.policy_sha256
                        ),
                        now_timestamp(),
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
                    now_timestamp(),
                    "inferred",
                ));
                run.evidence.push(EvidenceItem::new(
                    "command.nvidia-smi.inventory",
                    "nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader,nounits",
                    now_timestamp(),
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
                        now_timestamp(),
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
                        now_timestamp(),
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
                        now_timestamp(),
                        "operator-provided",
                    ));
                }

                let requirements = requirements_for_profile(&profile);
                let dcgm_level = dcgm_level.unwrap_or(requirements.dcgm_level);
                // Scores stay `None` until something is actually measured:
                // no evidence, no points.
                let mut inventory_score: Option<u32> = None;
                let mut driver_score: Option<u32> = None;
                let mut dcgm_score: Option<u32> = None;
                let mut memory_score: Option<u32> = None;
                let mut memory_gaps = String::new();
                let mut container_score: Option<u32> = None;
                let mut container_detail = String::new();
                let mut collectors_ran = false;

                if !config.plugins.nvidia.enabled {
                    run.findings.push(Finding {
                        id: "plugin-disabled".to_string(),
                        severity: FindingSeverity::Warning,
                        category: "plugins".to_string(),
                        title: "NVIDIA plugin disabled".to_string(),
                        detail: "No NVIDIA checks were executed.".to_string(),
                        remediation: Some("Enable plugins.nvidia in nodeproof.yaml".to_string()),
                    });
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
                } else {
                    collectors_ran = true;
                    let inventory = detect_inventory_with_bin("nvidia-smi");
                    inventory_seen = Some(inventory.clone());
                    run.gpus = gpu_identities(&inventory);
                    if !inventory.raw_output.is_empty() {
                        run.raw_evidence.push(RawEvidence::new(
                            "nvidia-smi.inventory",
                            inventory.raw_output.clone(),
                        ));
                    }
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
                            "available={}, gpu_count={}, fields={}, raw_sha256={}",
                            inventory.available,
                            inventory.gpus.len(),
                            inventory.query_fields,
                            run.raw_evidence
                                .last()
                                .filter(|raw| raw.source == "nvidia-smi.inventory")
                                .map(|raw| raw.sha256.as_str())
                                .unwrap_or("none")
                        ),
                        now_timestamp(),
                        "observed-telemetry",
                    ));

                    if !inventory.available {
                        let blocked = inventory
                            .error
                            .as_ref()
                            .map(|message| contains_permission_denied(message))
                            .unwrap_or(false);
                        if blocked {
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
                        } else {
                            // nvidia-smi answered and reported no GPU: that is
                            // a measured result, not missing evidence.
                            inventory_score = Some(0);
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
                        if policy.hard_fail.no_gpu_detected {
                            hard_fail = true;
                        }
                    } else {
                        inventory_score = Some(100);
                        driver_score = Some(if driver_ok { 100 } else { 40 });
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
                        if dcgm.available {
                            dcgm_version = dcgm
                                .detail
                                .lines()
                                .map(str::trim)
                                .find(|line| !line.is_empty())
                                .map(str::to_string);
                        }
                        run.evidence.push(EvidenceItem::new(
                            "nvidia.dcgm",
                            format!("available={}", dcgm.available),
                            now_timestamp(),
                            "trusted-tool",
                        ));
                        run.evidence.push(EvidenceItem::new(
                            "command.dcgmi.version",
                            format!("{dcgmi_bin} --version"),
                            now_timestamp(),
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
                            let dcgm_diag = run_dcgm_diagnostic_with_bin(&dcgmi_bin, dcgm_level);
                            let raw = RawEvidence::new("dcgmi.diag", dcgm_diag.raw_output.clone());
                            run.evidence.push(EvidenceItem::new(
                                "nvidia.dcgm.diagnostic",
                                format!("{} raw_sha256={}", dcgm_diag.summary, raw.sha256),
                                now_timestamp(),
                                "trusted-tool",
                            ));
                            run.raw_evidence.push(raw);
                            run.evidence.push(EvidenceItem::new(
                                "command.dcgmi.diag",
                                format!("{dcgmi_bin} diag -r {} -j", dcgm_diag.level),
                                now_timestamp(),
                                "inferred",
                            ));
                            if dcgm_diag.permission_denied {
                                permission_denied = true;
                            }
                            let assessment = assess_dcgm(&dcgm_diag, requirements.dcgm_level);
                            dcgm_score = assessment.score;
                            match assessment.verdict {
                                DcgmDiagnosticVerdict::Pass => {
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
                                    run.findings.push(Finding {
                                        id: "dcgm-diagnostic-insufficient".to_string(),
                                        severity: FindingSeverity::Critical,
                                        category: "diagnostics".to_string(),
                                        title: "DCGM diagnostic does not count as evidence".to_string(),
                                        detail: format!(
                                            "{} Problems: {}.",
                                            dcgm_diag.summary,
                                            assessment.problems.join("; ")
                                        ),
                                        remediation: Some(format!(
                                            "Re-run `dcgmi diag -r {} -j` until every required test runs and dcgmi exits 0.",
                                            requirements.dcgm_level
                                        )),
                                    });
                                }
                            }
                            if !assessment.skipped_optional.is_empty() {
                                run.findings.push(Finding {
                                    id: "dcgm-optional-tests-skipped".to_string(),
                                    severity: FindingSeverity::Info,
                                    category: "diagnostics".to_string(),
                                    title: "Some optional DCGM tests did not run".to_string(),
                                    detail: assessment.skipped_optional.join(", "),
                                    remediation: None,
                                });
                            }
                        } else {
                            if contains_permission_denied(&dcgm.detail) {
                                permission_denied = true;
                            }
                            let hard = config.scoring.hard_fail_on_missing_dcgm;
                            if hard && policy.hard_fail.critical_dcgm_failure {
                                hard_fail = true;
                            }
                            run.findings.push(Finding {
                                id: if hard {
                                    "dcgm-missing-hard-fail".to_string()
                                } else {
                                    "dcgm-missing".to_string()
                                },
                                severity: FindingSeverity::Critical,
                                category: "diagnostics".to_string(),
                                title: "DCGM not available, so no diagnostic evidence".to_string(),
                                detail: dcgm.detail,
                                remediation: Some(
                                    "Install DCGM and ensure `dcgmi` is in PATH.".to_string(),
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
                    }
                }

                // Runs after the diagnostics and the telemetry window, so that
                // errors they bring out are counted.
                if let Some(inventory) = inventory_seen.as_ref().filter(|inv| inv.available) {
                    let gpu_health = collect_gpu_health(inventory, &mut run);
                    let mut assessment = health::assess(&gpu_health, &policy.hard_fail);
                    if requirements.gpu_health {
                        for finding in &mut assessment.findings {
                            if finding.id == "memory-ecc-unsupported" {
                                finding.remediation = Some(format!(
                                    "Profile {profile} requires ECC, so a node with this GPU cannot be Ready under it."
                                ));
                            }
                        }
                    }
                    memory_score = assessment.score;
                    memory_gaps = assessment.gaps;
                    hard_fail |= assessment.hard_fail;
                    run.findings.extend(assessment.findings);
                    run.gpu_health = Some(gpu_health);
                } else if collectors_ran {
                    run.findings.push(Finding {
                        id: "memory-ecc-unchecked".to_string(),
                        severity: FindingSeverity::Info,
                        category: "memory".to_string(),
                        title: "GPU memory errors and faults not checked".to_string(),
                        detail: "These checks need a GPU inventory.".to_string(),
                        remediation: None,
                    });
                }
                if config.plugins.nvidia.enabled && config.plugins.nvidia.container.enabled {
                    if let Some(inventory) = inventory_seen
                        .as_ref()
                        .filter(|inventory| inventory.available && !inventory.gpus.is_empty())
                    {
                        let docker_bin = resolve_docker_path(&config);
                        let expected_uuids: Vec<String> = inventory
                            .gpus
                            .iter()
                            .filter_map(|gpu| gpu.uuid.clone())
                            .collect();
                        let collection = collect_container_access_with_bin(
                            &docker_bin,
                            &config.plugins.nvidia.container.image,
                            config.plugins.nvidia.container.timeout_seconds,
                            inventory.gpus.len(),
                            &expected_uuids,
                        );
                        let raw = RawEvidence::new("container.nvidia-smi-l", collection.raw);
                        run.evidence.push(EvidenceItem::new(
                            "command.docker.run",
                            collection.command,
                            now_timestamp(),
                            "inferred",
                        ));
                        run.evidence.push(EvidenceItem::new(
                            "nvidia.container-access",
                            format!(
                                "status={:?}, gpu_lines={}, raw_sha256={}",
                                collection.record.status,
                                collection.record.gpu_lines.len(),
                                raw.sha256
                            ),
                            now_timestamp(),
                            "observed-telemetry",
                        ));
                        run.raw_evidence.push(raw);
                        let assessment = container::assess(&collection.record);
                        container_score = assessment.score;
                        container_detail = assessment.detail;
                        run.findings.extend(assessment.findings);
                        run.container_access = Some(collection.record);
                    } else if collectors_ran {
                        run.findings.push(Finding {
                            id: "container-access-unchecked".to_string(),
                            severity: FindingSeverity::Info,
                            category: "container-access".to_string(),
                            title: "Container GPU access not checked".to_string(),
                            detail: "This check needs a GPU inventory.".to_string(),
                            remediation: None,
                        });
                    }
                } else if collectors_ran {
                    run.findings.push(Finding {
                        id: "container-check-disabled".to_string(),
                        severity: FindingSeverity::Info,
                        category: "container-access".to_string(),
                        title: "Container GPU access check disabled".to_string(),
                        detail: "plugins.nvidia.container.enabled=false; the check was skipped."
                            .to_string(),
                        remediation: Some(
                            "Enable plugins.nvidia.container.enabled to check GPU access from containers."
                                .to_string(),
                        ),
                    });
                }

                let telemetry_ok = telemetry_summary.as_ref().filter(|t| t.available);
                let thermal_score = telemetry_ok
                    .map(|t| thermal_category_score(t, policy.warnings.high_load_temp_celsius));
                let power_score = telemetry_ok.map(power_category_score);
                if requirements.telemetry && telemetry_summary.is_none() && collectors_ran {
                    run.findings.push(Finding {
                        id: "telemetry-required".to_string(),
                        severity: FindingSeverity::Warning,
                        category: "telemetry".to_string(),
                        title: "This profile needs a telemetry window".to_string(),
                        detail: format!(
                            "Profile {profile} requires thermal and power evidence under load."
                        ),
                        remediation: Some(
                            "Re-run with --duration (for example --duration 10m) while the GPUs are under load."
                                .to_string(),
                        ),
                    });
                }

                // Staleness is judged after collection, against the time the
                // run finishes, so slow steps (a long DCGM run) count.
                let evidence_stale = if let Some(staleness) = evaluate_evidence_staleness(
                    &run,
                    std::time::SystemTime::now(),
                    policy.warnings.evidence_max_age_minutes,
                ) {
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
                    true
                } else {
                    false
                };

                let decision = decide(
                    vec![
                        CategoryInput {
                            name: "GPU detection and inventory",
                            weight: profile_weights.inventory,
                            score: inventory_score,
                            required: true,
                            detail: String::new(),
                            gaps: String::new(),
                        },
                        CategoryInput {
                            name: "Driver/runtime compatibility",
                            weight: profile_weights.driver,
                            score: driver_score,
                            required: true,
                            detail: String::new(),
                            gaps: String::new(),
                        },
                        CategoryInput {
                            name: "DCGM health/diagnostics",
                            weight: profile_weights.dcgm,
                            score: dcgm_score,
                            required: true,
                            detail: format!("needs dcgmi diag level {}", requirements.dcgm_level),
                            gaps: String::new(),
                        },
                        CategoryInput {
                            name: "Thermal stability",
                            weight: profile_weights.thermal,
                            score: thermal_score,
                            required: requirements.telemetry,
                            detail: String::new(),
                            gaps: String::new(),
                        },
                        CategoryInput {
                            name: "Power stability",
                            weight: profile_weights.power,
                            score: power_score,
                            required: requirements.telemetry,
                            detail: String::new(),
                            gaps: String::new(),
                        },
                        CategoryInput {
                            name: MEMORY_CATEGORY,
                            weight: profile_weights.memory,
                            score: memory_score,
                            required: requirements.gpu_health,
                            detail: String::new(),
                            gaps: memory_gaps,
                        },
                        CategoryInput {
                            name: "Container/workload access",
                            weight: profile_weights.container,
                            score: container_score,
                            required: false,
                            detail: container_detail,
                            gaps: String::new(),
                        },
                    ],
                    profile_weights.evidence,
                    evidence_stale,
                    hard_fail,
                    &policy.score_thresholds,
                );
                if !decision.missing_required.is_empty() && !hard_fail {
                    run.findings.push(Finding {
                        id: "insufficient-evidence".to_string(),
                        severity: FindingSeverity::Critical,
                        category: "evidence".to_string(),
                        title: "Not enough evidence for a verdict".to_string(),
                        detail: format!(
                            "Profile {profile} needs evidence for: {}.",
                            decision.missing_required.join(", ")
                        ),
                        remediation: Some(
                            "Fix the findings above and re-run; the verdict stays Unknown until every required check has real results."
                                .to_string(),
                        ),
                    });
                }
                run.evidence.push(EvidenceItem::new(
                    "score.coverage",
                    format!(
                        "{}% of the profile's weight was measured; unmeasured categories add no points",
                        decision.coverage_percent
                    ),
                    now_timestamp(),
                    "inferred",
                ));
                run.score_breakdown = decision.breakdown;
                let verdict = decision.verdict;
                let run_score = match verdict {
                    Verdict::Unknown => None,
                    _ => decision.score,
                };
                run.hardware_fingerprint = Some(hardware_fingerprint(&run.node.id, &run.gpus));
                run.provenance = Some(build_provenance(
                    &config,
                    &dcgmi_bin,
                    inventory_seen.as_ref(),
                    dcgm_version,
                    run.gpu_health.as_ref(),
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
                        println!("{}", format_category(cat));
                    }
                }
                println!("saved_run: {}", run_path.display());
                if let Some(key) = &signing_key {
                    let (path, envelope) =
                        signing::sign_and_store_run(&config, key, &run, &now_timestamp())?;
                    println!("signed_run: {}", path.display());
                    println!("receipt_id: {}", envelope.signed_sha256);
                    println!("key_fingerprint: {}", key.public_key().fingerprint);
                } else {
                    println!("signed_run: none");
                }

                if permission_denied {
                    std::process::exit(7);
                }
                std::process::exit(run.verdict.exit_code());
            }
        },
        Commands::Test { target } => match target {
            TestCommands::Nvidia { target } => match target {
                NvidiaTestCommands::Dcgm { level, input } => {
                    let dcgmi_bin = resolve_dcgmi_path(&config);
                    let dcgm = if input.is_some() {
                        nodeproof_nvidia::DcgmStatus {
                            available: false,
                            detail: "--input replays saved DCGM output; dcgmi was not run"
                                .to_string(),
                        }
                    } else if config.plugins.nvidia.enabled && config.plugins.nvidia.dcgm.enabled {
                        detect_dcgm_with_bin(&dcgmi_bin)
                    } else {
                        nodeproof_nvidia::DcgmStatus {
                            available: false,
                            detail: "dcgm test disabled by config".to_string(),
                        }
                    };
                    let diag_result = match &input {
                        Some(path) => {
                            let raw = std::fs::read_to_string(path).with_context(|| {
                                format!("cannot read --input {}", path.display())
                            })?;
                            Some(parse_dcgm_output(&raw, level))
                        }
                        None if dcgm.available => {
                            Some(run_dcgm_diagnostic_with_bin(&dcgmi_bin, level))
                        }
                        None => None,
                    };
                    let scan = scan_local_node(&config);
                    let mut run = new_run(scan.node, "test-nvidia-dcgm".to_string());
                    if let Some(path) = &input {
                        run.evidence.push(EvidenceItem::new(
                            "input.dcgm.output",
                            format!("replayed saved dcgmi output from {}", path.display()),
                            now_timestamp(),
                            "operator-provided",
                        ));
                    } else {
                        run.evidence.push(EvidenceItem::new(
                            "command.dcgmi.version",
                            format!("{dcgmi_bin} --version"),
                            now_timestamp(),
                            "inferred",
                        ));
                    }
                    run.evidence.push(EvidenceItem::new(
                        "nvidia.dcgm",
                        format!("available={}", dcgm.available),
                        now_timestamp(),
                        "trusted-tool",
                    ));
                    if let Some(diag) = &diag_result {
                        let raw = RawEvidence::new("dcgmi.diag", diag.raw_output.clone());
                        run.raw_evidence.push(raw);
                        run.evidence.push(EvidenceItem::new(
                            "command.dcgmi.diag",
                            match &input {
                                Some(path) => format!("replayed {}", path.display()),
                                None => format!("{dcgmi_bin} diag -r {} -j", diag.level),
                            },
                            now_timestamp(),
                            "inferred",
                        ));
                        run.evidence.push(EvidenceItem::new(
                            "nvidia.dcgm.diagnostic",
                            diag.summary.clone(),
                            now_timestamp(),
                            "trusted-tool",
                        ));
                    }

                    // A pass counts only when assess_dcgm accepts it: JSON
                    // output, exit status 0 and every required test run.
                    let assessment = diag_result.as_ref().map(|diag| assess_dcgm(diag, level));
                    let run_verdict = match assessment.as_ref().map(|a| &a.verdict) {
                        Some(DcgmDiagnosticVerdict::Pass) => Verdict::Ready,
                        Some(DcgmDiagnosticVerdict::Warn) => Verdict::Degraded,
                        Some(DcgmDiagnosticVerdict::Fail) => Verdict::Failed,
                        _ => Verdict::Unknown,
                    };

                    complete_run(&mut run, None, run_verdict.clone());
                    let run_path = save_run(&config, &run)?;

                    let payload = json!({
                        "dcgm_status": &dcgm,
                        "diagnostic": &diag_result,
                        "assessment": &assessment,
                        "run_id": run.id,
                        "saved_run": run_path.display().to_string(),
                    });
                    println!("{}", serde_json::to_string_pretty(&payload)?);

                    if let Some(diag) = &diag_result {
                        if diag.permission_denied {
                            std::process::exit(7);
                        }
                        std::process::exit(run_verdict.exit_code());
                    };

                    if payload["dcgm_status"]["detail"]
                        .as_str()
                        .map(contains_permission_denied)
                        .unwrap_or(false)
                    {
                        std::process::exit(7);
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
                        now_timestamp(),
                        "inferred",
                    ));
                    run.evidence.push(EvidenceItem::new(
                        "nvidia.telemetry-window",
                        format!(
                            "available={}, samples={}, duration_seconds={}",
                            summary.available, summary.sample_count, summary.duration_seconds
                        ),
                        now_timestamp(),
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
                NvidiaTestCommands::Container { input } => {
                    let (record, raw_content, command_text) = match &input {
                        Some(path) => {
                            let raw = std::fs::read_to_string(path).with_context(|| {
                                format!("cannot read --input {}", path.display())
                            })?;
                            (
                                replay_container_output(&raw),
                                raw,
                                format!("replayed {}", path.display()),
                            )
                        }
                        None if config.plugins.nvidia.enabled
                            && config.plugins.nvidia.container.enabled =>
                        {
                            let inventory = detect_inventory_with_bin("nvidia-smi");
                            let expected_uuids: Vec<String> = inventory
                                .gpus
                                .iter()
                                .filter_map(|gpu| gpu.uuid.clone())
                                .collect();
                            let collection = collect_container_access_with_bin(
                                &resolve_docker_path(&config),
                                &config.plugins.nvidia.container.image,
                                config.plugins.nvidia.container.timeout_seconds,
                                inventory.gpus.len(),
                                &expected_uuids,
                            );
                            (collection.record, collection.raw, collection.command)
                        }
                        None => (
                            nodeproof_core::ContainerAccessRecord {
                                runtime: "docker".to_string(),
                                image: config.plugins.nvidia.container.image.clone(),
                                status: nodeproof_core::ContainerAccessStatus::Unavailable,
                                gpu_lines: Vec::new(),
                                problem: Some("container check disabled by config".to_string()),
                            },
                            String::new(),
                            "container check disabled by config".to_string(),
                        ),
                    };
                    let assessment = container::assess(&record);
                    let scan = scan_local_node(&config);
                    let mut run = new_run(scan.node, "test-nvidia-container".to_string());
                    if let Some(path) = &input {
                        run.evidence.push(EvidenceItem::new(
                            "input.container.output",
                            format!(
                                "replayed saved nvidia-smi -L output from {}",
                                path.display()
                            ),
                            now_timestamp(),
                            "operator-provided",
                        ));
                    } else {
                        run.evidence.push(EvidenceItem::new(
                            "command.docker.run",
                            command_text,
                            now_timestamp(),
                            "inferred",
                        ));
                    }
                    let raw = RawEvidence::new("container.nvidia-smi-l", raw_content);
                    run.evidence.push(EvidenceItem::new(
                        "nvidia.container-access",
                        format!(
                            "status={:?}, gpu_lines={}, raw_sha256={}",
                            record.status,
                            record.gpu_lines.len(),
                            raw.sha256
                        ),
                        now_timestamp(),
                        if input.is_some() {
                            "operator-provided"
                        } else {
                            "observed-telemetry"
                        },
                    ));
                    run.raw_evidence.push(raw);
                    run.findings.extend(assessment.findings);
                    run.container_access = Some(record.clone());
                    let run_verdict = match record.status {
                        nodeproof_core::ContainerAccessStatus::Passed => Verdict::Ready,
                        nodeproof_core::ContainerAccessStatus::Failed => Verdict::Failed,
                        nodeproof_core::ContainerAccessStatus::Unavailable => Verdict::Unknown,
                    };
                    complete_run(&mut run, assessment.score, run_verdict.clone());
                    let run_path = save_run(&config, &run)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "container_access": &record,
                            "score": assessment.score,
                            "run_id": run.id,
                            "saved_run": run_path.display().to_string(),
                        }))?
                    );
                    std::process::exit(run_verdict.exit_code());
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
                // A signed run is rendered from what was signed, not from the
                // editable copy in the run store.
                let signed = signing::load_signed_run(&config, &run.id)?;
                let run = match &signed {
                    Some((_, _, signed_run)) => signed_run.clone(),
                    None => run,
                };
                let redaction = build_redaction_plan(&config, &redact);
                let redacted = !redaction.enabled_targets().is_empty();
                let run = apply_redaction(run, &redaction);
                let report_body = serde_json::to_vec(&run)?;
                let report_hash = sha256_hex(&report_body);
                let keyed_hash_tag =
                    compute_keyed_hash_tag(signing_key_env.as_deref(), &report_body)?;
                let signed_info = signed.as_ref().map(|(path, envelope, _)| {
                    json!({
                        "signed_run": file_name(path),
                        "receipt_id": envelope.signed_sha256,
                        "key_fingerprint": envelope.signed.get("key_fingerprint"),
                        "suite": envelope.signed.get("suite"),
                        "covers_this_report": !redacted,
                    })
                });

                match format.as_str() {
                    "json" => {
                        let payload = serde_json::to_string_pretty(&json!({
                            "schema_version": "nodeproof-report/v0.1",
                            "generated_at": now_timestamp(),
                            "format": "json",
                            "run_id": run.id,
                            "profile": run.profile,
                            "verdict": format!("{:?}", run.verdict),
                            "report_hash_sha256": report_hash,
                            "signature": signed_info,
                            "keyed_hash_tag": keyed_hash_tag,
                            "keyed_hash_key_env": signing_key_env,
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
                    "html" => {
                        let metadata = vec![
                            (
                                "schema_version".to_string(),
                                "nodeproof-report/v0.1".to_string(),
                            ),
                            ("generated_at".to_string(), now_timestamp()),
                            (
                                "redaction".to_string(),
                                if redaction.enabled_targets().is_empty() {
                                    "none".to_string()
                                } else {
                                    redaction.enabled_targets().join(", ")
                                },
                            ),
                            (
                                "report_sha256".to_string(),
                                format!("{report_hash} (hash of the run data, not a signature)"),
                            ),
                            (
                                "signature".to_string(),
                                signed_info
                                    .as_ref()
                                    .map(Value::to_string)
                                    .unwrap_or_else(|| "none".to_string()),
                            ),
                            (
                                "keyed_hash_tag".to_string(),
                                keyed_hash_tag
                                    .as_ref()
                                    .map(|tag| {
                                        format!("{tag} (shared-secret keyed hash, not a signature)")
                                    })
                                    .unwrap_or_else(|| "none".to_string()),
                            ),
                        ];
                        let html = render_run_html(&run, &metadata);
                        if let Some(out) = out {
                            std::fs::write(&out, html)?;
                            println!("wrote HTML report to {}", out.display());
                        } else {
                            println!("{html}");
                        }
                    }
                    "markdown" => {
                        let md = format!(
                            "{}\n## Redaction\n- enabled: {}\n\n## 13. Hashes and Signatures\n- report_sha256: {} (hash of this report's run data, not a signature)\n{}- keyed_hash_tag: {}\n",
                            render_run_markdown(&run),
                            if redaction.enabled_targets().is_empty() {
                                "none".to_string()
                            } else {
                                redaction.enabled_targets().join(", ")
                            },
                            report_hash,
                            markdown_signature_lines(
                                signed.as_ref().map(|(p, e, _)| (p, e)),
                                redacted
                            ),
                            keyed_hash_tag
                                .map(|tag| format!(
                                    "{tag} (shared-secret keyed hash, not a signature)"
                                ))
                                .unwrap_or_else(|| "none".to_string())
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
            ReportCommands::Verify {
                envelope,
                public_key,
                expect_nonce,
                json: as_json,
            } => {
                let expect_nonce = expect_nonce
                    .as_deref()
                    .map(normalize_nonce)
                    .transpose()
                    .map_err(|err| anyhow::anyhow!("invalid --expect-nonce: {err}"))?;
                let outcome =
                    signing::verify_files(&envelope, &public_key, expect_nonce.as_deref());
                let v = &outcome.verification;
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&signing::verify_json(&outcome))?
                    );
                } else {
                    let status = serde_json::to_value(v.status)?;
                    print_field("status", status.as_str().unwrap_or("UNVERIFIABLE"));
                    for reason in &v.reasons {
                        print_field("reason", reason);
                    }
                    for (key, value) in [
                        ("receipt_id", &v.signed_sha256),
                        ("key_fingerprint", &v.key_fingerprint),
                        ("signed_at", &v.signed_at),
                    ] {
                        if let Some(value) = value {
                            print_field(key, value);
                        }
                    }
                    for (key, valid) in [
                        ("ed25519", v.ed25519_valid),
                        ("ml_dsa_65", v.ml_dsa_65_valid),
                    ] {
                        print_field(key, if valid { "valid" } else { "not valid" });
                    }
                    if let Some(run) = &outcome.run {
                        print_field("run_id", &run.id);
                        print_field("node_id", &run.node.id);
                        print_field("profile", &run.profile);
                        print_field("verdict", &format!("{:?}", run.verdict));
                        let score = run.score.map(|s| s.to_string());
                        print_field("score", score.as_deref().unwrap_or("n/a"));
                        if let Some(nonce) = &run.nonce {
                            print_field("nonce", nonce);
                        }
                    }
                }
                std::process::exit(signing::status_exit_code(v.status));
            }
        },
        Commands::Keys { target } => match target {
            KeysCommands::Generate { out } => {
                let (secret, public, fingerprint) = signing::generate_keys(&out)?;
                println!(
                    "signing_key: {} (secret; keep it on the signing host)",
                    secret.display()
                );
                println!("public_key: {} (give this to verifiers)", public.display());
                println!("key_fingerprint: {fingerprint}");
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
                        println!("{}", format_category(cat));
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

fn resolve_docker_path(config: &nodeproof_core::Config) -> String {
    let configured = config.plugins.nvidia.container.docker_path.trim();
    if configured.is_empty() || configured.eq_ignore_ascii_case("auto") {
        "docker".to_string()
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

/// One `score_categories` line; unmeasured categories say so instead of
/// showing a zero that looks like a failed check.
fn format_category(cat: &nodeproof_core::ScoreBreakdownItem) -> String {
    let required = if cat.required { ", required" } else { "" };
    if cat.evidenced {
        format!(
            "- {} => {} (weight {}%{required}, weighted {:.1}){}",
            cat.category,
            cat.category_score,
            cat.weight_percent,
            cat.weighted_points,
            missing_note(cat)
        )
    } else {
        format!(
            "- {} => not checked (weight {}%{required}, no points){}",
            cat.category,
            cat.weight_percent,
            missing_note(cat)
        )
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

/// Read memory error state and the fault log, and keep the raw output.
fn collect_gpu_health(inventory: &NvidiaInventory, run: &mut NodeCheckRun) -> GpuHealthRecord {
    let memory = collect_memory_health_with_bin("nvidia-smi", &inventory.gpus);
    let mut raw = String::new();
    for query in &memory.queries {
        run.evidence.push(EvidenceItem::new(
            "command.nvidia-smi.memory-errors",
            query.command.clone(),
            now_timestamp(),
            "inferred",
        ));
        raw.push_str(&format!(
            "# {}\n{}\n",
            query.command,
            query.output.trim_end()
        ));
    }
    let raw = RawEvidence::new("nvidia-smi.memory-errors", raw);
    run.evidence.push(EvidenceItem::new(
        "nvidia.memory-errors",
        format!("gpu_count={}, raw_sha256={}", memory.gpus.len(), raw.sha256),
        now_timestamp(),
        "observed-telemetry",
    ));
    run.raw_evidence.push(raw);

    let faults = collect_fault_log(&inventory.gpus);
    for source in &faults.log.sources {
        run.evidence.push(EvidenceItem::new(
            "command.kernel-log",
            source.clone(),
            now_timestamp(),
            "inferred",
        ));
    }
    let raw = RawEvidence::new("kernel-log.xid", faults.raw);
    run.evidence.push(EvidenceItem::new(
        "kernel-log.xid",
        format!(
            "status={:?}, xid_codes={}, uptime_seconds={}, raw_sha256={}",
            faults.log.status,
            faults.log.xids.len(),
            faults
                .log
                .uptime_seconds
                .map_or_else(|| "unknown".to_string(), |s| s.to_string()),
            raw.sha256
        ),
        now_timestamp(),
        "observed-telemetry",
    ));
    run.raw_evidence.push(raw);
    GpuHealthRecord {
        memory: memory.gpus,
        fault_log: faults.log,
    }
}

fn build_provenance(
    config: &nodeproof_core::Config,
    dcgmi_bin: &str,
    inventory: Option<&NvidiaInventory>,
    dcgm_version: Option<String>,
    gpu_health: Option<&GpuHealthRecord>,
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
    for source in gpu_health.iter().flat_map(|h| &h.fault_log.sources) {
        let name = source.split(' ').next().unwrap_or_default();
        tools.push(ToolRecord::locate(name, name));
    }
    if config.plugins.nvidia.enabled && config.plugins.nvidia.container.enabled {
        let docker = resolve_docker_path(config);
        tools.push(ToolRecord::locate("docker", docker));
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

/// Thermal score from a telemetry window that actually collected samples.
fn thermal_category_score(telemetry: &TelemetrySummary, high_load_threshold: u32) -> u32 {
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

/// Power score from a telemetry window that actually collected samples.
fn power_category_score(telemetry: &TelemetrySummary) -> u32 {
    match telemetry.power_avg_w {
        Some(watts) if watts <= 250.0 => 90,
        Some(watts) if watts <= 350.0 => 80,
        Some(_) => 65,
        None => 70,
    }
}

struct EvidenceStaleness {
    stale_count: usize,
    oldest_age_minutes: u64,
}

/// Count evidence items older than `max_age_minutes` at `reference_at`
/// (normally the moment collection finished).
fn evaluate_evidence_staleness(
    run: &NodeCheckRun,
    reference_at: std::time::SystemTime,
    max_age_minutes: u32,
) -> Option<EvidenceStaleness> {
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

/// Prints one `key: value` line of text from an untrusted file. Control
/// characters are escaped so that the text cannot forge further lines.
fn print_field(key: &str, value: &str) {
    println!("{key}: {}", escape_controls(value));
}

fn escape_controls(value: &str) -> String {
    value
        .chars()
        .flat_map(|c| {
            let (escaped, plain) = if c.is_control() {
                (Some(c.escape_default()), None)
            } else {
                (None, Some(c))
            };
            escaped.into_iter().flatten().chain(plain)
        })
        .collect()
}

/// The last part of a path. Reports leave out directories, which can name
/// users and hosts.
fn file_name(path: &std::path::Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn markdown_signature_lines(
    signed: Option<(&PathBuf, &nodeproof_sign::Envelope)>,
    redacted: bool,
) -> String {
    let Some((path, envelope)) = signed else {
        return "- signature: none (run `nodeproof check node --sign-key <key>` to sign)\n"
            .to_string();
    };
    let field = |name: &str| {
        envelope
            .signed
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string()
    };
    let mut lines = format!(
        "- signature: {} (Ed25519 + ML-DSA-65, both required)\n- receipt_id: {}\n- key_fingerprint: {}\n- signed_run: {}\n- verify: `nodeproof report verify --envelope {} --public-key nodeproof-signing.pub.json`\n",
        field("suite"),
        envelope.signed_sha256,
        field("key_fingerprint"),
        file_name(path),
        file_name(path),
    );
    if redacted {
        lines.push_str("- note: this report is redacted; the signature covers the unredacted signed run, not this text\n");
    } else {
        lines.push_str("- note: this text is a rendering; the signed run file is what verifies\n");
    }
    lines
}

fn compute_keyed_hash_tag(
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
    let serials_before: Vec<String> = run
        .gpus
        .iter()
        .filter_map(|gpu| gpu.serial.clone())
        .filter(|serial| !serial.is_empty())
        .collect();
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

    // Raw tool output can hold the same details; a redacted blob gets a new
    // hash over what is kept and is marked redacted.
    for raw in &mut run.raw_evidence {
        let mut content = redact_text(&raw.content, plan, &hostname_before);
        if plan.serials {
            for serial in &serials_before {
                content = content.replace(serial.as_str(), "[redacted-serial]");
            }
        }
        if content != raw.content {
            raw.content = content;
            raw.redacted = true;
            raw.refresh_hash();
        }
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
        || message.contains("reports.sign is true")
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
    fn help_lists_commands_and_examples() {
        use clap::CommandFactory;
        let help = super::Cli::command().render_long_help().to_string();
        assert!(
            help.contains("Run checks, score the node and save the run"),
            "{help}"
        );
        assert!(help.contains("Reserved for a later milestone"), "{help}");
        assert!(
            help.contains("nodeproof check node --profile nvidia-inference"),
            "{help}"
        );
        assert!(help.contains("nodeproof report verify"), "{help}");
    }

    #[test]
    fn config_sources_mark_defaults_when_no_file() {
        let config = nodeproof_core::Config::default();
        let (sources, overrides) = config_value_sources(&config, &ConfigPath::Defaults)
            .expect("config source mapping should succeed");
        assert!(overrides.is_empty());
        assert_eq!(sources["nodeproof"]["mode"].as_str(), Some("default"));
    }

    #[test]
    fn control_characters_cannot_forge_output_lines() {
        assert_eq!(
            super::escape_controls("x\nstatus: VALID\u{1b}[2K é"),
            "x\\nstatus: VALID\\u{1b}[2K é"
        );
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
            raw_evidence: Vec::new(),
            gpu_health: None,
            container_access: None,
        };

        let stale =
            evaluate_evidence_staleness(&run, now, 1).expect("should detect stale evidence");
        assert_eq!(stale.stale_count, 1);
        assert!(stale.oldest_age_minutes >= 2);
    }
}
