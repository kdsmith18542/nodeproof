//! What the container GPU access smoke test means for the score and report.

use nodeproof_core::{ContainerAccessRecord, ContainerAccessStatus, Finding, FindingSeverity};

const SCORE_FAILED: u32 = 20;

#[derive(Debug)]
pub struct ContainerAssessment {
    /// Score, or `None` when the check could not prove anything either way.
    pub score: Option<u32>,
    pub findings: Vec<Finding>,
    /// What could not be checked, for the score line.
    pub detail: String,
}

pub fn assess(record: &ContainerAccessRecord) -> ContainerAssessment {
    match record.status {
        ContainerAccessStatus::Passed => ContainerAssessment {
            score: Some(100),
            findings: vec![Finding {
                id: "container-gpu-access-pass".to_string(),
                severity: FindingSeverity::Pass,
                category: "container-access".to_string(),
                title: "Container GPU access works".to_string(),
                detail: format!(
                    "{} GPU(s) visible in the container through {}.",
                    record.gpu_lines.len(),
                    record.image
                ),
                remediation: None,
            }],
            detail: String::new(),
        },
        ContainerAccessStatus::Failed => {
            let problem = record
                .problem
                .clone()
                .unwrap_or_else(|| "the container could not use the host GPUs".to_string());
            ContainerAssessment {
                score: Some(SCORE_FAILED),
                findings: vec![Finding {
                    id: "container-gpu-access-failed".to_string(),
                    severity: FindingSeverity::Critical,
                    category: "container-access".to_string(),
                    title: "Container cannot access the host GPUs".to_string(),
                    detail: problem.clone(),
                    remediation: Some(
                        "Check the container image has nvidia-smi and that the NVIDIA Container Toolkit is configured for the runtime."
                            .to_string(),
                    ),
                }],
                detail: problem,
            }
        }
        ContainerAccessStatus::Unavailable => {
            let problem = record
                .problem
                .clone()
                .unwrap_or_else(|| "the container runtime was not available".to_string());
            ContainerAssessment {
                score: None,
                findings: vec![Finding {
                    id: "container-runtime-unavailable".to_string(),
                    severity: FindingSeverity::Warning,
                    category: "container-access".to_string(),
                    title: "Container GPU access not checked".to_string(),
                    detail: problem.clone(),
                    remediation: Some(
                        "Install Docker and the NVIDIA Container Toolkit, make the configured image available locally (docker pull), or set plugins.nvidia.container.enabled=false."
                            .to_string(),
                    ),
                }],
                detail: problem,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::assess;
    use nodeproof_core::{ContainerAccessRecord, ContainerAccessStatus};

    fn record(status: ContainerAccessStatus, problem: Option<&str>) -> ContainerAccessRecord {
        ContainerAccessRecord {
            runtime: "docker".to_string(),
            image: "example/image:local".to_string(),
            status,
            gpu_lines: if status == ContainerAccessStatus::Passed {
                vec!["GPU 0: NVIDIA H100 80GB HBM3".to_string()]
            } else {
                Vec::new()
            },
            problem: problem.map(str::to_string),
        }
    }

    #[test]
    fn passed_scores_full_marks_and_names_the_evidence() {
        let assessment = assess(&record(ContainerAccessStatus::Passed, None));
        assert_eq!(assessment.score, Some(100));
        assert_eq!(assessment.findings[0].id, "container-gpu-access-pass");
        assert!(assessment.detail.is_empty());
    }

    #[test]
    fn failed_lowers_the_score_without_claiming_no_evidence() {
        let assessment = assess(&record(
            ContainerAccessStatus::Failed,
            Some("Failed to initialize NVML"),
        ));
        assert_eq!(assessment.score, Some(20));
        assert_eq!(assessment.findings[0].id, "container-gpu-access-failed");
        assert!(assessment.detail.contains("NVML"));
    }

    #[test]
    fn unavailable_adds_no_points_and_gives_remediation() {
        let assessment = assess(&record(
            ContainerAccessStatus::Unavailable,
            Some("Cannot connect to the Docker daemon"),
        ));
        assert_eq!(assessment.score, None);
        assert_eq!(assessment.findings[0].id, "container-runtime-unavailable");
        assert!(assessment.findings[0].remediation.is_some());
        assert!(assessment.detail.contains("Docker daemon"));
    }
}
