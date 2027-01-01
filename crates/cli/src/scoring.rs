//! Verdict rules: no evidence, no points.
//!
//! A category with nothing measured is left out of the score instead of
//! getting a placeholder grade, and a profile's required categories must all
//! be fully measured before the score can produce Ready, Degraded or Risky.

use nodeproof_core::{ScoreBreakdownItem, Verdict, policy::ScoreThresholds};

/// What a profile needs before its score may produce a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileRequirements {
    /// Minimum `dcgmi diag -r` level whose results count.
    pub dcgm_level: u8,
    /// Whether a telemetry window (`--duration`) is required.
    pub telemetry: bool,
    /// Whether the GPU memory and fault checks must be complete.
    pub gpu_health: bool,
}

/// Commissioning and training need DCGM level 3 (compute, memory bandwidth,
/// targeted stress and power) and a telemetry window. Every other profile,
/// inference included, needs DCGM level 2 (memory and PCIe); telemetry is
/// optional there. Level 1 is a deployment check only and never counts.
/// Commissioning alone also needs complete GPU memory and fault checks.
pub fn requirements_for_profile(profile: &str) -> ProfileRequirements {
    match profile.trim().to_lowercase().as_str() {
        "nvidia-commissioning" | "commissioning" => ProfileRequirements {
            dcgm_level: 3,
            telemetry: true,
            gpu_health: true,
        },
        "nvidia-training" | "training" => ProfileRequirements {
            dcgm_level: 3,
            telemetry: true,
            gpu_health: false,
        },
        _ => ProfileRequirements {
            dcgm_level: 2,
            telemetry: false,
            gpu_health: false,
        },
    }
}

/// One scored category before the verdict is taken.
#[derive(Debug, Clone)]
pub struct CategoryInput {
    pub name: &'static str,
    pub weight: u32,
    /// `None` when nothing was measured.
    pub score: Option<u32>,
    pub required: bool,
    pub detail: String,
    /// What could not be read. A category can have a score and gaps at once,
    /// because a problem counts whatever else is missing.
    pub gaps: String,
}

impl CategoryInput {
    /// A required category with gaps is missing even if it has a score, so
    /// that a problem can never hide missing evidence.
    fn is_missing(&self) -> bool {
        self.required && (self.score.is_none() || !self.gaps.is_empty())
    }
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub breakdown: Vec<ScoreBreakdownItem>,
    /// Weighted score over the measured categories, or `None` if none were.
    pub score: Option<u32>,
    pub verdict: Verdict,
    /// Required categories not fully measured, each with its gaps if known.
    pub missing_required: Vec<String>,
    /// Share of the profile's total weight that was actually measured.
    pub coverage_percent: u32,
}

pub const EVIDENCE_CATEGORY: &str = "Evidence completeness/freshness";

/// Score the measured categories and take the verdict.
///
/// The evidence category scores required-evidence coverage (not item count),
/// capped at 60 when evidence is stale. Order of rules: a hard failure gives
/// Failed; otherwise any missing required category gives Unknown; otherwise
/// the policy thresholds apply to the score over measured categories.
pub fn decide(
    mut inputs: Vec<CategoryInput>,
    evidence_weight: u32,
    evidence_stale: bool,
    hard_fail: bool,
    thresholds: &ScoreThresholds,
) -> Decision {
    let required: Vec<&CategoryInput> = inputs.iter().filter(|c| c.required).collect();
    let missing_required: Vec<String> = required
        .iter()
        .filter(|c| c.is_missing())
        .map(|c| {
            if c.gaps.is_empty() {
                c.name.to_string()
            } else {
                format!("{} ({})", c.name, c.gaps)
            }
        })
        .collect();
    let coverage = if required.is_empty() {
        100
    } else {
        ((required.len() - missing_required.len()) * 100 / required.len()) as u32
    };
    let evidence_score = if evidence_stale {
        coverage.min(60)
    } else {
        coverage
    };
    inputs.push(CategoryInput {
        name: EVIDENCE_CATEGORY,
        weight: evidence_weight,
        score: Some(evidence_score),
        required: false,
        detail: format!(
            "{coverage}% of required categories measured{}",
            if evidence_stale {
                "; some evidence is stale"
            } else {
                ""
            }
        ),
        gaps: String::new(),
    });

    let total_weight: u32 = inputs.iter().map(|c| c.weight).sum();
    let measured_weight: u32 = inputs
        .iter()
        .filter(|c| c.score.is_some())
        .map(|c| c.weight)
        .sum();
    let breakdown: Vec<ScoreBreakdownItem> = inputs
        .iter()
        .map(|c| {
            let weighted_points = match c.score {
                Some(score) if measured_weight > 0 => {
                    score as f64 * c.weight as f64 / measured_weight as f64
                }
                _ => 0.0,
            };
            ScoreBreakdownItem {
                category: c.name.to_string(),
                weight_percent: c.weight,
                category_score: c.score.unwrap_or(0),
                weighted_points,
                detail: if c.gaps.is_empty() {
                    c.detail.clone()
                } else {
                    c.gaps.clone()
                },
                evidenced: c.score.is_some(),
                required: c.required,
            }
        })
        .collect();
    let score = (measured_weight > 0).then(|| {
        breakdown
            .iter()
            .map(|item| item.weighted_points)
            .sum::<f64>()
            .round() as u32
    });

    let verdict = if hard_fail {
        Verdict::Failed
    } else if !missing_required.is_empty() {
        Verdict::Unknown
    } else {
        match score {
            Some(s) if s >= thresholds.ready => Verdict::Ready,
            Some(s) if s >= thresholds.degraded => Verdict::Degraded,
            Some(s) if s >= thresholds.risky => Verdict::Risky,
            Some(_) => Verdict::Failed,
            None => Verdict::Unknown,
        }
    };

    Decision {
        breakdown,
        score,
        verdict,
        missing_required,
        coverage_percent: (measured_weight * 100)
            .checked_div(total_weight)
            .unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thresholds() -> ScoreThresholds {
        ScoreThresholds::default()
    }

    fn cat(name: &'static str, weight: u32, score: Option<u32>, required: bool) -> CategoryInput {
        CategoryInput {
            name,
            weight,
            score,
            required,
            detail: String::new(),
            gaps: String::new(),
        }
    }

    /// Commissioning weights with every category the code can measure today.
    fn commissioning(dcgm: Option<u32>, telemetry: Option<u32>) -> Vec<CategoryInput> {
        let req = requirements_for_profile("commissioning");
        vec![
            cat("inventory", 15, Some(100), true),
            cat("driver", 15, Some(100), true),
            cat("dcgm", 30, dcgm, true),
            cat("thermal", 10, telemetry, req.telemetry),
            cat("power", 10, telemetry, req.telemetry),
            cat("memory", 10, Some(100), req.gpu_health),
            cat("container", 5, None, false),
        ]
    }

    #[test]
    fn profiles_declare_requirements() {
        for profile in ["commissioning", "nvidia-commissioning", "training"] {
            let req = requirements_for_profile(profile);
            assert_eq!(req.dcgm_level, 3);
            assert!(req.telemetry);
            assert_eq!(req.gpu_health, profile != "training");
        }
        let inference = requirements_for_profile("nvidia-inference");
        assert_eq!(inference.dcgm_level, 2);
        assert!(!inference.telemetry);
        assert!(!inference.gpu_health);
    }

    #[test]
    fn commissioning_without_telemetry_is_unknown() {
        let d = decide(
            commissioning(Some(100), None),
            5,
            false,
            false,
            &thresholds(),
        );
        assert_eq!(d.verdict, Verdict::Unknown);
        assert_eq!(d.missing_required.len(), 2);
    }

    #[test]
    fn commissioning_without_counted_dcgm_is_unknown() {
        let d = decide(
            commissioning(None, Some(95)),
            5,
            false,
            false,
            &thresholds(),
        );
        assert_eq!(d.verdict, Verdict::Unknown);
        assert_eq!(d.missing_required, vec!["dcgm".to_string()]);
    }

    #[test]
    fn unmeasured_categories_add_no_points() {
        let d = decide(
            commissioning(Some(100), Some(95)),
            5,
            false,
            false,
            &thresholds(),
        );
        assert_eq!(d.verdict, Verdict::Ready);
        let container = d
            .breakdown
            .iter()
            .find(|b| b.category == "container")
            .unwrap();
        assert!(!container.evidenced);
        assert_eq!(container.weighted_points, 0.0);
        let total: f64 = d.breakdown.iter().map(|b| b.weighted_points).sum();
        assert_eq!(total.round() as u32, d.score.unwrap());
        assert_eq!(d.coverage_percent, 95);
    }

    /// A required category that found a problem but could not read everything
    /// is still missing; an optional one keeps its score.
    #[test]
    fn gaps_make_a_required_category_missing_whatever_its_score() {
        for score in [None, Some(20), Some(75)] {
            for hard_fail in [false, true] {
                for required in [false, true] {
                    let mut inputs = commissioning(Some(100), Some(95));
                    let memory = inputs.iter_mut().find(|c| c.name == "memory").unwrap();
                    memory.score = score;
                    memory.required = required;
                    memory.gaps = "fault log unread".to_string();
                    let d = decide(inputs, 5, false, hard_fail, &thresholds());
                    let case = format!("{score:?} hard_fail={hard_fail} required={required}");
                    if hard_fail {
                        assert_eq!(d.verdict, Verdict::Failed, "{case}");
                    } else if required {
                        assert_eq!(d.verdict, Verdict::Unknown, "{case}");
                    } else {
                        assert_ne!(d.verdict, Verdict::Unknown, "{case}");
                    }
                    let evidence = d.breakdown.last().unwrap();
                    if required {
                        assert_eq!(d.missing_required, ["memory (fault log unread)"]);
                        assert_eq!(evidence.category_score, 83);
                    } else {
                        assert!(d.missing_required.is_empty());
                        assert_eq!(evidence.category_score, 100);
                    }
                }
            }
        }
    }

    #[test]
    fn hard_failure_beats_missing_evidence() {
        let d = decide(commissioning(Some(20), None), 5, false, true, &thresholds());
        assert_eq!(d.verdict, Verdict::Failed);
    }

    #[test]
    fn inference_does_not_need_telemetry() {
        let req = requirements_for_profile("nvidia-inference");
        let inputs = vec![
            cat("inventory", 10, Some(100), true),
            cat("driver", 15, Some(100), true),
            cat("dcgm", 25, Some(100), true),
            cat("thermal", 15, None, req.telemetry),
            cat("power", 10, None, req.telemetry),
        ];
        let d = decide(inputs, 5, false, false, &thresholds());
        assert_eq!(d.verdict, Verdict::Ready);
    }

    #[test]
    fn stale_evidence_lowers_the_evidence_category() {
        let d = decide(
            commissioning(Some(100), Some(95)),
            5,
            true,
            false,
            &thresholds(),
        );
        let ev = d
            .breakdown
            .iter()
            .find(|b| b.category == EVIDENCE_CATEGORY)
            .unwrap();
        assert_eq!(ev.category_score, 60);
    }
}
