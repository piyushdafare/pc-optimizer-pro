//! Explainable 0–100 system health scoring without opaque or fabricated metrics.

use serde::{Deserialize, Serialize};

const GIB: u64 = 1_073_741_824;

/// Real telemetry inputs used to compute an explainable health score.
///
/// Optional sensors that are unavailable on the current platform or hardware
/// remain `None` and are reported honestly in `HealthReport::missing_signals`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthInput {
    pub memory_pressure_pct: f32,
    pub disk_free_pct: Option<f32>,
    pub worst_drive_wear_pct: Option<u8>,
    pub drive_status_warning: bool,
    pub drive_status_critical: bool,
    pub max_thermal_celsius: Option<f32>,
    pub startup_high_impact_count: u32,
    pub pending_maintenance_bytes: u64,
}

/// Single transparent deduction contributing to the overall health score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthPenalty {
    pub category: String,
    pub points_deducted: u8,
    pub reason: String,
}

/// Explainable health score breakdown returned to UI clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub score: u8,
    pub grade: String,
    pub penalties: Vec<HealthPenalty>,
    pub missing_signals: Vec<String>,
    pub summary: String,
}

/// Compute a deterministic, explainable 0–100 health score from real telemetry inputs.
pub fn compute_health_score(input: &HealthInput) -> HealthReport {
    let mut score: i32 = 100;
    let mut penalties = Vec::new();
    let mut missing_signals = Vec::new();

    if input.memory_pressure_pct.is_finite() {
        let mem = input.memory_pressure_pct.clamp(0.0, 100.0);
        if mem >= 90.0 {
            apply_penalty(
                &mut score,
                &mut penalties,
                "memory",
                25,
                format!("Sustained memory pressure is very high ({mem:.0}%)"),
            );
        } else if mem >= 80.0 {
            apply_penalty(
                &mut score,
                &mut penalties,
                "memory",
                15,
                format!("Memory pressure is elevated ({mem:.0}%)"),
            );
        } else if mem >= 70.0 {
            apply_penalty(
                &mut score,
                &mut penalties,
                "memory",
                8,
                format!("Memory utilization is moderately high ({mem:.0}%)"),
            );
        }
    } else {
        missing_signals.push("memory_pressure_pct".to_string());
    }

    match input.disk_free_pct {
        Some(raw) if raw.is_finite() => {
            let free = raw.clamp(0.0, 100.0);
            if free < 5.0 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "storage_space",
                    25,
                    format!("Critical free disk space ({free:.1}%)"),
                );
            } else if free < 10.0 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "storage_space",
                    15,
                    format!("Low free disk space ({free:.1}%)"),
                );
            } else if free < 20.0 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "storage_space",
                    8,
                    format!("Reduced free disk space ({free:.1}%)"),
                );
            }
        }
        _ => missing_signals.push("disk_free_pct".to_string()),
    }

    if input.drive_status_critical {
        apply_penalty(
            &mut score,
            &mut penalties,
            "drive_health",
            30,
            "One or more drives reported critical SMART/health status".to_string(),
        );
    } else if input.drive_status_warning {
        apply_penalty(
            &mut score,
            &mut penalties,
            "drive_health",
            15,
            "One or more drives reported a SMART/health warning".to_string(),
        );
    }

    match input.worst_drive_wear_pct {
        Some(wear) => {
            let clamped = wear.min(100);
            if clamped >= 90 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "drive_wear",
                    20,
                    format!("SSD endurance wear is very high ({clamped}%)"),
                );
            } else if clamped >= 75 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "drive_wear",
                    10,
                    format!("SSD endurance wear is elevated ({clamped}%)"),
                );
            } else if clamped >= 50 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "drive_wear",
                    4,
                    format!("SSD endurance wear has passed halfway ({clamped}%)"),
                );
            }
        }
        None => missing_signals.push("drive_wear_pct".to_string()),
    }

    match input.max_thermal_celsius {
        Some(temp) if temp.is_finite() => {
            if temp >= 95.0 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "thermals",
                    25,
                    format!("Peak sensor temperature is critical ({temp:.1} C)"),
                );
            } else if temp >= 85.0 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "thermals",
                    12,
                    format!("Peak sensor temperature is high ({temp:.1} C)"),
                );
            } else if temp >= 78.0 {
                apply_penalty(
                    &mut score,
                    &mut penalties,
                    "thermals",
                    5,
                    format!("Peak sensor temperature is warm ({temp:.1} C)"),
                );
            }
        }
        _ => missing_signals.push("thermals".to_string()),
    }

    if input.startup_high_impact_count >= 8 {
        apply_penalty(
            &mut score,
            &mut penalties,
            "startup",
            12,
            format!(
                "{} high-impact startup items are enabled",
                input.startup_high_impact_count
            ),
        );
    } else if input.startup_high_impact_count >= 4 {
        apply_penalty(
            &mut score,
            &mut penalties,
            "startup",
            6,
            format!(
                "{} high-impact startup items are enabled",
                input.startup_high_impact_count
            ),
        );
    } else if input.startup_high_impact_count >= 1 {
        apply_penalty(
            &mut score,
            &mut penalties,
            "startup",
            2,
            format!(
                "{} high-impact startup item(s) are enabled",
                input.startup_high_impact_count
            ),
        );
    }

    if input.pending_maintenance_bytes >= 10 * GIB {
        apply_penalty(
            &mut score,
            &mut penalties,
            "maintenance",
            10,
            "More than 10 GiB of safe reclaimable caches/temp files detected".to_string(),
        );
    } else if input.pending_maintenance_bytes >= 2 * GIB {
        apply_penalty(
            &mut score,
            &mut penalties,
            "maintenance",
            5,
            "More than 2 GiB of safe reclaimable caches/temp files detected".to_string(),
        );
    }

    let final_score = score.clamp(0, 100) as u8;
    let grade = match final_score {
        90..=100 => "Excellent",
        75..=89 => "Good",
        55..=74 => "Fair",
        _ => "Needs Attention",
    }
    .to_string();

    let summary = if missing_signals.is_empty() {
        format!("{grade} ({final_score}/100) based on all available telemetry signals.")
    } else {
        format!(
            "{grade} ({final_score}/100); unavailable optional signals: {}.",
            missing_signals.join(", ")
        )
    };

    HealthReport {
        score: final_score,
        grade,
        penalties,
        missing_signals,
        summary,
    }
}

fn apply_penalty(
    score: &mut i32,
    penalties: &mut Vec<HealthPenalty>,
    category: &str,
    points: u8,
    reason: String,
) {
    *score -= i32::from(points);
    penalties.push(HealthPenalty {
        category: category.to_string(),
        points_deducted: points,
        reason,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_system_with_missing_thermals_reports_honestly() {
        let report = compute_health_score(&HealthInput {
            memory_pressure_pct: 42.0,
            disk_free_pct: Some(55.0),
            worst_drive_wear_pct: None,
            drive_status_warning: false,
            drive_status_critical: false,
            max_thermal_celsius: None,
            startup_high_impact_count: 0,
            pending_maintenance_bytes: 0,
        });
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, "Excellent");
        assert!(report.missing_signals.contains(&"thermals".to_string()));
        assert!(report
            .missing_signals
            .contains(&"drive_wear_pct".to_string()));
        assert!(report.penalties.is_empty());
    }

    #[test]
    fn critical_conditions_clamp_to_zero() {
        let report = compute_health_score(&HealthInput {
            memory_pressure_pct: 96.0,
            disk_free_pct: Some(2.0),
            worst_drive_wear_pct: Some(95),
            drive_status_warning: true,
            drive_status_critical: true,
            max_thermal_celsius: Some(99.0),
            startup_high_impact_count: 10,
            pending_maintenance_bytes: 20 * GIB,
        });
        assert_eq!(report.score, 0);
        assert_eq!(report.grade, "Needs Attention");
        assert!(report.penalties.len() >= 6);
    }
}
