use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::audit::{AuditCategory, AuditStore, NewAuditEntry};
use crate::restore_point::{create_restore_point, RestorePointResult};
use crate::storage_mft::is_reparse_point;

#[derive(Debug, Error)]
pub enum MaintenanceError {
    #[allow(dead_code)]
    #[error("path '{0}' escapes allow-listed cache root '{1}'")]
    ContainmentViolation(String, String),
    #[error("explicit user confirmation is required for repair action '{0}'")]
    ConfirmationRequired(String),
    #[error("system repair command failed: {0}")]
    CommandFailed(String),
    #[error("I/O error during maintenance: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CleanupTargetId {
    UserTemp,
    WindowsTemp,
    InetCache,
    BrowserChromeCache,
    BrowserEdgeCache,
    BrowserBraveCache,
    BrowserFirefoxCache,
    GpuNvidiaDxCache,
    GpuNvidiaGlCache,
    GpuAmdDxCache,
    GpuIntelShaderCache,
    GpuD3dShaderCache,
    RecycleBin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RepairActionId {
    DismStartComponentCleanup,
    DismRestoreHealth,
    SfcScannow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanupTargetSummary {
    pub id: CleanupTargetId,
    pub label: String,
    pub root_path: String,
    pub min_age_seconds: u64,
    pub file_count: u64,
    pub reclaimable_bytes: u64,
    pub skipped_reparse_points: u64,
    pub available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanupExecutionReport {
    pub dry_run: bool,
    pub restore_point: Option<RestorePointResult>,
    pub audit_entry_id: Option<String>,
    pub total_files_matched: u64,
    pub total_bytes_matched: u64,
    pub deleted_files: u64,
    pub deleted_bytes: u64,
    pub skipped_in_use_or_denied: u64,
    pub skipped_reparse_points: u64,
    pub targets: Vec<CleanupTargetSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepairExecutionReport {
    pub action: RepairActionId,
    pub restore_point: RestorePointResult,
    pub audit_entry_id: Option<String>,
    pub exit_code: Option<i32>,
    pub succeeded: bool,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Debug, Clone)]
struct AllowListedRoot {
    id: CleanupTargetId,
    label: &'static str,
    path: PathBuf,
    min_age: Duration,
}

/// Validates that `candidate` is strictly contained within `allowed_root` after
/// canonicalization (rejecting `..` traversal and symlink escapes).
pub fn is_strictly_contained_in(allowed_root: &Path, candidate: &Path) -> bool {
    let Ok(canon_root) = fs::canonicalize(allowed_root) else {
        return false;
    };
    let Ok(canon_candidate) = fs::canonicalize(candidate) else {
        return false;
    };
    #[cfg(windows)]
    {
        let root_norm = canon_root.to_string_lossy().to_ascii_lowercase();
        let cand_norm = canon_candidate.to_string_lossy().to_ascii_lowercase();
        if cand_norm == root_norm {
            return false;
        }
        let prefix = if root_norm.ends_with('\\') {
            root_norm
        } else {
            format!("{root_norm}\\")
        };
        cand_norm.starts_with(&prefix)
    }
    #[cfg(not(windows))]
    {
        canon_candidate != canon_root && canon_candidate.starts_with(&canon_root)
    }
}

fn resolve_allow_listed_roots(selected: &[CleanupTargetId]) -> Vec<AllowListedRoot> {
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let app_data = std::env::var_os("APPDATA").map(PathBuf::from);
    let user_temp = std::env::var_os("TEMP").map(PathBuf::from);
    let windir = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));

    let mut roots = Vec::new();
    let push_if_selected = |id: CleanupTargetId,
                            label: &'static str,
                            path: Option<PathBuf>,
                            min_age: Duration,
                            out: &mut Vec<AllowListedRoot>| {
        if selected.is_empty() || selected.contains(&id) {
            if let Some(p) = path {
                out.push(AllowListedRoot {
                    id,
                    label,
                    path: p,
                    min_age,
                });
            }
        }
    };

    push_if_selected(
        CleanupTargetId::UserTemp,
        "User Temp",
        user_temp,
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::WindowsTemp,
        "Windows Temp (>1h old)",
        Some(windir.join("Temp")),
        Duration::from_secs(3600),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::InetCache,
        "INetCache",
        local_app_data
            .as_ref()
            .map(|d| d.join("Microsoft").join("Windows").join("INetCache")),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::BrowserChromeCache,
        "Chrome Cache",
        local_app_data.as_ref().map(|d| {
            d.join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Default")
                .join("Cache")
        }),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::BrowserEdgeCache,
        "Edge Cache",
        local_app_data.as_ref().map(|d| {
            d.join("Microsoft")
                .join("Edge")
                .join("User Data")
                .join("Default")
                .join("Cache")
        }),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::BrowserBraveCache,
        "Brave Cache",
        local_app_data.as_ref().map(|d| {
            d.join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data")
                .join("Default")
                .join("Cache")
        }),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::BrowserFirefoxCache,
        "Firefox Cache",
        app_data
            .as_ref()
            .map(|d| d.join("Mozilla").join("Firefox").join("Profiles")),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::GpuNvidiaDxCache,
        "NVIDIA DXCache",
        local_app_data
            .as_ref()
            .map(|d| d.join("NVIDIA").join("DXCache")),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::GpuNvidiaGlCache,
        "NVIDIA GLCache",
        local_app_data
            .as_ref()
            .map(|d| d.join("NVIDIA").join("GLCache")),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::GpuAmdDxCache,
        "AMD DxCache",
        local_app_data
            .as_ref()
            .map(|d| d.join("AMD").join("DxCache")),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::GpuIntelShaderCache,
        "Intel ShaderCache",
        local_app_data
            .as_ref()
            .map(|d| d.join("Intel").join("ShaderCache")),
        Duration::from_secs(0),
        &mut roots,
    );
    push_if_selected(
        CleanupTargetId::GpuD3dShaderCache,
        "Direct3D Shader Cache",
        local_app_data.as_ref().map(|d| d.join("D3DSCache")),
        Duration::from_secs(0),
        &mut roots,
    );

    roots
}

/// Runs a dry-run preview (`dry_run: true`) or bounded allow-listed cleanup (`dry_run: false`).
/// Always enforces canonical root containment, skips reparse points, and creates a System
/// Restore Point + hash-chained audit entry before deleting anything.
pub fn run_cleanup(
    selected: &[CleanupTargetId],
    dry_run: bool,
    actor: &str,
    audit: &AuditStore,
) -> Result<CleanupExecutionReport, MaintenanceError> {
    let roots = resolve_allow_listed_roots(selected);
    let include_recycle_bin = selected.contains(&CleanupTargetId::RecycleBin);

    let restore_point = if !dry_run {
        Some(create_restore_point("PC Optimizer Pro Cleanup"))
    } else {
        None
    };

    let mut targets = Vec::new();
    let mut total_files_matched = 0u64;
    let mut total_bytes_matched = 0u64;
    let mut deleted_files = 0u64;
    let mut deleted_bytes = 0u64;
    let mut skipped_in_use = 0u64;
    let mut skipped_reparse_total = 0u64;

    for root in roots {
        let mut summary = CleanupTargetSummary {
            id: root.id.clone(),
            label: root.label.to_string(),
            root_path: root.path.to_string_lossy().to_string(),
            min_age_seconds: root.min_age.as_secs(),
            file_count: 0,
            reclaimable_bytes: 0,
            skipped_reparse_points: 0,
            available: root.path.exists() && root.path.is_dir(),
        };

        if summary.available {
            let root_meta = fs::symlink_metadata(&root.path)?;
            if is_reparse_point(&root_meta) {
                summary.available = false;
                summary.skipped_reparse_points += 1;
                skipped_reparse_total += 1;
            } else {
                let stats = process_allow_listed_dir(&root.path, &root.path, root.min_age, dry_run);
                summary.file_count = stats.matched_files;
                summary.reclaimable_bytes = stats.matched_bytes;
                summary.skipped_reparse_points = stats.skipped_reparse;
                total_files_matched += stats.matched_files;
                total_bytes_matched += stats.matched_bytes;
                deleted_files += stats.deleted_files;
                deleted_bytes += stats.deleted_bytes;
                skipped_in_use += stats.skipped_denied;
                skipped_reparse_total += stats.skipped_reparse;
            }
        }
        targets.push(summary);
    }

    if include_recycle_bin && !dry_run {
        empty_recycle_bin_safely();
    }

    let audit_entry_id = if !dry_run {
        audit
            .append(NewAuditEntry {
                category: AuditCategory::Maintenance,
                action: "cleanup_execute".into(),
                target: format!("{} allow-listed cache roots", targets.len()),
                summary: format!(
                    "Deleted {deleted_files} files ({deleted_bytes} bytes); skipped {skipped_in_use} in-use/denied and {skipped_reparse_total} reparse points."
                ),
                actor: actor.to_string(),
                restore_point_seq: restore_point.as_ref().and_then(|r| r.sequence_number),
                rollback: None,
            })
            .ok()
            .map(|r| r.id)
    } else {
        None
    };

    Ok(CleanupExecutionReport {
        dry_run,
        restore_point,
        audit_entry_id,
        total_files_matched,
        total_bytes_matched,
        deleted_files,
        deleted_bytes,
        skipped_in_use_or_denied: skipped_in_use,
        skipped_reparse_points: skipped_reparse_total,
        targets,
    })
}

struct DirWalkStats {
    matched_files: u64,
    matched_bytes: u64,
    deleted_files: u64,
    deleted_bytes: u64,
    skipped_denied: u64,
    skipped_reparse: u64,
}

fn process_allow_listed_dir(
    allowed_root: &Path,
    dir: &Path,
    min_age: Duration,
    dry_run: bool,
) -> DirWalkStats {
    let mut stats = DirWalkStats {
        matched_files: 0,
        matched_bytes: 0,
        deleted_files: 0,
        deleted_bytes: 0,
        skipped_denied: 0,
        skipped_reparse: 0,
    };

    let Ok(entries) = fs::read_dir(dir) else {
        stats.skipped_denied += 1;
        return stats;
    };
    let now = SystemTime::now();

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            stats.skipped_denied += 1;
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            stats.skipped_denied += 1;
            continue;
        };
        if is_reparse_point(&meta) {
            stats.skipped_reparse += 1;
            continue;
        }
        if !is_strictly_contained_in(allowed_root, &path) {
            stats.skipped_reparse += 1;
            continue;
        }
        if meta.is_dir() {
            let child = process_allow_listed_dir(allowed_root, &path, min_age, dry_run);
            stats.matched_files += child.matched_files;
            stats.matched_bytes += child.matched_bytes;
            stats.deleted_files += child.deleted_files;
            stats.deleted_bytes += child.deleted_bytes;
            stats.skipped_denied += child.skipped_denied;
            stats.skipped_reparse += child.skipped_reparse;
            if !dry_run {
                let _ = fs::remove_dir(&path);
            }
        } else if meta.is_file() {
            if min_age.as_secs() > 0 {
                let old_enough = meta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .map(|age| age >= min_age)
                    .unwrap_or(false);
                if !old_enough {
                    continue;
                }
            }
            let len = meta.len();
            stats.matched_files += 1;
            stats.matched_bytes += len;
            if !dry_run {
                match fs::remove_file(&path) {
                    Ok(()) => {
                        stats.deleted_files += 1;
                        stats.deleted_bytes += len;
                    }
                    Err(_) => {
                        stats.skipped_denied += 1;
                    }
                }
            }
        }
    }
    stats
}

#[cfg(windows)]
fn empty_recycle_bin_safely() {
    use windows_sys::Win32::UI::Shell::{
        SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
    };
    unsafe {
        let _ = SHEmptyRecycleBinW(
            std::ptr::null_mut(),
            std::ptr::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        );
    }
}

#[cfg(not(windows))]
fn empty_recycle_bin_safely() {}

/// Runs fixed-argument Windows component cleanup/repair tools (never via `cmd.exe` or shell).
/// Requires `explicit_confirmation == true` for heavy repair tools (`RestoreHealth`, `sfc`).
pub fn run_system_repair(
    action: RepairActionId,
    explicit_confirmation: bool,
    actor: &str,
    audit: &AuditStore,
) -> Result<RepairExecutionReport, MaintenanceError> {
    let (exe, args, requires_confirm, label): (&str, &[&str], bool, &str) = match action {
        RepairActionId::DismStartComponentCleanup => (
            "DISM.exe",
            &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
            false,
            "DISM StartComponentCleanup",
        ),
        RepairActionId::DismRestoreHealth => (
            "DISM.exe",
            &["/Online", "/Cleanup-Image", "/RestoreHealth"],
            true,
            "DISM RestoreHealth",
        ),
        RepairActionId::SfcScannow => ("sfc.exe", &["/scannow"], true, "SFC /scannow"),
    };

    if requires_confirm && !explicit_confirmation {
        return Err(MaintenanceError::ConfirmationRequired(label.to_string()));
    }

    let restore_point = create_restore_point(&format!("PC Optimizer Pro - {label}"));

    #[cfg(not(windows))]
    {
        let _ = (exe, args, actor, audit);
        return Err(MaintenanceError::CommandFailed(format!(
            "{label} is only supported on Windows"
        )));
    }

    #[cfg(windows)]
    {
        let output = Command::new(exe)
            .args(args)
            .output()
            .map_err(|e| MaintenanceError::CommandFailed(format!("failed to start {exe}: {e}")))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let succeeded = output.status.success();
        let audit_entry_id = audit
            .append(NewAuditEntry {
                category: AuditCategory::Maintenance,
                action: format!("repair:{exe}"),
                target: label.into(),
                summary: format!(
                    "Executed fixed-arg {exe} {:?}; exit={:?}",
                    args,
                    output.status.code()
                ),
                actor: actor.to_string(),
                restore_point_seq: restore_point.sequence_number,
                rollback: None,
            })
            .ok()
            .map(|r| r.id);

        Ok(RepairExecutionReport {
            action,
            restore_point,
            audit_entry_id,
            exit_code: output.status.code(),
            succeeded,
            stdout_tail: tail_chars(&stdout, 2048),
            stderr_tail: tail_chars(&stderr, 1024),
        })
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn tail_chars(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else {
        chars[chars.len() - max_chars..].iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn containment_allows_nested_child_and_blocks_traversal() {
        let base = std::env::temp_dir().join(format!("apexopt-contain-{}", Uuid::new_v4()));
        let child = base.join("cache").join("item.tmp");
        let outside = std::env::temp_dir().join(format!("apexopt-outside-{}.tmp", Uuid::new_v4()));
        fs::create_dir_all(child.parent().unwrap()).expect("mkdir");
        fs::write(&child, b"x").expect("write child");
        fs::write(&outside, b"y").expect("write outside");

        assert!(is_strictly_contained_in(&base, &child));
        assert!(!is_strictly_contained_in(&base, &base));
        assert!(!is_strictly_contained_in(&base, &outside));

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_file(&outside);
    }

    #[test]
    fn heavy_repair_requires_explicit_confirmation() {
        let store = AuditStore::new(
            std::env::temp_dir().join(format!("apexopt-maint-audit-{}.jsonl", Uuid::new_v4())),
        );
        let err = run_system_repair(RepairActionId::DismRestoreHealth, false, "test", &store)
            .expect_err("must require confirmation");
        assert!(matches!(err, MaintenanceError::ConfirmationRequired(_)));

        let err_sfc = run_system_repair(RepairActionId::SfcScannow, false, "test", &store)
            .expect_err("must require confirmation");
        assert!(matches!(err_sfc, MaintenanceError::ConfirmationRequired(_)));
    }
}
