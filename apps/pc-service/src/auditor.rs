use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::audit::{AuditCategory, AuditStore, NewAuditEntry, RollbackSnapshot};
use crate::restore_point::create_restore_point;

/// Hard blocklist of critical Windows security, update, networking, RPC, and core OS services.
/// These services can NEVER be disabled by PC Optimizer Pro.
pub const PROTECTED_SERVICE_BLOCKLIST: &[&str] = &[
    "windefend",
    "wdnissvc",
    "wdboot",
    "wdfilter",
    "sense",
    "securityhealthservice",
    "wscsvc",
    "mpssvc",
    "bfe",
    "wuauserv",
    "bits",
    "cryptsvc",
    "trustedinstaller",
    "rpcss",
    "rpc eptmapper",
    "rpceptmapper",
    "dcomlaunch",
    "lsm",
    "samss",
    "plugplay",
    "power",
    "profsvc",
    "eventlog",
    "dhcp",
    "dnscache",
    "nsi",
    "netprofm",
    "wlan svc",
    "wlansvc",
    "gpsvc",
    "winmgmt",
    "schedule",
    "userManager",
    "usermanager",
    "coremessagingregistrar",
    "brokerinfrastructure",
    "stateRepository",
    "staterepository",
    "appinfo",
    "audiosrv",
    "audioendpointbuilder",
    "cryptographic services",
    "smartscreen",
    "sgrmbroker",
    "mdcoresvc",
];

/// Optional clearly-labeled legacy/optional Microsoft service presets (non-security).
pub const OPTIONAL_LEGACY_MS_PRESETS: &[&str] =
    &["fax", "spooler", "diagtrack", "dosvc", "sysmain", "wsearch"];

#[derive(Debug, Error)]
pub enum AuditorError {
    #[error("service '{0}' is protected and cannot be modified")]
    ProtectedService(String),
    #[error("item '{0}' is orphaned and read-only; export/quarantine only (no blind deletion)")]
    OrphanedReadOnly(String),
    #[error("auditor command failed: {0}")]
    CommandFailed(String),
    #[error("I/O error in auditor: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditorItemKind {
    StartupRun,
    StartupFolder,
    StartupUwpTask,
    ScheduledTask,
    NonMsService,
    LegacyMsPresetService,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditorEntry {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub location: String,
    pub kind: AuditorItemKind,
    pub enabled: bool,
    pub protected: bool,
    pub orphaned: bool,
    pub is_microsoft: bool,
    pub notes: Option<String>,
}

pub fn is_service_protected(service_name: &str) -> bool {
    let lower = service_name.trim().to_ascii_lowercase();
    PROTECTED_SERVICE_BLOCKLIST
        .iter()
        .any(|&blocked| blocked.eq_ignore_ascii_case(&lower))
        || lower.starts_with("wd")
        || lower.starts_with("defender")
}

pub fn is_legacy_ms_preset(service_name: &str) -> bool {
    let lower = service_name.trim().to_ascii_lowercase();
    OPTIONAL_LEGACY_MS_PRESETS
        .iter()
        .any(|&preset| preset.eq_ignore_ascii_case(&lower))
}

pub fn quarantine_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("ApexOpt").join("quarantine").join("startup")
}

/// Lists Startup items (Run + Startup Folder + UWP hints), Scheduled Tasks, and Services.
pub fn list_auditor_items() -> Vec<AuditorEntry> {
    let mut items = Vec::new();
    items.extend(list_startup_folder_items());
    #[cfg(windows)]
    {
        items.extend(list_startup_run_items());
        items.extend(list_scheduled_tasks());
        items.extend(list_windows_services());
    }
    items
}

fn list_startup_folder_items() -> Vec<AuditorEntry> {
    let mut items = Vec::new();
    let mut dirs = Vec::new();
    if let Some(app_data) = std::env::var_os("APPDATA") {
        dirs.push(
            PathBuf::from(app_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    if let Some(prog_data) = std::env::var_os("ProgramData") {
        dirs.push(
            PathBuf::from(prog_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }

    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            items.push(AuditorEntry {
                id: format!("startup-folder:{}", path.to_string_lossy()),
                name,
                publisher: "Unknown (Startup Folder)".into(),
                location: path.to_string_lossy().to_string(),
                kind: AuditorItemKind::StartupFolder,
                enabled: true,
                protected: false,
                orphaned: false,
                is_microsoft: false,
                notes: Some("Disable moves item to reversible quarantine folder.".into()),
            });
        }
    }
    items
}

#[cfg(windows)]
fn list_startup_run_items() -> Vec<AuditorEntry> {
    // Fixed-arg read-only inspection via reg.exe (never writes or deletes keys blindly).
    let mut items = Vec::new();
    let run_keys = [
        (
            "HKCU",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
    ];
    for (hive, key) in run_keys {
        let Ok(out) = Command::new("reg.exe").args(["query", key]).output() else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("HKEY_") {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(3, "    ").collect();
            if parts.len() < 3 {
                continue;
            }
            let value_name = parts[0].trim();
            let command_str = parts[2].trim();
            let orphaned = detect_orphaned_command(command_str);
            items.push(AuditorEntry {
                id: format!("startup-run:{hive}:{value_name}"),
                name: value_name.to_string(),
                publisher: if orphaned {
                    "Orphaned target".into()
                } else {
                    "Run Key Entry".into()
                },
                location: command_str.to_string(),
                kind: AuditorItemKind::StartupRun,
                enabled: true,
                protected: false,
                orphaned,
                is_microsoft: false,
                notes: orphaned.then(|| {
                    "Target executable missing on disk. Read-only flagged; export or quarantine only (never blindly deleted).".into()
                }),
            });
        }
    }
    items
}

/// Detects whether a Run-key command points to a missing executable on disk.
pub fn detect_orphaned_command(command: &str) -> bool {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return false;
    }
    let exe_path = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    if exe_path.is_empty() {
        return false;
    }
    // Only flag absolute drive paths to avoid false positives on PATH-resolved entries.
    if exe_path.len() >= 3 && exe_path.as_bytes()[1] == b':' && exe_path.as_bytes()[2] == b'\\' {
        !Path::new(exe_path).exists()
    } else {
        false
    }
}

#[cfg(windows)]
fn list_scheduled_tasks() -> Vec<AuditorEntry> {
    let Ok(out) = Command::new("schtasks.exe")
        .args(["/Query", "/FO", "CSV", "/NH"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    for line in stdout.lines().take(200) {
        let cols: Vec<&str> = line.split("\",\"").collect();
        if cols.len() < 3 {
            continue;
        }
        let task_path = cols[0].trim_matches('"').trim();
        let status = cols[2].trim_matches('"').trim();
        if task_path.is_empty() {
            continue;
        }
        let is_ms = task_path.starts_with(r"\Microsoft\");
        let protected = is_ms
            && (task_path.to_ascii_lowercase().contains("defender")
                || task_path.to_ascii_lowercase().contains("windowsupdate")
                || task_path.to_ascii_lowercase().contains("security"));
        items.push(AuditorEntry {
            id: format!("task:{task_path}"),
            name: task_path
                .rsplit('\\')
                .next()
                .unwrap_or(task_path)
                .to_string(),
            publisher: if is_ms {
                "Microsoft Corporation"
            } else {
                "Third-Party"
            }
            .into(),
            location: task_path.to_string(),
            kind: AuditorItemKind::ScheduledTask,
            enabled: !status.eq_ignore_ascii_case("Disabled"),
            protected,
            orphaned: false,
            is_microsoft: is_ms,
            notes: None,
        });
    }
    items
}

#[cfg(windows)]
fn list_windows_services() -> Vec<AuditorEntry> {
    let Ok(out) = Command::new("sc.exe")
        .args(["query", "type=", "service", "state=", "all"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_display: Option<String> = None;
    let mut current_running = false;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_prefix("SERVICE_NAME:") {
            if let Some(prev_name) = current_name.take() {
                push_service_entry(
                    &mut items,
                    prev_name,
                    current_display.take().unwrap_or_default(),
                    current_running,
                );
            }
            current_name = Some(name.trim().to_string());
            current_running = false;
        } else if let Some(disp) = trimmed.strip_prefix("DISPLAY_NAME:") {
            current_display = Some(disp.trim().to_string());
        } else if trimmed.starts_with("STATE") && trimmed.contains("RUNNING") {
            current_running = true;
        }
    }
    if let Some(last_name) = current_name.take() {
        push_service_entry(
            &mut items,
            last_name,
            current_display.take().unwrap_or_default(),
            current_running,
        );
    }
    items
}

#[cfg_attr(not(windows), allow(dead_code))]
fn push_service_entry(out: &mut Vec<AuditorEntry>, name: String, display: String, running: bool) {
    let protected = is_service_protected(&name);
    let is_legacy_preset = is_legacy_ms_preset(&name);
    let is_ms = protected || is_legacy_preset;
    let kind = if is_legacy_preset {
        AuditorItemKind::LegacyMsPresetService
    } else {
        AuditorItemKind::NonMsService
    };

    out.push(AuditorEntry {
        id: format!("service:{name}"),
        name: if display.is_empty() {
            name.clone()
        } else {
            display
        },
        publisher: if is_ms {
            "Microsoft (System)"
        } else {
            "Third-Party / Non-MS"
        }
        .into(),
        location: name,
        kind,
        enabled: running,
        protected,
        orphaned: false,
        is_microsoft: is_ms,
        notes: protected
            .then(|| "Protected OS/security service — modifications blocked.".into())
            .or_else(|| {
                is_legacy_preset.then(|| "Optional legacy Microsoft preset (reversible).".into())
            }),
    });
}

/// Disables or re-enables a Scheduled Task via fixed-arg `schtasks.exe` with restore point & audit snapshot.
pub fn set_scheduled_task_enabled(
    task_path: &str,
    enable: bool,
    actor: &str,
    audit: &AuditStore,
) -> Result<String, AuditorError> {
    if !task_path.starts_with('\\') || task_path.contains('\0') {
        return Err(AuditorError::CommandFailed(format!(
            "invalid task path '{task_path}'"
        )));
    }
    let lower = task_path.to_ascii_lowercase();
    if lower.contains("defender") || lower.contains("windowsupdate") {
        return Err(AuditorError::ProtectedService(task_path.to_string()));
    }

    let rp = create_restore_point("PC Optimizer Pro - Scheduled Task");
    let flag = if enable { "/ENABLE" } else { "/DISABLE" };

    #[cfg(windows)]
    {
        let out = Command::new("schtasks.exe")
            .args(["/Change", "/TN", task_path, flag])
            .output()
            .map_err(|e| AuditorError::CommandFailed(e.to_string()))?;
        if !out.status.success() {
            return Err(AuditorError::CommandFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
    }

    let rec = audit
        .append(NewAuditEntry {
            category: AuditCategory::ScheduledTask,
            action: if enable {
                "enable_task"
            } else {
                "disable_task"
            }
            .into(),
            target: task_path.to_string(),
            summary: format!("Scheduled task {flag} applied to {task_path}"),
            actor: actor.to_string(),
            restore_point_seq: rp.sequence_number,
            rollback: Some(RollbackSnapshot::ScheduledTask {
                task_path: task_path.to_string(),
                previous_enabled: !enable,
            }),
        })
        .map_err(|e| AuditorError::CommandFailed(e.to_string()))?;
    Ok(rec.id)
}

/// Disables or restores a non-protected service using fixed-arg `sc.exe` (never touching protected services).
pub fn set_service_disabled(
    service_name: &str,
    disable: bool,
    actor: &str,
    audit: &AuditStore,
) -> Result<String, AuditorError> {
    if service_name.trim().is_empty() || service_name.contains(['"', '\\', '/', '\0']) {
        return Err(AuditorError::CommandFailed(format!(
            "invalid service name '{service_name}'"
        )));
    }
    if is_service_protected(service_name) {
        return Err(AuditorError::ProtectedService(service_name.to_string()));
    }

    let rp = create_restore_point("PC Optimizer Pro - Service Change");
    let target_mode = if disable { "disabled" } else { "demand" };

    #[cfg(windows)]
    {
        let config_out = Command::new("sc.exe")
            .args(["config", service_name, "start=", target_mode])
            .output()
            .map_err(|e| AuditorError::CommandFailed(e.to_string()))?;
        if !config_out.status.success() {
            return Err(AuditorError::CommandFailed(
                String::from_utf8_lossy(&config_out.stdout)
                    .trim()
                    .to_string(),
            ));
        }
        if disable {
            let _ = Command::new("sc.exe").args(["stop", service_name]).output();
        }
    }

    let rec = audit
        .append(NewAuditEntry {
            category: AuditCategory::Service,
            action: if disable {
                "disable_service"
            } else {
                "enable_service"
            }
            .into(),
            target: service_name.to_string(),
            summary: format!("Set service '{service_name}' start={target_mode}"),
            actor: actor.to_string(),
            restore_point_seq: rp.sequence_number,
            rollback: Some(RollbackSnapshot::WindowsService {
                service_name: service_name.to_string(),
                previous_start_type: if disable { 3 } else { 4 },
                previous_running: disable,
            }),
        })
        .map_err(|e| AuditorError::CommandFailed(e.to_string()))?;
    Ok(rec.id)
}

/// Quarantines a Startup folder entry into `%ProgramData%\ApexOpt\quarantine\startup` (reversible).
pub fn quarantine_startup_folder_item(
    item_path: &Path,
    actor: &str,
    audit: &AuditStore,
) -> Result<String, AuditorError> {
    if !item_path.exists() {
        return Err(AuditorError::OrphanedReadOnly(
            item_path.to_string_lossy().to_string(),
        ));
    }
    let file_name = item_path
        .file_name()
        .ok_or_else(|| AuditorError::CommandFailed("missing file name".into()))?;
    let qdir = quarantine_dir();
    fs::create_dir_all(&qdir)?;
    let dest = qdir.join(format!(
        "{}_{}",
        uuid::Uuid::new_v4(),
        file_name.to_string_lossy()
    ));
    fs::rename(item_path, &dest)?;

    let rec = audit
        .append(NewAuditEntry {
            category: AuditCategory::Startup,
            action: "quarantine_startup_folder".into(),
            target: item_path.to_string_lossy().to_string(),
            summary: format!(
                "Moved startup item to quarantine: {}",
                dest.to_string_lossy()
            ),
            actor: actor.to_string(),
            restore_point_seq: None,
            rollback: Some(RollbackSnapshot::StartupFolder {
                original_path: item_path.to_string_lossy().to_string(),
                quarantine_path: dest.to_string_lossy().to_string(),
            }),
        })
        .map_err(|e| AuditorError::CommandFailed(e.to_string()))?;
    Ok(rec.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_service_blocklist_blocks_security_and_update_services() {
        for svc in [
            "WinDefend",
            "WdNisSvc",
            "mpssvc",
            "wuauserv",
            "bits",
            "SecurityHealthService",
            "bfe",
            "Dnscache",
            "RpcSs",
        ] {
            assert!(is_service_protected(svc), "{svc} must be protected");
        }
        assert!(!is_service_protected("Fax"));
        assert!(!is_service_protected("Spooler"));
        assert!(!is_service_protected("SomeThirdPartyUpdater"));
    }

    #[test]
    fn refuses_to_disable_protected_service() {
        let store = AuditStore::new(
            std::env::temp_dir().join(format!("apexopt-auditor-{}.jsonl", uuid::Uuid::new_v4())),
        );
        let err = set_service_disabled("WinDefend", true, "test", &store)
            .expect_err("must reject WinDefend");
        assert!(matches!(err, AuditorError::ProtectedService(_)));
    }

    #[test]
    fn detects_missing_absolute_startup_executable() {
        assert!(detect_orphaned_command(
            r#""C:\NonExistentApexOptFolder\gone.exe" --silent"#
        ));
        assert!(!detect_orphaned_command("notepad.exe"));
    }
}
