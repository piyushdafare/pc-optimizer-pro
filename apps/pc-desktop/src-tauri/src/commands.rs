//! Narrow, typed Tauri IPC commands forwarding validated requests to `ApexOptService`.
//!
//! Security boundary: exposes ZERO arbitrary shell execution, ZERO arbitrary filesystem
//! plugins, and ZERO elevated privileges inside the WebView2 UI process.

use serde_json::{json, Value};

use crate::pipe_client::{query_service_status, send_pipe_request, ServiceStatusPayload};

#[tauri::command]
pub async fn service_status() -> ServiceStatusPayload {
    query_service_status().await
}

#[tauri::command]
pub async fn get_live_telemetry() -> Result<Value, String> {
    send_pipe_request(json!({ "op": "get_live_telemetry" })).await
}

#[tauri::command]
pub async fn scan_storage(root: String, max_entries: Option<usize>) -> Result<Value, String> {
    if root.trim().is_empty() || root.contains('\0') {
        return Err("Invalid storage root path".to_string());
    }
    send_pipe_request(json!({
        "op": "scan_storage",
        "root": root,
        "max_entries": max_entries.unwrap_or(80).clamp(10, 500),
    }))
    .await
}

#[tauri::command]
pub async fn get_drive_health() -> Result<Value, String> {
    send_pipe_request(json!({ "op": "get_drive_health" })).await
}

#[tauri::command]
pub async fn run_maintenance_cleanup(targets: Vec<String>, dry_run: bool) -> Result<Value, String> {
    if targets.len() > 32 {
        return Err("Too many cleanup targets requested".to_string());
    }
    send_pipe_request(json!({
        "op": "run_maintenance_cleanup",
        "targets": targets,
        "dry_run": dry_run,
    }))
    .await
}

#[tauri::command]
pub async fn run_system_repair(
    action: String,
    explicit_confirmation: bool,
) -> Result<Value, String> {
    send_pipe_request(json!({
        "op": "run_system_repair",
        "action": action,
        "explicit_confirmation": explicit_confirmation,
    }))
    .await
}

#[tauri::command]
pub async fn list_auditor_items() -> Result<Value, String> {
    send_pipe_request(json!({ "op": "list_auditor_items" })).await
}

#[tauri::command]
pub async fn set_scheduled_task_enabled(task_path: String, enable: bool) -> Result<Value, String> {
    if !task_path.starts_with('\\') || task_path.contains('\0') {
        return Err("Task path must begin with '\\'".to_string());
    }
    send_pipe_request(json!({
        "op": "set_scheduled_task_enabled",
        "task_path": task_path,
        "enable": enable,
    }))
    .await
}

#[tauri::command]
pub async fn set_service_disabled(service_name: String, disable: bool) -> Result<Value, String> {
    if service_name.trim().is_empty() || service_name.contains(['"', '\\', '/', '\0']) {
        return Err("Invalid service name".to_string());
    }
    send_pipe_request(json!({
        "op": "set_service_disabled",
        "service_name": service_name,
        "disable": disable,
    }))
    .await
}

#[tauri::command]
pub async fn quarantine_startup_folder(item_path: String) -> Result<Value, String> {
    if item_path.trim().is_empty() || item_path.contains('\0') {
        return Err("Invalid startup item path".to_string());
    }
    send_pipe_request(json!({
        "op": "quarantine_startup_folder",
        "item_path": item_path,
    }))
    .await
}

#[tauri::command]
pub async fn get_memory_diagnostics(top_n: Option<usize>) -> Result<Value, String> {
    send_pipe_request(json!({
        "op": "get_memory_diagnostics",
        "top_n": top_n.unwrap_or(25).clamp(5, 100),
    }))
    .await
}

#[tauri::command]
pub async fn get_power_status() -> Result<Value, String> {
    send_pipe_request(json!({ "op": "get_power_status" })).await
}

#[tauri::command]
pub async fn set_power_profile(
    profile: String,
    auto_revert_minutes: Option<u32>,
) -> Result<Value, String> {
    if let Some(m) = auto_revert_minutes {
        if m > 1_440 {
            return Err("Auto-revert timer cannot exceed 1440 minutes".to_string());
        }
    }
    send_pipe_request(json!({
        "op": "set_power_profile",
        "profile": profile,
        "auto_revert_minutes": auto_revert_minutes,
    }))
    .await
}

#[tauri::command]
pub async fn get_thermals(pawnio_opt_in: bool) -> Result<Value, String> {
    send_pipe_request(json!({
        "op": "get_thermals",
        "pawnio_opt_in": pawnio_opt_in,
    }))
    .await
}

#[tauri::command]
pub async fn flush_dns() -> Result<Value, String> {
    send_pipe_request(json!({ "op": "flush_dns" })).await
}

#[tauri::command]
pub async fn get_lan_bridge_status() -> Result<Value, String> {
    send_pipe_request(json!({ "op": "get_lan_bridge_status" })).await
}

#[tauri::command]
pub async fn set_lan_bridge_enabled(enabled: bool) -> Result<Value, String> {
    send_pipe_request(json!({
        "op": "set_lan_bridge_enabled",
        "enabled": enabled,
    }))
    .await
}

#[tauri::command]
pub async fn revoke_paired_device(device_id: String) -> Result<Value, String> {
    if device_id.trim().is_empty() || device_id.len() > 128 {
        return Err("Invalid paired device ID".to_string());
    }
    send_pipe_request(json!({
        "op": "revoke_paired_device",
        "device_id": device_id,
    }))
    .await
}

#[tauri::command]
pub async fn get_audit_log(limit: Option<usize>) -> Result<Value, String> {
    send_pipe_request(json!({
        "op": "get_audit_log",
        "limit": limit.unwrap_or(100).clamp(1, 500),
    }))
    .await
}

#[tauri::command]
pub async fn verify_audit_chain() -> Result<Value, String> {
    send_pipe_request(json!({ "op": "verify_audit_chain" })).await
}

#[tauri::command]
pub async fn rollback_audit_entry(entry_id: String) -> Result<Value, String> {
    if entry_id.trim().is_empty() || entry_id.len() > 128 {
        return Err("Invalid audit entry ID".to_string());
    }
    send_pipe_request(json!({
        "op": "rollback_audit_entry",
        "entry_id": entry_id,
    }))
    .await
}

#[tauri::command]
pub async fn open_windows_security() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;

        let verb: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = OsStr::new("windowsdefender://threatsettings")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let rc = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                ptr::null(),
                ptr::null(),
                1,
            )
        };
        if (rc as isize) <= 32 {
            return Err("Could not open Windows Security settings".to_string());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err("Windows Security is only available on Windows.".to_string())
    }
}
