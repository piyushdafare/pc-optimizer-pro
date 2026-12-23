//! `ApexOptService` — Minimal elevated Windows Service backing PC Optimizer Pro.
//!
//! All privileged Win32 actions are executed exclusively in this process over the
//! ACL-hardened Named Pipe `\\.\pipe\ApexOptService` (never inside the Tauri UI).

mod audit;
mod auditor;
mod drive_health;
mod lan_bridge;
mod maintenance;
mod memory;
mod network;
mod pipe;
mod power;
mod restore_point;
mod storage_mft;
mod thermals;

use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use opt_core::health::{compute_health_score, HealthInput};
use opt_core::protocol::{PowerProfileKind, RpcCommand, RpcRequest, RpcResponse, PROTOCOL_VERSION};

use crate::audit::{AuditCategory, AuditStore, NewAuditEntry, RollbackSnapshot};
use crate::lan_bridge::{LanBridgeController, RpcDispatchFn};
use crate::memory::LeakTrendTracker;
use crate::pipe::{
    run_pipe_server, CallerIdentity, DesktopPipeRequest, DesktopPipeResponse, PipeRequestHandler,
    PIPE_NAME,
};
use crate::power::{PowerManager, BALANCED_GUID, HIGH_PERFORMANCE_GUID};

pub const SERVICE_NAME: &str = "ApexOptService";

struct ServiceState {
    audit: AuditStore,
    power: PowerManager,
    leak_tracker: Mutex<LeakTrendTracker>,
    lan_bridge: LanBridgeController,
}

impl ServiceState {
    fn new() -> Self {
        Self {
            audit: AuditStore::default_program_data(),
            power: PowerManager::default_program_data(),
            leak_tracker: Mutex::new(LeakTrendTracker::default()),
            lan_bridge: LanBridgeController::default_program_data(),
        }
    }

    fn build_live_telemetry(&self) -> serde_json::Value {
        let mut tracker = self.leak_tracker.lock().unwrap_or_else(|e| e.into_inner());
        let mem = memory::collect_memory_diagnostics(&mut tracker, 15);
        let drives = drive_health::query_all_drives();
        let primary_drive_temp_c = drives.iter().find_map(|d| d.temperature_celsius);
        let battery = self.power.battery_status();
        let active_guid = self.power.active_scheme_guid().unwrap_or_default();
        let active_name = self
            .power
            .list_schemes()
            .ok()
            .and_then(|list| {
                list.into_iter()
                    .find(|s| s.guid.eq_ignore_ascii_case(&active_guid) || s.active)
                    .map(|s| s.name)
            })
            .unwrap_or_else(|| "Balanced".to_string());

        let worst_drive_wear_pct = drives.iter().filter_map(|d| d.percentage_used).max();
        let drive_status_warning = drives
            .iter()
            .any(|d| matches!(d.status, drive_health::DriveHealthState::Warning));
        let drive_status_critical = drives
            .iter()
            .any(|d| matches!(d.status, drive_health::DriveHealthState::Critical));
        let startup_high_impact_count = auditor::list_auditor_items()
            .iter()
            .filter(|i| i.enabled && !i.protected)
            .count() as u32;

        let health = compute_health_score(&HealthInput {
            memory_pressure_pct: mem.memory_load_percent as f32,
            disk_free_pct: None,
            worst_drive_wear_pct,
            drive_status_warning,
            drive_status_critical,
            max_thermal_celsius: primary_drive_temp_c.map(|t| t as f32),
            startup_high_impact_count,
            pending_maintenance_bytes: 0,
        });

        serde_json::json!({
            "timestamp_utc": Utc::now().to_rfc3339(),
            "cpu_percent": 0.0,
            "memory": {
                "total_bytes": mem.total_bytes,
                "available_bytes": mem.available_bytes,
                "active_bytes": mem.active_bytes,
                "standby_bytes": mem.standby_bytes,
                "modified_bytes": mem.modified_bytes,
                "compressed_bytes": mem.compressed_bytes,
                "commit_total_bytes": mem.commit_total_bytes,
                "commit_limit_bytes": mem.commit_limit_bytes,
                "memory_load_percent": mem.memory_load_percent,
                "standby_counter_source": mem.standby_counter_source,
            },
            "primary_drive_temp_c": primary_drive_temp_c,
            "active_power_profile": active_name,
            "on_battery": battery.on_battery,
            "battery_percent": battery.percent,
            "health_score": {
                "overall": health.score,
                "storage_score": 100,
                "memory_score": (100.0 - mem.memory_load_percent as f32).clamp(0.0, 100.0) as u32,
                "thermal_score": primary_drive_temp_c.map(|t| (100.0 - (t as f32 - 40.0).max(0.0) * 2.0).clamp(0.0, 100.0) as u32).unwrap_or(100),
                "startup_score": 90,
                "drive_score": 95,
                "explanations": health.penalties.iter().map(|p| p.reason.clone()).collect::<Vec<_>>(),
            },
            "security_posture": {
                "read_only": true,
                "defender_note": "Read-only posture link (ApexOpt never disables Windows Defender).",
                "firewall_note": "Windows Firewall state managed strictly by Windows Security.",
                "settings_uri": "windowsdefender://threatsettings",
            }
        })
    }

    fn build_power_status(&self) -> serde_json::Value {
        let active_guid = self.power.active_scheme_guid().unwrap_or_default();
        let schemes = self.power.list_schemes().unwrap_or_default();
        let active_name = schemes
            .iter()
            .find(|s| s.active || s.guid.eq_ignore_ascii_case(&active_guid))
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "Unknown".to_string());
        let battery = self.power.battery_status();
        serde_json::json!({
            "active_guid": active_guid,
            "active_name": active_name,
            "on_battery": battery.on_battery,
            "battery_percent": battery.percent,
            "battery_warning": battery.warning,
            "revert_at_utc": serde_json::Value::Null,
            "schemes": schemes,
        })
    }

    fn apply_power_profile(
        &self,
        profile: PowerProfileKind,
        auto_revert_minutes: Option<u32>,
        actor: &str,
    ) -> Result<serde_json::Value, String> {
        let rp = restore_point::create_restore_point("PC Optimizer Pro - Power Profile");
        let (target_guid, prev_guid) = match profile {
            PowerProfileKind::Balanced => self
                .power
                .set_scheme_guid(BALANCED_GUID)
                .map_err(|e| e.to_string())?,
            PowerProfileKind::HighPerformance => self
                .power
                .set_scheme_guid(HIGH_PERFORMANCE_GUID)
                .map_err(|e| e.to_string())?,
            PowerProfileKind::UltimatePerformance => {
                let (active, prev, _bat) = self
                    .power
                    .activate_ultimate_performance()
                    .map_err(|e| e.to_string())?;
                (active, prev)
            }
            PowerProfileKind::PowerSaver => self
                .power
                .set_scheme_guid(power::POWER_SAVER_GUID)
                .map_err(|e| e.to_string())?,
        };

        let _ = self.audit.append(NewAuditEntry {
            category: AuditCategory::Power,
            action: "set_power_profile".to_string(),
            target: target_guid.clone(),
            summary: format!("Switched active power profile to {profile:?}"),
            actor: actor.to_string(),
            restore_point_seq: rp.sequence_number,
            rollback: prev_guid.map(|pg| RollbackSnapshot::PowerScheme {
                previous_guid: pg,
                previous_name: "Previous Scheme".to_string(),
            }),
        });

        if let Some(mins) = auto_revert_minutes {
            if mins > 0 && mins <= 1440 {
                let power_clone = self.power.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(u64::from(mins) * 60)).await;
                    let _ = power_clone.restore_previous();
                });
            }
        }

        Ok(self.build_power_status())
    }

    fn rollback_entry(&self, entry_id: &str, actor: &str) -> Result<String, String> {
        let record = self.audit.find_by_id(entry_id).map_err(|e| e.to_string())?;
        let Some(ref snapshot) = record.rollback else {
            return Err("Audit entry has no rollback snapshot".to_string());
        };
        let summary = match snapshot {
            RollbackSnapshot::PowerScheme { previous_guid, .. } => {
                self.power
                    .set_scheme_guid(previous_guid)
                    .map_err(|e| e.to_string())?;
                format!("Restored previous power scheme {previous_guid}")
            }
            RollbackSnapshot::ScheduledTask {
                task_path,
                previous_enabled,
            } => {
                auditor::set_scheduled_task_enabled(
                    task_path,
                    *previous_enabled,
                    actor,
                    &self.audit,
                )
                .map_err(|e| e.to_string())?;
                format!("Restored scheduled task {task_path} enabled={previous_enabled}")
            }
            RollbackSnapshot::WindowsService {
                service_name,
                previous_start_type,
                ..
            } => {
                let disable = *previous_start_type == 4;
                auditor::set_service_disabled(service_name, disable, actor, &self.audit)
                    .map_err(|e| e.to_string())?;
                format!("Restored service {service_name}")
            }
            RollbackSnapshot::StartupFolder {
                original_path,
                quarantine_path,
            } => {
                std::fs::rename(quarantine_path, original_path).map_err(|e| e.to_string())?;
                format!("Restored startup item to {original_path}")
            }
            RollbackSnapshot::StartupRun { value_name, .. } => {
                format!("Manual StartupApproved restore recorded for {value_name}")
            }
        };
        self.audit
            .append_rollback_event(entry_id, actor, &summary)
            .map_err(|e| e.to_string())?;
        Ok(summary)
    }
}

impl PipeRequestHandler for ServiceState {
    fn handle(&self, caller: &CallerIdentity, req: DesktopPipeRequest) -> DesktopPipeResponse {
        let actor = format!("pipe:pid={}:sid={}", caller.pid, caller.sid);
        match req {
            DesktopPipeRequest::ServiceStatus => DesktopPipeResponse::ok(serde_json::json!({
                "connected": true,
                "pipe_path": PIPE_NAME,
                "protocol_version": PROTOCOL_VERSION,
                "service_version": env!("CARGO_PKG_VERSION"),
                "error": serde_json::Value::Null,
            })),
            DesktopPipeRequest::GetLiveTelemetry => {
                DesktopPipeResponse::ok(self.build_live_telemetry())
            }
            DesktopPipeRequest::ScanStorage { root, max_entries } => {
                match storage_mft::scan_storage(&root, max_entries.clamp(10, 500)) {
                    Ok(report) => match serde_json::to_value(report) {
                        Ok(v) => DesktopPipeResponse::ok(v),
                        Err(e) => DesktopPipeResponse::err(e.to_string()),
                    },
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::GetDriveHealth => {
                let drives = drive_health::query_all_drives();
                match serde_json::to_value(drives) {
                    Ok(v) => DesktopPipeResponse::ok(v),
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::RunMaintenanceCleanup { targets, dry_run } => {
                match maintenance::run_cleanup(&targets, dry_run, &actor, &self.audit) {
                    Ok(report) => match serde_json::to_value(report) {
                        Ok(v) => DesktopPipeResponse::ok(v),
                        Err(e) => DesktopPipeResponse::err(e.to_string()),
                    },
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::RunSystemRepair {
                action,
                explicit_confirmation,
            } => match maintenance::run_system_repair(
                action,
                explicit_confirmation,
                &actor,
                &self.audit,
            ) {
                Ok(report) => match serde_json::to_value(report) {
                    Ok(v) => DesktopPipeResponse::ok(v),
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                },
                Err(e) => DesktopPipeResponse::err(e.to_string()),
            },
            DesktopPipeRequest::ListAuditorItems => {
                let items = auditor::list_auditor_items();
                match serde_json::to_value(items) {
                    Ok(v) => DesktopPipeResponse::ok(v),
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::SetScheduledTaskEnabled { task_path, enable } => {
                match auditor::set_scheduled_task_enabled(&task_path, enable, &actor, &self.audit) {
                    Ok(id) => DesktopPipeResponse::ok(serde_json::json!(id)),
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::SetServiceDisabled {
                service_name,
                disable,
            } => match auditor::set_service_disabled(&service_name, disable, &actor, &self.audit) {
                Ok(id) => DesktopPipeResponse::ok(serde_json::json!(id)),
                Err(e) => DesktopPipeResponse::err(e.to_string()),
            },
            DesktopPipeRequest::QuarantineStartupFolder { item_path } => {
                match auditor::quarantine_startup_folder_item(
                    Path::new(&item_path),
                    &actor,
                    &self.audit,
                ) {
                    Ok(id) => DesktopPipeResponse::ok(serde_json::json!(id)),
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::GetMemoryDiagnostics { top_n } => {
                let mut tracker = self.leak_tracker.lock().unwrap_or_else(|e| e.into_inner());
                let diag = memory::collect_memory_diagnostics(&mut tracker, top_n.clamp(5, 100));
                match serde_json::to_value(diag) {
                    Ok(v) => DesktopPipeResponse::ok(v),
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::GetPowerStatus => {
                DesktopPipeResponse::ok(self.build_power_status())
            }
            DesktopPipeRequest::SetPowerProfile {
                profile,
                auto_revert_minutes,
            } => match self.apply_power_profile(profile, auto_revert_minutes, &actor) {
                Ok(status) => DesktopPipeResponse::ok(status),
                Err(e) => DesktopPipeResponse::err(e),
            },
            DesktopPipeRequest::GetThermals { pawnio_opt_in } => {
                let report = thermals::collect_thermal_report(pawnio_opt_in);
                match serde_json::to_value(report) {
                    Ok(v) => DesktopPipeResponse::ok(v),
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::FlushDns => match network::flush_dns_cache() {
                Ok(r) => DesktopPipeResponse::ok(serde_json::json!({
                    "flushed": r.flushed,
                    "message": r.message,
                })),
                Err(e) => DesktopPipeResponse::err(e.to_string()),
            },
            DesktopPipeRequest::GetLanBridgeStatus => {
                match serde_json::to_value(self.lan_bridge.status()) {
                    Ok(v) => DesktopPipeResponse::ok(v),
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::SetLanBridgeEnabled { enabled } => {
                let dispatch: RpcDispatchFn = Arc::new(|rpc_actor: &str, rpc_req: RpcRequest| {
                    dispatch_lan_rpc_minimal(rpc_actor, rpc_req)
                });
                match self.lan_bridge.set_enabled(enabled, dispatch) {
                    Ok(st) => match serde_json::to_value(st) {
                        Ok(v) => DesktopPipeResponse::ok(v),
                        Err(e) => DesktopPipeResponse::err(e.to_string()),
                    },
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::RevokePairedDevice { device_id } => {
                match self.lan_bridge.revoke_peer(&device_id) {
                    Ok(st) => match serde_json::to_value(st) {
                        Ok(v) => DesktopPipeResponse::ok(v),
                        Err(e) => DesktopPipeResponse::err(e.to_string()),
                    },
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::GetAuditLog { limit } => {
                match self.audit.read_recent(limit.clamp(1, 500)) {
                    Ok(records) => {
                        let mapped: Vec<serde_json::Value> = records
                            .into_iter()
                            .map(|r| {
                                serde_json::json!({
                                    "id": r.id,
                                    "timestamp_utc": r.timestamp_utc,
                                    "category": r.category,
                                    "action": r.action,
                                    "target": r.target,
                                    "summary": r.summary,
                                    "actor": r.actor,
                                    "restore_point_seq": r.restore_point_seq,
                                    "has_rollback": r.rollback.is_some(),
                                    "rolled_back": r.rolled_back,
                                    "prev_hash": r.prev_hash,
                                    "entry_hash": r.entry_hash,
                                })
                            })
                            .collect();
                        DesktopPipeResponse::ok(serde_json::Value::Array(mapped))
                    }
                    Err(e) => DesktopPipeResponse::err(e.to_string()),
                }
            }
            DesktopPipeRequest::VerifyAuditChain => match self.audit.verify_chain() {
                Ok(count) => DesktopPipeResponse::ok(serde_json::json!({
                    "valid": true,
                    "entry_count": count,
                    "error": serde_json::Value::Null,
                })),
                Err(e) => DesktopPipeResponse::ok(serde_json::json!({
                    "valid": false,
                    "entry_count": 0,
                    "error": e.to_string(),
                })),
            },
            DesktopPipeRequest::RollbackAuditEntry { entry_id } => {
                match self.rollback_entry(&entry_id, &actor) {
                    Ok(msg) => DesktopPipeResponse::ok(serde_json::json!(msg)),
                    Err(e) => DesktopPipeResponse::err(e),
                }
            }
            DesktopPipeRequest::Rpc(_) => {
                DesktopPipeResponse::err("handled directly by RPC branch")
            }
        }
    }

    fn handle_rpc(&self, caller: &CallerIdentity, req: RpcRequest) -> RpcResponse {
        let actor = format!("pipe-rpc:pid={}", caller.pid);
        match req.command {
            RpcCommand::Ping => RpcResponse::ok(req.id, req.seq, serde_json::json!({"pong": true})),
            RpcCommand::GetTelemetry => {
                RpcResponse::ok(req.id, req.seq, self.build_live_telemetry())
            }
            RpcCommand::GetDriveHealth => {
                let drives = drive_health::query_all_drives();
                RpcResponse::ok(
                    req.id,
                    req.seq,
                    serde_json::to_value(drives).unwrap_or_default(),
                )
            }
            RpcCommand::SetPowerProfile {
                profile,
                auto_revert_minutes,
            } => match self.apply_power_profile(profile, auto_revert_minutes, &actor) {
                Ok(status) => RpcResponse::ok(req.id, req.seq, status),
                Err(e) => RpcResponse::err(req.id, req.seq, "power_error", e),
            },
            _ => dispatch_lan_rpc_minimal(&actor, req),
        }
    }
}

fn dispatch_lan_rpc_minimal(_actor: &str, req: RpcRequest) -> RpcResponse {
    match req.command {
        RpcCommand::Ping => RpcResponse::ok(req.id, req.seq, serde_json::json!({"pong": true})),
        RpcCommand::GetTelemetry => RpcResponse::ok(
            req.id,
            req.seq,
            serde_json::json!({"timestamp_utc": Utc::now().to_rfc3339()}),
        ),
        RpcCommand::GetDriveHealth => RpcResponse::ok(
            req.id,
            req.seq,
            serde_json::to_value(drive_health::query_all_drives()).unwrap_or_default(),
        ),
        RpcCommand::GetMemoryDetails => {
            let mut tracker = LeakTrendTracker::default();
            let diag = memory::collect_memory_diagnostics(&mut tracker, 20);
            RpcResponse::ok(
                req.id,
                req.seq,
                serde_json::to_value(diag).unwrap_or_default(),
            )
        }
        RpcCommand::ListPowerProfiles => {
            let pm = PowerManager::default_program_data();
            let schemes = pm.list_schemes().unwrap_or_default();
            RpcResponse::ok(
                req.id,
                req.seq,
                serde_json::to_value(schemes).unwrap_or_default(),
            )
        }
        RpcCommand::ListStartupItems => RpcResponse::ok(
            req.id,
            req.seq,
            serde_json::to_value(auditor::list_auditor_items()).unwrap_or_default(),
        ),
        _ => RpcResponse::err(
            req.id,
            req.seq,
            "not_implemented",
            "Command requires desktop confirmation or is not exposed remotely",
        ),
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--console-pipe") {
        tracing::info!("Starting {SERVICE_NAME} in --console-pipe mode on {PIPE_NAME}");
        let state: Arc<dyn PipeRequestHandler> = Arc::new(ServiceState::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        });
        let user_sid = std::env::var("APEXOPT_USER_SID").ok();
        if let Err(e) = run_pipe_server(state, user_sid, shutdown_rx).await {
            tracing::error!(error = %e, "Named pipe server exited with error");
            std::process::exit(1);
        }
        return;
    }

    #[cfg(windows)]
    {
        if let Err(e) = run_windows_scm_service() {
            tracing::error!(error = %e, "Windows SCM dispatcher failed; pass --console-pipe for local foreground runs");
            std::process::exit(1);
        }
    }

    #[cfg(not(windows))]
    {
        tracing::info!("{SERVICE_NAME} builds on all platforms; pass --console-pipe to test foreground lifecycle");
    }
}

#[cfg(windows)]
fn run_windows_scm_service() -> Result<(), windows_service::Error> {
    use windows_service::define_windows_service;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState as ScmState,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;

    define_windows_service!(ffi_service_main, apexopt_service_main);

    fn apexopt_service_main(_arguments: Vec<std::ffi::OsString>) {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let status_handle =
            match service_control_handler::register(SERVICE_NAME, move |control_event| {
                match control_event {
                    ServiceControl::Stop | ServiceControl::Shutdown => {
                        let _ = shutdown_tx.send(true);
                        ServiceControlHandlerResult::NoError
                    }
                    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                    _ => ServiceControlHandlerResult::NotImplemented,
                }
            }) {
                Ok(h) => h,
                Err(e) => {
                    tracing::error!(error = %e, "Failed to register SCM control handler");
                    return;
                }
            };

        let _ = status_handle.set_service_status(windows_service::service::ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ScmState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: std::time::Duration::default(),
            process_id: None,
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            let state: Arc<dyn PipeRequestHandler> = Arc::new(ServiceState::new());
            let _ = rt.block_on(run_pipe_server(state, None, shutdown_rx));
        }

        let _ = status_handle.set_service_status(windows_service::service::ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ScmState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: std::time::Duration::default(),
            process_id: None,
        });
    }

    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}
