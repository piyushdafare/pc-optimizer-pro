//! Unprivileged Tauri v2 host library (`asInvoker`).
//!
//! Keeps only a minimal tray/IPC stub resident when the WebView2 window is
//! destroyed on close-to-tray.

mod commands;
mod pipe_client;
mod tray;

use tauri::RunEvent;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            let _ = tray::show_or_recreate_main_window(app);
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            commands::service_status,
            commands::get_live_telemetry,
            commands::scan_storage,
            commands::get_drive_health,
            commands::run_maintenance_cleanup,
            commands::run_system_repair,
            commands::list_auditor_items,
            commands::set_scheduled_task_enabled,
            commands::set_service_disabled,
            commands::quarantine_startup_folder,
            commands::get_memory_diagnostics,
            commands::get_power_status,
            commands::set_power_profile,
            commands::get_thermals,
            commands::flush_dns,
            commands::get_lan_bridge_status,
            commands::set_lan_bridge_enabled,
            commands::revoke_paired_device,
            commands::get_audit_log,
            commands::verify_audit_chain,
            commands::rollback_audit_entry,
            commands::open_windows_security,
        ])
        .setup(|app| {
            tray::init_tray(app.handle())?;
            tray::show_or_recreate_main_window(app.handle()).map_err(std::io::Error::other)?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build PC Optimizer Pro Tauri application");

    app.run(|_app_handle, event| {
        if let RunEvent::ExitRequested { api, code, .. } = event {
            // Keep the tiny Rust tray stub alive when the WebView2 window is destroyed.
            if code.is_none() {
                api.prevent_exit();
            }
        }
    });
}
