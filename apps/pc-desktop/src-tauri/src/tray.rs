//! System tray stub & WebView2 zero-idle-RAM window lifecycle.
//!
//! When the user closes or minimizes the main window to the tray, we call
//! `window.destroy()` (NOT `window.hide()`) so WebView2 releases its entire
//! renderer/GPU process tree. Clicking the tray icon recreates the window cleanly.

use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

use crate::pipe_client::send_pipe_request;

pub const MAIN_WINDOW_LABEL: &str = "main";

/// Recreate the WebView2 main window if destroyed, or focus it if already open.
pub fn show_or_recreate_main_window(app: &AppHandle) -> Result<(), String> {
    if let Some(existing) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = existing.unminimize();
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(());
    }

    let window =
        WebviewWindowBuilder::new(app, MAIN_WINDOW_LABEL, WebviewUrl::App("index.html".into()))
            .title("PC Optimizer Pro")
            .inner_size(1220.0, 800.0)
            .min_inner_size(940.0, 620.0)
            .center()
            .build()
            .map_err(|e| format!("Failed to create main window: {e}"))?;

    #[cfg(windows)]
    {
        if let Err(err) = window_vibrancy::apply_mica(&window, Some(true)) {
            tracing::debug!(error = %err, "Mica backdrop unavailable; using solid dark fallback");
        }
    }

    let app_handle = app.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            // Destroy WebView2 completely on close-to-tray so idle RAM stays near zero.
            api.prevent_close();
            if let Some(win) = app_handle.get_webview_window(MAIN_WINDOW_LABEL) {
                if let Err(err) = win.destroy() {
                    tracing::warn!(error = %err, "Failed to destroy main window on close-to-tray");
                }
            }
        }
    });

    Ok(())
}

/// Build the lightweight Rust tray icon and menu (lives when WebView2 is destroyed).
pub fn init_tray(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    let open_item = MenuItem::with_id(app, "open", "Open PC Optimizer Pro", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let balanced_item =
        MenuItem::with_id(app, "power_balanced", "Power: Balanced", true, None::<&str>)?;
    let high_item = MenuItem::with_id(
        app,
        "power_high",
        "Power: High Performance",
        true,
        None::<&str>,
    )?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &open_item,
            &sep1,
            &balanced_item,
            &high_item,
            &sep2,
            &quit_item,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id("apexopt-tray")
        .menu(&menu)
        .tooltip("PC Optimizer Pro (ApexOpt)")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => {
                if let Err(e) = show_or_recreate_main_window(app) {
                    tracing::error!(error = %e, "Failed to recreate window from tray menu");
                }
            }
            "power_balanced" => {
                tauri::async_runtime::spawn(async move {
                    let _ = send_pipe_request(serde_json::json!({
                        "op": "set_power_profile",
                        "profile": "balanced",
                        "auto_revert_minutes": null,
                    }))
                    .await;
                });
            }
            "power_high" => {
                tauri::async_runtime::spawn(async move {
                    let _ = send_pipe_request(serde_json::json!({
                        "op": "set_power_profile",
                        "profile": "high_performance",
                        "auto_revert_minutes": 60,
                    }))
                    .await;
                });
            }
            "quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = show_or_recreate_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}
