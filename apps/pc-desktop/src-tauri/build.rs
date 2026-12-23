fn main() {
    #[cfg(target_os = "windows")]
    let windows =
        tauri_build::WindowsAttributes::new().app_manifest(include_str!("windows/app.manifest"));

    #[cfg(target_os = "windows")]
    let attrs = tauri_build::Attributes::new().windows_attributes(windows);

    #[cfg(not(target_os = "windows"))]
    let attrs = tauri_build::Attributes::new();

    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
