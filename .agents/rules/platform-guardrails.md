---
trigger: always_on
description: Platform-specific Windows Win32, NSIS, Tauri v2, and Android 14-17 engineering, IPC, telemetry, and CI/CD security guardrails.
---

# Platform Guardrails — Windows Win32, NSIS & Android 14–17

## 1. Windows Win32 & Elevated Service (`apps/pc-service`)

- **Split-privilege boundary**: All elevated operations live exclusively in `apps/pc-service`, registered as a minimal Windows Service. The UI (`apps/pc-desktop`) remains standard-user (`asInvoker`).
- **Named Pipe hardening**:
  - Endpoint: `\\.\pipe\ApexOptService`.
  - Create with an explicit SDDL DACL restricting connect access to `SYSTEM`, `Administrators`, and the active interactive user SID (never `Everyone` or `Anonymous`).
  - Use `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS` to block squatting and remote SMB connections.
  - Validate caller token SID, elevation/integrity context, and exact binary expectations where appropriate via `GetNamedPipeClientProcessId` + `OpenProcessToken` + `GetTokenInformation`.
  - Accept only versioned, strictly typed JSON-RPC command schemas with bounded message sizes and strict allow-lists (no arbitrary shell commands, no arbitrary registry paths, no arbitrary file paths).
- **Storage treemap**: Scan NTFS volumes via raw Master File Table enumeration (`FSCTL_ENUM_USN_DATA`), automatically falling back to standard buffered directory I/O for non-NTFS volumes or non-elevated runs. Always skip reparse points / symlinks / junctions to avoid loops and escaping target roots.
- **NVMe & SATA drive health**: Query directly via `DeviceIoControl` using `IOCTL_STORAGE_QUERY_PROPERTY` (`NVMeDataTypeLogPage` for SMART/Health log page 0x02 and `StorageDeviceTemperatureProperty`). Detect controller limitations (e.g., Intel RST/VMD RAID hiding passthrough) and surface clear diagnostic fallback messages instead of fabricating metrics.
- **Safe System Maintenance Engine**:
  - Create a real Windows System Restore Point via `SRSetRestorePointW` (respecting Windows' default 24-hour frequency behavior) and append a reversible JSON audit log entry before any OS-modifying action.
  - Provide dry-run preview before deleting temp, browser, or GPU shader caches; enforce realpath containment inside allow-listed cache roots and reject symlinks/junctions.
  - Support Windows Update component cleanup (`DISM.exe /Online /Cleanup-Image /StartComponentCleanup`) plus optional explicit user-triggered `DISM.exe /Online /Cleanup-Image /RestoreHealth` and `sfc /scannow` repair tools using fixed argument arrays (never string-interpolated shells).
- **Reversible Startup, Task & Service Auditor**: Inspect, disable, and restore Startup entries (`StartupApproved\Run`, Startup folders via Recycle Bin/quarantine, UWP StartupTask state), Scheduled Tasks, and **non-Microsoft** services safely without blind registry deletion or touching security/driver entries.
- **Honest Memory Diagnostics**: Expose real kernel/process counters (`Active`, `Standby` via `NtQuerySystemInformation` / Performance Counters, `Compressed`, and per-process `Private Bytes`) plus leak-trend alerts. Never trim working sets (`EmptyWorkingSet` / `SetProcessWorkingSetSize(-1, -1)`).
- **Power & Workload Profiles**:
  - Switch plans natively via `PowerSetActiveScheme`.
  - To enable Ultimate Performance, run `powercfg -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61`, parse the **dynamically generated GUID** from stdout, and activate that GUID (never activate the template GUID directly).
  - Show battery-state warnings on DC power and provide optional auto-revert timers back to the prior scheme.
- **Thermal Telemetry**: Default to user-mode OS/GPU/storage sensors (e.g., NVMe/SATA storage temp, vendor GPU APIs/DXGI/NVML/ADL when available, ACPI thermal zones when exposed). Any deep CPU MSR/package sensor support must be an **optional, explicitly opt-in, validly signed PawnIO adapter** with clear anti-cheat (Vanguard/EAC/BattlEye) and stability disclosures. Never reference or load `WinRing0`.

## 2. Windows Tauri v2 Desktop & NSIS Packaging (`apps/pc-desktop`)

- **Privilege manifest**: Embed `asInvoker` execution level; never request `requireAdministrator`.
- **Zero-idle-RAM tray lifecycle**: On minimize/close-to-tray, destroy the WebView2 window completely (do not merely hide it) and keep only a minimal Rust tray/service-client stub alive; recreate the window on tray restore.
- **NSIS Installer & Auto-Updater**:
  - Package as lean NSIS `-setup.exe` with `bundle.createUpdaterArtifacts: true` and `tauri-plugin-updater` configured for GitHub Releases `latest.json`.
  - Sign updater artifacts with Ed25519 via `TAURI_SIGNING_PRIVATE_KEY` (and optional `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`) exclusively from GitHub Secrets.
  - Wire Tauri's `signCommand` hook cleanly to support CA OV `signtool.exe`, `dotnet sign` (Azure Artifact Signing), or SignPath (free OSS signing) via environment variables/secrets; skip authenticode signing gracefully only when no signing secret is configured in non-signed fork/dev builds.
  - Publish `-setup.exe`, `.sig`, `latest.json`, and `SHA256SUMS.txt` on `pc-v*` tags.
  - Never bundle `PCOptimizerPro.pfx` or embed plaintext passwords in build scripts.
- **Tauri CSP & IPC hygiene**: Strict Content-Security-Policy (no remote scripts, no `unsafe-eval`), narrow capability allow-list, validate all Tauri command payloads in Rust.

## 3. Android 14–17 Native App (`apps/android`)

- **Native stack only**: Pure Kotlin + Jetpack Compose (Material 3). Do **not** use Tauri mobile, WebView wrappers, or cross-platform shells.
- **Shared Rust core**: Bind `crates/opt-core` via Mozilla UniFFI (preconfigured for `arm64-v8a` and `x86_64` debug/emulator targets; verify 16 KB page-size alignment for Android 15+ native `.so` libraries via `-Wl,-z,max-page-size=16384`).
- **Storage & App Auditor**: Use `StorageStatsManager` (`getAppBytes`, `getDataBytes`, `getCacheBytes`) and `UsageStatsManager` for dormant-app detection with explicit graceful guidance to `ACTION_USAGE_ACCESS_SETTINGS` when `PACKAGE_USAGE_STATS` is not yet granted.
- **Play-Policy-Compliant Cleanup**:
  - Default duplicate and large-media finder must use `MediaStore`, Android Photo Picker, and Storage Access Framework (`SAF` / `OPEN_DOCUMENT_TREE`).
  - Never declare unnecessary `MANAGE_EXTERNAL_STORAGE`.
  - Provide an **optional, user-enabled** Shizuku/Porter adapter strictly behind explicit user opt-in and feature flags for power-user cache maintenance.
- **Zero fake cleaners**: Never call `ActivityManager.killBackgroundProcesses()` or claim "RAM boost" kills. Show honest memory/thermal/battery telemetry (`BatteryManager`, `PowerManager` thermal status & headroom).
- **Android 17 Local Network & Zero-Cloud mTLS 1.3 Pairing**:
  - Declare and request Android 17 `ACCESS_LOCAL_NETWORK` runtime permission explicitly before mDNS/UDP broadcast discovery or LAN socket connections, with graceful fallback messaging and manual IP entry.
  - Enforce mTLS 1.3 with Ed25519/X.509 self-signed certs and TOFU fingerprint pinning (QR code or 6-digit SAS fingerprint verification).
  - Exchange and display device names/hostnames/OS metadata **strictly inside the authenticated TLS 1.3 channel** to prevent pre-auth spoofing (CWE-348).
  - Never use cleartext HTTP/WS/TCP control channels.
- **Android CI & Release Signing**:
  - Trigger `release-android.yml` on `android-v*` tags.
  - Run `./gradlew testDebugUnitTest lint`.
  - Decode the base64 `.jks` release keystore from GitHub Secrets into a temporary runner path at build time and delete it in `always()` cleanup; never commit `.jks` / `.keystore` files.
  - Build signed `.apk` (`assembleRelease`) and `.aab` (`bundleRelease`) and publish `.apk`, `.aab`, and `SHA256SUMS.txt` to GitHub Releases.

## 4. Supply-Chain Security

- Pin every external GitHub Action (`uses:`) in `.github/workflows/*.yml` to a full 40-character commit SHA with the version tag in a trailing comment (e.g., `# v4.2.2`).
- Use minimal per-job `permissions:` (`contents: read` default, `contents: write` only on release jobs).
- Keep Cargo, npm, and Gradle lockfiles committed (`Cargo.lock`, `package-lock.json`, Gradle version catalog + checksum verification where applicable).
