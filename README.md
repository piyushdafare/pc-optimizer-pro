# PC Optimizer Pro — ApexOpt Dual-Platform Suite

Two independent, production-grade native optimizer applications sharing a single encrypted core library (`crates/opt-core`):

1. **Windows PC Optimizer (`apps/pc-service` + `apps/pc-desktop`)** — Split-privilege Rust Windows Service + unprivileged Tauri v2 (`asInvoker`) desktop app packaged as a lean NSIS `-setup.exe` with Ed25519-signed GitHub Releases auto-updates (`latest.json`).
2. **Android Optimizer & Optional PC Command Deck (`apps/android`)** — 100% standalone native Kotlin + Jetpack Compose (Material 3) app targeting Android 14–17, bound to `crates/opt-core` via Mozilla UniFFI.

## Monorepo Layout

- `crates/opt-core/` — Shared Rust core: JSON-RPC v1 framing, Ed25519 X.509 cert generation, TOFU SPKI pinning, mTLS 1.3 transport, 6-digit SAS / QR pairing, mDNS + UDP broadcast fallback discovery, shared health-score model, UniFFI bindings.
- `apps/pc-service/` — Minimal elevated Rust Windows Service listening on ACL-hardened `\\.\pipe\ApexOptService` (SDDL DACL + client SID/integrity verification).
- `apps/pc-desktop/` — Unprivileged Tauri v2 desktop app (React + TypeScript + Tailwind CSS, Windows 11 Mica/Dark & Light theme, WebView2 destroyed completely when minimized to tray).
- `apps/android/` — Native Kotlin + Jetpack Compose (Material 3) Android app (standalone local utility + optional encrypted LAN PC Command Deck).
- `scripts/` — Static banned-API audit (`audit_banned_apis.ps1`), brand asset generator (`generate_brand_assets.py`), Windows signing hook (`sign_windows.ps1`), Android UniFFI builder (`build_android_uniffi.ps1`).
- `.github/workflows/` — `release-windows.yml` (`pc-v*` tags) and `release-android.yml` (`android-v*` tags), with all external Actions pinned to full 40-character commit SHAs.

## Hard Security & Anti-Snake-Oil Guarantees

- Tauri/WebView2 UI never runs elevated.
- Zero `WinRing0` / `WinRing0x64.sys`.
- Zero `EmptyWorkingSet` / `SetProcessWorkingSetSize(-1, -1)` fake RAM boosters.
- Zero blind Windows Registry Cleaners.
- Zero Android `ActivityManager.killBackgroundProcesses()` or unnecessary `MANAGE_EXTERNAL_STORAGE`.
- Zero cleartext LAN control or pre-TLS device metadata (CWE-348 protection).
- Zero committed signing keys, `.pfx`, `.jks`, or tokens.
- Zero OS security disablers (Windows Defender / Firewall / SmartScreen posture is read-only).

## Quick Verification

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cd apps/pc-desktop; npm ci; npm run typecheck; npm test; npm run build
cd apps/android; .\gradlew.bat testDebugUnitTest lint
powershell -ExecutionPolicy Bypass -File scripts/audit_banned_apis.ps1
```
