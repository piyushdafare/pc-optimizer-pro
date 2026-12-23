# AGENTS.md — PC Optimizer Pro / ApexOpt Monorepo Guardrails

## Monorepo Boundaries

| Path | Responsibility | Allowed Stack / Rules |
| --- | --- | --- |
| `crates/opt-core/` | Shared Rust library for Windows & Android | Versioned JSON-RPC v1 protocol, Ed25519/X.509 self-signed cert gen + TOFU SPKI pinning, mTLS 1.3 transport, mDNS + UDP broadcast fallback discovery, UniFFI bindings. No platform UI or privileged OS mutations. |
| `apps/pc-service/` | Minimal elevated Windows Service | Rust Win32 service hosting ACL-hardened Named Pipe `\\.\pipe\ApexOptService`, strict caller SID/integrity validation, typed command schemas, audited OS-modifying operations only. |
| `apps/pc-desktop/` | Unprivileged Windows desktop UI | Tauri v2 (`asInvoker`, never elevated) + React + TypeScript + Tailwind CSS, Windows 11 Mica/Dark & Light design system, live telemetry charts. Destroys WebView2 completely on minimize-to-tray and recreates on restore. |
| `apps/android/` | Standalone native Android app | Kotlin + Jetpack Compose (Material 3), targeting Android 14–17. Integrates `crates/opt-core` via UniFFI (16 KB ELF page-size aligned). **Never use Tauri mobile.** |
| `.github/workflows/` | Independent GitHub Releases CI/CD | `release-windows.yml` (`pc-v*` tags) and `release-android.yml` (`android-v*` tags). Pin all external GitHub Actions to full 40-character commit SHAs. |

## Hard Security & Anti-Snake-Oil Bans (NEVER VIOLATE)

1. **No elevated UI**: Never run the Tauri / WebView2 UI process elevated as Administrator or `SYSTEM`.
2. **No `WinRing0`**: Never bundle, download, load, or reference `WinRing0` / `WinRing0x64.sys`.
3. **No fake RAM boosters**: Never call `EmptyWorkingSet` or `SetProcessWorkingSetSize(-1, -1)` on external Windows processes.
4. **No blind Registry Cleaners**: Never ship a blind Windows Registry Cleaner or mass-delete registry keys.
5. **No Android fake RAM cleaners or broad storage abuse**: Never call `ActivityManager.killBackgroundProcesses()` as a "RAM Cleaner" and never declare unnecessary `MANAGE_EXTERNAL_STORAGE`.
6. **No unauthenticated LAN control or spoofing**: Never use cleartext LAN control and never display or trust peer device names/metadata prior to mTLS 1.3 authentication (CWE-348 prevention).
7. **No committed secrets**: Never hardcode or commit signing keys, `.jks` keystores, `.pfx` certificates, passwords, or API tokens.
8. **No disabling OS security controls**: Never disable Windows Defender, Firewall, Controlled Folder Access, or SmartScreen. Security posture is read-only + settings deep-link only.

## Mandatory Verification Commands

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Desktop frontend (from apps/pc-desktop)
npm run typecheck
npm test
npm run build

# Android (from apps/android)
.\gradlew.bat testDebugUnitTest lint

# Static banned-API repository audit
powershell -ExecutionPolicy Bypass -File scripts/audit_banned_apis.ps1
```
