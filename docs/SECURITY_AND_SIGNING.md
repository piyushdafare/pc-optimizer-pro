# Security Architecture, Threat Model & Release Signing Runbook

This document defines the security boundaries, STRIDE threat model, release signing procedures, GitHub Secrets schema, key rotation playbooks, and optional sensor compatibility disclosures for **PC Optimizer Pro / ApexOpt**.

> [!IMPORTANT]
> Enforce all rules in [AGENTS.md](file:///c:/Users/krish/Downloads/Projects-piyush/ApexOpt/AGENTS.md) and [platform-guardrails.md](file:///c:/Users/krish/Downloads/Projects-piyush/ApexOpt/.agents/rules/platform-guardrails.md) continuously via `scripts/audit_banned_apis.ps1` and `tests/test_security_invariants.py`.

---

## 1. Trust Boundaries

```mermaid
flowchart LR
    subgraph WinHost["Windows Host"]
        UI["apps/pc-desktop (Tauri v2 / WebView2, asInvoker)"]
        SVC["apps/pc-service (Minimal Elevated Windows Service)"]
        UI -- "JSON-RPC v1 (u32 BE framing)\n\\.\pipe\ApexOptService (SDDL DACL)" --> SVC
    end

    subgraph AndroidHost["Android 14-17 Device"]
        APP["apps/android (Kotlin + Compose)"]
        CORE["crates/opt-core (UniFFI .so, 16 KB aligned)"]
        APP --> CORE
    end

    APP <-- "mTLS 1.3 (Ed25519 X.509 + TOFU SPKI Pinning)\n6-digit SAS / QR Pairing" --> SVC
```

- **Zero elevated UI**: `apps/pc-desktop` runs strictly as `asInvoker`. All privileged actions live inside `apps/pc-service` behind strictly typed JSON-RPC v1 allow-lists.
- **Zero pre-auth metadata**: LAN discovery payloads carry no trusted device name, hostname, or OS identity. Peer metadata is exchanged and rendered exclusively after mTLS 1.3 verification succeeds (CWE-348 protection).
- **Zero fake optimizers**: No `WinRing0`, no `EmptyWorkingSet` / `SetProcessWorkingSetSize(-1, -1)`, no blind Registry cleaners, no `killBackgroundProcesses()`, no unnecessary `MANAGE_EXTERNAL_STORAGE`, and no OS security disablers.

---

## 2. Threat Model Summary (STRIDE)

| Threat Surface | STRIDE Category | Risk Description | Mitigations | Verification |
| --- | --- | --- | --- | --- |
| Named Pipe (`\\.\pipe\ApexOptService`) | Spoofing / Tampering / Elevation of Privilege | Pipe squatting before service start, remote SMB relay connections, or unprivileged/unexpected caller invoking privileged maintenance RPCs. | Create pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`; apply explicit SDDL DACL permitting only `SYSTEM`, `Administrators`, and the active interactive user SID (never `Everyone` or `Anonymous`); inspect caller PID/token via `GetNamedPipeClientProcessId` + `OpenProcessToken` + `GetTokenInformation`; enforce bounded `u32_be` frame size (`MAX_FRAME_BYTES = 1 MiB`) and strict typed JSON-RPC v1 schemas with zero shell interpolation. | `apps/pc-service` unit/integration tests + `tests/protocol_vectors.json` |
| WebView2 / Tauri Desktop UI | Tampering / Information Disclosure / Elevation of Privilege | XSS or malicious third-party content attempting to invoke privileged Rust IPC commands or persist in memory while idle. | Embed `asInvoker` manifest (never `requireAdministrator`); enforce strict CSP (no remote scripts, no `unsafe-eval`); narrow Tauri capability allow-list; validate every IPC payload in Rust; destroy WebView2 completely when minimized to tray and recreate on restore. | `audit_banned_apis.ps1` (`BAN-DESKTOP-ADMIN-MANIFEST`) + CSP review + manual tray RAM test |
| LAN Discovery & Pre-Auth Metadata (CWE-348) | Spoofing | Attacker on the same Wi-Fi/LAN broadcasts spoofed mDNS/UDP names to impersonate a user's PC before TLS authentication. | Never trust or display unauthenticated peer device names, hostnames, or OS details from mDNS/UDP broadcasts. Exchange and display peer identity strictly inside the authenticated mTLS 1.3 channel after TOFU SPKI pin check (QR code or 6-digit SAS verification). Require Android 17 `ACCESS_LOCAL_NETWORK` permission with graceful manual IP fallback. | `crates/opt-core` handshake tests + `protocol_vectors.json` (`pre_auth_device_metadata_allowed: false`) |
| LAN Control Transport | Information Disclosure / Tampering / Repudiation | Passive sniffing, active MITM downgrade to cleartext, or replay of captured maintenance RPC frames. | Enforce mTLS 1.3 with Ed25519 self-signed X.509 certs and pinned SPKI fingerprints; forbid cleartext HTTP/WS/TCP control channels (`usesCleartextTraffic="false"`, `cleartextTrafficPermitted="false"`); include unique UUID v4 request IDs and bounded frame lengths; never ship fallback downgrade paths. | `audit_banned_apis.ps1` (`BAN-CLEARTEXT-TRAFFIC`) + `crates/opt-core` transport tests |
| CI/CD & Dependency Supply Chain | Tampering | Compromised upstream GitHub Action tag, excessive workflow token scope, or unverified binary artifacts. | Pin every external GitHub Action (`uses:`) to a full 40-character commit SHA with version tag comments; default job `permissions:` to `contents: read` (grant `contents: write` only on release publish jobs); commit `Cargo.lock`, `package-lock.json`, and Gradle dependency locks; verify 16 KB ELF alignment on Android `.so` libraries; publish `SHA256SUMS.txt` on every release. | `audit_banned_apis.ps1` (`BAN-UNPINNED-ACTION`) + release checksum verification |
| Signing Keys & Credentials | Information Disclosure / Repudiation | Accidental commit of `.pfx`, `.jks`, `.keystore`, `.p12`, `.key`, updater private keys, or hardcoded passwords (e.g., legacy installer passwords). | Store all signing keys exclusively in GitHub Secrets; decode base64 keystores to ephemeral runner temp files at build time and wipe them inside `always()` cleanup steps; reject prohibited extensions and PEM headers in static CI audit (`BAN-SECRET-FILE`, `BAN-HARDCODED-SECRET`, `BAN-PRIVATE-KEY-MATERIAL`); prohibit `audit-allow:` bypasses on secret rules. | `audit_banned_apis.ps1` + GitHub secret scanning / push protection |

---

## 3. Release Signing Runbook

> [!CAUTION]
> Never generate production keys inside the repository working tree, and never commit `.pfx`, `.jks`, `.keystore`, `.p12`, `.key`, or `.key.txt` files. Generate keys in an isolated offline directory (e.g., `%USERPROFILE%\.apexopt-signing\`), back them up to an encrypted password manager/HSM, upload to GitHub Secrets, and delete local staging copies when finished.

### 3.1 Ed25519 Tauri Auto-Updater Keys (`pc-v*`)

1. Generate the Ed25519 signing keypair locally (from `apps/pc-desktop/`):

   ```powershell
   npx tauri signer generate -w "$env:USERPROFILE\.apexopt-signing\apexopt-updater.key"
   ```

   Enter a strong passphrase when prompted (or leave empty only if protected solely by GitHub Secrets policy; a strong passphrase stored in `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` is recommended).

2. Copy the contents of `apexopt-updater.key.pub` into `apps/pc-desktop/src-tauri/tauri.conf.json` under `plugins.updater.pubkey`. Public keys are safe to commit.
3. Upload the **contents** of `apexopt-updater.key` as `TAURI_SIGNING_PRIVATE_KEY` and the passphrase as `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` in GitHub Repository Settings → Secrets and variables → Actions.
4. Confirm `bundle.createUpdaterArtifacts: true` is set so `release-windows.yml` publishes `-setup.exe`, `.sig`, `latest.json`, and `SHA256SUMS.txt`.

### 3.2 Windows Authenticode Code Signing Options

`scripts/sign_windows.ps1` is invoked via Tauri's `signCommand` hook. When no signing secret is configured (fork/dev builds), Authenticode signing is skipped gracefully while preserving build verification. For official releases, choose **one** of the three supported paths:

#### Option A — Traditional CA OV Certificate (`signtool.exe`)

- Obtain an OV/EV code-signing certificate from a publicly trusted CA (note: CA/B Forum rules generally require hardware token / cloud HSM key storage for new certificates; `.pfx` applies only to legacy/eligible HSM-exported certs).
- Base64-encode a `.pfx` (when applicable):

  ```powershell
  [Convert]::ToBase64String([IO.File]::ReadAllBytes("$env:USERPROFILE\.apexopt-signing\codesign.pfx")) | Set-Clipboard
  ```

- Store the encoded value in `WINDOWS_CERT_PFX_BASE64` and its password in `WINDOWS_CERT_PASSWORD`.
- In CI, decode to `$env:RUNNER_TEMP\codesign.pfx`, sign with SHA-256 and RFC 3161 timestamping:

  ```powershell
  signtool.exe sign /f "$env:RUNNER_TEMP\codesign.pfx" /p "$env:WINDOWS_CERT_PASSWORD" `
    /fd SHA256 /tr "http://timestamp.digicert.com" /td SHA256 "<artifact-path>"
  ```

- Delete `$env:RUNNER_TEMP\codesign.pfx` in an `if: always()` cleanup step.

#### Option B — Azure Artifact Signing (`dotnet sign`)

- Provision an Azure Artifact Signing account, certificate profile, and Entra ID Federated Identity (OIDC) or service principal with minimal signing role (`Artifact Signing Certificate Profile Signer`).
- Store `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` (if not using OIDC), `AZURE_ARTIFACT_SIGNING_ENDPOINT`, `AZURE_ARTIFACT_SIGNING_ACCOUNT`, and `AZURE_CERT_PROFILE_NAME`.
- Sign via `dotnet sign code trusted-signing` (no `.pfx` file ever touches the runner disk) with SHA-256 RFC 3161 timestamping.

#### Option C — SignPath Foundation (Free OSS Signing)

- Enroll the public repository with SignPath Foundation and restrict signing requests to protected `pc-v*` tags built from GitHub-hosted runners.
- Store `SIGNPATH_API_TOKEN`, `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`, and `SIGNPATH_SIGNING_POLICY_SLUG`.
- Submit build artifacts via SignPath's SHA-pinned GitHub Action after artifact verification and reviewer approval.

### 3.3 Android Release Keystore (`.jks`) Generation & Base64 Encoding (`android-v*`)

1. Generate a 4096-bit RSA release keystore (or Play App Signing upload key) outside the repo:

   ```powershell
   keytool -genkeypair -v `
     -keystore "$env:USERPROFILE\.apexopt-signing\apexopt-upload.jks" `
     -alias apexopt-release `
     -keyalg RSA -keysize 4096 -validity 9125
   ```

2. Base64-encode the `.jks` file into the clipboard for GitHub Secrets:

   ```powershell
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("$env:USERPROFILE\.apexopt-signing\apexopt-upload.jks")) | Set-Clipboard
   ```

3. Upload the following secrets:
   - `ANDROID_KEYSTORE_BASE64`
   - `ANDROID_KEYSTORE_PASSWORD`
   - `ANDROID_KEY_ALIAS` (e.g., `apexopt-release`)
   - `ANDROID_KEY_PASSWORD`
4. In `release-android.yml`:
   - Decode `ANDROID_KEYSTORE_BASE64` to `$RUNNER_TEMP/apexopt-release.jks` at build time.
   - Run `./gradlew testDebugUnitTest lint`, then `assembleRelease` and `bundleRelease`.
   - Delete `$RUNNER_TEMP/apexopt-release.jks` in an `if: always()` step even when the build fails.
   - Publish signed `.apk`, `.aab`, and `SHA256SUMS.txt` to GitHub Releases.
5. For Google Play distribution, enroll in **Play App Signing** so Google safeguards the final app signing key and this `.jks` serves strictly as a rotatable upload key.

---

## 4. GitHub Secrets Inventory

| Secret Name | Platform | Purpose | Rotation Cadence |
| --- | --- | --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY` | Windows | Ed25519 private key used by Tauri bundler to sign `-setup.exe` updater `.sig` files. | Annually or immediately on suspected exposure |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Windows | Passphrase protecting `TAURI_SIGNING_PRIVATE_KEY` (optional if key is unencrypted). | With key rotation |
| `WINDOWS_CERT_PFX_BASE64` | Windows (Option A) | Base64-encoded CA OV Authenticode `.pfx` (only if not using HSM / Azure / SignPath). | Per CA cert expiry (1–3 yrs) |
| `WINDOWS_CERT_PASSWORD` | Windows (Option A) | Password for `WINDOWS_CERT_PFX_BASE64`. | With cert renewal |
| `AZURE_TENANT_ID` | Windows (Option B) | Entra ID tenant ID for Azure Artifact Signing. | On org change |
| `AZURE_CLIENT_ID` | Windows (Option B) | Service principal / federated identity client ID. | Annually |
| `AZURE_CLIENT_SECRET` | Windows (Option B) | Client secret (omit if using OIDC federated credentials). | Every 90–180 days |
| `AZURE_ARTIFACT_SIGNING_ENDPOINT` | Windows (Option B) | Regional Artifact Signing URI (e.g., `https://eus.codesigning.azure.net/`). | Rarely |
| `AZURE_ARTIFACT_SIGNING_ACCOUNT` | Windows (Option B) | Azure Artifact Signing account name. | Rarely |
| `AZURE_CERT_PROFILE_NAME` | Windows (Option B) | Certificate profile name used for Authenticode signing. | On profile change |
| `SIGNPATH_API_TOKEN` | Windows (Option C) | API token for SignPath Foundation OSS signing. | Every 180 days |
| `SIGNPATH_ORGANIZATION_ID` | Windows (Option C) | SignPath organization UUID. | Never |
| `SIGNPATH_PROJECT_SLUG` | Windows (Option C) | SignPath project slug. | Never |
| `SIGNPATH_SIGNING_POLICY_SLUG` | Windows (Option C) | SignPath signing policy slug (e.g., `release-signing`). | On policy update |
| `ANDROID_KEYSTORE_BASE64` | Android | Base64-encoded `.jks` release/upload keystore. | Rotate upload key every 1–2 yrs (or on leak) |
| `ANDROID_KEYSTORE_PASSWORD` | Android | Store password for the `.jks` keystore. | With keystore rotation |
| `ANDROID_KEY_ALIAS` | Android | Key alias inside the `.jks` keystore. | With keystore rotation |
| `ANDROID_KEY_PASSWORD` | Android | Private key password for `ANDROID_KEY_ALIAS`. | With keystore rotation |

> [!TIP]
> Restrict release workflows using GitHub **Environments** (e.g., `windows-release`, `android-release`) with required reviewer approval and tag-pattern protection rules (`pc-v*`, `android-v*`).

---

## 5. Key Rotation & Incident Response Procedure

### Routine or Emergency Rotation

1. **Tauri Ed25519 Updater Key**
   - Generate a new Ed25519 keypair.
   - **Planned rotation**: Ship a transitional release signed with the *old* private key whose embedded `tauri.conf.json` already trusts the *new* public key (or dual-key rollout if supported by updater version); wait for adoption, then swap `TAURI_SIGNING_PRIVATE_KEY` to the new private key.
   - **Emergency compromise**: Immediately revoke compromised GitHub Secret, invalidate the compromised release's `latest.json`, publish a signed security advisory instructing users to verify `SHA256SUMS.txt` and reinstall manually from the new verified release.
2. **Windows Authenticode Certificate**
   - For Option A, request reissuance/revocation with the CA (OCSP/CRL), update `WINDOWS_CERT_PFX_BASE64` and `WINDOWS_CERT_PASSWORD`, and re-sign future builds (note: previously timestamped valid binaries remain valid until compromised timestamp/key).
   - For Option B/C, rotate the Entra ID credential or revoke the SignPath API token and inspect SignPath/Azure audit logs.
3. **Android Keystore**
   - If enrolled in Play App Signing, generate a new upload `.jks`, submit an upload key reset request in Play Console, update the 4 `ANDROID_*` secrets, and re-run `release-android.yml`.
   - For direct GitHub APK sideloads, publish a migration notice because changing the APK signing certificate requires users to uninstall before installing the new signature (data backup first).

### Secret-Leak Response Checklist

1. Immediately rotate/revoke the exposed key, certificate, or token.
2. Audit GitHub Actions logs, release artifacts, and SignPath/Azure logs for unauthorized signing events.
3. Scrub leaked material from git history (if committed) and notify users via GitHub Security Advisories if any distributed artifact could be affected.
4. Confirm `powershell -ExecutionPolicy Bypass -File scripts/audit_banned_apis.ps1` exits `0` before unlocking release tags.

---

## 6. Optional PawnIO Sensor Adapter — Anti-Cheat & Compatibility Disclosure

By default, PC Optimizer Pro / ApexOpt uses **exclusively user-mode OS, storage, and vendor GPU telemetry APIs** (NVMe/SATA `IOCTL_STORAGE_QUERY_PROPERTY`, ACPI thermal zones when exposed, and vendor GPU APIs such as NVML/ADL/DXGI when installed). No kernel driver is installed or loaded by default, and **`WinRing0` / `WinRing0x64.sys` is permanently banned**.

Include the following disclosure text verbatim in the UI opt-in dialog before enabling the optional deep CPU MSR/package sensor adapter:

> **Optional Deep CPU Sensor Adapter (PawnIO)**
>
> Enabling deep CPU MSR and package temperature telemetry requires installing an **optional, validly signed third-party kernel driver (PawnIO)**. This feature is disabled by default; standard NVMe/SATA, GPU, and OS thermal telemetry continue to work without it.
>
> **Anti-Cheat & Stability Notice:**
> - Kernel-level anti-cheat systems — including **Riot Vanguard**, **Easy Anti-Cheat (EAC)**, and **BattlEye** — may block games from launching, flag driver conflicts, or refuse to run while low-level hardware-access drivers are loaded.
> - Driver compatibility varies across Windows builds, Secure Boot / HVCI (Memory Integrity) policies, and BIOS configurations.
> - PC Optimizer Pro **never** bundles or loads `WinRing0` / `WinRing0x64.sys` and **never** disables Secure Boot, HVCI, Windows Defender, or anti-cheat protections.
> - You can disable and remove the PawnIO adapter at any time from **Settings → Sensors**.
