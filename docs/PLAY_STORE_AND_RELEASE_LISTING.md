# Store Listing, ASO & Google Play Compliance Blueprint

Ready-to-paste positioning and permission justifications for **Google Play Console** (**ClearCore**), **Microsoft Store** (**PC Optimizer Pro**), and **GitHub Releases** — engineered to differentiate honestly against scareware/snake-oil competitors.

---

## 1. Google Play Listing Copy (ClearCore — `com.pcoptimizerpro.app`)

- **App Name (≤ 30 chars)**: `ClearCore: Storage & Battery` (or `ClearCore`)
- **Short Description (≤ 80 chars)**: `Real storage, duplicate media, battery & thermal monitor. Zero fake RAM boosts.` (79 chars)
- **Full Description**:
  > **ClearCore** is an honest, local-first Android utility for understanding your phone's storage, battery, memory, and thermals — with zero ads, zero tracking, and zero fake "RAM booster" gimmicks.
  >
  > **What ClearCore actually does:**
  > • **Overview Health Dashboard** — Clear health grade, free storage, live battery stats, thermal headroom sparkline, and read-only RAM breakdown.
  > • **Storage & App Auditor** — Inspect real per-app App, Data, and Cache sizes via `StorageStatsManager`, and spot dormant unused apps via `UsageStatsManager` (only after you grant Usage Access).
  > • **Privacy-Safe Media Cleanup** — Find duplicate and large media files using Android's MediaStore, Photo Picker, and Storage Access Framework (SAF). Nothing is deleted without your preview and confirmation.
  > • **Battery & Thermal Monitor** — Live charge state, temperature, voltage, capacity, current flow, and thermal status.
  > • **Optional PC Command Deck** — Pair directly with **PC Optimizer Pro** on Windows over your own local Wi-Fi using mutually authenticated TLS 1.3 (QR code or 6-digit verification code). No cloud servers involved.
  >
  > **What ClearCore refuses to do:**
  > • No fake "kill background apps / RAM boost" buttons (`killBackgroundProcesses` is never used).
  > • No invasive `MANAGE_EXTERNAL_STORAGE` permission.
  > • No ads, no cloud telemetry, no hidden subscriptions.
  >
  > Optional power-user cache trimming is available strictly via opt-in Shizuku/Porter integration.
  >
  > Open-source core: https://github.com/piyushdafare/pc-optimizer-pro  
  > Privacy Policy: https://piyushdafare.github.io/pc-optimizer-pro/privacy/  
  > Support: raxstar011@gmail.com

---

## 2. Google Play Store — Permissions & Data Safety Declaration Sheet

| Declaration Item | Exact Value / Justification |
| --- | --- |
| **Ads** | No ads. |
| **Data Collected / Shared** | **None** collected or shared by publisher (update only if Google Play Billing is added later). |
| **Data Encryption in Transit** | Optional LAN PC Command Deck uses **mTLS 1.3** (`usesCleartextTraffic="false"`). |
| **`MANAGE_EXTERNAL_STORAGE`** | **NOT declared** (avoids Play Store rejection; uses `MediaStore`, Photo Picker, and SAF). |
| **`PACKAGE_USAGE_STATS`** | Used **only** locally (after explicit user consent in Settings) to surface dormant/unused apps inside the Storage & App Auditor. Never uploaded. |
| **`ACCESS_LOCAL_NETWORK` (Android 17+)** | Requested **only** when the user opens the optional PC Command Deck tab to discover and connect to their own PC on local Wi-Fi. |
| **`CAMERA`** | Optional, requested **only** to scan a local PC pairing QR code. Zero storage or upload. |
| **`KILL_BACKGROUND_PROCESSES`** | **NOT declared / NOT used.** |
| **Play App Signing** | Enable Play App Signing in Play Console; upload `.aab` signed by your upload keystore (`release-android.yml`). |
| **Privacy Policy URL** | `https://piyushdafare.github.io/pc-optimizer-pro/privacy/` |
| **Support Email** | `raxstar011@gmail.com` |

---

## 3. Recommended Screenshot Sequence

### Android — ClearCore (`1220x2712` Material 3 Dark, already captured!)
1. **Overview**: Clean Material 3 health cards (`96 Grade A`, Storage, Battery, Thermal Headroom sparkline, Read-only RAM).
2. **Storage & App Auditor**: Per-app App / Data / Cache breakdown + dormant-app filter.
3. **Media & Cleanup**: Previewed duplicate/large media finder using Photo Picker / SAF.
4. **Battery & Thermal Monitor**: Live voltage, temperature, capacity, current flow, thermal status.
5. **PC Command Deck**: Zero-cloud mTLS 1.3 encrypted local Wi-Fi pairing HUD.

### Windows — PC Optimizer Pro (`1920x1080` Dark Mica)
1. **Dashboard**: Live 1 Hz telemetry sparklines + explainable Health Score breakdown + `"Idle Tray RAM: ~10 MB"`.
2. **NTFS MFT Storage Treemap**: Color-coded interactive treemap scanning hundreds of thousands of files in seconds.
3. **NVMe & SATA Drive Health**: Real SMART temperature, wear %, spare blocks, TBW (plus honest RST/VMD notice).
4. **Honest Memory Diagnostics**: Active vs. Standby vs. Compressed + Private Bytes leak-trend alert.
5. **Safe Maintenance Preview**: Dry-run cache preview (GPU shaders + browser + Windows Update cleanup) + Restore Point badge.
6. **Phone Command Deck Pairing**: QR / 6-digit SAS mTLS 1.3 pairing screen.
