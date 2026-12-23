# Store Listing, ASO & Google Play Compliance Blueprint

Ready-to-paste positioning and permission justifications for **Google Play Console**, **Microsoft Store**, and **GitHub Releases** — engineered to differentiate honestly against scareware/snake-oil competitors.

---

## 1. Core Positioning Hook (High-Trust, Anti-Snake-Oil)

- **Headline (≤ 30–50 chars)**: `Honest PC & Android Optimizer`
- **Short Description (≤ 80 chars)**: `Real storage, NVMe health, battery & thermal diagnostics. Zero fake RAM boosts.`
- **Key Differentiators** (lead every store listing & landing page with these):
  1. **Zero Snake Oil**: No fake "RAM boosters," no blind registry cleaners, no scare tactics.
  2. **Zero Cloud & Zero Ads**: Everything runs locally. Optional PC Deck uses encrypted mTLS 1.3 over your own Wi-Fi.
  3. **Safety First**: System Restore Points + reversible JSON audit logs before OS tweaks; Play-Policy-compliant Photo Picker / SAF media cleanup.
  4. **Ultra-Lightweight Native**: Rust + Tauri v2 (destroys WebView2 when minimized to tray for near-zero idle RAM) and 100% native Kotlin/Compose on Android.

---

## 2. Google Play Store — Permissions & Data Safety Declaration Sheet

| Declaration Item | Exact Value / Justification |
| --- | --- |
| **Ads** | No ads. |
| **Data Collected / Shared** | **None** collected or shared by publisher (add Billing transaction row only when Google Play Billing is enabled). |
| **Data Encryption in Transit** | Optional LAN PC Command Deck uses **mTLS 1.3** (`usesCleartextTraffic="false"`). |
| **`MANAGE_EXTERNAL_STORAGE`** | **NOT declared** (avoids Play Store rejection; uses `MediaStore`, Photo Picker, and SAF). |
| **`PACKAGE_USAGE_STATS`** | Used **only** locally (after explicit user consent in Settings) to surface dormant/unused apps inside the Storage & App Auditor. Never uploaded. |
| **`ACCESS_LOCAL_NETWORK` (Android 17+)** | Requested **only** when the user opens the optional PC Command Deck tab to discover and connect to their own PC on local Wi-Fi. |
| **`CAMERA`** | Optional, requested **only** to scan a local PC pairing QR code. Zero storage or upload. |
| **`KILL_BACKGROUND_PROCESSES`** | **NOT declared / NOT used.** |
| **Play App Signing** | Enable Play App Signing in Play Console; upload `.aab` signed by your upload keystore (`release-android.yml`). |

---

## 3. Recommended Screenshot Sequence (Conversion-Optimized)

### Windows (`1920x1080` Dark Mica)
1. **Dashboard**: Live 1 Hz telemetry sparklines + explainable Health Score breakdown + `"Idle Tray RAM: ~10 MB"`.
2. **NTFS MFT Storage Treemap**: Color-coded interactive treemap scanning hundreds of thousands of files in seconds.
3. **NVMe & SATA Drive Health**: Real SMART temperature, wear %, spare blocks, TBW (plus honest RST/VMD notice).
4. **Honest Memory Diagnostics**: Active vs. Standby vs. Compressed + Private Bytes leak-trend alert (callout: *"No fake RAM boosting"*).
5. **Safe Maintenance Preview**: Dry-run cache preview (GPU shaders + browser + Windows Update cleanup) + Restore Point badge.
6. **Phone Command Deck Pairing**: QR / 6-digit SAS mTLS 1.3 pairing screen with zero-cloud shield icon.

### Android (`1080x2400` Material 3 Dark)
1. **Overview**: Clean Material 3 health cards (Storage, Battery Health, Thermal Headroom, Dormant Apps).
2. **App Storage Auditor**: Exact App / Data / Cache breakdown + dormant-app filter.
3. **Duplicate & Large Media Finder**: Previewed reclaimable space using Photo Picker / SAF (no invasive permissions).
4. **Battery & Thermal Monitor**: Live voltage, temperature, thermal status, headroom chart.
5. **PC Command Deck HUD**: Live 1 Hz PC telemetry & one-tap Power Profile switch over encrypted local Wi-Fi.

---

## 4. Launch Checklist (First 30 Days)

- [x] Replace placeholder slug with `piyushdafare/pc-optimizer-pro` (public repo created).
- [ ] Publish simple static landing page (GitHub Pages / Cloudflare Pages) hosting Privacy Policy, Terms, demo GIFs, and direct download + Pro checkout link.
- [ ] Sign Windows `.exe` with **Azure Artifact Signing** or CA OV cert before paid launch (removes SmartScreen friction).
- [ ] Prepare Google Play closed testing track (complete current Play Console testing requirements for new personal developer accounts before production rollout).
- [ ] Cut `pc-v1.0.0` and `android-v1.0.0` via GitHub Releases.
- [ ] Share an honest technical teardown post (e.g., *Why we ditched Python/Tk + `EmptyWorkingSet` for Rust, NTFS MFT scanning, and mTLS 1.3*) on Reddit (`r/windows`, `r/rust`, `r/selfhosted`, `r/androidapps`) & Hacker News — transparency is the highest-ROI organic marketing channel for system utilities.
