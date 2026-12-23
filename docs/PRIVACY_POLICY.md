# Privacy Policy — ClearCore (Android) & PC Optimizer Pro (Windows)

**Effective Date**: December 24, 2026  
**Publisher / Developer**: Piyush Dafare  
**Applications Covered**: **ClearCore** (Android, package ID `com.pcoptimizerpro.app`) and **PC Optimizer Pro** (Windows desktop & service)  
**Contact Email**: raxstar011@gmail.com  
**Public Policy URL**: https://piyushdafare.github.io/pc-optimizer-pro/privacy/  
**Source Code**: https://github.com/piyushdafare/pc-optimizer-pro

## 1. Core Privacy Principle: Local-First, Zero-Cloud

**ClearCore** (Android) and **PC Optimizer Pro** (Windows) are engineered to run **entirely on your own device**. We do **not** operate cloud telemetry servers, do **not** collect or sell personal data, do **not** include advertising SDKs or analytics trackers, and do **not** upload your files, file names, installed app lists, process lists, browser history, or diagnostics anywhere.

## 2. Information Processed Locally on Your Device

### ClearCore (Android — `com.pcoptimizerpro.app`)
- **App storage & dormant-app stats (`StorageStatsManager`, `UsageStatsManager` / `PACKAGE_USAGE_STATS`)**: Read strictly on-device, and only after you explicitly grant Usage Access in Android Settings, to display per-app size breakdowns and surface unused apps inside the Storage & App Auditor. This data never leaves your device.
- **Media & duplicate scanning (`MediaStore`, Photo Picker, Storage Access Framework)**: Media metadata and content hashes are computed locally to identify exact duplicate or large files. Only files you explicitly select and approve are deleted. ClearCore does **not** request `MANAGE_EXTERNAL_STORAGE` or call `killBackgroundProcesses()`.
- **Optional Shizuku / Porter adapter**: Disabled by default. Activated only if you install Shizuku or Porter and explicitly opt in for power-user cache maintenance (`pm trim-caches`).
- **Local network access (`ACCESS_LOCAL_NETWORK`, Android 17+)**: Requested only when you open the optional PC Command Deck tab to discover or connect to your own paired Windows PC over local Wi-Fi.
- **Camera (`CAMERA`)**: Optional. Requested only if you choose to scan a local PC pairing QR code. Camera frames are processed strictly in memory to decode the pairing URI and are never saved or transmitted.
- **Battery, memory & thermal status**: Read locally from standard Android system APIs.

### PC Optimizer Pro (Windows Desktop & Service)
- **System telemetry** (CPU, memory breakdown, disk usage, NVMe/SATA health, temperatures, startup items, services, power plans): Processed strictly in local memory for live dashboards and health scoring.
- **Audit logs & restore points**: Stored locally under `%ProgramData%\ApexOpt\audit\` so you can inspect and reverse changes made by the app.
- **Optional LAN Companion Bridge**: Disabled unless you pair a phone. Communication happens directly over your **local Wi-Fi network** using mutually authenticated TLS 1.3 with pinned certificate keys. Device names are exchanged only after cryptographic authentication. No traffic routes through publisher servers.
- **Auto-Updates**: When checking for updates, PC Optimizer Pro contacts GitHub Releases (`github.com`) to download `latest.json` and Ed25519-signed installer updates. GitHub processes standard HTTPS request metadata (such as IP address) under GitHub's own privacy policy.

## 3. Data Collection, Sharing & Third Parties

- **Data collected by the developer**: None.
- **Data sold or shared with third parties**: None.
- **Advertising or tracking SDKs**: None.
- **Future purchases**: If optional paid features are added later, payments will be processed by Google Play Billing (Android) or a Merchant of Record such as Paddle / Lemon Squeezy (Windows). We will not receive or store payment card details, and this policy will be updated before launch.

## 4. Data Retention & Deletion

All preferences, local logs, and device pairing keys live exclusively on your device:
- **Android (`ClearCore`)**: Clearing app storage or uninstalling ClearCore immediately removes all app preferences and pinned pairing keys.
- **Windows (`PC Optimizer Pro`)**: Uninstalling the app and removing `%ProgramData%\ApexOpt\` deletes all local audit logs and pairing keys.

## 5. Children's Privacy

These utility applications are not directed at children under 13 and do not knowingly collect any personal information from anyone.

## 6. Changes & Contact

Updates to this policy will be posted at [https://piyushdafare.github.io/pc-optimizer-pro/privacy/](https://piyushdafare.github.io/pc-optimizer-pro/privacy/) with an updated Effective Date.

For privacy questions, support, or feedback, contact **Piyush Dafare** at **raxstar011@gmail.com**.
