# Privacy Policy (Draft Template)

> [!IMPORTANT]
> **Template Notice**: Review and customize placeholders (`<LEGAL_ENTITY_OR_NAME>`, `<SUPPORT_EMAIL>`, `<WEBSITE_URL>`, `<EFFECTIVE_DATE>`) with qualified legal counsel before publishing on Google Play, Microsoft Store, or payment processors.

**Effective Date**: `<EFFECTIVE_DATE>`  
**Publisher**: `<LEGAL_ENTITY_OR_NAME>` (PC Optimizer Pro / ApexOpt Suite)  
**Contact**: `<SUPPORT_EMAIL>`

## 1. Core Privacy Principle: Local-First, Zero-Cloud

PC Optimizer Pro (Windows) and its standalone Android companion are built to run **entirely on your device**. We do **not** operate cloud telemetry servers, sell personal data, inject advertising SDKs, or upload your files, file names, process lists, browser history, or diagnostics.

## 2. Information Processed Locally on Your Device

### Windows Desktop App & Service
- **System telemetry** (CPU, memory breakdown, disk space, NVMe/SATA health, temperatures, startup items, services, power plans): Processed strictly in local memory to display live dashboards and compute health scores.
- **Audit logs & restore points**: Stored locally in `%ProgramData%\ApexOpt\audit\` so you can inspect and reverse changes.
- **Optional LAN Companion Bridge**: Disabled unless you enable it. When paired with your Android device, communication occurs directly over your **local Wi-Fi network** using mutually authenticated TLS 1.3 with pinned keys. Device names are exchanged only after cryptographic authentication. No traffic passes through publisher servers.
- **Auto-Updates**: When checking for updates, the Windows app contacts GitHub Releases (`github.com`) to fetch `latest.json` and signed installer payloads. GitHub processes standard HTTPS connection metadata (such as IP address) under GitHub's own privacy policy.

### Android App
- **App storage & dormant-app stats** (`StorageStatsManager`, `UsageStatsManager`): Read locally only to show storage usage and unused apps. Usage data never leaves your device.
- **Media & duplicate scanning** (`MediaStore`, Photo Picker, Storage Access Framework): Files are hashed locally to find exact duplicates. Only files you explicitly approve are deleted. We do not request `MANAGE_EXTERNAL_STORAGE`.
- **Optional Shizuku / Porter adapter**: Disabled by default. Activated only if you explicitly install Shizuku/Porter and opt in for power-user cache trimming (`pm trim-caches`).
- **Local network access (`ACCESS_LOCAL_NETWORK`, Android 17+)**: Requested only when you open the optional PC Command Deck to discover or connect to a paired Windows PC on your local Wi-Fi.
- **Camera (`CAMERA`)**: Requested only if you choose to scan a local pairing QR code. Camera frames are never stored or transmitted.
- **Battery & thermal status**: Read locally from Android system APIs.

## 3. Purchases & Licensing (When Applicable)

If you purchase a Pro license or unlock:
- **Windows / Direct**: Payment processing is handled by our Merchant of Record (e.g., Paddle / Lemon Squeezy / Stripe). We do not see or store your card details. License verification uses an offline signed token stored locally.
- **Google Play**: Purchases are processed by Google Play Billing under Google's privacy policy.

## 4. Data Retention & Deletion

Because personal data is stored locally on your device, uninstalling the app (or clearing app storage / `%ProgramData%\ApexOpt\`) deletes all local logs, preferences, and pairing keys.

## 5. Changes & Contact

We will post updates to this policy at `<WEBSITE_URL>/privacy` with an updated Effective Date. Questions or requests: `<SUPPORT_EMAIL>`.
