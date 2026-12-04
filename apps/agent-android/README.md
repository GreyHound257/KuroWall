# KuroGuard for Android (`apps/agent-android` → `KuroGuard.apk`)

Native Kotlin enforcement agent (`com.kurowall.guard`) distributed via direct `.apk` download (`KuroGuard.apk`) or Device Owner QR provisioning.

## Implemented Modules
* **`MainActivity`:** Handles `kurowall://enroll?token=...` deep links, device enrollment, VPN/Accessibility/Device Admin activation, `"Ask Admin to Unlock"`, and 8-digit Offline Unlock Code entry.
* **`KuroGuardVpnService` + `DnsPacketInspector`:** Local `VpnService` intercepting IPv4 UDP DNS queries and sinkholing blocked **KuroPacks** / custom domains (`0.0.0.0` / `::`).
* **`KuroGuardAccessibilityService` + `QuotaTracker`:** Foreground app blocker enforcing blocked apps, `study_work_only` allowlist, `bedtime_lockdown`, and shared daily quotas (`UsageStatsManager`).
* **`KuroGuardDeviceAdminReceiver`:** Device Admin & Strict Device Owner MDM locks (blocks uninstallation, locks VPN/Private DNS settings, and locks **Automatic Date & Time**).
* **`BundleSignatureVerifier` & `OfflineUnlockVerifier`:** Verifies Ed25519 signatures on cached policy bundles (via BouncyCastle) and rotating 8-digit HMAC-SHA256 Offline Unlock Codes.
* **`TelemetryCollector`:** Reports hardware/OS model, installed apps list, network type, Automatic Time lock status, and tamper status.

## Building `KuroGuard.apk`
* **Free CI Build (No local Android Studio required):** Push to `main` and download the `KuroGuard-apk` artifact from GitHub Actions ([build-kuroguard-android.yml](../../.github/workflows/build-kuroguard-android.yml)).
* **Local Build (with JDK 17 + Android SDK):**
  ```bash
  cd apps/agent-android
  gradle testDebugUnitTest assembleDebug
  ```
