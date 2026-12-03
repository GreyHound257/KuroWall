# KuroGuard for Android (`apps/agent-android` → `KuroGuard.apk`)

Native Kotlin enforcement agent (`com.kurowall.guard`) distributed via direct `.apk` download (`KuroGuard.apk`) or Device Owner QR provisioning.

Planned modules:
* **Invite Onboarding:** Deep-link `"Add to family"` token exchange + telemetry collector
* **Network Layer:** Local `VpnService` inspecting DNS/SNI against the signed policy bundle
* **App & Time Layer:** Accessibility / UsageStats monitor for app blocking & shared daily quotas
* **Strict MDM Tier (Optional):** Device Owner (`DevicePolicyManager`) preventing uninstall, locking Automatic Date & Time, and enforcing Private DNS lockdown
* **Offline Unlock:** Local TOTP/HMAC verification screen + "Ask Admin to Unlock" button
