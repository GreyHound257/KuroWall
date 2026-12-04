# KuroGuard for Windows (`apps/agent-windows` → `kuroguard.exe`)

Native C# (.NET 8) privileged Windows Service + lightweight System Tray UI (`kuroguard.exe`).

## Solution Layout
* **`KuroGuard.Core`:** Cross-platform .NET 8 library containing `SignedPolicyBundle` models, `BundleSignatureVerifier` (Ed25519 via BouncyCastle), `OfflineUnlockVerifier` (8-digit HMAC-SHA256), `PolicyEvaluator`, `PolicyCacheStore`, and `CoreApiClient`.
* **`KuroGuard.Service`:** Privileged Windows Service using Windows Filtering Platform (`WfpFirewallManager` / `fwpuclnt.dll` P/Invoke), `LocalDnsFilterServer`, and `ProcessQuotaMonitor`.
* **`KuroGuard.Tray` (`kuroguard.exe`):** WinForms System Tray UI for `"Add to family"` enrollment, status display, `"Ask Admin to Unlock"`, and 8-digit Offline Unlock Code entry.
* **`KuroGuard.Core.Tests`:** xUnit unit tests covering Ed25519 signature verification, Offline Unlock Codes, quotas, and Zero-Trust modes.

## Building & Testing
* **Free CI Build:** Push to `main` and download `KuroGuard-windows` from GitHub Actions ([build-kuroguard-windows.yml](../../.github/workflows/build-kuroguard-windows.yml)).
* **Local Build (with .NET 8 SDK):**
  ```powershell
  cd apps/agent-windows
  dotnet test KuroGuard.sln
  dotnet publish src/KuroGuard.Tray/KuroGuard.Tray.csproj -c Release -r win-x64
  ```
