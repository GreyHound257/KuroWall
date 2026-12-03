# KuroGuard for Windows (`apps/agent-windows` → `kuroguard.exe`)

Native C# (.NET 8) background service + lightweight system tray UI (`kuroguard.exe`).

Planned modules:
* **`KuroGuard.Service`:** Privileged Windows Service using Windows Filtering Platform (WFP) callouts/filters for domain, IP, and per-executable blocking
* **Quota & App Monitor:** Tracks active foreground executable usage against Member shared daily quotas
* **Local Cache & Offline Unlock:** Enforces signed policy bundles offline and validates rotating Offline Unlock Codes
* **Tray UI:** Shows current Mode (Normal / Study-Work / Bedtime), remaining daily quotas, and "Ask Admin to Unlock" trigger
