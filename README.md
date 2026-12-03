# KuroWall

A multi-tenant parental control and workgroup firewall/MDM platform combining **DNS-level domain/service filtering** (**KuroDNS** + **KuroPacks**) with **on-device enforcement** (**KuroGuard**) and **router DNS integration** (MTN, Swift, D-Link, OpenWrt).

## Documentation
* [Technical Architecture Specification](docs/ARCHITECTURE.md)
* [Plain-English (Layman) Architecture Guide](docs/ARCHITECTURE_layman.MD)
* [Phased Implementation Roadmap](docs/ROADMAP.md)

## Monorepo Structure
* `apps/web-dashboard` — **KuroWall Cloud** (Next.js Superdev & Group Admin portal)
* `apps/api` — **KuroWall Core** (TypeScript Control Plane API, WebSocket gateway & policy compiler)
* `apps/admin-mobile` — **KuroWall Admin** (React Native Expo Admin & Superdev mobile app `.apk`)
* `apps/dns-engine` — **KuroDNS** (Go DNS / DoH / DoT filtering engine backed by Redis)
* `apps/agent-android` — **KuroGuard** Android (`KuroGuard.apk`: native Kotlin agent + optional Device Owner MDM)
* `apps/agent-windows` — **KuroGuard** Windows (`kuroguard.exe`: native C# WFP service & tray app)
* `packages/shared` — Shared TypeScript schemas, policy precedence, **KuroPacks** & offline unlock definitions
* `infra/` — PostgreSQL initial schema and router setup helpers

## Prerequisites (Local Development)
* **Currently available:** Node.js `>=22`, npm `>=10`, Git
* **Needed for later phases:**
  * Docker & Docker Compose (local VPS simulation)
  * Go `>=1.22` (`apps/dns-engine`)
  * Android Studio / JDK 17 (`apps/agent-android` & Expo Android `.apk` builds)
  * .NET 8 SDK on Windows (`apps/agent-windows`)
