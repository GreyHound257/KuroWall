# KuroWall — Technical Architecture Specification

> **Status:** Draft v1 (Aligned Design Spec)  
> **Target Budget & Hosting:** \$0 infrastructure build using direct `.apk` sideloading and student VPS credits (single-node Docker Compose stack).

---

## 1. System Overview

**KuroWall** is a multi-tenant parental control and workgroup policy-enforcement platform combining **network-level DNS filtering** (**KuroDNS** + **KuroPacks**) with **on-device MDM/firewall enforcement** (**KuroGuard**).

Its signature capability is **layered blocking**:
1. **Behind-the-Scenes Service/Domain Blocking:** Blocking the specific API, CDN, and game-asset domains an app calls in the background—so a host app may open, while embedded games, feeds, or media fail to load.
2. **Full App & OS-Level Control:** Blocking/hiding apps, enforcing shared daily time quotas across all of a user's devices, locking time/settings against tampering, and switching operational modes in real time.

---

## 2. Platform Support Matrix (v1 vs. Future)

| Platform | v1 Support Tier | Enforcement Mechanism | Distribution |
| :--- | :--- | :--- | :--- |
| **Web Dashboard (KuroWall Cloud)** | Full v1 | Next.js portal for Superdev & Group Admins | Hosted via Docker Compose (HTTPS) |
| **Android (KuroWall Admin)** | Full v1 | React Native (Expo) management app; no VPN/MDM permissions | Direct `.apk` download / sideload |
| **Android (KuroGuard)** | Full v1 | Native Kotlin agent (`VpnService`, Accessibility, Device Admin, optional **Device Owner** QR MDM) | Direct `KuroGuard.apk` / QR provisioning |
| **Windows (KuroGuard)** | Full v1 | Native C# Windows Service (`KuroGuard.Service`) + Windows Filtering Platform (WFP) + tray UI | `kuroguard.exe` / `.msi` installer |
| **Routers (MTN, Swift, D-Link, OpenWrt)** | Full v1 (DNS Tier) | **KuroDNS** hosted DoH/DoT token URLs, Source-IP/DDNS port-53 filtering, optional OpenWrt script | Router admin config / OpenWrt CLI |
| **iOS / iPadOS & macOS** | DNS-Only in v1 (Native MDM Deferred) | Router DNS + optional `.mobileconfig` DNS profiles; backend schema kept Apple-MDM-ready | Deferred (requires Mac + \$99/yr Apple Developer Program) |

---

## 3. Monorepo Layout

```text
KuroWall/ (Workspace: FirewallAPP)
├── apps/
│   ├── web-dashboard/      # KuroWall Cloud (Next.js Superdev + Group Admin dashboard)
│   ├── api/                # KuroWall Core (NestJS/Fastify API, WebSocket Gateway, Policy Compiler)
│   ├── admin-mobile/       # KuroWall Admin (React Native Expo Admin & Superdev Mobile App .apk)
│   ├── dns-engine/         # KuroDNS (Go / CoreDNS or Blocky DNS & DoH/DoT Filtering Engine)
│   ├── agent-android/      # KuroGuard Android (Native Kotlin Member Guard Agent - KuroGuard.apk)
│   └── agent-windows/      # KuroGuard Windows (Native C# WFP Service & Tray Agent - kuroguard.exe)
├── packages/
│   └── shared/             # Shared TypeScript interfaces, Zod schemas, policy enums, offline TOTP spec
├── infra/
│   ├── postgres/           # Schema migrations & seed scripts
│   └── routers/            # OpenWrt sync scripts & MTN/Swift/D-Link setup guides
├── docs/
│   ├── ARCHITECTURE.md
│   ├── ARCHITECTURE_layman.MD
│   └── ROADMAP.md
├── docker-compose.yml      # Single-VPS production stack
└── package.json            # Monorepo workspace root
```

---

## 4. Multi-Tenant Hierarchy & RBAC

```text
Superdev (Platform Owner)
  └── Groups (Families / Workgroups)
        ├── Templates (e.g., "Child 7-11", "Teen", "Work Staff")
        ├── Group Admins (Parents / Managers)
        ├── Routers / Shared Group Devices (inherit Group Baseline)
        └── Members (Users) ──[assigned Template + shared daily quotas]
              └── Devices (Android, Windows, etc.) ──[optional per-Device overrides]
```

### Role Permissions
* **Superdev:**
  * Views and manages all Groups, Members, Devices, and Rules across both the Web Dashboard and Admin Mobile App.
  * Can apply **Superdev Hard-Locks** that Group Admins cannot override.
  * Maintains curated **KuroPacks** (behind-the-scenes Service/Domain Packs for Roblox, YouTube, TikTok, gaming CDNs, etc.).
  * Every Superdev override or cross-tenant action is recorded in an immutable **Audit Log**.
* **Group Admin:**
  * Creates/edits Templates, Members, Devices, Schedules, and Router bindings within their own Group.
  * Approves or denies **"Ask Admin to Unlock"** requests and generates offline unlock codes.
* **Member / Device:**
  * Enforces compiled policies locally and via assigned DNS; has no ability to edit rules or view admin credentials.

---

## 5. Mode-Based & Zero-Trust Layered Policy Engine

### 5.1 Policy Evaluation Precedence
Policies are compiled by the Control Plane into a deterministic effective ruleset per device/member/router, evaluated in strict priority order:

1. **Superdev Hard-Lock** *(highest priority; unbreakable by Group Admins)*
2. **Active Mode** *(Normal, Study/Work-Only, or Bedtime/Lockdown)*
3. **Device Override** *(per-device exceptions or extra blocks)*
4. **Member Template & Shared Quotas** *(reusable rules + cross-device daily time budgets)*
5. **Group Baseline** *(lowest priority; default rules applied to routers and unassigned/shared devices)*

### 5.2 Operational Modes
Modes can be switched manually (1-tap) or triggered automatically by schedule:
* **Normal Mode:** Applies standard blocklists, Service Packs, SafeSearch CNAMEs, and daily time quotas.
* **Study / Work-Only Mode (Zero-Trust Allowlist):** Denies all apps and domains *except* explicitly allowlisted educational/work apps and links.
* **Bedtime / Lockdown Mode:** Blocks all non-essential apps and network traffic; only emergency calls/OS essentials (and local offline unlock verification) remain active.

### 5.3 Supported Rule Types
* **Full App Blocks:** Package name (Android) / Executable & AppID (Windows) completely blocked from launching or accessing the network.
* **KuroPacks (Behind-the-Scenes Service/Domain Packs):** Superdev-maintained lists of API, CDN, WebSocket, and asset subdomains associated with a service so host apps can open without loading embedded games/feeds.
* **Custom URL / Domain Rules:** Exact domain, wildcard (`*.example.com`), and allowlist overrides.
* **DNS SafeSearch / Restricted Mode:** DNS `CNAME` rewrites (e.g., forcing Google SafeSearch, Bing Strict, YouTube Restricted Mode).
* **Time Schedules:** Recurring day/time windows for modes or specific categories/services.
* **Shared Daily Time Quotas:** Budgeted per **Member** (not per device), synced across all enrolled devices belonging to that Member so switching from tablet to phone does not reset the daily limit.
* **"Ask Admin to Unlock" Flow:** Kid/Member taps *Ask for Access* on a blocked screen → sends a real-time push/WebSocket alert to the Group Admin → Admin approves a timed grant (e.g., 15 or 30 minutes) using step-up 2FA.

---

## 6. Two-Step Verification (2FA) & Offline Resilience

### 6.1 Asymmetric Friction (Lock vs. Unlock)
* **Login:** Standard TOTP Authenticator app (Google/Microsoft Authenticator, Authy—independent of login email) + optional OAuth/Biometrics for dashboard/app login.
* **Locking / Restricting:** **Instant 1-tap** inside an authenticated Admin or Superdev session (no extra step-up prompt, allowing rapid response).
* **Unlocking / Uninstalling / Weakening Rules (Step-Up Required):**
  * **Biometrics alone are never permitted** for unlocks or uninstalls (prevents sleeping-parent/coerced biometric bypass).
  * **Online:** Requires a fresh **TOTP Authenticator code** (and for remote "Ask for Access" approvals, Push Approval + TOTP).
  * **Offline:** Uses a **rotating Offline Unlock Code** derived from a per-device/group cryptographic secret synced during enrollment (`HMAC-TOTP` with device/time counter), generated inside the Admin/Superdev mobile app when no internet is available.

### 6.2 Offline & Clock-Tamper Resilience
* Devices store a **cryptographically signed policy bundle** (Ed25519/HMAC) locally.
* App blocks, schedules, and remaining local quota counters continue enforcing when offline.
* **Strict MDM** locks **Automatic Date & Time** in the OS so users cannot turn back the system clock to bypass Bedtime schedules or replay expired offline unlock codes.

---

## 7. Device Onboarding ("Add to family") & Telemetry

### 7.1 Enrollment Flow
1. Admin generates a short-lived **"Add to family"** deep link / QR code for a Group (and optionally pre-binds it to a Member).
2. On the target device, opening the link prompts download/install of **KuroGuard** (`KuroGuard.apk` on Android, `kuroguard.exe` installer on Windows) or **Device Owner QR provisioning** (for Strict Android MDM on factory-fresh/managed devices).
3. Upon enrollment, the device exchanges the invite token for:
   * A unique device credential / mTLS or JWT device token
   * The per-device offline unlock secret
   * Its initial signed policy bundle
4. The device immediately uploads its initial **Device & Policy Telemetry**:
   * Hardware/OS model & OS version
   * Installed applications list (package IDs/names)
   * Active network interface & public/local IP
   * Enrollment tier (Standard vs. Strict MDM) & tamper-protection health
   * Ongoing DNS/app block logs and online/heartbeat status

---

## 8. Router Integration & CGNAT Safety (MTN, Swift, D-Link, OpenWrt)

Because consumer ISP routers (MTN, Swift, D-Link) usually run locked vendor firmware, router integration operates at the **DNS layer**:

1. **Encrypted DNS (DoH / DoT) for Supported Routers:**
   * Each Group receives a unique DoH endpoint (`https://dns.yourdomain.com/dns-query/<group_token>`) and DoT SNI (`<group_token>.dns.yourdomain.com`).
   * Works reliably even behind ISP Carrier-Grade NAT (CGNAT).
2. **Plain Port-53 DNS (UDP/TCP 53) for Legacy Routers:**
   * Guided setup inside the Admin App/Dashboard walks the user through entering the VPS IP as Primary/Secondary DNS in their MTN/Swift/D-Link admin panel.
   * Group identification uses **Source-IP / DDNS binding**, automatically kept up to date via a lightweight heartbeat from any Admin app or Windows PC on that Wi-Fi network.
3. **CGNAT & IP-Collision Detection:**
   * If the Control Plane detects two different Groups resolving from the same public IPv4 (CGNAT collision), or if an ISP router hard-locks DNS settings, the system flags a **Router Warning** to the Admin and recommends WireGuard (if supported by the router) or relying on the **on-device KuroGuard Agents**.
4. **Advanced Routers (OpenWrt):**
   * Optional lightweight shell/cron script syncs Group DNS/DoH or `dnsmasq` + `nftables` rules directly.

---

## 9. Backend, DNS Engine & Single-VPS Deployment

### 9.1 Component Responsibilities
* **KuroWall Core (`apps/api` — NestJS/Fastify + TypeScript):**
  * Auth, 2FA/TOTP verification, RBAC, Invite Link issuance, Device Telemetry ingestion, Audit Logs.
  * **Policy Compiler:** Flattens the 5-tier precedence hierarchy into fast lookup structures written to **PostgreSQL** (source of truth) and **Redis** (hot edge cache for KuroDNS & WebSocket workers).
  * **WebSocket Gateway (+ FCM fallback):** Pushes instant mode changes, quota updates, and "Ask for Access" notifications.
* **KuroDNS Filtering Engine (`apps/dns-engine` — Go / CoreDNS or Blocky):**
  * Listens on UDP/TCP `53`, DoT `853`, and DoH `443` (behind reverse proxy or directly).
  * Resolves `source_ip` or `group_token` → checks compiled group rules in **Redis** in sub-millisecond time → returns `NXDOMAIN` / `0.0.0.0` for blocked domains, `CNAME` overrides for SafeSearch, or forwards allowed queries upstream.
  * Streams aggregated block events back to the API/Redis queue for dashboard logs.
* **Single-VPS Docker Compose Topology:**
  * Containers: `caddy`/`nginx` (TLS + reverse proxy), `web-dashboard`, `api`, `dns-engine`, `postgres`, `redis`.
  * All internal service communication stays on an isolated Docker bridge network; only HTTP/HTTPS (`80`/`443`), DNS (`53`), and DoT (`853`) are exposed externally.
