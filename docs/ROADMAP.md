# KuroWall — Phased Implementation Roadmap

This roadmap breaks down the build of **KuroWall** into sequential milestones designed for a **\$0 budget** (student VPS + Docker Compose + direct `.apk` sideloading).

---

## Phase 0 — Architecture & Monorepo Scaffold *(Completed)*
* [x] Monorepo structure (`apps/*`, `packages/shared`, `infra/`)
* [x] PostgreSQL initial schema (`infra/postgres/init.sql`)
* [x] Docker Compose single-VPS skeleton (`docker-compose.yml`)
* [x] Shared TypeScript contracts (`packages/shared/src/index.ts`)
* [x] Documentation (`docs/ARCHITECTURE.md`, `docs/ARCHITECTURE_layman.MD`, `docs/ROADMAP.md`)

---

## Phase 1 — KuroWall Core: Control Plane, Auth & Policy Compiler (`apps/api`)
**Goal:** Working backend API with RBAC, 2FA, and deterministic policy compilation.

* **Milestones:**
  1. NestJS/Fastify project setup with PostgreSQL (Prisma/Drizzle) & Redis clients.
  2. Auth & 2FA: Email/password login + mandatory TOTP enrollment & step-up TOTP verification middleware.
  3. Multi-tenant RBAC: `Superdev` (global override + audit log) and `Group Admin` scoped endpoints.
  4. CRUD for Groups, Templates, Members, **KuroPacks**, Rules, and `"Add to family"` invite tokens.
  5. **Policy Compiler:** Evaluates the 5-tier precedence (`Superdev Hard-Lock → Active Mode → Device Override → Member Template & Quotas → Group Baseline`), signs Ed25519 policy bundles for devices, and pushes compiled domain maps into Redis.
  6. WebSocket gateway for real-time mode switches, quota sync, and `"Ask for Access"` requests.
* **Exit Gate:** Unit tests prove all 5 precedence tiers, TOTP step-up blocks unauthorized unlocks, and compiled rules appear in Redis.

---

## Phase 2 — KuroDNS & Router Integration (`apps/dns-engine`, `infra/routers`)
**Goal:** High-speed DNS/DoH/DoT filtering for routers (MTN, Swift, D-Link, OpenWrt) and iOS/macOS DNS-only support.

* **Milestones:**
  1. UDP/TCP port `53` + DoT (`853`) + internal DoH (`8053`) server in Go reading group rules from Redis.
  2. Group resolution by `doh_token` (for DoH/DoT) and `source_ip` (for plain port-53 routers).
  3. Enforcement of exact/wildcard blocks, **KuroPacks**, and CNAME SafeSearch/Restricted Mode.
  4. Router IP heartbeat endpoint + **CGNAT IP-collision detection** warning in the API.
  5. Guided setup templates for MTN, Swift, D-Link, `.mobileconfig` generator (iOS/macOS DNS-only), and OpenWrt sync script.
* **Exit Gate:** `dig` / DoH test queries resolve allowed domains, block KuroPacks domains (`0.0.0.0` / `NXDOMAIN`), and log block events back to KuroWall Core.

---

## Phase 3 — KuroWall Cloud & KuroWall Admin (`apps/web-dashboard`, `apps/admin-mobile`)
**Goal:** Full management UI for Superdevs and Group Admins (including sideloadable `.apk`).

* **Milestones:**
  1. **KuroWall Cloud (Next.js):**
     * Superdev Console: View/edit all groups, apply Hard-Locks, manage global **KuroPacks**, inspect Audit Logs.
     * Group Admin Console: Manage Templates, Members, shared daily quotas, 1-tap Mode switches, Router setup wizard, and Block Logs.
  2. **KuroWall Admin (React Native / Expo `.apk`):**
     * TOTP login + optional biometrics for login convenience.
     * 1-tap Lock / Mode switch, `"Ask for Access"` push notifications + step-up TOTP approval.
     * **Offline Unlock Code Generator** (derives rotating codes from synced per-device/group secrets).
     * Wi-Fi Router IP heartbeat button for MTN/Swift/D-Link households.
* **Exit Gate:** `KuroWallAdmin.apk` builds cleanly and can create a group, switch modes in real time, and generate a valid offline unlock code.

---

## Phase 4 — KuroGuard Android (`apps/agent-android` → `KuroGuard.apk`)
**Goal:** Full on-device enforcement, telemetry, and two-tier MDM on Android phones & tablets.

* **Milestones:**
  1. `"Add to family"` deep-link / QR onboarding + device telemetry upload (model, OS, installed apps, IP, tamper health).
  2. Local `VpnService` for on-device DNS/SNI filtering (even on cellular data away from home Wi-Fi).
  3. App blocker & shared daily quota tracker (`UsageStatsManager` + Accessibility service), synced with Member quotas on the server.
  4. Offline signed policy cache + local Offline Unlock Code verification screen + `"Ask Admin to Unlock"` trigger.
  5. **Strict MDM Tier (Optional):** Device Owner QR provisioning (`DevicePolicyManager`) preventing uninstall and enforcing Automatic Date & Time.
* **Exit Gate:** Sideloaded `KuroGuard.apk` blocks a targeted app and KuroPacks domains offline, syncs shared quota with KuroWall Core, and unlocks via an Offline Unlock Code.

---

## Phase 5 — KuroGuard Windows (`apps/agent-windows` → `kuroguard.exe`)
**Goal:** System-level app, link, and quota enforcement on Windows PCs.

* **Milestones:**
  1. Privileged Windows Service (`KuroGuard.Service`) using Windows Filtering Platform (WFP) to block per-executable network traffic and non-approved DNS.
  2. Foreground process monitor enforcing app blocks and shared Member daily quotas.
  3. Signed offline policy cache + tamper/service-stop protection.
  4. Lightweight System Tray UI displaying active Mode, remaining quotas, `"Ask Admin to Unlock"`, and Offline Unlock Code entry.
* **Exit Gate:** Windows service starts at boot, survives standard user logout, blocks targeted executables/domains, and enforces Study-Only allowlist mode.

---

## Phase 6 — Student VPS Deployment, Hardening & Beta Testing
**Goal:** Live deployment on student VPS credits with automated backups and end-to-end validation.

* **Milestones:**
  1. Production `docker-compose.yml` + Caddy automatic HTTPS/DoH termination (`443`) + firewall hardening.
  2. Automated PostgreSQL backup script + Redis persistence check.
  3. End-to-end tests across Android, Windows, and a physical/emulated router (including CGNAT warning simulation and offline clock-tamper checks).

---

## Future Phase (Post-v1 / When Mac & Apple Developer Account Available)
* Native iOS (`FamilyControls` + `NetworkExtension`) and macOS agents.
* Embedded Apple MDM (`NanoMDM` + APNs certificates) for full Supervised iOS/macOS control.
