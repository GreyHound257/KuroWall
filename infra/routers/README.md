# KuroDNS Router Integration Templates & Scripts

## 1. Encrypted DNS (DoH / DoT) — Recommended Behind ISP CGNAT
Use when your router (or iOS/macOS `.mobileconfig` profile) supports DNS-over-HTTPS or DNS-over-TLS:
* **DoH URL:** `https://<your-dns-domain>/dns-query/<group_doh_token>`
* **DoT Hostname:** `<group_doh_token>.<your-dns-domain>`
* **Apple Devices (v1 DNS-Only):** Download from `GET /groups/:groupId/apple-dns-profile` and install in *Settings → Profile Downloaded*.

---

## 2. Consumer ISP Routers (MTN, Swift, D-Link, TP-Link)
1. Log in to your router admin page (commonly `192.168.1.1`, `192.168.0.1`, or `192.168.8.1`).
2. Navigate to **Network / WAN / DHCP Settings → DNS Server**:
   * **MTN 4G/5G Router / MiFi (Huawei/ZTE OEM):** *Network Settings → DHCP / DNS* → switch DNS to *Manual* and set Primary DNS to your VPS IPv4. *(Note: some carrier-locked MiFis hide DNS fields or sit behind shared CGNAT IPv4s.)*
   * **Swift 4G Router:** *Settings → Network / LAN DHCP* → set Primary DNS to your VPS IPv4.
   * **D-Link / TP-Link:** *Setup / Network → WAN or DHCP Server* → enter your VPS IPv4 as Primary DNS (and leave Secondary DNS blank or pointing to your second KuroDNS node so blocked queries don't leak).
3. Tap **Refresh Wi-Fi IP** inside **KuroWall Admin** (or let the Windows `kuroguard.exe` heartbeat run) so `KuroDNS` maps your router's public IPv4 to your group.
4. **CGNAT Warning:** If `KuroWall Core` warns of an IP collision with another family on the same ISP, switch to DoH/DoT, WireGuard, or rely on on-device **KuroGuard** agents (`KuroGuard.apk` / `kuroguard.exe`).

---

## 3. OpenWrt Routers
Run [openwrt-sync.sh](openwrt-sync.sh) on your OpenWrt router to route all LAN DNS queries through your group's encrypted DoH endpoint (`https-dns-proxy` + `dnsmasq` forwarding).
