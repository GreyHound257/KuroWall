# Router Integration Templates & Scripts

This folder holds router configuration guides and scripts for:

1. **DoH / DoT Routers (Preferred behind CGNAT):**
   - Point router Encrypted DNS to `https://<your-domain>/dns-query/<group_doh_token>`.
2. **Consumer ISP Routers (MTN, Swift, D-Link, TP-Link):**
   - Set Primary/Secondary DNS to your VPS IPv4 address.
   - Use Source-IP auto-refresh (via Admin App or Windows Agent heartbeat) or DDNS hostname binding.
   - If the Control Plane flags a CGNAT collision or locked ISP DNS, fall back to WireGuard or on-device Member Guard Agents.
3. **OpenWrt Routers:**
   - Future helper script (`openwrt-sync.sh`) will configure `dnsmasq` / `https-dns-proxy` and `nftables` failover automatically.
