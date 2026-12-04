#!/bin/sh
# KuroWall OpenWrt DoH Integration Script
# Usage: sh openwrt-sync.sh <DNS_DOMAIN> <GROUP_DOH_TOKEN>
set -eu

DNS_DOMAIN="${1:-}"
DOH_TOKEN="${2:-}"

if [ -z "$DNS_DOMAIN" ] || [ -z "$DOH_TOKEN" ]; then
  echo "Usage: $0 <DNS_DOMAIN> <GROUP_DOH_TOKEN>"
  exit 1
fi

DOH_URL="https://${DNS_DOMAIN}/dns-query/${DOH_TOKEN}"
echo "Configuring KuroDNS DoH upstream: ${DOH_URL}"

opkg update
opkg install https-dns-proxy ca-bundle

uci -q delete https-dns-proxy.@https-dns-proxy[0] || true
uci add https-dns-proxy https-dns-proxy
uci set https-dns-proxy.@https-dns-proxy[-1].resolver_url="${DOH_URL}"
uci set https-dns-proxy.@https-dns-proxy[-1].listen_addr="127.0.0.1"
uci set https-dns-proxy.@https-dns-proxy[-1].listen_port="5053"
uci commit https-dns-proxy

uci set dhcp.@dnsmasq[0].noresolv="1"
uci -q delete dhcp.@dnsmasq[0].server || true
uci add_list dhcp.@dnsmasq[0].server="127.0.0.1#5053"
uci commit dhcp

/etc/init.d/https-dns-proxy enable
/etc/init.d/https-dns-proxy restart
/etc/init.d/dnsmasq restart

echo "KuroDNS DoH is active on OpenWrt."
