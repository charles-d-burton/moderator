#!/usr/bin/env bash
# Moderator Linux Gateway Setup Script
# Configures IP forwarding, policy routing for eBPF-marked HTTP/HTTPS packets,
# and TPROXY rules to deliver LAN student traffic into Moderator's Go proxy.
#
# Usage (dual-NIC or single-NIC router-on-a-stick):
#   sudo LAN_IFACE=eth1 WAN_IFACE=eth0 PROXY_MARK=1 HTTP_TPROXY_PORT=18080 HTTPS_TPROXY_PORT=18443 ./deploy/gateway-setup.sh
#   sudo LAN_IFACE=eth0 WAN_IFACE=eth0 ./deploy/gateway-setup.sh   # single-NIC mode

set -euo pipefail

LAN_IFACE="${LAN_IFACE:-eth1}"
WAN_IFACE="${WAN_IFACE:-eth0}"
PROXY_MARK="${PROXY_MARK:-1}"
ROUTE_TABLE="${ROUTE_TABLE:-100}"
HTTP_TPROXY_PORT="${HTTP_TPROXY_PORT:-18080}"
HTTPS_TPROXY_PORT="${HTTPS_TPROXY_PORT:-18443}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo)." >&2
  exit 1
fi

echo "[1/4] Enabling Linux IPv4 forwarding, disabling rp_filter and ICMP redirects on ${LAN_IFACE}..."
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w "net.ipv4.conf.${LAN_IFACE}.rp_filter=0" >/dev/null
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
# Critical for single-NIC (LAN_IFACE == WAN_IFACE): prevent Linux from telling
# student devices to bypass Moderator via ICMP Redirects.
sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null
sysctl -w net.ipv4.conf.default.send_redirects=0 >/dev/null
sysctl -w "net.ipv4.conf.${LAN_IFACE}.send_redirects=0" >/dev/null

echo "[2/4] Configuring policy routing for eBPF fwmark=${PROXY_MARK} -> table ${ROUTE_TABLE}..."
ip rule del fwmark "${PROXY_MARK}" lookup "${ROUTE_TABLE}" 2>/dev/null || true
ip rule add fwmark "${PROXY_MARK}" lookup "${ROUTE_TABLE}"
ip route replace local 0.0.0.0/0 dev lo table "${ROUTE_TABLE}"

echo "[3/4] Configuring nftables TPROXY delivery + WAN NAT masquerading..."
nft -f - <<EOF
table inet moderator {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        # Never intercept traffic destined for the gateway's own local IP(s) (e.g. Teacher Portal on 80/443)
        fib daddr type local accept
        # Deliver TC eBPF-marked HTTP (80) & HTTPS (443) flows to local Go TPROXY sockets
        iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} tcp dport 80 tproxy ip to :${HTTP_TPROXY_PORT} accept
        iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} tcp dport 443 tproxy ip to :${HTTPS_TPROXY_PORT} accept
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "${WAN_IFACE}" masquerade
    }
}
EOF

echo "[4/4] Done!"
echo ""
echo "Start Moderator on this gateway with:"
echo "  sudo ./bin/moderator --config config.yaml --ebpf --iface ${LAN_IFACE}"
echo ""
echo "Ensure config.yaml has:"
echo "  ebpf.enabled: true"
echo "  ebpf.interface: ${LAN_IFACE}"
echo "  ebpf.proxy_mark: ${PROXY_MARK}"
echo "  proxy.transparent_http_addr: \":${HTTP_TPROXY_PORT}\""
echo "  proxy.transparent_https_addr: \":${HTTPS_TPROXY_PORT}\""
echo "  dns.listen_addr: \":53\""
