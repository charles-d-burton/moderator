#!/usr/bin/env bash
# Moderator Linux Gateway Setup Script
# Auto-detects single-NIC (router-on-a-stick) vs. dual-NIC hosts, then configures
# IP forwarding, ICMP redirect suppression, policy routing for eBPF-marked
# HTTP/HTTPS packets, and nftables TPROXY delivery + WAN NAT masquerading.
#
# Usage:
#   sudo ./deploy/gateway-setup.sh                                   # auto-detect NIC(s)
#   sudo LAN_IFACE=eth1 WAN_IFACE=eth0 ./deploy/gateway-setup.sh     # explicit dual-NIC
#   sudo LAN_IFACE=eth0 WAN_IFACE=eth0 ./deploy/gateway-setup.sh     # explicit single-NIC

set -euo pipefail

PROXY_MARK="${PROXY_MARK:-1}"
ROUTE_TABLE="${ROUTE_TABLE:-100}"
HTTP_TPROXY_PORT="${HTTP_TPROXY_PORT:-18080}"
HTTPS_TPROXY_PORT="${HTTPS_TPROXY_PORT:-18443}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo)." >&2
  exit 1
fi

# Detect default-route (WAN) interface and candidate non-loopback IPv4 interfaces.
DEFAULT_IFACE="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
mapfile -t CANDIDATE_IFACES < <(
  ip -o -4 addr show scope global 2>/dev/null \
    | awk '{print $2}' \
    | grep -Ev '^(lo|docker|br-|veth|virbr|tailscale|wg|tun|tap)' \
    | awk '!seen[$0]++'
)

WAN_IFACE="${WAN_IFACE:-${DEFAULT_IFACE}}"
if [[ -z "${WAN_IFACE}" && "${#CANDIDATE_IFACES[@]}" -gt 0 ]]; then
  WAN_IFACE="${CANDIDATE_IFACES[0]}"
fi

if [[ -z "${LAN_IFACE:-}" ]]; then
  if [[ "${#CANDIDATE_IFACES[@]}" -le 1 ]]; then
    LAN_IFACE="${WAN_IFACE}"
  else
    # Pick the first non-WAN global IPv4 interface as LAN.
    for ifc in "${CANDIDATE_IFACES[@]}"; do
      if [[ "${ifc}" != "${WAN_IFACE}" ]]; then
        LAN_IFACE="${ifc}"
        break
      fi
    done
    LAN_IFACE="${LAN_IFACE:-${WAN_IFACE}}"
  fi
fi

if [[ -z "${LAN_IFACE}" || -z "${WAN_IFACE}" ]]; then
  echo "ERROR: Could not auto-detect network interfaces. Set LAN_IFACE and WAN_IFACE explicitly." >&2
  exit 1
fi

for ifc in "${LAN_IFACE}" "${WAN_IFACE}"; do
  if ! ip link show "${ifc}" >/dev/null 2>&1; then
    echo "ERROR: Network interface '${ifc}' does not exist." >&2
    exit 1
  fi
done

if [[ "${LAN_IFACE}" == "${WAN_IFACE}" ]]; then
  NIC_MODE="single-nic (LAN == WAN on ${LAN_IFACE})"
else
  NIC_MODE="dual-nic (LAN=${LAN_IFACE}, WAN=${WAN_IFACE})"
fi
echo "[0/4] Detected gateway mode: ${NIC_MODE}"

echo "[1/4] Enabling Linux IPv4 + IPv6 forwarding, disabling rp_filter and ICMP redirects on ${LAN_IFACE}..."
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
# Disable IPv4 reverse-path filtering and enable accept_local on LAN_IFACE —
# CRITICAL for IPv4 TPROXY when TC eBPF sets fwmark=1 AND Tailscale/WireGuard
# sets net.ipv4.conf.all.src_valid_mark=1! Without accept_local=1 (or LAN subnet
# in table 100), Linux fib_validate_source looks up saddr with mark=1, hits
# table 100's `local 0.0.0.0/0 dev lo`, and silently drops every IPv4 SYN as a
# martian source BEFORE the INPUT hook (even when rp_filter=0!).
sysctl -w "net.ipv4.conf.${LAN_IFACE}.rp_filter=0" >/dev/null
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null
sysctl -w net.ipv4.conf.lo.rp_filter=0 >/dev/null
sysctl -w "net.ipv4.conf.${LAN_IFACE}.accept_local=1" >/dev/null
sysctl -w net.ipv4.conf.all.accept_local=1 >/dev/null
# Critical for single-NIC (LAN_IFACE == WAN_IFACE): prevent Linux from telling
# student devices to bypass Moderator via ICMP Redirects.
sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null
sysctl -w net.ipv4.conf.default.send_redirects=0 >/dev/null
sysctl -w "net.ipv4.conf.${LAN_IFACE}.send_redirects=0" >/dev/null

echo "[2/4] Configuring dual-stack (IPv4 + IPv6) policy routing for eBPF fwmark=${PROXY_MARK} -> table ${ROUTE_TABLE}..."
# Use pref 100 so Moderator's TPROXY policy route always takes priority over Tailscale (5210..5270) and main.
while ip -4 rule del fwmark "${PROXY_MARK}" lookup "${ROUTE_TABLE}" 2>/dev/null; do :; done
ip -4 rule add pref 100 fwmark "${PROXY_MARK}" lookup "${ROUTE_TABLE}"
ip -4 route flush table "${ROUTE_TABLE}" 2>/dev/null || true
# Keep LAN_IFACE connected subnets as unicast in table 100 so fib_validate_source
# always validates client source IPs cleanly on LAN_IFACE.
ip -4 route show dev "${LAN_IFACE}" scope link 2>/dev/null | awk '{print $1}' | while read -r subnet; do
  [[ -n "${subnet}" ]] && ip -4 route replace "${subnet}" dev "${LAN_IFACE}" table "${ROUTE_TABLE}"
done
ip -4 route replace local 0.0.0.0/0 dev lo table "${ROUTE_TABLE}"

while ip -6 rule del fwmark "${PROXY_MARK}" lookup "${ROUTE_TABLE}" 2>/dev/null; do :; done
ip -6 rule add pref 100 fwmark "${PROXY_MARK}" lookup "${ROUTE_TABLE}" 2>/dev/null || true
ip -6 route replace local ::/0 dev lo table "${ROUTE_TABLE}" 2>/dev/null || true
# Blackhole non-web ports destined for Moderator's DNS block-page sinkhole IPs
# (TCP/80, TCP/443, and UDP/443 are intercepted by TPROXY first so browsers show
# the full Moderator Block Page with the exact blacklist reason!).
ip -4 route replace blackhole 198.18.0.1/32 2>/dev/null || true
ip -6 route replace blackhole fd00:100:ffff::1/128 2>/dev/null || true

echo "[3/4] Configuring dual-stack nftables TPROXY delivery + WAN NAT masquerading..."
nft delete table inet moderator 2>/dev/null || true
nft -f - <<EOF
table inet moderator {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        # Never intercept traffic destined for the gateway's own local IPv4/IPv6 addresses (e.g. Teacher Portal)
        fib daddr type local accept
        # Deliver TC eBPF-marked IPv4 TCP HTTP (80), TCP HTTPS (443), and UDP QUIC/HTTP3 (443)
        meta nfproto ipv4 iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} tcp dport 80 counter tproxy ip to :${HTTP_TPROXY_PORT} accept
        meta nfproto ipv4 iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} tcp dport 443 counter tproxy ip to :${HTTPS_TPROXY_PORT} accept
        meta nfproto ipv4 iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} udp dport 443 counter tproxy ip to :${HTTPS_TPROXY_PORT} accept
        # Deliver TC eBPF-marked IPv6 TCP HTTP (80), TCP HTTPS (443), and UDP QUIC/HTTP3 (443)
        meta nfproto ipv6 iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} tcp dport 80 counter tproxy ip6 to :${HTTP_TPROXY_PORT} accept
        meta nfproto ipv6 iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} tcp dport 443 counter tproxy ip6 to :${HTTPS_TPROXY_PORT} accept
        meta nfproto ipv6 iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} udp dport 443 counter tproxy ip6 to :${HTTPS_TPROXY_PORT} accept
    }

    chain input {
        type filter hook input priority filter; policy accept;
        iifname "${LAN_IFACE}" meta mark ${PROXY_MARK} accept
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        ct state established,related accept
        iifname "${LAN_IFACE}" oifname "${WAN_IFACE}" accept
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "${WAN_IFACE}" masquerade
    }
}
EOF

# Ensure iptables (UFW / Docker / Tailscale hosts) allows TPROXY-marked INPUT packets
# and forwarded traffic from LAN_IFACE (e.g. wg0).
if command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -i "${LAN_IFACE}" -m mark --mark "${PROXY_MARK}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i "${LAN_IFACE}" -m mark --mark "${PROXY_MARK}" -j ACCEPT
  if iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    iptables -C DOCKER-USER -i "${LAN_IFACE}" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i "${LAN_IFACE}" -j ACCEPT
    iptables -C DOCKER-USER -o "${LAN_IFACE}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -o "${LAN_IFACE}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  fi
fi

echo "[4/4] Done! (${NIC_MODE})"
echo ""
echo "Start Moderator on this gateway with:"
echo "  sudo ./bin/moderator --config config.yaml --ebpf --iface ${LAN_IFACE}"
echo ""
echo "Ensure config.yaml has:"
echo "  ebpf.enabled: true"
echo "  ebpf.interface: auto   # or ${LAN_IFACE}"
echo "  ebpf.proxy_mark: ${PROXY_MARK}"
echo "  proxy.transparent_http_addr: \":${HTTP_TPROXY_PORT}\""
echo "  proxy.transparent_https_addr: \":${HTTPS_TPROXY_PORT}\""
echo "  dns.listen_addr: \":53\""
