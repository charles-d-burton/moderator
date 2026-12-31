#!/usr/bin/env bash
# Configures WireGuard server interface wg0 on the central Linux Moderator
# gateway so remote student laptops running moderator-agentd tunnel directly
# into Moderator's eBPF + TPROXY + TLS 1.3 / HTTP/3 AI filter.
#
# Usage:
#   sudo WAN_IFACE=eth0 ./deploy/wireguard-gateway-setup.sh

set -euo pipefail

WG_IFACE="${WG_IFACE:-wg0}"
WG_PORT="${WG_PORT:-51820}"
WG_ADDR="${WG_ADDR:-10.100.0.1/16}"
WAN_IFACE="${WAN_IFACE:-$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo)." >&2
  exit 1
fi
if ! command -v wg >/dev/null 2>&1; then
  echo "ERROR: wireguard-tools ('wg') not installed. Install with: sudo apt install wireguard-tools" >&2
  exit 1
fi

install -d -m 0700 /etc/moderator-wg
if [[ ! -f /etc/moderator-wg/private.key ]]; then
  wg genkey | tee /etc/moderator-wg/private.key >/dev/null
  chmod 0600 /etc/moderator-wg/private.key
fi
PUBKEY="$(wg pubkey < /etc/moderator-wg/private.key)"

ip link del "${WG_IFACE}" 2>/dev/null || true
ip link add dev "${WG_IFACE}" type wireguard
ip address add "${WG_ADDR}" dev "${WG_IFACE}"
wg set "${WG_IFACE}" listen-port "${WG_PORT}" private-key /etc/moderator-wg/private.key
ip link set up dev "${WG_IFACE}"

echo "WireGuard gateway ${WG_IFACE} is up on UDP :${WG_PORT} (${WG_ADDR})"
echo "Gateway Public Key: ${PUBKEY}"
echo ""
echo "Next steps:"
echo "  1. Run gateway TPROXY setup pointing LAN_IFACE at ${WG_IFACE}:"
echo "     sudo LAN_IFACE=${WG_IFACE} WAN_IFACE=${WAN_IFACE} ./deploy/gateway-setup.sh"
echo "  2. Configure agents.gateway_public_key=\"${PUBKEY}\" and agents.gateway_endpoint=\"<your-public-host>:${WG_PORT}\" in config.yaml"
echo "  3. Start Moderator with: sudo ./bin/moderator --config config.yaml --ebpf --iface ${WG_IFACE}"
