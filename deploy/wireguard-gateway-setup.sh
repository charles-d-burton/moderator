#!/usr/bin/env bash
# Configures WireGuard server interface wg0 on the central Linux Moderator
# gateway so remote student laptops running moderator-agentd tunnel directly
# into Moderator's eBPF + TPROXY + TLS 1.3 / HTTP/3 AI filter.
#
# Usage:
#   sudo ./deploy/wireguard-gateway-setup.sh
#   sudo WAN_IFACE=eth0 ./deploy/wireguard-gateway-setup.sh

set -euo pipefail
umask 077

WG_IFACE="${WG_IFACE:-wg0}"
WG_PORT="${WG_PORT:-51820}"
WG_ADDR="${WG_ADDR:-10.100.0.1/16}"
WG_ADDR6="${WG_ADDR6:-fd00:100::1/64}"
WAN_IFACE="${WAN_IFACE:-$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')}"
KEY_DIR="/etc/wireguard"
KEY_FILE="${KEY_DIR}/moderator-${WG_IFACE}.key"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo)." >&2
  exit 1
fi
if ! command -v wg >/dev/null 2>&1; then
  echo "ERROR: wireguard-tools ('wg') not installed. Install with: sudo apt install wireguard-tools" >&2
  exit 1
fi

install -d -m 0700 "${KEY_DIR}"
if [[ ! -f "${KEY_FILE}" ]]; then
  # Migrate legacy key if present from an earlier run.
  if [[ -f /etc/moderator-wg/private.key ]]; then
    install -m 0600 /etc/moderator-wg/private.key "${KEY_FILE}"
  else
    wg genkey > "${KEY_FILE}"
    chmod 0600 "${KEY_FILE}"
  fi
fi
PUBKEY="$(wg pubkey < "${KEY_FILE}")"

ip link del "${WG_IFACE}" 2>/dev/null || true
ip link add dev "${WG_IFACE}" type wireguard
ip address replace "${WG_ADDR}" dev "${WG_IFACE}"
ip -6 address replace "${WG_ADDR6}" dev "${WG_IFACE}" 2>/dev/null || true
# Use /etc/wireguard/*.key (allowed by AppArmor/SELinux) and setconf via pipe as fallback.
if ! wg set "${WG_IFACE}" listen-port "${WG_PORT}" private-key "${KEY_FILE}" 2>/dev/null; then
  PRIVKEY="$(cat "${KEY_FILE}")"
  printf '[Interface]\nListenPort = %s\nPrivateKey = %s\n' "${WG_PORT}" "${PRIVKEY}" | wg setconf "${WG_IFACE}" /dev/stdin
fi
ip link set up dev "${WG_IFACE}"

echo "WireGuard gateway ${WG_IFACE} is up on UDP :${WG_PORT} (IPv4 ${WG_ADDR}, IPv6 ${WG_ADDR6})"
echo "Gateway Public Key: ${PUBKEY}"
echo ""
echo "Next steps:"
echo "  1. Run gateway TPROXY setup pointing LAN_IFACE at ${WG_IFACE}:"
echo "     sudo LAN_IFACE=${WG_IFACE} WAN_IFACE=${WAN_IFACE} ./deploy/gateway-setup.sh"
echo "  2. Configure agents.gateway_public_key=\"${PUBKEY}\" and agents.gateway_endpoint=\"<your-public-host>:${WG_PORT}\" in config.yaml"
echo "  3. Start Moderator with: sudo -E ./bin/moderator --config config.yaml"
