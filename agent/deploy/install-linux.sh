#!/usr/bin/env bash
# Installs moderator-agentd (systemd service) and moderator-tray (XDG autostart
# for Ubuntu, GNOME, KDE Plasma, and System76 COSMIC) on a Linux student machine.
#
# Usage:
#   sudo ./deploy/install-linux.sh --enroll-url https://moderator.school.edu --enroll-token TOKEN --student-email alice@school.edu

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ ! -x "${AGENT_ROOT}/bin/moderator-agentd" || ! -x "${AGENT_ROOT}/bin/moderator-tray" ]]; then
  echo "Building moderator-agentd and moderator-tray..."
  (cd "${AGENT_ROOT}" && make build)
fi

install -m 0755 "${AGENT_ROOT}/bin/moderator-agentd" /usr/local/bin/moderator-agentd
install -m 0755 "${AGENT_ROOT}/bin/moderator-tray" /usr/local/bin/moderator-tray
install -d -m 0755 /etc/moderator-agent
install -m 0644 "${SCRIPT_DIR}/moderator-agentd.service" /etc/systemd/system/moderator-agentd.service
install -d -m 0755 /etc/xdg/autostart
install -m 0644 "${SCRIPT_DIR}/moderator-tray.desktop" /etc/xdg/autostart/moderator-tray.desktop

if [[ $# -gt 0 ]]; then
  echo "Enrolling device..."
  /usr/local/bin/moderator-agentd --config /etc/moderator-agent/agent.yaml --dry-run "$@" >/dev/null 2>&1 &
  sleep 2
  kill $! 2>/dev/null || true
fi

systemctl daemon-reload
systemctl enable --now moderator-agentd.service

echo "Installed!"
echo "  - Privileged daemon: systemctl status moderator-agentd"
echo "  - Status-bar tray  : auto-starts on Ubuntu, GNOME, KDE, and COSMIC login (/etc/xdg/autostart/moderator-tray.desktop)"
echo "  - Note for vanilla GNOME: ensure the AppIndicator extension is enabled (default on Ubuntu & Pop!_OS)."
