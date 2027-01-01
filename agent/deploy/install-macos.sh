#!/usr/bin/env bash
# Zero-touch macOS installer (Jamf / Kandji / Mosyle / MDM).
# Installs pre-configured agent.yaml, School Root CA, LaunchDaemon (agentd),
# and LaunchAgent (tray), then starts both immediately.

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo)." >&2
  exit 1
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_SUPPORT="/Library/Application Support/ModeratorAgent"

install -d -m 0755 /usr/local/bin "${APP_SUPPORT}"
if [[ -f "${DIR}/moderator-agentd" ]]; then
  install -m 0755 "${DIR}/moderator-agentd" /usr/local/bin/moderator-agentd
fi
if [[ -f "${DIR}/moderator-tray" ]]; then
  install -m 0755 "${DIR}/moderator-tray" /usr/local/bin/moderator-tray
fi
install -m 0600 "${DIR}/agent.yaml" "${APP_SUPPORT}/agent.yaml"

if [[ -f "${DIR}/moderator-ca.crt" ]]; then
  install -m 0644 "${DIR}/moderator-ca.crt" "${APP_SUPPORT}/moderator-ca.crt"
  security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "${APP_SUPPORT}/moderator-ca.crt" || true
  # Enable Firefox enterprise root trust on macOS
  defaults write /Library/Preferences/org.mozilla.firefox EnterprisePoliciesEnabled -bool TRUE 2>/dev/null || true
  defaults write /Library/Preferences/org.mozilla.firefox Certificates -dict ImportEnterpriseRoots -bool TRUE 2>/dev/null || true
fi

install -m 0644 "${DIR}/com.school.moderator.agentd.plist" /Library/LaunchDaemons/com.school.moderator.agentd.plist
install -m 0644 "${DIR}/com.school.moderator.tray.plist" /Library/LaunchAgents/com.school.moderator.tray.plist

launchctl bootout system /Library/LaunchDaemons/com.school.moderator.agentd.plist 2>/dev/null || true
launchctl bootstrap system /Library/LaunchDaemons/com.school.moderator.agentd.plist
launchctl kickstart -k system/com.school.moderator.agentd 2>/dev/null || true

# Start tray immediately for currently logged-in console user if present.
CONSOLE_UID="$(stat -f%u /dev/console 2>/dev/null || echo "")"
if [[ -n "${CONSOLE_UID}" && "${CONSOLE_UID}" -ne 0 ]]; then
  launchctl bootout "gui/${CONSOLE_UID}" /Library/LaunchAgents/com.school.moderator.tray.plist 2>/dev/null || true
  launchctl bootstrap "gui/${CONSOLE_UID}" /Library/LaunchAgents/com.school.moderator.tray.plist 2>/dev/null || true
fi

echo "Moderator Agent installed and started on macOS."
