package dashboard

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type bundleFile struct {
	Name string
	Mode int64
	Data []byte
}

// handleDownloadStudentPackage generates a pre-configured, auto-starting installer
// archive (.tar.gz for Linux/macOS, .zip for Windows) tailored to a specific student.
func (s *Server) handleDownloadStudentPackage(w http.ResponseWriter, r *http.Request) {
	studentEmail := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("student_email")))
	if studentEmail == "" {
		writeErr(w, http.StatusBadRequest, "student_email is required")
		return
	}
	studentName := strings.TrimSpace(r.URL.Query().Get("student_name"))
	if studentName == "" {
		if st, err := s.store.GetStudentByEmail(r.Context(), studentEmail); err == nil && st != nil {
			studentName = st.FullName
		}
	}
	targetOS := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("os")))
	if targetOS == "" {
		targetOS = "linux"
	}

	slug := sanitizeFilename(studentEmail)
	portalURL := s.authMgr.Config().PublicBaseURL
	enrollTok := s.agentCfg.EnrollToken
	caPEM := s.authority.CertPEM()

	switch targetOS {
	case "linux":
		files := []bundleFile{
			{Name: "agent.yaml", Mode: 0o600, Data: renderStudentAgentYAML(studentEmail, studentName, portalURL, enrollTok, "/var/lib/moderator-agent", "/run/moderator-agent/status.sock", "mod0")},
			{Name: "moderator-ca.crt", Mode: 0o644, Data: caPEM},
			{Name: "moderator-agentd.service", Mode: 0o644, Data: []byte(linuxSystemdUnit)},
			{Name: "moderator-tray.desktop", Mode: 0o644, Data: []byte(linuxXDGAutostart)},
			{Name: "install.sh", Mode: 0o755, Data: []byte(linuxBundleInstaller)},
		}
		files = appendIfExists(files, "moderator-agentd", 0o755, "agent/bin/moderator-agentd")
		files = appendIfExists(files, "moderator-tray", 0o755, "agent/bin/moderator-tray")
		serveTarGz(w, fmt.Sprintf("moderator-agent_%s_linux.tar.gz", slug), files)

	case "macos", "darwin":
		files := []bundleFile{
			{Name: "agent.yaml", Mode: 0o600, Data: renderStudentAgentYAML(studentEmail, studentName, portalURL, enrollTok, "/Library/Application Support/ModeratorAgent", "/var/run/moderator-agent.sock", "utun")},
			{Name: "moderator-ca.crt", Mode: 0o644, Data: caPEM},
			{Name: "com.school.moderator.agentd.plist", Mode: 0o644, Data: []byte(macosDaemonPlist)},
			{Name: "com.school.moderator.tray.plist", Mode: 0o644, Data: []byte(macosTrayPlist)},
			{Name: "install-macos.sh", Mode: 0o755, Data: []byte(macosBundleInstaller)},
		}
		serveTarGz(w, fmt.Sprintf("moderator-agent_%s_macos.tar.gz", slug), files)

	case "windows":
		files := []bundleFile{
			{Name: "agent.yaml", Mode: 0o600, Data: renderStudentAgentYAML(studentEmail, studentName, portalURL, enrollTok, `C:\ProgramData\ModeratorAgent`, "", "Moderator")},
			{Name: "moderator-ca.crt", Mode: 0o644, Data: caPEM},
			{Name: "install-windows.ps1", Mode: 0o644, Data: []byte(windowsBundleInstaller)},
		}
		serveZip(w, fmt.Sprintf("moderator-agent_%s_windows.zip", slug), files)

	default:
		writeErr(w, http.StatusBadRequest, "os must be linux, macos, or windows")
	}
}

func renderStudentAgentYAML(email, name, portalURL, enrollToken, dataDir, sockPath, iface string) []byte {
	return []byte(fmt.Sprintf(`# Pre-configured Moderator Student Agent
data_dir: %q
status_socket_path: %q
status_http_addr: "127.0.0.1:41900"
portal_url: %q
enroll_token: %q
auto_install_ca: true
student_email: %q
student_name: %q
tunnel:
  interface_name: %q
  mtu: 1420
  keepalive_secs: 25
  manage_routes: true
`, dataDir, sockPath, portalURL, enrollToken, email, name, iface))
}

func appendIfExists(files []bundleFile, name string, mode int64, diskPath string) []bundleFile {
	data, err := os.ReadFile(filepath.Clean(diskPath))
	if err != nil {
		return files
	}
	return append(files, bundleFile{Name: name, Mode: mode, Data: data})
}

func serveTarGz(w http.ResponseWriter, filename string, files []bundleFile) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		_ = tw.WriteHeader(&tar.Header{
			Name: f.Name,
			Mode: f.Mode,
			Size: int64(len(f.Data)),
		})
		_, _ = tw.Write(f.Data)
	}
	_ = tw.Close()
	_ = gz.Close()

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	_, _ = w.Write(buf.Bytes())
}

func serveZip(w http.ResponseWriter, filename string, files []bundleFile) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		fw, err := zw.Create(f.Name)
		if err != nil {
			continue
		}
		_, _ = fw.Write(f.Data)
	}
	_ = zw.Close()

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	_, _ = w.Write(buf.Bytes())
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

const linuxSystemdUnit = `[Unit]
Description=Moderator Endpoint Tunnel Agent (Virtual NIC + WireGuard)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/moderator-agentd --config /etc/moderator-agent/agent.yaml
Restart=always
RestartSec=3
RuntimeDirectory=moderator-agent
StateDirectory=moderator-agent
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
`

const linuxXDGAutostart = `[Desktop Entry]
Type=Application
Name=Moderator Status
Comment=Shows Moderator school web filtering protection status (Ubuntu, GNOME, KDE, COSMIC)
Exec=/usr/local/bin/moderator-tray
Icon=security-high
Terminal=false
Categories=Network;Security;
X-GNOME-Autostart-enabled=true
X-KDE-autostart-after=panel
`

const linuxBundleInstaller = `#!/usr/bin/env bash
set -euo pipefail
if [[ "${EUID}" -ne 0 ]]; then echo "Run as root (sudo ./install.sh)" >&2; exit 1; fi
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Install required system tools across all major Linux package managers
# (apt, dnf/yum, pacman, zypper, apk) so iproute2, CA trust, certutil/NSS, and xdg-open work.
if command -v apt-get >/dev/null 2>&1; then
  MISSING=()
  command -v ip >/dev/null 2>&1 || MISSING+=(iproute2)
  command -v update-ca-certificates >/dev/null 2>&1 || MISSING+=(ca-certificates)
  command -v certutil >/dev/null 2>&1 || MISSING+=(libnss3-tools)
  command -v xdg-open >/dev/null 2>&1 || MISSING+=(xdg-utils)
  if [[ "${#MISSING[@]}" -gt 0 ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${MISSING[@]}" || true
  fi
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q iproute ca-certificates nss-tools xdg-utils || true
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q iproute ca-certificates nss-tools xdg-utils || true
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm --needed iproute2 ca-certificates nss xdg-utils || true
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install -y iproute2 ca-certificates mozilla-nss-tools xdg-utils || true
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache iproute2 ca-certificates nss-tools xdg-utils || true
fi
install -d -m 0755 /usr/local/bin /etc/moderator-agent /etc/xdg/autostart /usr/local/share/ca-certificates
[[ -f "${DIR}/moderator-agentd" ]] && install -m 0755 "${DIR}/moderator-agentd" /usr/local/bin/moderator-agentd
[[ -f "${DIR}/moderator-tray" ]] && install -m 0755 "${DIR}/moderator-tray" /usr/local/bin/moderator-tray
install -m 0600 "${DIR}/agent.yaml" /etc/moderator-agent/agent.yaml
install -m 0644 "${DIR}/moderator-ca.crt" /usr/local/share/ca-certificates/moderator-ca.crt
command -v update-ca-certificates >/dev/null 2>&1 && update-ca-certificates >/dev/null 2>&1 || true
install -m 0644 "${DIR}/moderator-agentd.service" /etc/systemd/system/moderator-agentd.service
install -m 0644 "${DIR}/moderator-tray.desktop" /etc/xdg/autostart/moderator-tray.desktop
systemctl daemon-reload
systemctl enable --now moderator-agentd.service
echo "Moderator Agent installed and auto-started."
`

const macosDaemonPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.school.moderator.agentd</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/moderator-agentd</string><string>--config</string><string>/Library/Application Support/ModeratorAgent/agent.yaml</string></array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
`

const macosTrayPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.school.moderator.tray</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/moderator-tray</string></array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
`

const macosBundleInstaller = `#!/usr/bin/env bash
set -euo pipefail
if [[ "${EUID}" -ne 0 ]]; then echo "Run as root (sudo ./install-macos.sh)" >&2; exit 1; fi
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="/Library/Application Support/ModeratorAgent"
install -d -m 0755 /usr/local/bin "${APP}"
[[ -f "${DIR}/moderator-agentd" ]] && install -m 0755 "${DIR}/moderator-agentd" /usr/local/bin/moderator-agentd
[[ -f "${DIR}/moderator-tray" ]] && install -m 0755 "${DIR}/moderator-tray" /usr/local/bin/moderator-tray
install -m 0600 "${DIR}/agent.yaml" "${APP}/agent.yaml"
install -m 0644 "${DIR}/moderator-ca.crt" "${APP}/moderator-ca.crt"
security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "${APP}/moderator-ca.crt" || true
defaults write /Library/Preferences/org.mozilla.firefox EnterprisePoliciesEnabled -bool TRUE 2>/dev/null || true
defaults write /Library/Preferences/org.mozilla.firefox Certificates -dict ImportEnterpriseRoots -bool TRUE 2>/dev/null || true
install -m 0644 "${DIR}/com.school.moderator.agentd.plist" /Library/LaunchDaemons/
install -m 0644 "${DIR}/com.school.moderator.tray.plist" /Library/LaunchAgents/
launchctl bootstrap system /Library/LaunchDaemons/com.school.moderator.agentd.plist 2>/dev/null || true
echo "Moderator Agent installed and started on macOS."
`

const windowsBundleInstaller = "#Requires -RunAsAdministrator\r\n" +
	"$ErrorActionPreference = \"Stop\"\r\n" +
	"$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path\r\n" +
	"$InstallDir = \"C:\\Program Files\\ModeratorAgent\"\r\n" +
	"$DataDir = \"C:\\ProgramData\\ModeratorAgent\"\r\n" +
	"New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null\r\n" +
	"if (Test-Path \"$Dir\\moderator-agentd.exe\") { Copy-Item \"$Dir\\moderator-agentd.exe\" \"$InstallDir\\\" -Force }\r\n" +
	"if (Test-Path \"$Dir\\moderator-tray.exe\") { Copy-Item \"$Dir\\moderator-tray.exe\" \"$InstallDir\\\" -Force }\r\n" +
	"Copy-Item \"$Dir\\agent.yaml\" \"$DataDir\\agent.yaml\" -Force\r\n" +
	"Copy-Item \"$Dir\\moderator-ca.crt\" \"$DataDir\\moderator-ca.crt\" -Force\r\n" +
	"certutil -addstore -f \"Root\" \"$DataDir\\moderator-ca.crt\" | Out-Null\r\n" +
	"New-Item -Path \"HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox\\Certificates\" -Force | Out-Null\r\n" +
	"Set-ItemProperty -Path \"HKLM:\\SOFTWARE\\Policies\\Mozilla\\Firefox\\Certificates\" -Name \"ImportEnterpriseRoots\" -Type DWord -Value 1\r\n" +
	"if (Get-Service -Name \"ModeratorAgent\" -ErrorAction SilentlyContinue) { Stop-Service -Name \"ModeratorAgent\" -Force -ErrorAction SilentlyContinue; sc.exe delete \"ModeratorAgent\" | Out-Null }\r\n" +
	"$binPath = '\"' + $InstallDir + '\\moderator-agentd.exe\" --config \"' + $DataDir + '\\agent.yaml\"'\r\n" +
	"New-Service -Name \"ModeratorAgent\" -BinaryPathName $binPath -DisplayName \"Moderator School Web Filter Agent\" -StartupType Automatic | Out-Null\r\n" +
	"Start-Service -Name \"ModeratorAgent\"\r\n" +
	"$trayCmd = '\"' + $InstallDir + '\\moderator-tray.exe\"'\r\n" +
	"Set-ItemProperty -Path \"HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\" -Name \"ModeratorTray\" -Value $trayCmd\r\n" +
	"if (Test-Path \"$InstallDir\\moderator-tray.exe\") { Start-Process -FilePath \"$InstallDir\\moderator-tray.exe\" -WindowStyle Hidden -ErrorAction SilentlyContinue }\r\n" +
	"Write-Host \"Moderator Agent installed and auto-started.\"\r\n"
