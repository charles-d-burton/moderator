#!/usr/bin/env bash
# Builds pre-configured, auto-starting deployable student packages for:
#   - Linux   (.deb for Ubuntu/Debian/Pop!_OS/Mint & .rpm for Fedora/RHEL/Rocky/openSUSE)
#   - Windows (.zip with PowerShell Service + HKLM Run installer)
#   - macOS   (.tar.gz with LaunchDaemon + LaunchAgent installer)
#
# Usage (single student):
#   ./scripts/package-student.sh \
#     --student-email alice@school.edu \
#     --student-name "Alice Smith" \
#     --portal-url https://moderator.school.edu \
#     --enroll-token "YOUR_MDM_TOKEN" \
#     --ca-cert ../data/ca/moderator-ca.crt \
#     --target all
#
# Usage (bulk CSV: email,name):
#   ./scripts/package-student.sh \
#     --csv students.csv \
#     --portal-url https://moderator.school.edu \
#     --enroll-token "YOUR_MDM_TOKEN" \
#     --target deb

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${AGENT_ROOT}/dist"
VERSION="1.0.0"

STUDENT_EMAIL=""
STUDENT_NAME=""
CSV_FILE=""
PORTAL_URL=""
ENROLL_TOKEN=""
CA_CERT=""
TARGET="all" # all | deb | rpm | windows | macos

while [[ $# -gt 0 ]]; do
  case "$1" in
    --student-email) STUDENT_EMAIL="$2"; shift 2 ;;
    --student-name)  STUDENT_NAME="$2"; shift 2 ;;
    --csv)           CSV_FILE="$2"; shift 2 ;;
    --portal-url)    PORTAL_URL="$2"; shift 2 ;;
    --enroll-token)  ENROLL_TOKEN="$2"; shift 2 ;;
    --ca-cert)       CA_CERT="$2"; shift 2 ;;
    --out-dir)       OUT_DIR="$2"; shift 2 ;;
    --target)        TARGET="$2"; shift 2 ;;
    --version)       VERSION="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${PORTAL_URL}" ]]; then
  echo "ERROR: --portal-url is required (e.g. https://moderator.school.edu)" >&2
  exit 1
fi
if [[ -z "${STUDENT_EMAIL}" && -z "${CSV_FILE}" ]]; then
  echo "ERROR: provide either --student-email or --csv" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
BUILD_CACHE="$(mktemp -d)"
trap 'rm -rf "${BUILD_CACHE}"' EXIT

build_bins() {
  local goos="$1" goarch="$2" ext="$3"
  local dir="${BUILD_CACHE}/${goos}_${goarch}"
  if [[ -x "${dir}/moderator-agentd${ext}" ]]; then
    return
  fi
  mkdir -p "${dir}"
  echo "Compiling ${goos}/${goarch} binaries..."
  (
    cd "${AGENT_ROOT}"
    CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" go build -ldflags="-s -w" -o "${dir}/moderator-agentd${ext}" ./cmd/moderator-agentd
    CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" go build -ldflags="-s -w" -o "${dir}/moderator-tray${ext}" ./cmd/moderator-tray
  )
}

write_agent_yaml() {
  local dst="$1" email="$2" name="$3" data_dir="$4" sock_path="$5" iface="$6"
  cat > "${dst}" <<EOF
# Pre-configured Moderator Student Agent (auto-generated)
data_dir: ${data_dir}
status_socket_path: ${sock_path}
status_http_addr: "127.0.0.1:41900"
portal_url: "${PORTAL_URL}"
enroll_token: "${ENROLL_TOKEN}"
auto_install_ca: true
student_email: "${email}"
student_name: "${name}"
tunnel:
  interface_name: "${iface}"
  mtu: 1420
  keepalive_secs: 25
  manage_routes: true
EOF
}

sanitize_slug() {
  echo "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9._-]/_/g'
}

build_linux_deb() {
  local email="$1" name="$2" slug="$3"
  build_bins linux amd64 ""
  local pkg_dir="${BUILD_CACHE}/deb_${slug}"
  rm -rf "${pkg_dir}"
  mkdir -p \
    "${pkg_dir}/DEBIAN" \
    "${pkg_dir}/usr/local/bin" \
    "${pkg_dir}/etc/moderator-agent" \
    "${pkg_dir}/etc/systemd/system" \
    "${pkg_dir}/etc/xdg/autostart" \
    "${pkg_dir}/usr/local/share/ca-certificates"
  chmod 0755 "${pkg_dir}" "${pkg_dir}/DEBIAN"

  install -m 0755 "${BUILD_CACHE}/linux_amd64/moderator-agentd" "${pkg_dir}/usr/local/bin/moderator-agentd"
  install -m 0755 "${BUILD_CACHE}/linux_amd64/moderator-tray" "${pkg_dir}/usr/local/bin/moderator-tray"
  install -m 0644 "${AGENT_ROOT}/deploy/moderator-agentd.service" "${pkg_dir}/etc/systemd/system/moderator-agentd.service"
  install -m 0644 "${AGENT_ROOT}/deploy/moderator-tray.desktop" "${pkg_dir}/etc/xdg/autostart/moderator-tray.desktop"
  write_agent_yaml "${pkg_dir}/etc/moderator-agent/agent.yaml" "${email}" "${name}" "/var/lib/moderator-agent" "/run/moderator-agent/status.sock" "mod0"
  chmod 0600 "${pkg_dir}/etc/moderator-agent/agent.yaml"

  if [[ -n "${CA_CERT}" && -f "${CA_CERT}" ]]; then
    install -m 0644 "${CA_CERT}" "${pkg_dir}/usr/local/share/ca-certificates/moderator-ca.crt"
  fi

  cat > "${pkg_dir}/DEBIAN/control" <<EOF
Package: moderator-agent
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Depends: iproute2, ca-certificates, libnss3-tools, systemd, xdg-utils
Recommends: systemd-resolved
Maintainer: School District IT <it@school.local>
Description: Moderator School Web Filter Agent (pre-configured for ${email})
 Installs and auto-starts the Moderator virtual TUN daemon and desktop status
 bar indicator (Ubuntu, GNOME, KDE Plasma, COSMIC).
EOF

  cat > "${pkg_dir}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
# Avoid calling update-ca-certificates synchronously inside dpkg postinst:
# on Ubuntu 24.04 / Pop!_OS, ca-certificates-java enters a dpkg trigger cycle
# when update-ca-certificates runs while dpkg is active. Instead, schedule it
# via a transient systemd timer after dpkg exits (moderator-agentd also installs
# the CA automatically upon enrollment).
if [[ -f /usr/local/share/ca-certificates/moderator-ca.crt ]] && command -v update-ca-certificates >/dev/null 2>&1; then
  if command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemd-run --no-block --on-active=3s --quiet /usr/sbin/update-ca-certificates >/dev/null 2>&1 || true
  fi
fi
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload || true
  systemctl enable --now moderator-agentd.service || true
fi
# Launch status-bar tray immediately for any active graphical user session
if command -v loginctl >/dev/null 2>&1; then
  for uid in $(loginctl list-users --no-legend 2>/dev/null | awk '{print $1}'); do
    if [[ "${uid}" -ge 1000 && -S "/run/user/${uid}/bus" ]]; then
      user="$(id -nu "${uid}" 2>/dev/null || true)"
      if [[ -n "${user}" ]]; then
        su -s /bin/sh "${user}" -c "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/bus nohup /usr/local/bin/moderator-tray >/dev/null 2>&1 &" || true
      fi
    fi
  done
fi
exit 0
EOF
  chmod 0755 "${pkg_dir}/DEBIAN/postinst"

  cat > "${pkg_dir}/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -e
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl disable --now moderator-agentd.service || true
fi
pkill -x moderator-tray 2>/dev/null || true
exit 0
EOF
  chmod 0755 "${pkg_dir}/DEBIAN/prerm"

  local out_deb="${OUT_DIR}/moderator-agent_${VERSION}_${slug}_amd64.deb"
  dpkg-deb --build --root-owner-group "${pkg_dir}" "${out_deb}" >/dev/null
  echo "  [linux .deb]   ${out_deb}"
}

build_linux_rpm() {
  if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "  [linux .rpm]   skipped (install 'rpm' / 'rpm-build' to emit .rpm packages)"
    return
  fi
  local email="$1" name="$2" slug="$3"
  build_bins linux amd64 ""
  local topdir="${BUILD_CACHE}/rpm_${slug}"
  rm -rf "${topdir}"
  mkdir -p "${topdir}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

  install -m 0755 "${BUILD_CACHE}/linux_amd64/moderator-agentd" "${topdir}/SOURCES/moderator-agentd"
  install -m 0755 "${BUILD_CACHE}/linux_amd64/moderator-tray" "${topdir}/SOURCES/moderator-tray"
  install -m 0644 "${AGENT_ROOT}/deploy/moderator-agentd.service" "${topdir}/SOURCES/moderator-agentd.service"
  install -m 0644 "${AGENT_ROOT}/deploy/moderator-tray.desktop" "${topdir}/SOURCES/moderator-tray.desktop"
  write_agent_yaml "${topdir}/SOURCES/agent.yaml" "${email}" "${name}" "/var/lib/moderator-agent" "/run/moderator-agent/status.sock" "mod0"

  local ca_install="" ca_file=""
  if [[ -n "${CA_CERT}" && -f "${CA_CERT}" ]]; then
    install -m 0644 "${CA_CERT}" "${topdir}/SOURCES/moderator-ca.crt"
    ca_install="install -D -m 0644 %{_sourcedir}/moderator-ca.crt %{buildroot}/etc/pki/ca-trust/source/anchors/moderator-ca.crt"
    ca_file="/etc/pki/ca-trust/source/anchors/moderator-ca.crt"
  fi

  cat > "${topdir}/SPECS/moderator-agent.spec" <<EOF
Name:           moderator-agent
Version:        ${VERSION}
Release:        1
Summary:        Moderator School Web Filter Agent (${email})
License:        MIT
Requires:       iproute, ca-certificates, nss-tools, systemd, xdg-utils

%description
Installs and auto-starts the Moderator virtual TUN daemon and desktop status
bar indicator (Fedora, RHEL, Rocky, AlmaLinux, openSUSE).

%install
install -D -m 0755 %{_sourcedir}/moderator-agentd %{buildroot}/usr/local/bin/moderator-agentd
install -D -m 0755 %{_sourcedir}/moderator-tray %{buildroot}/usr/local/bin/moderator-tray
install -D -m 0600 %{_sourcedir}/agent.yaml %{buildroot}/etc/moderator-agent/agent.yaml
install -D -m 0644 %{_sourcedir}/moderator-agentd.service %{buildroot}/etc/systemd/system/moderator-agentd.service
install -D -m 0644 %{_sourcedir}/moderator-tray.desktop %{buildroot}/etc/xdg/autostart/moderator-tray.desktop
${ca_install}

%files
/usr/local/bin/moderator-agentd
/usr/local/bin/moderator-tray
%config(noreplace) /etc/moderator-agent/agent.yaml
/etc/systemd/system/moderator-agentd.service
/etc/xdg/autostart/moderator-tray.desktop
${ca_file}

%post
if command -v update-ca-trust >/dev/null 2>&1; then
  update-ca-trust extract >/dev/null 2>&1 || true
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable --now moderator-agentd.service || true
fi

%preun
if [ \$1 -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now moderator-agentd.service || true
fi
pkill -x moderator-tray 2>/dev/null || true
EOF

  rpmbuild --quiet --define "_topdir ${topdir}" -bb "${topdir}/SPECS/moderator-agent.spec"
  local built_rpm
  built_rpm="$(find "${topdir}/RPMS" -name '*.rpm' | head -n 1)"
  local out_rpm="${OUT_DIR}/moderator-agent-${VERSION}-${slug}.x86_64.rpm"
  cp "${built_rpm}" "${out_rpm}"
  echo "  [linux .rpm]   ${out_rpm}"
}

build_windows_zip() {
  local email="$1" name="$2" slug="$3"
  build_bins windows amd64 ".exe"
  local pkg_dir="${BUILD_CACHE}/win_${slug}"
  rm -rf "${pkg_dir}"
  mkdir -p "${pkg_dir}"

  cp "${BUILD_CACHE}/windows_amd64/moderator-agentd.exe" "${pkg_dir}/"
  cp "${BUILD_CACHE}/windows_amd64/moderator-tray.exe" "${pkg_dir}/"
  cp "${AGENT_ROOT}/deploy/install-windows.ps1" "${pkg_dir}/"
  write_agent_yaml "${pkg_dir}/agent.yaml" "${email}" "${name}" 'C:\ProgramData\ModeratorAgent' "" "Moderator"
  if [[ -n "${CA_CERT}" && -f "${CA_CERT}" ]]; then
    cp "${CA_CERT}" "${pkg_dir}/moderator-ca.crt"
  fi

  local out_zip="${OUT_DIR}/moderator-agent_${VERSION}_${slug}_windows_amd64.zip"
  rm -f "${out_zip}"
  (cd "${pkg_dir}" && zip -q -r "${out_zip}" .)
  echo "  [windows .zip] ${out_zip}"
}

build_macos_tar() {
  local email="$1" name="$2" slug="$3"
  build_bins darwin arm64 ""
  local pkg_dir="${BUILD_CACHE}/mac_${slug}"
  rm -rf "${pkg_dir}"
  mkdir -p "${pkg_dir}"

  install -m 0755 "${BUILD_CACHE}/darwin_arm64/moderator-agentd" "${pkg_dir}/moderator-agentd"
  install -m 0755 "${BUILD_CACHE}/darwin_arm64/moderator-tray" "${pkg_dir}/moderator-tray"
  install -m 0755 "${AGENT_ROOT}/deploy/install-macos.sh" "${pkg_dir}/install-macos.sh"
  install -m 0644 "${AGENT_ROOT}/deploy/com.school.moderator.agentd.plist" "${pkg_dir}/"
  install -m 0644 "${AGENT_ROOT}/deploy/com.school.moderator.tray.plist" "${pkg_dir}/"
  write_agent_yaml "${pkg_dir}/agent.yaml" "${email}" "${name}" "/Library/Application Support/ModeratorAgent" "/var/run/moderator-agent.sock" "utun"
  if [[ -n "${CA_CERT}" && -f "${CA_CERT}" ]]; then
    cp "${CA_CERT}" "${pkg_dir}/moderator-ca.crt"
  fi

  local out_tar="${OUT_DIR}/moderator-agent_${VERSION}_${slug}_macos_arm64.tar.gz"
  tar -czf "${out_tar}" -C "${pkg_dir}" .
  echo "  [macos .tar]   ${out_tar}"
}

package_one() {
  local email="$1" name="$2"
  local slug
  slug="$(sanitize_slug "${email}")"
  echo "Packaging pre-configured installers for ${email}..."
  case "${TARGET}" in
    all)
      build_linux_deb "${email}" "${name}" "${slug}"
      build_linux_rpm "${email}" "${name}" "${slug}"
      build_windows_zip "${email}" "${name}" "${slug}"
      build_macos_tar "${email}" "${name}" "${slug}"
      ;;
    deb|linux) build_linux_deb "${email}" "${name}" "${slug}" ;;
    rpm)       build_linux_rpm "${email}" "${name}" "${slug}" ;;
    windows)   build_windows_zip "${email}" "${name}" "${slug}" ;;
    macos)     build_macos_tar "${email}" "${name}" "${slug}" ;;
    *) echo "ERROR: unknown --target ${TARGET} (use all|deb|rpm|windows|macos)" >&2; exit 1 ;;
  esac
}

if [[ -n "${CSV_FILE}" ]]; then
  while IFS=, read -r email name _; do
    email="$(echo "${email}" | tr -d '\r' | xargs)"
    name="$(echo "${name:-}" | tr -d '\r' | xargs)"
    [[ -z "${email}" || "${email}" == \#* || "${email}" == "email" ]] && continue
    package_one "${email}" "${name}"
  done < "${CSV_FILE}"
else
  package_one "${STUDENT_EMAIL}" "${STUDENT_NAME}"
fi
