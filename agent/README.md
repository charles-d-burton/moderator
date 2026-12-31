# Moderator Endpoint Agent (`moderator-agentd` + `moderator-tray`)

Completely standalone Go module (`github.com/charles-d-burton/moderator-agent`) sharing **zero code** with the central Moderator server.

## Architecture

1. **`moderator-agentd` (Privileged Daemon — systemd / LaunchDaemon / Windows Service)**
   - Creates a virtual TUN device (`mod0` on Linux, `utun` on macOS, `Moderator` WinTUN on Windows) using `wireguard-go`.
   - Enrolls with the central Moderator server (`POST /api/agents/enroll`) to receive a fixed per-student tunnel IP (`10.100.x.y/32`), WireGuard gateway peer config, DNS server IP, and School Root CA.
   - Configures OS split-default routes (`0.0.0.0/1` + `128.0.0.0/1`) plus a `/32` bypass route to the gateway endpoint so all student traffic routes through the central Linux Moderator eBPF gateway—whether at school or at home.
   - Exposes a **read-only** local status IPC socket (`/run/moderator-agent/status.sock` + `127.0.0.1:41900`).

2. **`moderator-tray` (Unprivileged Desktop Status Bar App)**
   - Connects to `moderator-agentd`'s read-only status socket and displays a live color-coded shield icon:
     - **Green:** Active (Protected)
     - **Amber:** Connecting / Reconnecting
     - **Red:** Inactive (service stopped)
   - **Linux:** Pure-Go D-Bus **`org.kde.StatusNotifierItem` + `com.canonical.dbusmenu`** (zero CGo, zero GTK/Qt deps) with embedded ARGB32 shield pixmaps and automatic `StatusNotifierWatcher` restart recovery — works natively on **Ubuntu**, **GNOME** (with AppIndicator), **KDE Plasma (X11 & Wayland)**, and **System76 COSMIC**.
   - **Tamper-resistant:** Runs unprivileged with no Quit/Disable menu action; students cannot stop `moderator-agentd`.

## Build Pre-Configured Auto-Starting Student Packages (`.deb`, Windows `.zip`, macOS `.tar.gz`)

Generate zero-touch installers pre-configured with a student's email, portal URL, MDM enrollment token, and School Root CA — each package automatically installs the Root CA, starts `moderator-agentd` on install & boot, and starts `moderator-tray` on install & desktop login:

```bash
cd agent
./scripts/package-student.sh \
  --student-email alice@school.edu \
  --student-name "Alice Smith" \
  --portal-url https://moderator.school.edu \
  --enroll-token "YOUR_MDM_TOKEN" \
  --ca-cert ../data/ca/moderator-ca.crt \
  --target all
```

Or generate packages for an entire class/school from a CSV (`email,name`):
```bash
./scripts/package-student.sh --csv students.csv --portal-url https://moderator.school.edu --enroll-token "YOUR_MDM_TOKEN" --target deb
```

## Build & Local Tray Preview

```bash
cd agent
make build
make test

# Preview the status bar icon right now on Ubuntu / GNOME / KDE / COSMIC (no root needed!):
./bin/moderator-agentd --dry-run --status-socket /tmp/mod.sock --student-email alice@school.edu --portal-url http://localhost:9090 &
./bin/moderator-tray --status-socket /tmp/mod.sock
```
