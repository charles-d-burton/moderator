package routes

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"runtime"
	"strings"
)

// Spec defines the virtual interface addressing and split-default routing to apply.
type Spec struct {
	InterfaceName string
	AddressCIDR   string
	EndpointIP    net.IP
	DNSServer     string
	MTU           int
}

// Manager applies and cleanly restores OS route table entries so all student
// traffic flows through the virtual TUN device while the WireGuard gateway
// endpoint itself bypasses the tunnel via the physical default gateway.
type Manager struct {
	logger       *slog.Logger
	applied      bool
	spec         Spec
	origGateway  string
	origDev      string
}

func NewManager(logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{logger: logger}
}

func (m *Manager) Apply(ctx context.Context, spec Spec) error {
	m.spec = spec
	switch runtime.GOOS {
	case "linux":
		return m.applyLinux(ctx, spec)
	case "darwin":
		return m.applyDarwin(ctx, spec)
	case "windows":
		return m.applyWindows(ctx, spec)
	default:
		return fmt.Errorf("unsupported OS %q for route management", runtime.GOOS)
	}
}

func (m *Manager) Restore() {
	if !m.applied {
		return
	}
	m.applied = false
	switch runtime.GOOS {
	case "linux":
		_ = exec.Command("ip", "-4", "route", "del", "0.0.0.0/1", "dev", m.spec.InterfaceName).Run()
		_ = exec.Command("ip", "-4", "route", "del", "128.0.0.0/1", "dev", m.spec.InterfaceName).Run()
		if m.spec.EndpointIP != nil {
			_ = exec.Command("ip", "-4", "route", "del", m.spec.EndpointIP.String()+"/32").Run()
		}
		if m.spec.DNSServer != "" {
			_ = exec.Command("resolvectl", "revert", m.spec.InterfaceName).Run()
		}
	case "darwin":
		_ = exec.Command("route", "-n", "delete", "-net", "0.0.0.0/1").Run()
		_ = exec.Command("route", "-n", "delete", "-net", "128.0.0.0/1").Run()
		if m.spec.EndpointIP != nil {
			_ = exec.Command("route", "-n", "delete", "-host", m.spec.EndpointIP.String()).Run()
		}
	case "windows":
		_ = exec.Command("route", "delete", "0.0.0.0", "mask", "128.0.0.0").Run()
		_ = exec.Command("route", "delete", "128.0.0.0", "mask", "128.0.0.0").Run()
		if m.spec.EndpointIP != nil {
			_ = exec.Command("route", "delete", m.spec.EndpointIP.String()).Run()
		}
	}
}

func (m *Manager) applyLinux(ctx context.Context, spec Spec) error {
	// Capture current physical default route for the gateway /32 bypass route.
	out, err := exec.CommandContext(ctx, "ip", "-4", "route", "show", "default").Output()
	if err == nil {
		fields := strings.Fields(string(out))
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "via" && m.origGateway == "" {
				m.origGateway = fields[i+1]
			}
			if fields[i] == "dev" && m.origDev == "" {
				m.origDev = fields[i+1]
			}
		}
	}

	// 1. Assign tunnel IP & bring virtual NIC up.
	if err := runCmd(ctx, "ip", "addr", "replace", spec.AddressCIDR, "dev", spec.InterfaceName); err != nil {
		return err
	}
	if err := runCmd(ctx, "ip", "link", "set", "dev", spec.InterfaceName, "mtu", fmt.Sprintf("%d", spec.MTU), "up"); err != nil {
		return err
	}

	// 2. Pin a /32 host route for the Moderator gateway endpoint via the physical NIC
	// so WireGuard UDP packets never loop into the TUN interface.
	if spec.EndpointIP != nil && m.origGateway != "" && m.origDev != "" {
		if err := runCmd(ctx, "ip", "-4", "route", "replace", spec.EndpointIP.String()+"/32", "via", m.origGateway, "dev", m.origDev); err != nil {
			return err
		}
	}

	// 3. Install split-default routes (0.0.0.0/1 + 128.0.0.0/1) — more specific than
	// 0.0.0.0/0 so all traffic routes through Moderator without deleting the physical default route!
	if err := runCmd(ctx, "ip", "-4", "route", "replace", "0.0.0.0/1", "dev", spec.InterfaceName); err != nil {
		return err
	}
	if err := runCmd(ctx, "ip", "-4", "route", "replace", "128.0.0.0/1", "dev", spec.InterfaceName); err != nil {
		return err
	}

	// 4. Point systemd-resolved DNS (Ubuntu, Pop!_OS/COSMIC, Fedora, Arch) at the gateway DNS filter.
	if spec.DNSServer != "" {
		if _, err := exec.LookPath("resolvectl"); err == nil {
			_ = runCmd(ctx, "resolvectl", "dns", spec.InterfaceName, spec.DNSServer)
			_ = runCmd(ctx, "resolvectl", "domain", spec.InterfaceName, "~.")
		}
	}

	m.applied = true
	return nil
}

func (m *Manager) applyDarwin(ctx context.Context, spec Spec) error {
	ipOnly := strings.Split(spec.AddressCIDR, "/")[0]
	peerIP := spec.DNSServer
	if peerIP == "" {
		peerIP = ipOnly
	}
	// Detect physical default gateway.
	if out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "gateway:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					m.origGateway = fields[1]
				}
			}
		}
	}
	if err := runCmd(ctx, "ifconfig", spec.InterfaceName, "inet", ipOnly, peerIP, "mtu", fmt.Sprintf("%d", spec.MTU), "up"); err != nil {
		return err
	}
	if spec.EndpointIP != nil && m.origGateway != "" {
		_ = runCmd(ctx, "route", "-n", "add", "-host", spec.EndpointIP.String(), m.origGateway)
	}
	if err := runCmd(ctx, "route", "-n", "add", "-net", "0.0.0.0/1", "-interface", spec.InterfaceName); err != nil {
		return err
	}
	if err := runCmd(ctx, "route", "-n", "add", "-net", "128.0.0.0/1", "-interface", spec.InterfaceName); err != nil {
		return err
	}
	m.applied = true
	return nil
}

func (m *Manager) applyWindows(ctx context.Context, spec Spec) error {
	ipOnly := strings.Split(spec.AddressCIDR, "/")[0]
	if err := runCmd(ctx, "netsh", "interface", "ip", "set", "address", "name="+spec.InterfaceName, "static", ipOnly, "255.255.255.255"); err != nil {
		return err
	}
	if spec.DNSServer != "" {
		_ = runCmd(ctx, "netsh", "interface", "ip", "set", "dns", "name="+spec.InterfaceName, "static", spec.DNSServer)
	}
	if err := runCmd(ctx, "route", "add", "0.0.0.0", "mask", "128.0.0.0", ipOnly, "metric", "5"); err != nil {
		return err
	}
	if err := runCmd(ctx, "route", "add", "128.0.0.0", "mask", "128.0.0.0", ipOnly, "metric", "5"); err != nil {
		return err
	}
	m.applied = true
	return nil
}

func runCmd(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
