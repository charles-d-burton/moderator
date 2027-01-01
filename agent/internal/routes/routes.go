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

// Spec defines the virtual interface dual-stack addressing and split-default routing to apply.
type Spec struct {
	InterfaceName string
	AddressCIDR   string
	AddressCIDR6  string
	EndpointIP    net.IP
	DNSServer     string
	DNSServer6    string
	MTU           int
}

// Manager applies and cleanly restores OS dual-stack (IPv4 + IPv6) route table
// entries so all student traffic flows through the virtual TUN device while the
// WireGuard gateway endpoint itself bypasses the tunnel via the physical default gateway.
type Manager struct {
	logger       *slog.Logger
	applied      bool
	spec         Spec
	origGateway  string
	origDev      string
	origGateway6 string
	origDev6     string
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
		_ = exec.Command("ip", "-6", "route", "del", "::/1", "dev", m.spec.InterfaceName).Run()
		_ = exec.Command("ip", "-6", "route", "del", "8000::/1", "dev", m.spec.InterfaceName).Run()
		if m.spec.EndpointIP != nil {
			if m.spec.EndpointIP.To4() != nil {
				_ = exec.Command("ip", "-4", "route", "del", m.spec.EndpointIP.String()+"/32").Run()
			} else {
				_ = exec.Command("ip", "-6", "route", "del", m.spec.EndpointIP.String()+"/128").Run()
			}
		}
		if m.spec.DNSServer != "" || m.spec.DNSServer6 != "" {
			_ = exec.Command("resolvectl", "revert", m.spec.InterfaceName).Run()
		}
	case "darwin":
		_ = exec.Command("route", "-n", "delete", "-net", "0.0.0.0/1").Run()
		_ = exec.Command("route", "-n", "delete", "-net", "128.0.0.0/1").Run()
		_ = exec.Command("route", "-n", "delete", "-inet6", "::/1").Run()
		_ = exec.Command("route", "-n", "delete", "-inet6", "8000::/1").Run()
		if m.spec.EndpointIP != nil {
			if m.spec.EndpointIP.To4() != nil {
				_ = exec.Command("route", "-n", "delete", "-host", m.spec.EndpointIP.String()).Run()
			} else {
				_ = exec.Command("route", "-n", "delete", "-inet6", "-host", m.spec.EndpointIP.String()).Run()
			}
		}
	case "windows":
		_ = exec.Command("route", "delete", "0.0.0.0", "mask", "128.0.0.0").Run()
		_ = exec.Command("route", "delete", "128.0.0.0", "mask", "128.0.0.0").Run()
		_ = exec.Command("netsh", "interface", "ipv6", "delete", "route", "::/1", m.spec.InterfaceName).Run()
		_ = exec.Command("netsh", "interface", "ipv6", "delete", "route", "8000::/1", m.spec.InterfaceName).Run()
		if m.spec.EndpointIP != nil {
			_ = exec.Command("route", "delete", m.spec.EndpointIP.String()).Run()
		}
	}
}

func (m *Manager) applyLinux(ctx context.Context, spec Spec) error {
	// Capture current physical IPv4 & IPv6 default routes for gateway bypass routes.
	if out, err := exec.CommandContext(ctx, "ip", "-4", "route", "show", "default").Output(); err == nil {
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
	if out, err := exec.CommandContext(ctx, "ip", "-6", "route", "show", "default").Output(); err == nil {
		fields := strings.Fields(string(out))
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "via" && m.origGateway6 == "" {
				m.origGateway6 = fields[i+1]
			}
			if fields[i] == "dev" && m.origDev6 == "" {
				m.origDev6 = fields[i+1]
			}
		}
	}

	// 1. Assign IPv4 + IPv6 tunnel addresses & bring virtual NIC up.
	if err := runCmd(ctx, "ip", "addr", "replace", spec.AddressCIDR, "dev", spec.InterfaceName); err != nil {
		return err
	}
	if spec.AddressCIDR6 != "" {
		if err := runCmd(ctx, "ip", "-6", "addr", "replace", spec.AddressCIDR6, "dev", spec.InterfaceName); err != nil {
			m.logger.Warn("IPv6 tunnel address skipped (host may have IPv6 disabled)", "addr6", spec.AddressCIDR6, "err", err)
		}
	}
	if err := runCmd(ctx, "ip", "link", "set", "dev", spec.InterfaceName, "mtu", fmt.Sprintf("%d", spec.MTU), "up"); err != nil {
		return err
	}

	// 2. Pin a host bypass route (/32 or /128) for the Moderator gateway endpoint via the
	// physical NIC so WireGuard UDP packets never loop into the TUN interface.
	// Inspect `ip route get <endpoint>` first so same-LAN gateways route directly on-link
	// (avoiding router hairpins), while remote gateways route via the physical default gateway.
	if spec.EndpointIP != nil {
		if spec.EndpointIP.To4() != nil {
			gw, dev := resolveLinuxRoute(ctx, "-4", spec.EndpointIP.String(), m.origGateway, m.origDev)
			if dev != "" {
				if gw != "" {
					if err := runCmd(ctx, "ip", "-4", "route", "replace", spec.EndpointIP.String()+"/32", "via", gw, "dev", dev); err != nil {
						return err
					}
				} else {
					if err := runCmd(ctx, "ip", "-4", "route", "replace", spec.EndpointIP.String()+"/32", "dev", dev); err != nil {
						return err
					}
				}
			}
		} else {
			gw6, dev6 := resolveLinuxRoute(ctx, "-6", spec.EndpointIP.String(), m.origGateway6, m.origDev6)
			if dev6 != "" {
				if gw6 != "" {
					_ = runCmd(ctx, "ip", "-6", "route", "replace", spec.EndpointIP.String()+"/128", "via", gw6, "dev", dev6)
				} else {
					_ = runCmd(ctx, "ip", "-6", "route", "replace", spec.EndpointIP.String()+"/128", "dev", dev6)
				}
			}
		}
	}

	// 3. Install IPv4 split-default routes (0.0.0.0/1 + 128.0.0.0/1).
	if err := runCmd(ctx, "ip", "-4", "route", "replace", "0.0.0.0/1", "dev", spec.InterfaceName); err != nil {
		return err
	}
	if err := runCmd(ctx, "ip", "-4", "route", "replace", "128.0.0.0/1", "dev", spec.InterfaceName); err != nil {
		return err
	}

	// 4. Install IPv6 split-default routes (::/1 + 8000::/1) so IPv6 traffic routes
	// through Moderator's dual-stack tunnel instead of leaking around the filter!
	if spec.AddressCIDR6 != "" {
		_ = runCmd(ctx, "ip", "-6", "route", "replace", "::/1", "dev", spec.InterfaceName)
		_ = runCmd(ctx, "ip", "-6", "route", "replace", "8000::/1", "dev", spec.InterfaceName)
	}

	// 5. Point systemd-resolved DNS (Ubuntu, Pop!_OS/COSMIC, Fedora, Arch) at the gateway DNS filter.
	var dnsArgs []string
	if spec.DNSServer != "" {
		dnsArgs = append(dnsArgs, spec.DNSServer)
	}
	if spec.DNSServer6 != "" {
		dnsArgs = append(dnsArgs, spec.DNSServer6)
	}
	if len(dnsArgs) > 0 {
		if _, err := exec.LookPath("resolvectl"); err == nil {
			args := append([]string{"dns", spec.InterfaceName}, dnsArgs...)
			_ = runCmd(ctx, "resolvectl", args...)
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
	if spec.AddressCIDR6 != "" {
		ip6Only := strings.Split(spec.AddressCIDR6, "/")[0]
		_ = runCmd(ctx, "ifconfig", spec.InterfaceName, "inet6", ip6Only, "prefixlen", "128", "alias")
	}
	if spec.EndpointIP != nil && m.origGateway != "" {
		if spec.EndpointIP.To4() != nil {
			_ = runCmd(ctx, "route", "-n", "add", "-host", spec.EndpointIP.String(), m.origGateway)
		}
	}
	if err := runCmd(ctx, "route", "-n", "add", "-net", "0.0.0.0/1", "-interface", spec.InterfaceName); err != nil {
		return err
	}
	if err := runCmd(ctx, "route", "-n", "add", "-net", "128.0.0.0/1", "-interface", spec.InterfaceName); err != nil {
		return err
	}
	if spec.AddressCIDR6 != "" {
		_ = runCmd(ctx, "route", "-n", "add", "-inet6", "::/1", "-interface", spec.InterfaceName)
		_ = runCmd(ctx, "route", "-n", "add", "-inet6", "8000::/1", "-interface", spec.InterfaceName)
	}
	m.applied = true
	return nil
}

func (m *Manager) applyWindows(ctx context.Context, spec Spec) error {
	ipOnly := strings.Split(spec.AddressCIDR, "/")[0]
	if err := runCmd(ctx, "netsh", "interface", "ip", "set", "address", "name="+spec.InterfaceName, "static", ipOnly, "255.255.255.255"); err != nil {
		return err
	}
	if spec.AddressCIDR6 != "" {
		ip6Only := strings.Split(spec.AddressCIDR6, "/")[0]
		_ = runCmd(ctx, "netsh", "interface", "ipv6", "set", "address", "interface="+spec.InterfaceName, "address="+ip6Only+"/128")
	}
	if spec.DNSServer != "" {
		_ = runCmd(ctx, "netsh", "interface", "ip", "set", "dns", "name="+spec.InterfaceName, "static", spec.DNSServer)
	}
	if spec.DNSServer6 != "" {
		_ = runCmd(ctx, "netsh", "interface", "ipv6", "set", "dnsservers", "name="+spec.InterfaceName, "source=static", "address="+spec.DNSServer6, "validate=no")
	}
	if err := runCmd(ctx, "route", "add", "0.0.0.0", "mask", "128.0.0.0", ipOnly, "metric", "5"); err != nil {
		return err
	}
	if err := runCmd(ctx, "route", "add", "128.0.0.0", "mask", "128.0.0.0", ipOnly, "metric", "5"); err != nil {
		return err
	}
	if spec.AddressCIDR6 != "" {
		_ = runCmd(ctx, "netsh", "interface", "ipv6", "add", "route", "::/1", spec.InterfaceName, "metric=5")
		_ = runCmd(ctx, "netsh", "interface", "ipv6", "add", "route", "8000::/1", spec.InterfaceName, "metric=5")
	}
	m.applied = true
	return nil
}

func resolveLinuxRoute(ctx context.Context, family, ipStr, fallbackGW, fallbackDev string) (gw, dev string) {
	out, err := exec.CommandContext(ctx, "ip", family, "route", "get", ipStr).Output()
	if err != nil {
		return fallbackGW, fallbackDev
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" && gw == "" {
			gw = fields[i+1]
		}
		if fields[i] == "dev" && dev == "" {
			dev = fields[i+1]
		}
	}
	if dev == "" {
		return fallbackGW, fallbackDev
	}
	return gw, dev
}

func runCmd(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
