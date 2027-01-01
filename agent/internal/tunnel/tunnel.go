package tunnel

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/charles-d-burton/moderator-agent/internal/agentcfg"
	"github.com/charles-d-burton/moderator-agent/internal/routes"
)

// Stats holds WireGuard tunnel telemetry read from wireguard-go UAPI.
type Stats struct {
	LastHandshake time.Time
	TxBytes       uint64
	RxBytes       uint64
	Connected     bool
}

// Manager owns the cross-platform virtual TUN interface, wireguard-go device,
// and OS split-default route configuration.
type Manager struct {
	cfg      agentcfg.TunnelConfig
	logger   *slog.Logger
	tunDev   tun.Device
	wgDev    *device.Device
	realName string
	routeMgr *routes.Manager
}

func NewManager(cfg agentcfg.TunnelConfig, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		cfg:    cfg,
		logger: logger,
	}
}

func (m *Manager) InterfaceName() string {
	if m.realName != "" {
		return m.realName
	}
	return m.cfg.InterfaceName
}

// Start creates the virtual TUN interface, configures WireGuard peering with
// the central Moderator Linux eBPF gateway, brings the interface up, and installs
// split-default routes (with a /32 bypass route to the gateway so traffic never loops).
func (m *Manager) Start(ctx context.Context) error {
	if m.cfg.GatewayPublicKey == "" || m.cfg.GatewayEndpoint == "" || m.cfg.AddressCIDR == "" {
		return fmt.Errorf("tunnel requires gateway_public_key, gateway_endpoint, and address_cidr (run --enroll first)")
	}

	mtu := m.cfg.MTU
	if mtu <= 0 {
		mtu = 1420
	}

	tdev, err := tun.CreateTUN(m.cfg.InterfaceName, mtu)
	if err != nil {
		return fmt.Errorf("create virtual TUN device %q (requires root/Administrator): %w", m.cfg.InterfaceName, err)
	}
	realName, err := tdev.Name()
	if err != nil {
		_ = tdev.Close()
		return fmt.Errorf("get TUN device name: %w", err)
	}
	m.tunDev = tdev
	m.realName = realName

	wgLogger := &device.Logger{
		Verbosef: func(format string, args ...any) {},
		Errorf:   func(format string, args ...any) { m.logger.Error(fmt.Sprintf(format, args...)) },
	}
	wgDev := device.NewDevice(tdev, conn.NewDefaultBind(), wgLogger)
	m.wgDev = wgDev

	uapi, endpointIP, err := m.buildUAPIConfig()
	if err != nil {
		_ = m.Close()
		return err
	}
	if err := wgDev.IpcSet(uapi); err != nil {
		_ = m.Close()
		return fmt.Errorf("configure WireGuard device: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		_ = m.Close()
		return fmt.Errorf("bring WireGuard device up: %w", err)
	}

	if m.cfg.ManageRoutes {
		m.routeMgr = routes.NewManager(m.logger)
		if err := m.routeMgr.Apply(ctx, routes.Spec{
			InterfaceName: realName,
			AddressCIDR:   m.cfg.AddressCIDR,
			AddressCIDR6:  m.cfg.AddressCIDR6,
			EndpointIP:    endpointIP,
			DNSServer:     m.cfg.DNSServer,
			DNSServer6:    m.cfg.DNSServer6,
			MTU:           mtu,
		}); err != nil {
			_ = m.Close()
			return fmt.Errorf("configure OS route table for %s: %w", realName, err)
		}
	}

	m.logger.Info("virtual TUN WireGuard tunnel active",
		"interface", realName,
		"address", m.cfg.AddressCIDR,
		"address6", m.cfg.AddressCIDR6,
		"gateway", m.cfg.GatewayEndpoint,
	)
	return nil
}

func (m *Manager) buildUAPIConfig() (string, net.IP, error) {
	privHex, err := agentcfg.Base64KeyToHex(m.cfg.PrivateKeyBase64)
	if err != nil {
		return "", nil, fmt.Errorf("private key: %w", err)
	}
	peerHex, err := agentcfg.Base64KeyToHex(m.cfg.GatewayPublicKey)
	if err != nil {
		return "", nil, fmt.Errorf("gateway public key: %w", err)
	}

	host, port, err := net.SplitHostPort(m.cfg.GatewayEndpoint)
	if err != nil {
		return "", nil, fmt.Errorf("invalid gateway_endpoint %q (want host:port): %w", m.cfg.GatewayEndpoint, err)
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", nil, fmt.Errorf("resolve gateway endpoint %q: %w", host, err)
	}
	var resolved net.IP
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			resolved = v4
			break
		}
	}
	if resolved == nil {
		resolved = ips[0]
	}

	keepalive := m.cfg.KeepaliveSecs
	if keepalive <= 0 {
		keepalive = 25
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	fmt.Fprintf(&b, "replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", peerHex)
	fmt.Fprintf(&b, "endpoint=%s\n", net.JoinHostPort(resolved.String(), port))
	fmt.Fprintf(&b, "allowed_ip=0.0.0.0/0\n")
	fmt.Fprintf(&b, "allowed_ip=::/0\n")
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", keepalive)
	return b.String(), resolved, nil
}

// Stats queries wireguard-go's UAPI for handshake freshness and byte counters.
func (m *Manager) Stats() Stats {
	if m.wgDev == nil {
		return Stats{}
	}
	raw, err := m.wgDev.IpcGet()
	if err != nil {
		return Stats{}
	}
	var st Stats
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "last_handshake_time_sec":
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
				st.LastHandshake = time.Unix(sec, 0).UTC()
			}
		case "tx_bytes":
			st.TxBytes, _ = strconv.ParseUint(v, 10, 64)
		case "rx_bytes":
			st.RxBytes, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	// WireGuard handshakes rekey every ~120s; treat handshake within 3m as active.
	if !st.LastHandshake.IsZero() && time.Since(st.LastHandshake) < 3*time.Minute {
		st.Connected = true
	}
	return st
}

func (m *Manager) Close() error {
	if m.routeMgr != nil {
		m.routeMgr.Restore()
		m.routeMgr = nil
	}
	if m.wgDev != nil {
		m.wgDev.Close()
		m.wgDev = nil
	}
	if m.tunDev != nil {
		_ = m.tunDev.Close()
		m.tunDev = nil
	}
	return nil
}
