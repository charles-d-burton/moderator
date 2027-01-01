package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/charles-d-burton/moderator-agent/internal/agentcfg"
	"github.com/charles-d-burton/moderator-agent/internal/cainstall"
	"github.com/charles-d-burton/moderator-agent/internal/enroll"
	"github.com/charles-d-burton/moderator-agent/internal/statusipc"
	"github.com/charles-d-burton/moderator-agent/internal/tunnel"
)

func main() {
	var (
		configPath   = flag.String("config", "", "Path to agent.yaml (default: /etc/moderator-agent/agent.yaml or local)")
		enrollURL    = flag.String("enroll-url", "", "Moderator server URL for device enrollment (overrides config.portal_url)")
		enrollToken  = flag.String("enroll-token", "", "District MDM enrollment token (overrides config.enroll_token)")
		studentEmail = flag.String("student-email", "", "Student email to bind to this device")
		portalURL    = flag.String("portal-url", "", "Override Moderator portal URL")
		dryRun       = flag.Bool("dry-run", false, "Run status IPC without creating a TUN device (for testing the tray UI locally)")
		sockPath     = flag.String("status-socket", "", "Override read-only Unix status socket path")
		httpAddr     = flag.String("status-http", "", "Override read-only loopback HTTP status address")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := agentcfg.Load(*configPath)
	if err != nil {
		logger.Error("failed loading agent config", "err", err)
		os.Exit(1)
	}
	if *sockPath != "" {
		cfg.StatusSocketPath = *sockPath
	}
	if *httpAddr != "" {
		cfg.StatusHTTPAddr = *httpAddr
	}
	if *studentEmail != "" {
		cfg.StudentEmail = *studentEmail
	}
	if *portalURL != "" {
		cfg.PortalURL = *portalURL
	}
	if *enrollURL != "" {
		cfg.PortalURL = *enrollURL
	}
	if *enrollToken != "" {
		cfg.EnrollToken = *enrollToken
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Start read-only local status IPC server immediately so the tray icon shows status right away.
	ipcSrv := statusipc.NewServer(cfg.StatusSocketPath, cfg.StatusHTTPAddr)
	if err := ipcSrv.Start(ctx); err != nil {
		logger.Error("failed starting status IPC server", "err", err)
		os.Exit(1)
	}
	defer ipcSrv.Close()
	logger.Info("agent status IPC active", "socket", cfg.StatusSocketPath, "http", cfg.StatusHTTPAddr)

	baseSnap := func(state statusipc.State, configState, detail string) statusipc.Snapshot {
		return statusipc.Snapshot{
			State:         state,
			ConfigState:   configState,
			ConfigPath:    *configPath,
			Detail:        detail,
			StudentEmail:  cfg.StudentEmail,
			StudentName:   cfg.StudentName,
			DeviceName:    cfg.DeviceName,
			InterfaceName: cfg.Tunnel.InterfaceName,
			TunnelIP:      cfg.Tunnel.AddressCIDR,
			TunnelIP6:     cfg.Tunnel.AddressCIDR6,
			DNSServer:     cfg.Tunnel.DNSServer,
			DNSServer6:    cfg.Tunnel.DNSServer6,
			Gateway:       cfg.Tunnel.GatewayEndpoint,
			PortalURL:     cfg.PortalURL,
			RoutesManaged: cfg.Tunnel.ManageRoutes,
			CAInstalled:   detectCAInstalled(cfg.DataDir),
			MTU:           cfg.Tunnel.MTU,
		}
	}

	if *dryRun {
		s := baseSnap(statusipc.StateActive, "Dry-Run Preview", "Protected via Moderator Gateway (dry-run preview)")
		s.TunnelIP = "10.100.0.42/32"
		s.TunnelIP6 = "fd00:100::0:42/128"
		s.DNSServer = "10.100.0.1"
		s.DNSServer6 = "fd00:100::1"
		s.Gateway = "gateway.school.local:51820"
		s.LastHandshake = time.Now().UTC()
		s.HeartbeatOK = true
		s.LastHeartbeat = time.Now().UTC()
		ipcSrv.Update(s)
		logger.Info("running in --dry-run mode; launch moderator-tray to inspect the status bar icon")
		<-ctx.Done()
		return
	}

	// Zero-touch first-boot enrollment: if a pre-configured package provided portal_url +
	// enroll_token + student_email (and tunnel isn't enrolled yet), retry until network is ready,
	// install the School Root CA, and persist the assigned tunnel config automatically.
	enrollClient := enroll.NewClient()
	needsEnroll := cfg.Tunnel.AddressCIDR == "" || cfg.Tunnel.GatewayPublicKey == "" || cfg.Tunnel.GatewayEndpoint == ""
	if needsEnroll && cfg.PortalURL != "" && cfg.EnrollToken != "" {
		if err := autoEnrollLoop(ctx, logger, enrollClient, ipcSrv, cfg, *configPath); err != nil {
			logger.Error("enrollment aborted", "err", err)
			return
		}
	} else if needsEnroll {
		s := baseSnap(statusipc.StateInactive, "Unconfigured", "Missing gateway config or enrollment token")
		s.LastError = "Set portal_url + enroll_token or enroll via --enroll-url"
		ipcSrv.Update(s)
	} else if cfg.AutoInstallCA {
		// Ensure browser trust stores (Firefox policy / Chrome NSS) stay synced even after restarts.
		for _, p := range []string{
			filepath.Join(cfg.DataDir, "moderator-ca.crt"),
			"/usr/local/share/ca-certificates/moderator-ca.crt",
		} {
			if pemBytes, rerr := os.ReadFile(p); rerr == nil && len(pemBytes) > 0 {
				_ = cainstall.InstallRootCA(cfg.DataDir, pemBytes)
				break
			}
		}
	}

	// Start virtual TUN WireGuard interface and configure split-default OS routes.
	tunMgr := tunnel.NewManager(cfg.Tunnel, logger)
	if err := tunMgr.Start(ctx); err != nil {
		s := baseSnap(statusipc.StateInactive, "Tunnel Error", "Tunnel setup failed")
		s.LastError = err.Error()
		ipcSrv.Update(s)
		logger.Error("failed starting WireGuard TUN tunnel", "err", err)
		os.Exit(1)
	}
	defer tunMgr.Close()

	// Monitor WireGuard handshake freshness + send periodic server heartbeats.
	pollTicker := time.NewTicker(3 * time.Second)
	defer pollTicker.Stop()
	hbTicker := time.NewTicker(30 * time.Second)
	defer hbTicker.Stop()

	var (
		heartbeatOK   bool
		lastHeartbeat time.Time
		lastErr       string
	)

	updateStatus := func() {
		st := tunMgr.Stats()
		state := statusipc.StateConnecting
		cfgState := "Enrolled (Connecting)"
		detail := "Establishing encrypted tunnel to school gateway..."
		if st.Connected {
			state = statusipc.StateActive
			cfgState = "Enrolled & Active"
			detail = "Protected via Moderator Gateway"
		}
		s := baseSnap(state, cfgState, detail)
		s.InterfaceName = tunMgr.InterfaceName()
		s.LastHandshake = st.LastHandshake
		s.TxBytes = st.TxBytes
		s.RxBytes = st.RxBytes
		s.HeartbeatOK = heartbeatOK
		s.LastHeartbeat = lastHeartbeat
		s.LastError = lastErr
		ipcSrv.Update(s)
	}

	sendHeartbeat := func() {
		if cfg.PortalURL == "" || cfg.Tunnel.PublicKeyBase64 == "" {
			return
		}
		if err := enrollClient.Heartbeat(ctx, cfg.PortalURL, cfg.Tunnel.PublicKeyBase64); err != nil {
			heartbeatOK = false
			lastErr = "Portal heartbeat: " + err.Error()
		} else {
			heartbeatOK = true
			lastHeartbeat = time.Now().UTC()
			lastErr = ""
		}
		updateStatus()
	}

	updateStatus()
	sendHeartbeat()

	for {
		select {
		case <-ctx.Done():
			ipcSrv.Update(baseSnap(statusipc.StateInactive, "Stopped", "Shutting down"))
			return
		case <-pollTicker.C:
			updateStatus()
		case <-hbTicker.C:
			sendHeartbeat()
		}
	}
}

func detectCAInstalled(dataDir string) bool {
	for _, p := range []string{
		"/usr/local/share/ca-certificates/moderator-ca.crt",
		"/etc/pki/ca-trust/source/anchors/moderator-ca.crt",
		filepath.Join(dataDir, "moderator-ca.crt"),
	} {
		if st, err := os.Stat(p); err == nil && st.Size() > 0 {
			return true
		}
	}
	return false
}

func autoEnrollLoop(
	ctx context.Context,
	logger *slog.Logger,
	client *enroll.Client,
	ipcSrv *statusipc.Server,
	cfg *agentcfg.Config,
	configPath string,
) error {
	backoff := 2 * time.Second
	lastErr := ""
	for {
		ipcSrv.Update(statusipc.Snapshot{
			State:         statusipc.StateConnecting,
			ConfigState:   "Enrolling…",
			ConfigPath:    configPath,
			Detail:        "Enrolling student device with school gateway...",
			StudentEmail:  cfg.StudentEmail,
			StudentName:   cfg.StudentName,
			DeviceName:    cfg.DeviceName,
			InterfaceName: cfg.Tunnel.InterfaceName,
			PortalURL:     cfg.PortalURL,
			RoutesManaged: cfg.Tunnel.ManageRoutes,
			CAInstalled:   detectCAInstalled(cfg.DataDir),
			MTU:           cfg.Tunnel.MTU,
			LastError:     lastErr,
		})

		res, err := client.Enroll(ctx, cfg.PortalURL, enroll.EnrollRequest{
			EnrollToken:  cfg.EnrollToken,
			StudentEmail: cfg.StudentEmail,
			DeviceName:   cfg.DeviceName,
			PublicKey:    cfg.Tunnel.PublicKeyBase64,
		})
		if err == nil {
			if res.PortalURL != "" {
				cfg.PortalURL = res.PortalURL
			}
			cfg.Tunnel.AddressCIDR = res.TunnelIP
			cfg.Tunnel.AddressCIDR6 = res.TunnelIP6
			cfg.Tunnel.DNSServer = res.DNSServer
			cfg.Tunnel.DNSServer6 = res.DNSServer6
			cfg.Tunnel.GatewayPublicKey = res.GatewayPublicKey
			cfg.Tunnel.GatewayEndpoint = res.GatewayEndpoint
			// Clear the one-time enrollment token after persisting assigned tunnel config.
			cfg.EnrollToken = ""

			if cfg.AutoInstallCA && res.CACertPEM != "" {
				if cerr := cainstall.InstallRootCA(cfg.DataDir, []byte(res.CACertPEM)); cerr != nil {
					logger.Warn("could not install Root CA into OS trust store", "err", cerr)
				} else {
					logger.Info("installed School Root CA into OS trust store")
				}
			}
			if configPath != "" {
				if serr := cfg.Save(configPath); serr != nil {
					logger.Warn("could not save enrolled agent.yaml", "path", configPath, "err", serr)
				}
			}
			logger.Info("zero-touch device enrollment completed",
				"student", cfg.StudentEmail,
				"tunnel_ip", cfg.Tunnel.AddressCIDR,
				"tunnel_ip6", cfg.Tunnel.AddressCIDR6,
				"gateway", cfg.Tunnel.GatewayEndpoint,
			)
			return nil
		}

		lastErr = err.Error()
		logger.Warn("waiting to enroll device with Moderator server", "url", cfg.PortalURL, "retry_in", backoff, "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
	}
}
