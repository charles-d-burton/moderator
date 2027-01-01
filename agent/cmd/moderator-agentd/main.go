package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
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

	if *dryRun {
		ipcSrv.Update(statusipc.Snapshot{
			State:         statusipc.StateActive,
			Detail:        "Protected via Moderator Gateway (dry-run preview)",
			StudentEmail:  cfg.StudentEmail,
			InterfaceName: cfg.Tunnel.InterfaceName,
			TunnelIP:      "10.100.0.42/32",
			Gateway:       "gateway.school.local:51820",
			PortalURL:     cfg.PortalURL,
		})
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
	}

	// Start virtual TUN WireGuard interface and configure split-default OS routes.
	tunMgr := tunnel.NewManager(cfg.Tunnel, logger)
	if err := tunMgr.Start(ctx); err != nil {
		ipcSrv.Update(statusipc.Snapshot{
			State:        statusipc.StateInactive,
			Detail:       "Tunnel setup failed: " + err.Error(),
			StudentEmail: cfg.StudentEmail,
			PortalURL:    cfg.PortalURL,
		})
		logger.Error("failed starting WireGuard TUN tunnel", "err", err)
		os.Exit(1)
	}
	defer tunMgr.Close()

	// Monitor WireGuard handshake freshness + send periodic server heartbeats.
	pollTicker := time.NewTicker(3 * time.Second)
	defer pollTicker.Stop()
	hbTicker := time.NewTicker(30 * time.Second)
	defer hbTicker.Stop()

	updateStatus := func() {
		st := tunMgr.Stats()
		state := statusipc.StateConnecting
		detail := "Establishing encrypted tunnel to school gateway..."
		if st.Connected {
			state = statusipc.StateActive
			detail = "Protected via Moderator Gateway"
		}
		ipcSrv.Update(statusipc.Snapshot{
			State:         state,
			Detail:        detail,
			StudentEmail:  cfg.StudentEmail,
			InterfaceName: tunMgr.InterfaceName(),
			TunnelIP:      cfg.Tunnel.AddressCIDR,
			Gateway:       cfg.Tunnel.GatewayEndpoint,
			PortalURL:     cfg.PortalURL,
			LastHandshake: st.LastHandshake,
			TxBytes:       st.TxBytes,
			RxBytes:       st.RxBytes,
		})
	}
	updateStatus()

	for {
		select {
		case <-ctx.Done():
			ipcSrv.Update(statusipc.Snapshot{State: statusipc.StateInactive, Detail: "Shutting down"})
			return
		case <-pollTicker.C:
			updateStatus()
		case <-hbTicker.C:
			if cfg.PortalURL != "" && cfg.Tunnel.PublicKeyBase64 != "" {
				_ = enrollClient.Heartbeat(ctx, cfg.PortalURL, cfg.Tunnel.PublicKeyBase64)
			}
		}
	}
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
	for {
		ipcSrv.Update(statusipc.Snapshot{
			State:        statusipc.StateConnecting,
			Detail:       "Enrolling student device with school gateway...",
			StudentEmail: cfg.StudentEmail,
			PortalURL:    cfg.PortalURL,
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
				"gateway", cfg.Tunnel.GatewayEndpoint,
			)
			return nil
		}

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
