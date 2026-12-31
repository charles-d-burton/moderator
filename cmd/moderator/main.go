package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/dashboard"
	"github.com/charles-d-burton/moderator/internal/dnsfilter"
	"github.com/charles-d-burton/moderator/internal/ebpfctrl"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/proxy"
	"github.com/charles-d-burton/moderator/internal/store"
)

func main() {
	var (
		configPath    = flag.String("config", "", "Path to YAML config file (uses defaults if omitted)")
		noSync        = flag.Bool("no-sync", false, "Skip initial online Hagezi blocklist sync")
		enableEBPF    = flag.Bool("ebpf", false, "Enable Linux XDP/TC eBPF fast-path (overrides config)")
		ebpfIface     = flag.String("iface", "", "Network interface for eBPF attachment (overrides config)")
		proxyAddr     = flag.String("proxy-addr", "", "Explicit proxy listen address (overrides config)")
		dashboardAddr = flag.String("dashboard-addr", "", "Teacher dashboard listen address (overrides config)")
		dnsAddr       = flag.String("dns-addr", "", "DNS filter listen address (overrides config)")
		aiProvider    = flag.String("ai-provider", "", "AI provider: heuristic, ollama, openai, anthropic, gemini")
		aiModel       = flag.String("ai-model", "", "AI model name (overrides config)")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("failed loading configuration", "err", err)
		os.Exit(1)
	}
	if *enableEBPF {
		cfg.EBPF.Enabled = true
	}
	if *ebpfIface != "" {
		cfg.EBPF.Interface = *ebpfIface
	}
	if *proxyAddr != "" {
		cfg.Proxy.ExplicitAddr = *proxyAddr
	}
	if *dashboardAddr != "" {
		cfg.Dashboard.ListenAddr = *dashboardAddr
	}
	if *dnsAddr != "" {
		cfg.DNS.ListenAddr = *dnsAddr
	}
	if *aiProvider != "" {
		cfg.AI.Provider = *aiProvider
	}
	if *aiModel != "" {
		cfg.AI.Model = *aiModel
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 1. Open SQLite store
	dbPath := filepath.Join(cfg.DataDir, "moderator.db")
	st, err := store.Open(dbPath)
	if err != nil {
		logger.Error("failed opening SQLite store", "path", dbPath, "err", err)
		os.Exit(1)
	}
	defer st.Close()

	// 2. Load or generate School Root CA for TLS inspection
	authority, err := ca.LoadOrCreate(cfg.CA)
	if err != nil {
		logger.Error("failed initializing Root CA", "err", err)
		os.Exit(1)
	}
	logger.Info("School Root CA ready", "cert", cfg.CA.CertPath, "subject", authority.RootCert().Subject.CommonName)

	// 3. Initialize Blocklist Manager (Hagezi feeds + custom teacher lists)
	lists := blocklist.NewManager(cfg.Blocklist, st, logger)
	if err := lists.LoadCachedFeeds(ctx); err != nil {
		logger.Warn("failed loading cached feeds", "err", err)
	}

	// 4. Initialize Configurable AI Inspector
	inspector, err := ai.NewConfigurableInspector(cfg.AI)
	if err != nil {
		logger.Error("failed initializing AI inspector", "err", err)
		os.Exit(1)
	}
	logger.Info("AI inspector ready", "provider", inspector.Name(), "grade_level", cfg.AI.GradeLevel)

	// 5. Initialize Policy Engine & seed default school rules
	engine := policy.NewEngine(cfg.Policy, cfg.AI, st, lists, inspector, logger)
	if err := engine.SeedInitialRules(ctx); err != nil {
		logger.Warn("failed seeding initial rules", "err", err)
	}

	// 6. Start eBPF Fast-Path Controller (XDP + TC)
	ebpfCtrl := ebpfctrl.New(cfg.EBPF, logger)
	ebpfCtrl.SetEventHandler(func(ev ebpfctrl.FlowEvent) {
		logger.Debug("ebpf flow event",
			"action", ev.Action,
			"src", ev.SrcIP.String(),
			"dst", ev.DstIP.String(),
			"dport", ev.DstPort,
		)
	})
	if err := ebpfCtrl.Start(ctx); err != nil {
		logger.Error("eBPF fast-path failed to attach", "err", err)
		os.Exit(1)
	}
	defer ebpfCtrl.Close()

	// 7. Start DNS Filter
	dnsSrv := dnsfilter.NewServer(cfg.DNS, cfg.EBPF, lists, st, ebpfCtrl, logger)
	if err := dnsSrv.Start(ctx); err != nil {
		logger.Error("DNS filter failed to start", "err", err)
		os.Exit(1)
	}
	defer dnsSrv.Close()

	// 8. Start HTTP/HTTPS TLS-Intercepting Proxy (Explicit + Optional TPROXY)
	proxySrv := proxy.NewServer(cfg.Proxy, cfg.AI, authority, lists, engine, logger)
	if err := proxySrv.Start(ctx); err != nil {
		logger.Error("MITM proxy failed to start", "err", err)
		os.Exit(1)
	}
	defer proxySrv.Close()

	// 9. Start Teacher Web Dashboard
	dashSrv := dashboard.NewServer(cfg.Dashboard, st, lists, engine, inspector, authority, ebpfCtrl, proxySrv, logger)
	if err := dashSrv.Start(ctx); err != nil {
		logger.Error("teacher dashboard failed to start", "err", err)
		os.Exit(1)
	}
	defer dashSrv.Close()

	// 10. Start periodic Hagezi blocklist feed sync
	if !*noSync {
		lists.StartBackgroundSync(ctx)
	}

	logger.Info("Moderator is running",
		"proxy", cfg.Proxy.ExplicitAddr,
		"dashboard", cfg.Dashboard.ListenAddr,
		"dns", cfg.DNS.ListenAddr,
	)

	<-ctx.Done()
	logger.Info("shutting down Moderator...")
}
