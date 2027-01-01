package main

import (
	"context"
	"encoding/json"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/auth"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/classroom"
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
		noSync        = flag.Bool("no-sync", false, "Skip automatic online HaGeZi blocklist sync")
		noAuth        = flag.Bool("no-auth", false, "Disable portal authentication for quick local dev")
		enableEBPF    = flag.Bool("ebpf", false, "Enable Linux XDP/TC eBPF fast-path (overrides config)")
		ebpfIface     = flag.String("iface", "", "Network interface for eBPF attachment (overrides config)")
		proxyAddr     = flag.String("proxy-addr", "", "Explicit proxy listen address (overrides config)")
		dashboardAddr = flag.String("dashboard-addr", "", "Teacher/admin portal listen address (overrides config)")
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
	if *noAuth {
		cfg.Auth.Enabled = false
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
	resolved := cfg.Resolve()
	logger.Info("configuration resolved",
		"public_url", resolved.PublicURL,
		"dns_upstreams", resolved.DNSUpstreams,
		"ai_provider", resolved.AIProvider,
		"ai_model", resolved.AIModel,
		"ebpf_enabled", cfg.EBPF.Enabled,
		"ebpf_interface", cfg.EBPF.Interface,
	)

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

	// 2. Initialize Auth & RBAC (Local PBKDF2 + OIDC SSO for Google / Entra / Okta)
	authMgr := auth.NewManager(cfg.Auth, cfg.Classroom, st, logger)
	if err := authMgr.Bootstrap(ctx); err != nil {
		logger.Error("failed bootstrapping admin user", "err", err)
		os.Exit(1)
	}

	// 3. Initialize Classroom & Student Device Registry (with Google Classroom sync)
	classSvc := classroom.NewService(cfg.Classroom, st, logger)
	if err := classSvc.ReloadRegistry(ctx); err != nil {
		logger.Warn("failed loading student registry", "err", err)
	}

	// 4. Load or generate School Root CA for TLS 1.3 inspection
	authority, err := ca.LoadOrCreate(cfg.CA)
	if err != nil {
		logger.Error("failed initializing Root CA", "err", err)
		os.Exit(1)
	}
	logger.Info("School Root CA ready", "cert", cfg.CA.CertPath, "subject", authority.RootCert().Subject.CommonName)

	// 5. Initialize Categorized Blocklist Manager & seed HaGeZi catalog
	lists := blocklist.NewManager(cfg.Blocklist, st, logger)
	if err := lists.SeedCatalog(ctx); err != nil {
		logger.Warn("failed seeding HaGeZi catalog", "err", err)
	}
	if err := lists.LoadCachedFeeds(ctx); err != nil {
		logger.Warn("failed loading cached feeds", "err", err)
	}

	// 6. Initialize Configurable AI Inspector (restore portal-saved AI config if present)
	if *aiProvider == "" && *aiModel == "" {
		if savedJSON, err := st.GetSetting(ctx, "ai_config"); err == nil && savedJSON != "" {
			var saved config.AIConfig
			if jerr := json.Unmarshal([]byte(savedJSON), &saved); jerr == nil && saved.Provider != "" {
				cfg.AI = saved
			}
		}
	}
	inspector, err := ai.NewConfigurableInspector(cfg.AI)
	if err != nil {
		logger.Error("failed initializing AI inspector", "err", err)
		os.Exit(1)
	}
	logger.Info("AI inspector ready", "provider", inspector.Name(), "grade_level", cfg.AI.GradeLevel)

	// 7. Initialize Policy Engine, seed default school rules, & pre-warm verdict memory
	engine := policy.NewEngine(cfg.Policy, cfg.AI, st, lists, inspector, logger)
	if err := engine.SeedInitialRules(ctx); err != nil {
		logger.Warn("failed seeding initial rules", "err", err)
	}
	if _, err := engine.WarmCache(ctx); err != nil {
		logger.Warn("failed warming verdict cache", "err", err)
	}

	// 8. Start eBPF Fast-Path Controller (XDP + TC + optional QUIC blocking)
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

	// 9. Start DNS Filter
	dnsSrv := dnsfilter.NewServer(cfg.DNS, cfg.EBPF, lists, st, ebpfCtrl, logger)
	if err := dnsSrv.Start(ctx); err != nil {
		logger.Error("DNS filter failed to start", "err", err)
		os.Exit(1)
	}
	defer dnsSrv.Close()

	// 10. Start HTTP/HTTPS TLS 1.3 Intercepting Proxy (wired to student device resolver!)
	proxySrv := proxy.NewServer(cfg.Proxy, cfg.AI, authority, lists, engine, logger)
	proxySrv.SetStudentResolver(classSvc.ResolveStudent)
	if err := proxySrv.Start(ctx); err != nil {
		logger.Error("MITM proxy failed to start", "err", err)
		os.Exit(1)
	}
	defer proxySrv.Close()

	// 11. Start Role-Based Teacher & Administrator Portal
	dashSrv := dashboard.NewServer(cfg.Dashboard, st, lists, engine, inspector, authority, ebpfCtrl, proxySrv, authMgr, classSvc, logger)
	dashSrv.SetAgentGatewayConfig(cfg.Agents)
	dashSrv.SyncWireGuardPeers(ctx)
	if err := dashSrv.Start(ctx); err != nil {
		logger.Error("portal failed to start", "err", err)
		os.Exit(1)
	}
	defer dashSrv.Close()

	// 12. Start automatic conditional HaGeZi blocklist updater
	if !*noSync {
		lists.StartBackgroundSync(ctx)
	}

	logger.Info("Moderator is running",
		"proxy", cfg.Proxy.ExplicitAddr,
		"portal", cfg.Dashboard.ListenAddr,
		"dns", cfg.DNS.ListenAddr,
		"auth_enabled", cfg.Auth.Enabled,
	)

	<-ctx.Done()
	logger.Info("shutting down Moderator...")
}
