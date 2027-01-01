package dashboard

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/auth"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/classroom"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/ebpfctrl"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/proxy"
	"github.com/charles-d-burton/moderator/internal/store"
)

//go:embed web/*
var webFS embed.FS

// Server exposes the Role-Based Teacher & Administrator Portal and REST API.
type Server struct {
	cfg        config.DashboardConfig
	agentCfg   config.AgentGatewayConfig
	store      *store.Store
	lists      *blocklist.Manager
	engine     *policy.Engine
	inspector  *ai.ConfigurableInspector
	authority  *ca.Authority
	ebpfCtrl   *ebpfctrl.Controller
	proxySrv   *proxy.Server
	authMgr    *auth.Manager
	classrooms *classroom.Service
	logger     *slog.Logger

	httpSrv *http.Server
	mux     *http.ServeMux
}

func NewServer(
	cfg config.DashboardConfig,
	st *store.Store,
	lists *blocklist.Manager,
	engine *policy.Engine,
	inspector *ai.ConfigurableInspector,
	authority *ca.Authority,
	ebpfCtrl *ebpfctrl.Controller,
	proxySrv *proxy.Server,
	authMgr *auth.Manager,
	classrooms *classroom.Service,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if authMgr == nil {
		authMgr = auth.NewManager(config.AuthConfig{Enabled: false}, config.ClassroomConfig{}, st, logger)
	}
	if classrooms == nil {
		classrooms = classroom.NewService(config.ClassroomConfig{}, st, logger)
	}
	s := &Server{
		cfg:        cfg,
		store:      st,
		lists:      lists,
		engine:     engine,
		inspector:  inspector,
		authority:  authority,
		ebpfCtrl:   ebpfCtrl,
		proxySrv:   proxySrv,
		authMgr:    authMgr,
		classrooms: classrooms,
		logger:     logger,
		mux:        http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) SetAgentGatewayConfig(cfg config.AgentGatewayConfig) {
	s.agentCfg = cfg
}

// SyncWireGuardPeers restores all persisted enrolled endpoint peers from SQLite
// into the Linux WireGuard interface on startup so student laptops stay connected
// even after server restarts or wg0 recreation.
func (s *Server) SyncWireGuardPeers(ctx context.Context) {
	if s.agentCfg.WGInterface == "" {
		return
	}
	wgBin, err := exec.LookPath("wg")
	if err != nil {
		return
	}
	peers, err := s.store.ListDevicePeersScoped(ctx, store.User{Role: store.RoleAdmin})
	if err != nil || len(peers) == 0 {
		return
	}
	synced := 0
	for _, p := range peers {
		if err := s.applyWGPeer(wgBin, p.PublicKey, p.TunnelIP); err == nil {
			synced++
		}
	}
	if synced > 0 {
		s.logger.Info("restored enrolled WireGuard peers from SQLite", "interface", s.agentCfg.WGInterface, "peers", synced)
	}
}

func (s *Server) applyWGPeer(wgBin, pubKey, tunnelIP string) error {
	allowedIPs := tunnelIP + "/32"
	if ip6 := classroom.DerivedTunnelIPv6(tunnelIP); ip6 != "" {
		allowedIPs += "," + ip6 + "/128"
	}
	return exec.Command(wgBin, "set", s.agentCfg.WGInterface, "peer", pubKey, "allowed-ips", allowedIPs).Run()
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) Start(ctx context.Context) error {
	if !s.cfg.Enabled {
		s.logger.Info("teacher/admin portal disabled by configuration")
		return nil
	}
	s.httpSrv = &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.logger.Info("teacher/admin web portal listening", "addr", s.cfg.ListenAddr, "auth_enabled", s.authMgr.Config().Enabled)
	go func() {
		if err := s.httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("dashboard server error", "err", err)
		}
	}()
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return nil
}

func (s *Server) Close() error {
	if s.httpSrv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) registerRoutes() {
	// 1. Public endpoints: CA download, Auth/SSO login & callback, Student review form.
	s.mux.HandleFunc("GET /ca.crt", s.handleDownloadCA)
	s.mux.HandleFunc("GET /api/auth/providers", s.handleAuthProviders)
	s.mux.HandleFunc("POST /api/auth/login", s.handleLocalLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /auth/oidc/{provider}/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /auth/oidc/{provider}/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("OPTIONS /api/reviews", s.handleCORSOptions)
	s.mux.HandleFunc("POST /api/reviews", s.handleCreateReview)
	s.mux.HandleFunc("POST /api/agents/enroll", s.handleAgentEnroll)
	s.mux.HandleFunc("POST /api/agents/heartbeat", s.handleAgentHeartbeat)
	// Chromebook MV3 Extension API (GoGuardian-style zero-backhaul filtering).
	s.mux.HandleFunc("OPTIONS /api/extension/{path...}", s.handleExtensionCORS)
	s.mux.HandleFunc("GET /api/extension/status", s.handleExtensionStatus)
	s.mux.HandleFunc("POST /api/extension/precheck", s.handleExtensionPreCheck)
	s.mux.HandleFunc("POST /api/extension/evaluate", s.handleExtensionEvaluate)

	// 2. Authenticated Teacher + Admin endpoints (data automatically scoped by role!).
	s.mux.Handle("GET /api/agents", s.authMgr.RequireAuth(http.HandlerFunc(s.handleListAgents)))
	s.mux.Handle("GET /api/auth/me", s.authMgr.RequireAuth(http.HandlerFunc(s.handleMe)))
	s.mux.Handle("GET /api/overview", s.authMgr.RequireAuth(http.HandlerFunc(s.handleOverview)))
	s.mux.Handle("GET /api/audit", s.authMgr.RequireAuth(http.HandlerFunc(s.handleListAudit)))
	s.mux.Handle("GET /api/reviews", s.authMgr.RequireAuth(http.HandlerFunc(s.handleListReviews)))
	s.mux.Handle("POST /api/reviews/{id}/resolve", s.authMgr.RequireAuth(http.HandlerFunc(s.handleResolveReview)))
	s.mux.Handle("POST /api/verdicts/override", s.authMgr.RequireAuth(http.HandlerFunc(s.handleOverrideVerdict)))
	s.mux.Handle("GET /api/verdicts", s.authMgr.RequireAuth(http.HandlerFunc(s.handleListVerdicts)))
	s.mux.Handle("GET /api/rules", s.authMgr.RequireAuth(http.HandlerFunc(s.handleListRules)))
	s.mux.Handle("POST /api/simulate", s.authMgr.RequireAuth(http.HandlerFunc(s.handleSimulateURL)))

	// Classrooms & Google Classroom sync (Teachers manage their own classes; Admins see all).
	s.mux.Handle("GET /api/classrooms", s.authMgr.RequireAuth(http.HandlerFunc(s.handleListClassrooms)))
	s.mux.Handle("POST /api/classrooms", s.authMgr.RequireAuth(http.HandlerFunc(s.handleCreateClassroom)))
	s.mux.Handle("GET /api/students", s.authMgr.RequireAuth(http.HandlerFunc(s.handleListStudents)))
	s.mux.Handle("POST /api/students", s.authMgr.RequireAuth(http.HandlerFunc(s.handleUpsertStudent)))
	s.mux.Handle("POST /api/classroom/google/sync", s.authMgr.RequireAuth(http.HandlerFunc(s.handleGoogleClassroomSync)))

	// 3. Global Administrator-Only endpoints.
	s.mux.Handle("POST /api/rules", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleAddRule)))
	s.mux.Handle("DELETE /api/rules/{id}", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleDeleteRule)))
	s.mux.Handle("DELETE /api/verdicts", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleDeleteVerdict)))
	s.mux.Handle("GET /api/feeds", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleListFeeds)))
	s.mux.Handle("POST /api/feeds", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleAddFeed)))
	s.mux.Handle("PUT /api/feeds/{name}/toggle", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleToggleFeed)))
	s.mux.Handle("PUT /api/feeds/category/{category}/toggle", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleToggleCategory)))
	s.mux.Handle("DELETE /api/feeds/{name}", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleDeleteFeed)))
	s.mux.Handle("POST /api/feeds/sync", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleSyncFeeds)))
	s.mux.Handle("GET /api/ai/config", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleGetAIConfig)))
	s.mux.Handle("PUT /api/ai/config", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleUpdateAIConfig)))
	s.mux.Handle("POST /api/ai/test", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleTestAI)))
	s.mux.Handle("POST /api/verdicts/clear", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleClearVerdicts)))
	s.mux.Handle("GET /api/traffic/policy", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleGetTrafficPolicy)))
	s.mux.Handle("PUT /api/traffic/policy", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleUpdateTrafficPolicy)))
	s.mux.Handle("GET /api/users", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleListUsers)))
	s.mux.Handle("POST /api/users", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleCreateUser)))
	s.mux.Handle("DELETE /api/users/{id}", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleDeleteUser)))
	s.mux.Handle("POST /api/devices/checkin", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleDeviceCheckin)))
	s.mux.Handle("GET /api/agents/package", s.authMgr.RequireAdmin(http.HandlerFunc(s.handleDownloadStudentPackage)))

	// 4. Embedded Web UI assets (login.html & logo.png public; index.html protected).
	sub, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(sub))
	s.mux.Handle("GET /login.html", fileServer)
	s.mux.Handle("GET /logo.png", fileServer)
	s.mux.Handle("/", s.authMgr.RequireAuth(fileServer))
}

// ---------------------------------------------------------------------------
// Auth & SSO Handlers
// ---------------------------------------------------------------------------

func (s *Server) handleAuthProviders(w http.ResponseWriter, _ *http.Request) {
	cfg := s.authMgr.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_enabled":  cfg.Enabled,
		"local_enabled": cfg.LocalEnabled,
		"providers":     s.authMgr.OIDC().EnabledProviders(),
	})
}

func (s *Server) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u, err := s.authMgr.AuthenticateLocal(r.Context(), body.Email, body.Password)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	if _, err := s.authMgr.CreateSession(r.Context(), w, *u); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed creating session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.authMgr.ClearSession(r.Context(), w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"logged_out": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"user":         u,
		"auth_enabled": s.authMgr.Config().Enabled,
	})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("provider")
	returnTo := r.URL.Query().Get("next")
	if returnTo == "" || !strings.HasPrefix(returnTo, "/") {
		returnTo = "/"
	}
	authURL, err := s.authMgr.OIDC().BeginAuth(r.Context(), providerID, returnTo)
	if err != nil {
		http.Error(w, "SSO error: "+err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("provider")
	if errMsg := r.URL.Query().Get("error"); errMsg != "" {
		http.Error(w, "SSO denied: "+errMsg+" "+r.URL.Query().Get("error_description"), http.StatusUnauthorized)
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	res, returnTo, err := s.authMgr.OIDC().CompleteAuth(r.Context(), providerID, code, state)
	if err != nil {
		http.Error(w, "SSO authentication failed: "+err.Error(), http.StatusUnauthorized)
		return
	}
	u, err := s.authMgr.LoginFromOIDC(r.Context(), res)
	if err != nil {
		http.Error(w, "Failed provisioning user: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := s.authMgr.CreateSession(r.Context(), w, *u); err != nil {
		http.Error(w, "Failed creating session", http.StatusInternalServerError)
		return
	}
	if returnTo == "" {
		returnTo = "/"
	}
	http.Redirect(w, r, returnTo, http.StatusFound)
}

// ---------------------------------------------------------------------------
// Overview, Audit, Reviews, and Overrides (Role-Scoped!)
// ---------------------------------------------------------------------------

func (s *Server) handleCORSOptions(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDownloadCA(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="moderator-ca.crt"`)
	_, _ = w.Write(s.authority.CertPEM())
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	stats, err := s.store.GetStatsScoped(r.Context(), viewer)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var ebpfStats ebpfctrl.Stats
	if s.ebpfCtrl != nil {
		ebpfStats = s.ebpfCtrl.Stats()
	}
	var activeConns int64
	if s.proxySrv != nil {
		activeConns = s.proxySrv.ActiveConnections()
	}
	aiCfg := s.inspector.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"viewer":             viewer,
		"stats":              stats,
		"feed_domains":       s.lists.FeedDomainCount(),
		"ai_inspector":       s.inspector.Name(),
		"ai_grade_level":     aiCfg.GradeLevel,
		"ebpf":               ebpfStats,
		"active_connections": activeConns,
		"live_counters": map[string]uint64{
			"evaluations":        s.engine.Counters.Evaluations.Load(),
			"blacklist_hit":      s.engine.Counters.BlacklistHit.Load(),
			"whitelist_hit":      s.engine.Counters.WhitelistHit.Load(),
			"l1_cache_hit":       s.engine.Counters.L1CacheHit.Load(),
			"saved_ai_calls":     s.engine.Counters.SavedAICalls.Load(),
			"pre_filter_saved":   s.engine.Counters.PreFilterSaved.Load(),
			"content_hash_saved": s.engine.Counters.ContentHashSaved.Load(),
			"subresource_saved":  s.engine.Counters.SubresourceSaved.Load(),
			"budget_fallback":    s.engine.Counters.BudgetFallback.Load(),
			"domains_promoted":   s.engine.Counters.DomainsPromoted.Load(),
			"ai_allowed":         s.engine.Counters.AIAllowed.Load(),
			"ai_blocked":         s.engine.Counters.AIBlocked.Load(),
			"llm_calls":          s.engine.Counters.LLMCalls.Load(),
			"prompt_tokens":      s.engine.Counters.PromptTokens.Load(),
			"completion_tokens":  s.engine.Counters.CompletionTokens.Load(),
			"cached_tokens":      s.engine.Counters.CachedTokens.Load(),
			"daily_tokens_used":  uint64(max(0, s.engine.DailyTokensUsed())),
			"daily_token_budget": uint64(max(0, aiCfg.DailyTokenBudget)),
		},
	})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	action := r.URL.Query().Get("action")
	source := r.URL.Query().Get("source")
	q := r.URL.Query().Get("q")
	studentID, _ := strconv.ParseInt(r.URL.Query().Get("student_id"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))

	entries, err := s.store.ListAuditLogsScoped(r.Context(), viewer, action, source, q, studentID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []store.AuditEntry{}
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleCreateReview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	var body struct {
		URL            string `json:"url"`
		Domain         string `json:"domain"`
		StudentNote    string `json:"student_note"`
		StudentEmail   string `json:"student_email"`
		OriginalReason string `json:"original_reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(body.URL) == "" {
		writeErr(w, http.StatusBadRequest, "url is required")
		return
	}

	clientIP := remoteHost(r.RemoteAddr)
	studentID, studentEmail := s.classrooms.ResolveStudent(clientIP, r)
	if studentID == 0 && strings.TrimSpace(body.StudentEmail) != "" {
		if st, err := s.store.GetStudentByEmail(r.Context(), body.StudentEmail); err == nil && st != nil {
			studentID = st.ID
			studentEmail = st.Email
		} else {
			studentEmail = strings.TrimSpace(strings.ToLower(body.StudentEmail))
		}
	}

	req, err := s.store.CreateReviewRequest(r.Context(), store.ReviewRequest{
		URL:            strings.TrimSpace(body.URL),
		Domain:         blocklist.NormalizeDomain(body.Domain),
		StudentID:      studentID,
		StudentEmail:   studentEmail,
		StudentNote:    strings.TrimSpace(body.StudentNote),
		ClientIP:       clientIP,
		OriginalReason: strings.TrimSpace(body.OriginalReason),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleListReviews(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	status := r.URL.Query().Get("status")
	reviews, err := s.store.ListReviewRequestsScoped(r.Context(), viewer, status, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if reviews == nil {
		reviews = []store.ReviewRequest{}
	}
	writeJSON(w, http.StatusOK, reviews)
}

func (s *Server) handleResolveReview(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid review id")
		return
	}
	var body struct {
		Decision string `json:"decision"` // approved_url, approved_domain, rejected
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	rev, err := s.store.GetReviewRequest(r.Context(), id)
	if err != nil || rev == nil {
		writeErr(w, http.StatusNotFound, "review request not found")
		return
	}

	// RBAC check: teachers may only resolve requests from students in their classes.
	if viewer.Role != store.RoleAdmin {
		if rev.StudentID == 0 {
			writeErr(w, http.StatusForbidden, "only administrators can resolve unattributed review requests")
			return
		}
		owns, err := s.store.TeacherHasStudent(r.Context(), viewer.ID, rev.StudentID)
		if err != nil || !owns {
			writeErr(w, http.StatusForbidden, "student is not in your assigned classrooms")
			return
		}
	}

	switch body.Decision {
	case "approved_url":
		urlKey := policy.NormalizeURLKey(rev.URL, rev.Domain)
		_ = s.store.SaveVerdict(r.Context(), store.Verdict{
			URLKey:     urlKey,
			Domain:     rev.Domain,
			Action:     "allow",
			Source:     "teacher_override",
			Category:   "teacher_approved",
			Confidence: 1.0,
			Reason:     "Approved by " + viewer.Email,
			Scope:      "page",
			ExpiresAt:  time.Now().UTC().Add(30 * 24 * time.Hour),
		})
		s.engine.InvalidateCache(urlKey)
	case "approved_domain":
		if viewer.Role != store.RoleAdmin {
			writeErr(w, http.StatusForbidden, "only administrators can whitelist entire domains globally")
			return
		}
		_, _ = s.store.AddRule(r.Context(), store.Rule{
			ListType:  store.ListWhitelist,
			Pattern:   rev.Domain,
			MatchType: store.MatchDomain,
			Notes:     "Approved via student review request",
			AddedBy:   viewer.Email,
		})
		_ = s.lists.ReloadRules(r.Context())
		s.engine.InvalidateCache("")
	case "rejected":
		// Keep blocked.
	default:
		writeErr(w, http.StatusBadRequest, "decision must be approved_url, approved_domain, or rejected")
		return
	}

	if err := s.store.ResolveReviewRequest(r.Context(), id, body.Decision, viewer.Email); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": body.Decision})
}

func (s *Server) handleOverrideVerdict(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	var body struct {
		URL    string `json:"url"`
		Domain string `json:"domain"`
		Action string `json:"action"` // "allow" or "block"
		Scope  string `json:"scope"`  // "page" or "domain"
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if body.Action != "allow" && body.Action != "block" {
		writeErr(w, http.StatusBadRequest, "action must be allow or block")
		return
	}
	if body.Scope == "domain" && viewer.Role != store.RoleAdmin {
		writeErr(w, http.StatusForbidden, "only administrators can set domain-wide overrides")
		return
	}
	domain := blocklist.NormalizeDomain(body.Domain)
	urlKey := policy.NormalizeURLKey(body.URL, domain)
	if domain == "" {
		if idx := strings.IndexByte(urlKey, '/'); idx > 0 {
			domain = urlKey[:idx]
		}
	}
	scope := "page"
	if body.Scope == "domain" {
		scope = "domain"
		urlKey = "domain:" + domain
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "Overridden by " + viewer.Email
	}
	v := store.Verdict{
		URLKey:     urlKey,
		Domain:     domain,
		Action:     body.Action,
		Source:     "teacher_override",
		Category:   "teacher_override",
		Confidence: 1.0,
		Reason:     reason,
		Scope:      scope,
		ExpiresAt:  time.Now().UTC().Add(30 * 24 * time.Hour),
	}
	if err := s.store.SaveVerdict(r.Context(), v); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.engine.InvalidateCache(urlKey)
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleListVerdicts(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	verdicts, err := s.store.ListVerdicts(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if verdicts == nil {
		verdicts = []store.Verdict{}
	}
	writeJSON(w, http.StatusOK, verdicts)
}

func (s *Server) handleDeleteVerdict(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("url_key")
	if key == "" {
		writeErr(w, http.StatusBadRequest, "url_key required")
		return
	}
	if err := s.store.DeleteVerdict(r.Context(), key); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.engine.InvalidateCache(key)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// ---------------------------------------------------------------------------
// Classrooms, Students, & Google Classroom Integration
// ---------------------------------------------------------------------------

func (s *Server) handleListClassrooms(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	rooms, err := s.store.ListClassroomsForUser(r.Context(), viewer)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rooms == nil {
		rooms = []store.Classroom{}
	}
	writeJSON(w, http.StatusOK, rooms)
}

func (s *Server) handleCreateClassroom(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	var body struct {
		Name        string `json:"name"`
		Section     string `json:"section"`
		Description string `json:"description"`
		TeacherID   int64  `json:"teacher_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	room, err := s.store.UpsertClassroom(r.Context(), store.Classroom{
		Source:      "manual",
		Name:        body.Name,
		Section:     body.Section,
		Description: body.Description,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if viewer.Role == store.RoleTeacher && viewer.ID > 0 {
		_ = s.store.AssignTeacherToClassroom(r.Context(), room.ID, viewer.ID)
	} else if body.TeacherID > 0 {
		_ = s.store.AssignTeacherToClassroom(r.Context(), room.ID, body.TeacherID)
	}
	writeJSON(w, http.StatusCreated, room)
}

func (s *Server) handleListStudents(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	cid, _ := strconv.ParseInt(r.URL.Query().Get("classroom_id"), 10, 64)
	students, err := s.store.ListStudentsForUser(r.Context(), viewer, cid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if students == nil {
		students = []store.Student{}
	}
	writeJSON(w, http.StatusOK, students)
}

func (s *Server) handleUpsertStudent(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	var body struct {
		ClassroomID int64  `json:"classroom_id"`
		Email       string `json:"email"`
		FullName    string `json:"full_name"`
		GradeLevel  string `json:"grade_level"`
		DeviceIP    string `json:"device_ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if viewer.Role != store.RoleAdmin {
		if body.ClassroomID <= 0 {
			writeErr(w, http.StatusBadRequest, "classroom_id is required for teachers")
			return
		}
		owns, err := s.store.TeacherOwnsClassroom(r.Context(), viewer.ID, body.ClassroomID)
		if err != nil || !owns {
			writeErr(w, http.StatusForbidden, "you do not manage this classroom")
			return
		}
	}
	st, err := s.classrooms.BindDeviceIP(r.Context(), body.Email, body.FullName, body.GradeLevel, body.DeviceIP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.ClassroomID > 0 {
		_ = s.store.EnrollStudent(r.Context(), body.ClassroomID, st.ID)
	}
	writeJSON(w, http.StatusCreated, st)
}

func (s *Server) handleGoogleClassroomSync(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	var body struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	sum, err := s.classrooms.SyncFromGoogle(r.Context(), viewer, body.AccessToken)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleDeviceCheckin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email      string `json:"email"`
		FullName   string `json:"full_name"`
		GradeLevel string `json:"grade_level"`
		DeviceIP   string `json:"device_ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if body.DeviceIP == "" {
		body.DeviceIP = remoteHost(r.RemoteAddr)
	}
	st, err := s.classrooms.BindDeviceIP(r.Context(), body.Email, body.FullName, body.GradeLevel, body.DeviceIP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EnrollToken  string `json:"enroll_token"`
		StudentEmail string `json:"student_email"`
		DeviceName   string `json:"device_name"`
		PublicKey    string `json:"public_key"`
		OS           string `json:"os"`
		AgentVersion string `json:"agent_version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if s.agentCfg.EnrollToken == "" ||
		subtle.ConstantTimeCompare([]byte(body.EnrollToken), []byte(s.agentCfg.EnrollToken)) != 1 {
		writeErr(w, http.StatusUnauthorized, "invalid enrollment token")
		return
	}
	if strings.TrimSpace(body.PublicKey) == "" {
		writeErr(w, http.StatusBadRequest, "public_key is required")
		return
	}

	var studentID int64
	studentEmail := strings.ToLower(strings.TrimSpace(body.StudentEmail))
	peer, err := s.store.UpsertDevicePeer(r.Context(), store.DevicePeer{
		StudentEmail: studentEmail,
		DeviceName:   strings.TrimSpace(body.DeviceName),
		PublicKey:    strings.TrimSpace(body.PublicKey),
		OS:           strings.TrimSpace(body.OS),
		AgentVersion: strings.TrimSpace(body.AgentVersion),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if studentEmail != "" {
		if st, berr := s.classrooms.BindDeviceIP(r.Context(), studentEmail, "", "", peer.TunnelIP); berr == nil {
			studentID = st.ID
			peer.StudentID = studentID
			peer, _ = s.store.UpsertDevicePeer(r.Context(), peer)
		}
	}

	tunnelIP6 := classroom.DerivedTunnelIPv6(peer.TunnelIP)

	// Best-effort live dual-stack WireGuard peer registration on the Linux gateway when `wg` is present.
	if s.agentCfg.WGInterface != "" {
		if wgBin, err := exec.LookPath("wg"); err == nil {
			_ = s.applyWGPeer(wgBin, peer.PublicKey, peer.TunnelIP)
		}
	}

	dnsIP := s.agentCfg.GatewayTunnelIP
	if dnsIP == "" {
		dnsIP = "10.100.0.1"
	}
	dnsIP6 := s.agentCfg.GatewayTunnelIPv6
	if dnsIP6 == "" {
		dnsIP6 = "fd00:100::1"
	}
	resp := map[string]any{
		"tunnel_ip":          peer.TunnelIP + "/32",
		"dns_server":         dnsIP,
		"dns_server6":        dnsIP6,
		"gateway_public_key": s.agentCfg.GatewayPublicKey,
		"gateway_endpoint":   s.agentCfg.GatewayEndpoint,
		"portal_url":         s.authMgr.Config().PublicBaseURL,
		"ca_cert_pem":        string(s.authority.CertPEM()),
	}
	if tunnelIP6 != "" {
		resp["tunnel_ip6"] = tunnelIP6 + "/128"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PublicKey    string `json:"public_key"`
		OS           string `json:"os"`
		AgentVersion string `json:"agent_version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.PublicKey) == "" {
		writeErr(w, http.StatusBadRequest, "public_key is required")
		return
	}
	found, err := s.store.TouchDevicePeer(r.Context(), body.PublicKey, body.OS, body.AgentVersion)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "device not enrolled")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active":     true,
		"portal_url": s.authMgr.Config().PublicBaseURL,
	})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	peers, err := s.store.ListDevicePeersScoped(r.Context(), viewer)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if peers == nil {
		peers = []store.DevicePeer{}
	}
	writeJSON(w, http.StatusOK, peers)
}

// ---------------------------------------------------------------------------
// Rules, Categorized Selectable Blocklists, Users, & AI Config (Admin)
// ---------------------------------------------------------------------------

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	lt := store.ListType(r.URL.Query().Get("type"))
	rules, err := s.store.ListRules(r.Context(), lt)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []store.Rule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleAddRule(w http.ResponseWriter, r *http.Request) {
	viewer, _ := auth.UserFromContext(r.Context())
	var body struct {
		ListType  string `json:"list_type"`
		Pattern   string `json:"pattern"`
		MatchType string `json:"match_type"`
		Notes     string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	lt := store.ListType(strings.ToLower(strings.TrimSpace(body.ListType)))
	if lt != store.ListWhitelist && lt != store.ListBlacklist && lt != store.ListBypass {
		writeErr(w, http.StatusBadRequest, "list_type must be whitelist, blacklist, or bypass")
		return
	}
	rule, err := s.store.AddRule(r.Context(), store.Rule{
		ListType:  lt,
		Pattern:   body.Pattern,
		MatchType: store.MatchType(body.MatchType),
		Notes:     body.Notes,
		AddedBy:   viewer.Email,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.lists.ReloadRules(r.Context())
	s.engine.InvalidateCache("")
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if err := s.store.DeleteRule(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.lists.ReloadRules(r.Context())
	s.engine.InvalidateCache("")
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListFeeds(w http.ResponseWriter, r *http.Request) {
	feeds, err := s.store.ListFeedStatuses(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if feeds == nil {
		feeds = []store.FeedStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total_domains": s.lists.FeedDomainCount(),
		"feeds":         feeds,
	})
}

func (s *Server) handleAddFeed(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		Category    string `json:"category"`
		Description string `json:"description"`
		URL         string `json:"url"`
		Format      string `json:"format"`
		Enabled     bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.URL) == "" {
		writeErr(w, http.StatusBadRequest, "name and url are required")
		return
	}
	if body.Category == "" {
		body.Category = "custom"
	}
	if body.Format == "" {
		body.Format = "auto"
	}
	f := store.FeedStatus{
		Name:        strings.TrimSpace(body.Name),
		Category:    strings.TrimSpace(body.Category),
		Description: strings.TrimSpace(body.Description),
		URL:         strings.TrimSpace(body.URL),
		Format:      body.Format,
		Enabled:     body.Enabled,
	}
	if err := s.store.UpsertFeedStatus(r.Context(), f); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, f)
}

func (s *Server) handleToggleFeed(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := s.lists.SetFeedEnabled(r.Context(), name, body.Enabled); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.Enabled {
		go func() {
			_ = s.lists.SyncAll(context.Background())
		}()
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "enabled": body.Enabled})
}

func (s *Server) handleToggleCategory(w http.ResponseWriter, r *http.Request) {
	category := r.PathValue("category")
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := s.lists.SetCategoryEnabled(r.Context(), category, body.Enabled); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.Enabled {
		go func() {
			_ = s.lists.SyncAll(context.Background())
		}()
	}
	writeJSON(w, http.StatusOK, map[string]any{"category": category, "enabled": body.Enabled})
}

func (s *Server) handleDeleteFeed(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.store.DeleteFeed(r.Context(), name); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.lists.LoadCachedFeeds(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleSyncFeeds(w http.ResponseWriter, r *http.Request) {
	err := s.lists.SyncAll(r.Context())
	feeds, _ := s.store.ListFeedStatuses(r.Context())
	resp := map[string]any{
		"total_domains": s.lists.FeedDomainCount(),
		"feeds":         feeds,
	}
	if err != nil {
		resp["warning"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if users == nil {
		users = []store.User{}
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	var hash string
	if body.Password != "" {
		h, err := auth.HashPassword(body.Password)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		hash = h
	}
	role := store.RoleTeacher
	if strings.EqualFold(body.Role, "admin") {
		role = store.RoleAdmin
	}
	u, err := s.store.UpsertUser(r.Context(), store.User{
		Email:        body.Email,
		Name:         body.Name,
		Role:         role,
		AuthProvider: "local",
		PasswordHash: hash,
		Active:       true,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.authMgr.InvalidateUserSessions(u.ID)
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	viewer, _ := auth.UserFromContext(r.Context())
	if viewer.ID == id {
		writeErr(w, http.StatusBadRequest, "cannot delete your own account")
		return
	}
	s.authMgr.InvalidateUserSessions(id)
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleGetAIConfig(w http.ResponseWriter, _ *http.Request) {
	cfg := s.inspector.Config()
	hasKey := cfg.APIKey != ""
	cfg.APIKey = ""
	writeJSON(w, http.StatusOK, map[string]any{
		"config":           cfg,
		"local_pre_filter": cfg.LocalPreFilterEnabled(),
		"has_api_key":      hasKey,
		"active_name":      s.inspector.Name(),
		"cache_ttls":       s.engine.CacheTTLs(),
	})
}

func (s *Server) handleUpdateAIConfig(w http.ResponseWriter, r *http.Request) {
	cur := s.inspector.Config()
	prevProvider := strings.ToLower(strings.TrimSpace(cur.Provider))
	prevModel := strings.ToLower(strings.TrimSpace(cur.Model))
	var body struct {
		Provider          string `json:"provider"`
		Model             string `json:"model"`
		Endpoint          string `json:"endpoint"`
		APIKey            string `json:"api_key"`
		GradeLevel        string `json:"grade_level"`
		CustomPrompt      string `json:"custom_prompt"`
		MaxContentChars   *int   `json:"max_content_chars"`
		MaxOutputTokens   *int   `json:"max_output_tokens"`
		LocalPreFilter    *bool  `json:"local_pre_filter"`
		MaxCallsPerMinute *int   `json:"max_calls_per_minute"`
		DailyTokenBudget  *int64 `json:"daily_token_budget"`
		DefaultCacheTTL   string `json:"default_cache_ttl"`
		DomainCacheTTL    string `json:"domain_cache_ttl"`
		BlockedCacheTTL   string `json:"blocked_cache_ttl"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if body.Provider != "" {
		cur.Provider = strings.ToLower(strings.TrimSpace(body.Provider))
	}
	model := strings.TrimSpace(body.Model)
	// Avoid carrying the offline heuristic sentinel model onto a real LLM provider.
	if cur.Provider != "heuristic" && (model == "" || strings.EqualFold(model, "offline")) {
		model = defaultModelForProvider(cur.Provider)
	}
	if cur.Provider == "heuristic" && model == "" {
		model = "offline"
	}
	cur.Model = model
	cur.Endpoint = strings.TrimSpace(body.Endpoint)
	if body.APIKey != "" {
		cur.APIKey = strings.TrimSpace(body.APIKey)
	}
	if cur.APIKey == "" {
		switch cur.Provider {
		case "openai":
			cur.APIKey = os.Getenv("OPENAI_API_KEY")
		case "anthropic":
			cur.APIKey = os.Getenv("ANTHROPIC_API_KEY")
		case "gemini":
			cur.APIKey = os.Getenv("GEMINI_API_KEY")
		}
	}
	if (cur.Provider == "anthropic" || cur.Provider == "gemini") && cur.APIKey == "" {
		writeErr(w, http.StatusBadRequest, cur.Provider+" requires an API key")
		return
	}
	if body.GradeLevel != "" {
		cur.GradeLevel = strings.TrimSpace(body.GradeLevel)
	}
	cur.CustomPrompt = body.CustomPrompt
	if body.MaxContentChars != nil && *body.MaxContentChars >= 400 && *body.MaxContentChars <= 20000 {
		cur.MaxContentChars = *body.MaxContentChars
	}
	if body.MaxOutputTokens != nil && *body.MaxOutputTokens >= 64 && *body.MaxOutputTokens <= 1024 {
		cur.MaxOutputTokens = *body.MaxOutputTokens
	}
	if body.LocalPreFilter != nil {
		v := *body.LocalPreFilter
		cur.LocalPreFilter = &v
	}
	if body.MaxCallsPerMinute != nil && *body.MaxCallsPerMinute >= 0 {
		cur.MaxCallsPerMinute = *body.MaxCallsPerMinute
	}
	if body.DailyTokenBudget != nil && *body.DailyTokenBudget >= 0 {
		cur.DailyTokenBudget = *body.DailyTokenBudget
	}

	if body.DefaultCacheTTL != "" || body.DomainCacheTTL != "" || body.BlockedCacheTTL != "" {
		updatedTTLs, err := s.engine.UpdateCacheTTLs(body.DefaultCacheTTL, body.DomainCacheTTL, body.BlockedCacheTTL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if raw, err := json.Marshal(updatedTTLs); err == nil {
			_ = s.store.SetSetting(r.Context(), "policy_ttls", string(raw))
		}
	}

	if err := s.inspector.UpdateConfig(cur); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Persist AI configuration in database so portal changes survive restarts.
	if raw, err := json.Marshal(cur); err == nil {
		_ = s.store.SetSetting(r.Context(), "ai_config", string(raw))
	}
	var clearedVerdicts int64
	if cur.Provider != prevProvider || strings.ToLower(strings.TrimSpace(cur.Model)) != prevModel {
		clearedVerdicts, _ = s.store.ClearAIVerdicts(r.Context())
		s.engine.InvalidateCache("")
	}
	s.logger.Info("AI inspector updated via portal",
		"provider", s.inspector.Name(),
		"endpoint", cur.Endpoint,
		"grade_level", cur.GradeLevel,
		"max_content_chars", cur.MaxContentChars,
		"local_pre_filter", cur.LocalPreFilterEnabled(),
		"max_calls_per_minute", cur.MaxCallsPerMinute,
		"daily_token_budget", cur.DailyTokenBudget,
		"cleared_verdicts", clearedVerdicts,
	)
	writeJSON(w, http.StatusOK, map[string]any{
		"active_name":          s.inspector.Name(),
		"model":                cur.Model,
		"grade_level":          cur.GradeLevel,
		"has_api_key":          cur.APIKey != "",
		"max_content_chars":    cur.MaxContentChars,
		"local_pre_filter":     cur.LocalPreFilterEnabled(),
		"max_calls_per_minute": cur.MaxCallsPerMinute,
		"daily_token_budget":   cur.DailyTokenBudget,
		"cleared_verdicts":     clearedVerdicts,
		"cache_ttls":           s.engine.CacheTTLs(),
	})
}

func (s *Server) handleClearVerdicts(w http.ResponseWriter, r *http.Request) {
	cleared, err := s.store.ClearAIVerdicts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.engine.InvalidateCache("")
	s.logger.Info("cleared cached AI verdicts via portal", "cleared", cleared)
	writeJSON(w, http.StatusOK, map[string]any{"cleared": cleared})
}

func (s *Server) handleTestAI(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	start := time.Now()
	dec, err := s.inspector.Inspect(ctx, ai.PageSnapshot{
		URL:             "https://science.example.org/biology/photosynthesis",
		Domain:          "science.example.org",
		Title:           "Photosynthesis Overview — High School Biology Reference",
		MetaDescription: "How plants convert light energy into chemical energy.",
		Headings:        []string{"Photosynthesis", "Light-Dependent Reactions", "Calvin Cycle"},
		TextExcerpt:     "Photosynthesis is the biological process used by plants and algae to convert light energy into chemical energy stored in glucose.",
		ContentType:     "text/html",
		StatusCode:      200,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":   s.inspector.Name(),
		"decision":   dec,
		"latency_ms": time.Since(start).Milliseconds(),
	})
}

func (s *Server) handleGetTrafficPolicy(w http.ResponseWriter, _ *http.Request) {
	var pol config.TrafficPolicy
	if s.ebpfCtrl != nil {
		pol = s.ebpfCtrl.TrafficPolicy()
	} else {
		pol = config.Default().EBPF.Traffic
	}
	if pol.PortRules == nil {
		pol.PortRules = []config.PortRule{}
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleUpdateTrafficPolicy(w http.ResponseWriter, r *http.Request) {
	var pol config.TrafficPolicy
	if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if s.ebpfCtrl != nil {
		if err := s.ebpfCtrl.ApplyTrafficPolicy(pol); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		pol = s.ebpfCtrl.TrafficPolicy()
	}
	if pol.PortRules == nil {
		pol.PortRules = []config.PortRule{}
	}
	if raw, err := json.Marshal(pol); err == nil {
		_ = s.store.SetSetting(r.Context(), "traffic_policy", string(raw))
	}
	writeJSON(w, http.StatusOK, pol)
}

func defaultModelForProvider(provider string) string {
	switch provider {
	case "openai":
		return "gpt-4o-mini"
	case "anthropic":
		return "claude-3-5-haiku-latest"
	case "gemini":
		return "gemini-3.5-flash-lite"
	case "ollama":
		return "llama3.2"
	default:
		return "offline"
	}
}

func (s *Server) handleSimulateURL(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.URL) == "" {
		writeErr(w, http.StatusBadRequest, "url is required")
		return
	}
	res, snap, err := s.engine.SimulateURL(r.Context(), strings.TrimSpace(body.URL))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result":   res,
		"snapshot": snap,
	})
}

func remoteHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return strings.TrimSpace(addr)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
