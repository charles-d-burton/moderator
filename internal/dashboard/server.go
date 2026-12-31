package dashboard

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/ebpfctrl"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/proxy"
	"github.com/charles-d-burton/moderator/internal/store"
)

//go:embed web/*
var webFS embed.FS

// Server exposes the Teacher Web Dashboard UI and REST API.
type Server struct {
	cfg       config.DashboardConfig
	store     *store.Store
	lists     *blocklist.Manager
	engine    *policy.Engine
	inspector *ai.ConfigurableInspector
	authority *ca.Authority
	ebpfCtrl  *ebpfctrl.Controller
	proxySrv  *proxy.Server
	logger    *slog.Logger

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
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		cfg:       cfg,
		store:     st,
		lists:     lists,
		engine:    engine,
		inspector: inspector,
		authority: authority,
		ebpfCtrl:  ebpfCtrl,
		proxySrv:  proxySrv,
		logger:    logger,
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) Start(ctx context.Context) error {
	if !s.cfg.Enabled {
		s.logger.Info("teacher dashboard disabled by configuration")
		return nil
	}
	s.httpSrv = &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.logger.Info("teacher web dashboard listening", "addr", s.cfg.ListenAddr)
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
	// Public endpoints (CA certificate download + student block-page review submission).
	s.mux.HandleFunc("GET /ca.crt", s.handleDownloadCA)
	s.mux.HandleFunc("OPTIONS /api/reviews", s.handleCORSOptions)
	s.mux.HandleFunc("POST /api/reviews", s.handleCreateReview)

	// Protected teacher API endpoints.
	s.mux.Handle("GET /api/overview", s.withAuth(http.HandlerFunc(s.handleOverview)))
	s.mux.Handle("GET /api/audit", s.withAuth(http.HandlerFunc(s.handleListAudit)))
	s.mux.Handle("GET /api/rules", s.withAuth(http.HandlerFunc(s.handleListRules)))
	s.mux.Handle("POST /api/rules", s.withAuth(http.HandlerFunc(s.handleAddRule)))
	s.mux.Handle("DELETE /api/rules/{id}", s.withAuth(http.HandlerFunc(s.handleDeleteRule)))
	s.mux.Handle("GET /api/verdicts", s.withAuth(http.HandlerFunc(s.handleListVerdicts)))
	s.mux.Handle("POST /api/verdicts/override", s.withAuth(http.HandlerFunc(s.handleOverrideVerdict)))
	s.mux.Handle("DELETE /api/verdicts", s.withAuth(http.HandlerFunc(s.handleDeleteVerdict)))
	s.mux.Handle("GET /api/reviews", s.withAuth(http.HandlerFunc(s.handleListReviews)))
	s.mux.Handle("POST /api/reviews/{id}/resolve", s.withAuth(http.HandlerFunc(s.handleResolveReview)))
	s.mux.Handle("GET /api/feeds", s.withAuth(http.HandlerFunc(s.handleListFeeds)))
	s.mux.Handle("POST /api/feeds/sync", s.withAuth(http.HandlerFunc(s.handleSyncFeeds)))
	s.mux.Handle("GET /api/ai/config", s.withAuth(http.HandlerFunc(s.handleGetAIConfig)))
	s.mux.Handle("PUT /api/ai/config", s.withAuth(http.HandlerFunc(s.handleUpdateAIConfig)))
	s.mux.Handle("POST /api/simulate", s.withAuth(http.HandlerFunc(s.handleSimulateURL)))

	// Embedded single-page Teacher Dashboard UI.
	sub, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(sub))
	s.mux.Handle("/", s.withAuth(fileServer))
}

func (s *Server) withAuth(next http.Handler) http.Handler {
	if s.cfg.Password == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		expectedUser := s.cfg.Username
		if expectedUser == "" {
			expectedUser = "teacher"
		}
		if !ok ||
			subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) != 1 ||
			subtle.ConstantTimeCompare([]byte(pass), []byte(s.cfg.Password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Moderator Teacher Dashboard"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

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
	stats, err := s.store.GetStats(r.Context())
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
	writeJSON(w, http.StatusOK, map[string]any{
		"stats":              stats,
		"feed_domains":       s.lists.FeedDomainCount(),
		"ai_inspector":       s.inspector.Name(),
		"ai_grade_level":     s.inspector.Config().GradeLevel,
		"ebpf":               ebpfStats,
		"active_connections": activeConns,
		"live_counters": map[string]uint64{
			"evaluations":   s.engine.Counters.Evaluations.Load(),
			"blacklist_hit": s.engine.Counters.BlacklistHit.Load(),
			"whitelist_hit": s.engine.Counters.WhitelistHit.Load(),
			"l1_cache_hit":  s.engine.Counters.L1CacheHit.Load(),
			"ai_allowed":    s.engine.Counters.AIAllowed.Load(),
			"ai_blocked":    s.engine.Counters.AIBlocked.Load(),
		},
	})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	source := r.URL.Query().Get("source")
	q := r.URL.Query().Get("q")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries, err := s.store.ListAuditLogs(r.Context(), action, source, q, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []store.AuditEntry{}
	}
	writeJSON(w, http.StatusOK, entries)
}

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
		AddedBy:   "teacher",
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

func (s *Server) handleOverrideVerdict(w http.ResponseWriter, r *http.Request) {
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
		reason = "Manually overridden by teacher"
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

func (s *Server) handleCreateReview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	var body struct {
		URL            string `json:"url"`
		Domain         string `json:"domain"`
		StudentNote    string `json:"student_note"`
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
	req, err := s.store.CreateReviewRequest(r.Context(), store.ReviewRequest{
		URL:            strings.TrimSpace(body.URL),
		Domain:         blocklist.NormalizeDomain(body.Domain),
		StudentNote:    strings.TrimSpace(body.StudentNote),
		ClientIP:       r.RemoteAddr,
		OriginalReason: strings.TrimSpace(body.OriginalReason),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleListReviews(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	reviews, err := s.store.ListReviewRequests(r.Context(), status, 100)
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
			Reason:     "Approved from student review request",
			Scope:      "page",
			ExpiresAt:  time.Now().UTC().Add(30 * 24 * time.Hour),
		})
		s.engine.InvalidateCache(urlKey)
	case "approved_domain":
		_, _ = s.store.AddRule(r.Context(), store.Rule{
			ListType:  store.ListWhitelist,
			Pattern:   rev.Domain,
			MatchType: store.MatchDomain,
			Notes:     "Approved via student review request",
			AddedBy:   "teacher",
		})
		_ = s.lists.ReloadRules(r.Context())
		s.engine.InvalidateCache("")
	case "rejected":
		// Keep blocked.
	default:
		writeErr(w, http.StatusBadRequest, "decision must be approved_url, approved_domain, or rejected")
		return
	}

	if err := s.store.ResolveReviewRequest(r.Context(), id, body.Decision, "teacher"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": body.Decision})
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

func (s *Server) handleGetAIConfig(w http.ResponseWriter, _ *http.Request) {
	cfg := s.inspector.Config()
	// Never return raw API keys to the browser UI.
	hasKey := cfg.APIKey != ""
	cfg.APIKey = ""
	writeJSON(w, http.StatusOK, map[string]any{
		"config":      cfg,
		"has_api_key": hasKey,
		"active_name": s.inspector.Name(),
	})
}

func (s *Server) handleUpdateAIConfig(w http.ResponseWriter, r *http.Request) {
	cur := s.inspector.Config()
	var body struct {
		Provider     string `json:"provider"`
		Model        string `json:"model"`
		Endpoint     string `json:"endpoint"`
		APIKey       string `json:"api_key"`
		GradeLevel   string `json:"grade_level"`
		CustomPrompt string `json:"custom_prompt"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if body.Provider != "" {
		cur.Provider = body.Provider
	}
	if body.Model != "" {
		cur.Model = body.Model
	}
	cur.Endpoint = body.Endpoint
	if body.APIKey != "" {
		cur.APIKey = body.APIKey
	}
	if body.GradeLevel != "" {
		cur.GradeLevel = body.GradeLevel
	}
	cur.CustomPrompt = body.CustomPrompt

	if err := s.inspector.UpdateConfig(cur); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active_name": s.inspector.Name(),
		"grade_level": cur.GradeLevel,
	})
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

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
