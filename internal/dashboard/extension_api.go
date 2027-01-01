package dashboard

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/policy"
)

func (s *Server) setExtensionCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Moderator-Token")
	w.Header().Set("Access-Control-Max-Age", "86400")
}

func (s *Server) handleExtensionCORS(w http.ResponseWriter, _ *http.Request) {
	s.setExtensionCORS(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) authorizeExtension(r *http.Request) bool {
	expected := strings.TrimSpace(s.agentCfg.EnrollToken)
	if expected == "" {
		return true
	}
	got := strings.TrimSpace(r.Header.Get("X-Moderator-Token"))
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func (s *Server) resolveExtensionStudent(ctx context.Context, clientIP, email string) (int64, string) {
	email = strings.TrimSpace(strings.ToLower(email))
	if email != "" {
		if st, err := s.store.GetStudentByEmail(ctx, email); err == nil && st != nil {
			return st.ID, st.Email
		}
		return 0, email
	}
	return s.classrooms.ResolveStudent(clientIP, nil)
}

// handleExtensionStatus returns live server policy metadata for the Chromebook extension.
func (s *Server) handleExtensionStatus(w http.ResponseWriter, r *http.Request) {
	s.setExtensionCORS(w)
	if !s.authorizeExtension(r) {
		writeErr(w, http.StatusUnauthorized, "invalid extension token")
		return
	}
	aiCfg := s.inspector.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"ai_inspector":      s.inspector.Name(),
		"grade_level":       aiCfg.GradeLevel,
		"max_content_chars": s.engine.MaxContentChars(),
		"feed_domains":      s.lists.FeedDomainCount(),
	})
}

// handleExtensionPreCheck runs Stages 1-3 (Blacklist -> Whitelist -> Remembered Cache)
// for a Chromebook navigation before inspecting DOM content.
func (s *Server) handleExtensionPreCheck(w http.ResponseWriter, r *http.Request) {
	s.setExtensionCORS(w)
	if !s.authorizeExtension(r) {
		writeErr(w, http.StatusUnauthorized, "invalid extension token")
		return
	}
	start := time.Now()

	var body struct {
		URL          string `json:"url"`
		StudentEmail string `json:"student_email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	rawURL := strings.TrimSpace(body.URL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		writeErr(w, http.StatusBadRequest, "valid http(s) url is required")
		return
	}
	domain := blocklist.NormalizeDomain(u.Hostname())
	clientIP := remoteHost(r.RemoteAddr)
	studentID, studentEmail := s.resolveExtensionStudent(r.Context(), clientIP, body.StudentEmail)

	res := s.engine.PreCheck(r.Context(), domain, rawURL)
	isMixed := s.engine.IsMixedContentDomain(domain)
	if res.Action == policy.ActionAllow || res.Action == policy.ActionBlock {
		s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, "CHROME-EXT", domain, rawURL, res, time.Since(start))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"action":      string(res.Action),
		"source":      res.Source,
		"category":    res.Category,
		"reason":      res.Reason,
		"confidence":  res.Confidence,
		"scope":       res.Scope,
		"url_key":     res.URLKey,
		"domain":      domain,
		"is_mixed":    isMixed,
		"ttl_seconds": extensionCacheTTLSeconds(res),
	})
}

// handleExtensionEvaluate runs Stage 4 AI evaluation on a compact DOM/video snapshot
// extracted directly inside the student's Chromebook browser (zero bandwidth backhaul!).
func (s *Server) handleExtensionEvaluate(w http.ResponseWriter, r *http.Request) {
	s.setExtensionCORS(w)
	if !s.authorizeExtension(r) {
		writeErr(w, http.StatusUnauthorized, "invalid extension token")
		return
	}
	start := time.Now()

	var body struct {
		URL             string   `json:"url"`
		CanonicalURL    string   `json:"canonical_url"`
		Domain          string   `json:"domain"`
		Title           string   `json:"title"`
		MetaDescription string   `json:"meta_description"`
		SiteName        string   `json:"site_name"`
		OGType          string   `json:"og_type"`
		Headings        []string `json:"headings"`
		TextExcerpt     string   `json:"text_excerpt"`
		HasCodeBlocks   bool     `json:"has_code_blocks"`
		HasVideoMeta    bool     `json:"has_video_meta"`
		StudentEmail    string   `json:"student_email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	rawURL := strings.TrimSpace(body.URL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		writeErr(w, http.StatusBadRequest, "valid http(s) url is required")
		return
	}
	domain := blocklist.NormalizeDomain(body.Domain)
	if domain == "" {
		domain = blocklist.NormalizeDomain(u.Hostname())
	}
	clientIP := remoteHost(r.RemoteAddr)
	studentID, studentEmail := s.resolveExtensionStudent(r.Context(), clientIP, body.StudentEmail)

	// Always run Stages 1-3 first in case another Chromebook already evaluated this page.
	pre := s.engine.PreCheck(r.Context(), domain, rawURL)
	if pre.Action != policy.ActionNeedAI {
		s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, "CHROME-EXT", domain, rawURL, pre, time.Since(start))
		writeJSON(w, http.StatusOK, map[string]any{
			"action":      string(pre.Action),
			"source":      pre.Source,
			"category":    pre.Category,
			"reason":      pre.Reason,
			"confidence":  pre.Confidence,
			"scope":       pre.Scope,
			"url_key":     pre.URLKey,
			"domain":      domain,
			"is_mixed":    s.engine.IsMixedContentDomain(domain),
			"ttl_seconds": extensionCacheTTLSeconds(pre),
		})
		return
	}

	maxChars := s.engine.MaxContentChars()
	excerpt := strings.TrimSpace(body.TextExcerpt)
	if len(excerpt) > maxChars {
		excerpt = excerpt[:maxChars]
	}
	headings := body.Headings
	if len(headings) > 8 {
		headings = headings[:8]
	}

	snap := ai.PageSnapshot{
		URL:             rawURL,
		CanonicalURL:    strings.TrimSpace(body.CanonicalURL),
		Domain:          domain,
		StatusCode:      http.StatusOK,
		ContentType:     "text/html",
		Title:           strings.TrimSpace(body.Title),
		MetaDescription: strings.TrimSpace(body.MetaDescription),
		SiteName:        strings.TrimSpace(body.SiteName),
		OGType:          strings.TrimSpace(body.OGType),
		Headings:        headings,
		TextExcerpt:     excerpt,
		HasCodeBlocks:   body.HasCodeBlocks,
		HasVideoMeta:    body.HasVideoMeta,
		ByteLength:      len(excerpt),
	}

	res := s.engine.EvaluateWithAI(r.Context(), snap)
	s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, "CHROME-EXT", domain, rawURL, res, time.Since(start))

	writeJSON(w, http.StatusOK, map[string]any{
		"action":      string(res.Action),
		"source":      res.Source,
		"category":    res.Category,
		"reason":      res.Reason,
		"confidence":  res.Confidence,
		"scope":       res.Scope,
		"url_key":     res.URLKey,
		"domain":      domain,
		"is_mixed":    s.engine.IsMixedContentDomain(domain),
		"ttl_seconds": extensionCacheTTLSeconds(res),
	})
}

func extensionCacheTTLSeconds(res policy.Result) int {
	if res.Action == policy.ActionBlock {
		if res.Source == "blacklist" {
			return 1800 // 30m
		}
		return 900 // 15m so teacher overrides take effect quickly
	}
	if res.Action == policy.ActionAllow {
		if res.Source == "whitelist" || res.Scope == "domain" {
			return 3600 // 1h in Chromebook L1 cache
		}
		return 1800 // 30m page-level
	}
	return 0
}
