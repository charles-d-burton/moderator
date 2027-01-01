package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/auth"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/classroom"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestChromebookExtensionAPIAuthPreCheckEvaluateAndStudentAttribution(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	// Seed a classroom & student so extension requests attribute to the right student/teacher.
	cls, err := st.UpsertClassroom(ctx, store.Classroom{Name: "AP Biology", Source: "manual"})
	if err != nil {
		t.Fatalf("upsert classroom: %v", err)
	}
	student, err := st.UpsertStudent(ctx, store.Student{
		Email:    "maya@school.edu",
		FullName: "Maya Patel",
	})
	if err != nil {
		t.Fatalf("upsert student: %v", err)
	}
	if err := st.EnrollStudent(ctx, cls.ID, student.ID); err != nil {
		t.Fatalf("enroll student: %v", err)
	}

	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	_ = lists.InjectFeedDomains(ctx, "hagezi-gambling", []string{"casino.example"})
	_, _ = st.AddRule(ctx, store.Rule{ListType: store.ListWhitelist, Pattern: "wikipedia.org"})
	_ = lists.ReloadRules(ctx)

	aiCfg := config.AIConfig{Provider: "heuristic", MaxContentChars: 2400}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)
	authMgr := auth.NewManager(config.AuthConfig{Enabled: true}, config.ClassroomConfig{}, st, nil)
	classSvc := classroom.NewService(config.ClassroomConfig{}, st, nil)
	schoolCA, _ := ca.LoadOrCreate(config.CAConfig{})

	agentCfg := config.AgentGatewayConfig{EnrollToken: "chromebook-secret-123"}
	srv := NewServer(config.DashboardConfig{}, st, lists, eng, ins, schoolCA, nil, nil, authMgr, classSvc, nil)
	srv.SetAgentGatewayConfig(agentCfg)
	ts := httptest.NewServer(srv.mux)
	defer ts.Close()

	// 1. Missing/wrong token MUST return 401 Unauthorized.
	reqBad, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/extension/status", nil)
	reqBad.Header.Set("X-Moderator-Token", "wrong-token")
	resp, err := http.DefaultClient.Do(reqBad)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad token, got status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 2. Valid token status check succeeds with CORS header.
	reqOK, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/extension/status", nil)
	reqOK.Header.Set("X-Moderator-Token", "chromebook-secret-123")
	resp, err = http.DefaultClient.Do(reqOK)
	if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected 200 + CORS for status, got status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	postExt := func(path string, payload map[string]any) map[string]any {
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Moderator-Token", "chromebook-secret-123")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s failed: %v", path, err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("POST %s expected 200, got %d", path, r.StatusCode)
		}
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return out
	}

	// 3. PreCheck: Blacklisted -> block, Whitelisted -> allow, Uncategorized YouTube -> need_ai + is_mixed=true.
	rBlk := postExt("/api/extension/precheck", map[string]any{"url": "https://casino.example/slots", "student_email": "maya@school.edu"})
	if rBlk["action"] != "block" || rBlk["source"] != "blacklist" {
		t.Fatalf("expected blacklist block, got %+v", rBlk)
	}
	rWl := postExt("/api/extension/precheck", map[string]any{"url": "https://en.wikipedia.org/wiki/DNA", "student_email": "maya@school.edu"})
	if rWl["action"] != "allow" || rWl["source"] != "whitelist" {
		t.Fatalf("expected whitelist allow, got %+v", rWl)
	}
	rYT := postExt("/api/extension/precheck", map[string]any{"url": "https://www.youtube.com/watch?v=gameRev123", "student_email": "maya@school.edu"})
	if rYT["action"] != "need_ai" || rYT["is_mixed"] != true {
		t.Fatalf("expected need_ai + is_mixed=true for YouTube video, got %+v", rYT)
	}

	// 4. Evaluate: Gaming YouTube video blocked, Educational YouTube video allowed (same domain!), both attributed to maya@school.edu!
	evBlock := postExt("/api/extension/evaluate", map[string]any{
		"url":            "https://www.youtube.com/watch?v=gameRev123",
		"domain":         "www.youtube.com",
		"title":          "Elden Ring Video Game Review",
		"text_excerpt":   "YouTube Video | Category: Gaming | Full video game review and gameplay walkthrough.",
		"has_video_meta": true,
		"student_email":  "maya@school.edu",
	})
	if evBlock["action"] != "block" || evBlock["category"] != "gaming" {
		t.Fatalf("expected gaming YouTube video blocked, got %+v", evBlock)
	}

	evAllow := postExt("/api/extension/evaluate", map[string]any{
		"url":            "https://www.youtube.com/watch?v=bioLec456",
		"domain":         "www.youtube.com",
		"title":          "AP Biology Mitosis Lecture",
		"text_excerpt":   "YouTube Video | Category: Education | University biology lecture on cell division.",
		"has_video_meta": true,
		"student_email":  "maya@school.edu",
	})
	if evAllow["action"] != "allow" {
		t.Fatalf("expected educational YouTube video allowed, got %+v", evAllow)
	}

	// Verify Student Activity audit log recorded maya@school.edu with her exact student_id!
	logs, err := st.ListAuditLogsScoped(ctx, store.User{Role: store.RoleAdmin}, "", "", "", student.ID, 20)
	if err != nil || len(logs) < 4 {
		t.Fatalf("expected >=4 audit logs attributed to student %d, got %d err=%v", student.ID, len(logs), err)
	}
	if logs[0].StudentEmail != "maya@school.edu" || logs[0].Method != "CHROME-EXT" {
		t.Errorf("unexpected audit entry attribution: %+v", logs[0])
	}
}
