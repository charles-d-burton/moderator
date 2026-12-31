package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/ebpfctrl"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestTeacherDashboardAPIAndReviewFlow(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auth, _ := ca.LoadOrCreate(config.CAConfig{})
	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	aiCfg := config.AIConfig{Provider: "heuristic", GradeLevel: "K-12"}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)
	ebpfCtrl := ebpfctrl.New(config.EBPFConfig{}, nil)
	defer ebpfCtrl.Close()

	dash := NewServer(config.DashboardConfig{Enabled: true}, st, lists, eng, ins, auth, ebpfCtrl, nil, nil)
	ts := httptest.NewServer(dash.Handler())
	defer ts.Close()

	// 1. Download School Root CA cert.
	caResp, err := http.Get(ts.URL + "/ca.crt")
	if err != nil || caResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ca.crt failed: %v", err)
	}
	_ = caResp.Body.Close()

	// 2. Student submits a review request from the block page.
	revBody := `{"url":"https://mixed.org/physics/lab1","domain":"mixed.org","student_note":"AP Physics homework","original_reason":"Uncategorized"}`
	resp, err := http.Post(ts.URL+"/api/reviews", "application/json", strings.NewReader(revBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/reviews failed: err=%v status=%v", err, resp.StatusCode)
	}
	var created store.ReviewRequest
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()

	// 3. Teacher approves ONLY that specific URL.
	resBody := bytes.NewBufferString(`{"decision":"approved_url"}`)
	resp2, err := http.Post(ts.URL+"/api/reviews/1/resolve", "application/json", resBody)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("resolve review failed: err=%v status=%d", err, resp2.StatusCode)
	}
	_ = resp2.Body.Close()

	// 4. Policy engine now allows that specific page via teacher_override, while another page on mixed.org still needs AI!
	p1 := eng.PreCheck(context.Background(), "mixed.org", "https://mixed.org/physics/lab1")
	if p1.Action != policy.ActionAllow || p1.Source != "teacher_override" {
		t.Fatalf("expected teacher_override allow for approved URL, got %+v", p1)
	}
	p2 := eng.PreCheck(context.Background(), "mixed.org", "https://mixed.org/games/other")
	if p2.Action != policy.ActionNeedAI {
		t.Fatalf("expected other URL on same domain to still require AI, got %+v", p2)
	}

	// 5. Verify overview API returns JSON.
	ovResp, err := http.Get(ts.URL + "/api/overview")
	if err != nil || ovResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/overview failed: %v", err)
	}
	_ = ovResp.Body.Close()
}
