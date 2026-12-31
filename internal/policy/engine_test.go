package policy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestStrictEvaluationOrderAndSingleflight(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	ctx := context.Background()

	// Put "conflict.example" on BOTH blacklist and whitelist -> Blacklist MUST win!
	_ = lists.InjectFeedDomains(ctx, "hagezi-pro", []string{"conflict.example", "malware.test"})
	_, _ = st.AddRule(ctx, store.Rule{ListType: store.ListWhitelist, Pattern: "conflict.example"})
	_, _ = st.AddRule(ctx, store.Rule{ListType: store.ListWhitelist, Pattern: "goodschool.edu"})
	_ = lists.ReloadRules(ctx)

	var aiCalls atomic.Int32
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aiCalls.Add(1)
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"content": `{"allow":true,"category":"academic","confidence":0.93,"reason":"Educational physics tutorial","scope":"page","suggested_ttl_seconds":3600}`,
			},
		})
	}))
	defer mockAI.Close()

	aiCfg := config.AIConfig{
		Provider: "ollama",
		Model:    "test-llama",
		Endpoint: mockAI.URL,
	}
	ins, err := ai.NewConfigurableInspector(aiCfg)
	if err != nil {
		t.Fatalf("NewConfigurableInspector: %v", err)
	}

	pCfg := config.Default().Policy
	eng := NewEngine(pCfg, aiCfg, st, lists, ins, nil)

	// 1. Blacklist beats whitelist.
	res := eng.PreCheck(ctx, "conflict.example", "https://conflict.example/index.html")
	if res.Action != ActionBlock || res.Source != "blacklist" {
		t.Fatalf("expected blacklist to override whitelist, got %+v", res)
	}

	// 2. Whitelist allows immediately without AI.
	res = eng.PreCheck(ctx, "goodschool.edu", "https://goodschool.edu/lesson1")
	if res.Action != ActionAllow || res.Source != "whitelist" {
		t.Fatalf("expected whitelist allow, got %+v", res)
	}

	// 3. Uncategorized page -> ActionNeedAI.
	res = eng.PreCheck(ctx, "physics.example", "https://physics.example/kinematics?utm_source=test")
	if res.Action != ActionNeedAI {
		t.Fatalf("expected ActionNeedAI, got %+v", res)
	}

	// 4. Concurrent channel singleflight: 16 goroutines evaluate the same URL -> only 1 AI call!
	snap := ai.PageSnapshot{
		URL:         "https://physics.example/kinematics?utm_source=test",
		Domain:      "physics.example",
		Title:       "Kinematics Lesson",
		TextExcerpt: "Velocity and acceleration equations.",
	}
	var wg sync.WaitGroup
	results := make([]Result, 16)
	for i := range 16 {
		wg.Go(func() {
			results[i] = eng.EvaluateWithAI(ctx, snap)
		})
	}
	wg.Wait()

	if calls := aiCalls.Load(); calls != 1 {
		t.Fatalf("expected channel singleflight to coalesce 16 calls into 1, got %d", calls)
	}
	for i, r := range results {
		if r.Action != ActionAllow || r.Source != "ai" {
			t.Errorf("result[%d] = %+v, want allow/ai", i, r)
		}
	}

	// 5. Subsequent PreCheck hits lock-free L1 cache!
	cached := eng.PreCheck(ctx, "physics.example", "https://physics.example/kinematics?utm_medium=social")
	if cached.Action != ActionAllow || cached.Source != "cache" {
		t.Fatalf("expected cached allow (stripping utm_*), got %+v", cached)
	}
	if eng.Counters.L1CacheHit.Load() == 0 {
		t.Errorf("expected L1 HashTrieMap cache hit counter > 0")
	}
}
