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

func TestPersistentMemoryWarmupDomainAutoPromotionAndMixedGuardrail(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	var aiCalls atomic.Int32
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aiCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"content": `{"allow":true,"category":"academic","confidence":0.95,"reason":"Educational article","scope":"page","suggested_ttl_seconds":3600}`,
			},
		})
	}))
	defer mockAI.Close()

	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	aiCfg := config.AIConfig{Provider: "ollama", Model: "test", Endpoint: mockAI.URL}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	pCfg := config.Default().Policy
	pCfg.DomainPromoteThreshold = 3
	eng := NewEngine(pCfg, aiCfg, st, lists, ins, nil)

	// 1. Evaluate 3 distinct pages on a regular informational domain -> auto-promotes domain!
	for _, path := range []string{"/article-1", "/article-2", "/article-3"} {
		res := eng.EvaluateWithAI(ctx, ai.PageSnapshot{
			URL:    "https://sciencenews.example" + path,
			Domain: "sciencenews.example",
			Title:  "Science Article",
		})
		if res.Action != ActionAllow {
			t.Fatalf("expected allow for %s, got %+v", path, res)
		}
	}
	if eng.Counters.DomainsPromoted.Load() != 1 {
		t.Fatalf("expected sciencenews.example auto-promoted after 3 allowed pages, got %d", eng.Counters.DomainsPromoted.Load())
	}

	// Page #4 on sciencenews.example MUST be remembered with 0 AI calls!
	callsBefore := aiCalls.Load()
	p4 := eng.PreCheck(ctx, "sciencenews.example", "https://sciencenews.example/article-4")
	if p4.Action != ActionAllow || p4.Source != "cache" {
		t.Fatalf("expected auto-promoted domain memory for /article-4, got %+v", p4)
	}
	if aiCalls.Load() != callsBefore {
		t.Fatalf("expected 0 extra AI calls for auto-promoted domain")
	}

	// 2. Simulate process restart with a fresh Engine -> WarmCache restores memory from SQLite!
	eng2 := NewEngine(pCfg, aiCfg, st, lists, ins, nil)
	warmed, err := eng2.WarmCache(ctx)
	if err != nil || warmed < 4 {
		t.Fatalf("expected WarmCache to load remembered verdicts, got count=%d err=%v", warmed, err)
	}
	p5 := eng2.PreCheck(ctx, "sciencenews.example", "https://sciencenews.example/article-5")
	if p5.Action != ActionAllow || p5.Source != "cache" {
		t.Fatalf("expected /article-5 remembered immediately after restart, got %+v", p5)
	}

	// 3. Mixed-content platform (youtube.com) NEVER auto-promotes to whole-domain!
	for _, vid := range []string{"vid1", "vid2", "vid3"} {
		_ = eng2.EvaluateWithAI(ctx, ai.PageSnapshot{
			URL:    "https://www.youtube.com/watch?v=" + vid,
			Domain: "www.youtube.com",
			Title:  "Physics Lecture",
		})
	}
	// Revisiting vid1 costs 0 AI calls (remembered per-video).
	v1 := eng2.PreCheck(ctx, "www.youtube.com", "https://www.youtube.com/watch?v=vid1")
	if v1.Action != ActionAllow || v1.Source != "cache" {
		t.Fatalf("expected previously approved YouTube video remembered, got %+v", v1)
	}
	// Brand-new vid4 MUST still require AI inspection!
	v4 := eng2.PreCheck(ctx, "www.youtube.com", "https://www.youtube.com/watch?v=vid4")
	if v4.Action != ActionNeedAI {
		t.Fatalf("expected mixed platform youtube.com NOT to auto-promote new videos, got %+v", v4)
	}
}

func TestLLMUsageOptimizationsPreFilterDedupAndBudget(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	var llmCalls atomic.Int32
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"content": `{"allow":true,"category":"academic","confidence":0.94,"reason":"Research article","scope":"page","suggested_ttl_seconds":3600}`,
			},
			"prompt_eval_count": 300,
			"eval_count":        50,
		})
	}))
	defer mockLLM.Close()

	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	preTrue := true
	aiCfg := config.AIConfig{
		Provider:          "ollama",
		Model:             "llama3.2",
		Endpoint:          mockLLM.URL,
		LocalPreFilter:    &preTrue,
		MaxCallsPerMinute: 10,
		DailyTokenBudget:  350, // Allows exactly 1 LLM call (300+50 tokens), then falls back!
	}
	ins, err := ai.NewConfigurableInspector(aiCfg)
	if err != nil {
		t.Fatalf("inspector: %v", err)
	}
	pCfg := config.Default().Policy
	pCfg.DomainPromoteThreshold = 0 // disable domain promotion so we isolate dedup & budget
	eng := NewEngine(pCfg, aiCfg, st, lists, ins, nil)

	// 1. Local pre-filter resolves clean .edu domain with 0 LLM calls!
	eduRes := eng.EvaluateWithAI(ctx, ai.PageSnapshot{
		URL:         "https://ocw.mit.edu/courses/18-06/",
		Domain:      "ocw.mit.edu",
		Title:       "Linear Algebra",
		TextExcerpt: "MIT OpenCourseWare mathematics lecture notes.",
	})
	if eduRes.Action != ActionAllow || eduRes.Source != "pre_filter" || llmCalls.Load() != 0 {
		t.Fatalf("expected pre_filter allow with 0 LLM calls, got res=%+v calls=%d", eduRes, llmCalls.Load())
	}

	// 2. First ambiguous page calls LLM once and records 350 tokens.
	articleText := "Detailed explanation of Maxwell equations and electromagnetic wave propagation in vacuum and dielectric media for high school physics students."
	r1 := eng.EvaluateWithAI(ctx, ai.PageSnapshot{
		URL:          "https://physicsnotes.example/waves?session=1",
		CanonicalURL: "https://physicsnotes.example/waves",
		Domain:       "physicsnotes.example",
		Title:        "Electromagnetic Waves",
		TextExcerpt:  articleText,
	})
	if r1.Action != ActionAllow || r1.Source != "ai" || llmCalls.Load() != 1 {
		t.Fatalf("expected 1 LLM call, got res=%+v calls=%d", r1, llmCalls.Load())
	}
	if eng.Counters.PromptTokens.Load() != 300 || eng.Counters.CompletionTokens.Load() != 50 {
		t.Fatalf("expected token counters 300/50, got %d/%d", eng.Counters.PromptTokens.Load(), eng.Counters.CompletionTokens.Load())
	}

	// 3. Canonical URL hit on a different URL variant costs 0 LLM calls!
	r2 := eng.EvaluateWithAI(ctx, ai.PageSnapshot{
		URL:          "https://physicsnotes.example/amp/waves?share=abc",
		CanonicalURL: "https://physicsnotes.example/waves",
		Domain:       "physicsnotes.example",
		Title:        "Different Title",
		TextExcerpt:  "Short preview",
	})
	if r2.Action != ActionAllow || r2.Source != "cache" || llmCalls.Load() != 1 {
		t.Fatalf("expected canonical URL cache hit with 0 extra LLM calls, got res=%+v calls=%d", r2, llmCalls.Load())
	}

	// 4. Content-hash deduplication on a totally different path with same body costs 0 LLM calls!
	r3 := eng.EvaluateWithAI(ctx, ai.PageSnapshot{
		URL:         "https://physicsnotes.example/mirror/waves-v2",
		Domain:      "physicsnotes.example",
		Title:       "Electromagnetic Waves",
		TextExcerpt: articleText,
	})
	if r3.Action != ActionAllow || r3.Source != "cache" || llmCalls.Load() != 1 || eng.Counters.ContentHashSaved.Load() != 1 {
		t.Fatalf("expected content-hash dedup hit, got res=%+v calls=%d hashSaved=%d", r3, llmCalls.Load(), eng.Counters.ContentHashSaved.Load())
	}

	// 5. Daily token budget (350) is now exhausted -> new distinct page degrades gracefully to local heuristic (0 extra LLM calls)!
	r4 := eng.EvaluateWithAI(ctx, ai.PageSnapshot{
		URL:         "https://other.example/biology",
		Domain:      "other.example",
		Title:       "Cell Biology Journal",
		TextExcerpt: "This peer-reviewed university journal abstract covers biology and chemistry research.",
	})
	if r4.Source != "ai_budget_fallback" || r4.Action != ActionAllow || llmCalls.Load() != 1 || eng.Counters.BudgetFallback.Load() != 1 {
		t.Fatalf("expected budget fallback allow with 0 extra LLM calls, got res=%+v calls=%d fallback=%d", r4, llmCalls.Load(), eng.Counters.BudgetFallback.Load())
	}
}
