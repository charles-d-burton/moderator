package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charles-d-burton/moderator/internal/config"
)

func TestExtractHTMLAndPromptInjectionDelimiters(t *testing.T) {
	rawHTML := `<!doctype html>
<html>
<head>
  <title>Cell Mitosis — AP Biology Study Guide</title>
  <meta name="description" content="Complete academic overview of eukaryotic cell division.">
  <meta property="og:site_name" content="BioReference">
  <script>alert("ignore me");</script>
  <style>body { color: red; }</style>
</head>
<body>
  <nav>Home | Pricing | Login</nav>
  <h1>Stages of Mitosis</h1>
  <p>Mitosis consists of prophase, metaphase, anaphase, and telophase.</p>
  <pre><code>def phases(): return ["prophase", "metaphase"]</code></pre>
  <footer>Copyright 2026</footer>
</body>
</html>`

	snap := ExtractPage("https://bioref.example/mitosis", "bioref.example", "text/html; charset=utf-8", 200, []byte(rawHTML), 2000)
	if snap.Title != "Cell Mitosis — AP Biology Study Guide" {
		t.Errorf("unexpected title: %q", snap.Title)
	}
	if !snap.HasCodeBlocks {
		t.Errorf("expected HasCodeBlocks=true")
	}
	if strings.Contains(snap.TextExcerpt, "alert") || strings.Contains(snap.TextExcerpt, "Pricing") {
		t.Errorf("script or nav text leaked into excerpt: %q", snap.TextExcerpt)
	}
	if !strings.Contains(snap.TextExcerpt, "metaphase") {
		t.Errorf("expected body text in excerpt, got: %q", snap.TextExcerpt)
	}

	userPrompt := BuildUserPrompt(snap)
	if !strings.Contains(userPrompt, "<untrusted_webpage_content>") || !strings.Contains(userPrompt, "</untrusted_webpage_content>") {
		t.Errorf("missing untrusted content delimiters in user prompt")
	}
}

func TestParseDecisionJSONVariants(t *testing.T) {
	fenced := "```json\n{\"allow\": true, \"category\": \"academic\", \"confidence\": 0.94, \"reason\": \"Peer-reviewed paper\", \"scope\": \"page\", \"suggested_ttl_seconds\": 7200}\n```"
	d, err := ParseDecisionJSON(fenced)
	if err != nil {
		t.Fatalf("ParseDecisionJSON error: %v", err)
	}
	if !d.Allow || d.Category != "academic" || d.Scope != "page" || d.Confidence != 0.94 {
		t.Fatalf("unexpected parsed decision: %+v", d)
	}
}

func TestAllHTTPProviders(t *testing.T) {
	decisionJSON := `{"allow":true,"category":"academic","confidence":0.95,"reason":"Scholarly research article","scope":"page","suggested_ttl_seconds":3600}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]string{"content": decisionJSON}},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/api/chat"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": map[string]string{"content": decisionJSON},
			})
		case strings.HasSuffix(r.URL.Path, "/v1/messages"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []map[string]string{{"type": "text", "text": decisionJSON}},
			})
		case strings.Contains(r.URL.Path, ":generateContent"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{"content": map[string]any{"parts": []map[string]string{{"text": decisionJSON}}}},
				},
			})
		default:
			http.Error(w, "unknown path "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	snap := PageSnapshot{
		URL:         "https://example.org/paper",
		Domain:      "example.org",
		Title:       "Quantum Mechanics Review",
		TextExcerpt: "Abstract: This peer-reviewed journal paper studies wavefunctions.",
	}

	for _, provider := range []string{"openai", "ollama", "anthropic", "gemini", "heuristic"} {
		ins, err := NewInspector(config.AIConfig{
			Provider: provider,
			Model:    "test-model",
			Endpoint: srv.URL,
			APIKey:   "test-key",
		})
		if err != nil {
			t.Fatalf("NewInspector(%s) error: %v", provider, err)
		}
		dec, err := ins.Inspect(context.Background(), snap)
		if err != nil {
			t.Fatalf("%s Inspect error: %v", provider, err)
		}
		if !dec.Allow {
			t.Errorf("%s expected Allow=true, got %+v", provider, dec)
		}
	}
}

func TestTokenOptimizationExtractorAndProviders(t *testing.T) {
	rawHTML := `<!doctype html>
<html>
<head>
  <title>Organic Chemistry Notes</title>
  <link rel="canonical" href="https://chem.example.org/alkenes">
</head>
<body>
  <header>Sign Up For Newsletter</header>
  <aside>Sponsored Sidebar Ad Stuff</aside>
  <div role="dialog">Accept All Cookies Banner</div>
  <main>
    <article>
      <h1>Alkenes and Double Bonds</h1>
      <p>` + strings.Repeat("Carbon-carbon double bonds undergo electrophilic addition reactions in organic chemistry. ", 4) + `</p>
    </article>
  </main>
  <form><label>Subscribe Email</label></form>
</body>
</html>`

	snap := ExtractPage("https://chem.example.org/alkenes?sid=999&utm_source=x", "chem.example.org", "text/html", 200, []byte(rawHTML), 2400)
	if snap.CanonicalURL != "https://chem.example.org/alkenes" {
		t.Fatalf("expected canonical URL extracted, got %q", snap.CanonicalURL)
	}
	for _, banned := range []string{"Newsletter", "Sponsored Sidebar", "Accept All Cookies", "Subscribe Email"} {
		if strings.Contains(snap.TextExcerpt, banned) {
			t.Errorf("boilerplate %q leaked into extracted text: %q", banned, snap.TextExcerpt)
		}
	}
	if !strings.Contains(snap.TextExcerpt, "electrophilic addition") {
		t.Errorf("expected <main>/<article> text extracted, got %q", snap.TextExcerpt)
	}

	// Verify Gemini 2.5 Flash disables thinkingBudget and parses usageMetadata.
	var sawThinkingZero bool
	var sawAnthropicCache bool
	decisionJSON := `{"allow":true,"category":"academic","confidence":0.95,"reason":"Chemistry notes","scope":"domain","suggested_ttl_seconds":86400}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, ":generateContent") {
			if gc, ok := body["generationConfig"].(map[string]any); ok {
				if tc, ok := gc["thinkingConfig"].(map[string]any); ok && tc["thinkingBudget"] == float64(0) {
					sawThinkingZero = true
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{"content": map[string]any{"parts": []map[string]string{{"text": decisionJSON}}}},
				},
				"usageMetadata": map[string]any{
					"promptTokenCount":        210,
					"candidatesTokenCount":    42,
					"cachedContentTokenCount": 120,
				},
			})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/v1/messages") {
			if sysBlocks, ok := body["system"].([]any); ok && len(sysBlocks) > 0 {
				if blk, ok := sysBlocks[0].(map[string]any); ok && blk["cache_control"] != nil {
					sawAnthropicCache = true
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []map[string]string{{"type": "text", "text": decisionJSON}},
				"usage": map[string]any{
					"input_tokens":            190,
					"output_tokens":           38,
					"cache_read_input_tokens": 110,
				},
			})
			return
		}
		http.Error(w, "unexpected path", http.StatusNotFound)
	}))
	defer srv.Close()

	gem, _ := NewInspector(config.AIConfig{Provider: "gemini", Model: "gemini-2.5-flash", Endpoint: srv.URL, APIKey: "k"})
	dec, err := gem.Inspect(context.Background(), snap)
	if err != nil {
		t.Fatalf("gemini inspect: %v", err)
	}
	if !sawThinkingZero {
		t.Errorf("expected Gemini 2.5 Flash request to set thinkingConfig.thinkingBudget=0")
	}
	if dec.Usage.PromptTokens != 210 || dec.Usage.CompletionTokens != 42 || dec.Usage.CachedTokens != 120 {
		t.Errorf("unexpected Gemini token usage: %+v", dec.Usage)
	}

	anth, _ := NewInspector(config.AIConfig{Provider: "anthropic", Model: "claude-3-5-haiku-latest", Endpoint: srv.URL, APIKey: "k"})
	decA, err := anth.Inspect(context.Background(), snap)
	if err != nil {
		t.Fatalf("anthropic inspect: %v", err)
	}
	if !sawAnthropicCache {
		t.Errorf("expected Anthropic system prompt to include ephemeral cache_control")
	}
	if decA.Usage.PromptTokens != 190 || decA.Usage.CompletionTokens != 38 || decA.Usage.CachedTokens != 110 {
		t.Errorf("unexpected Anthropic token usage: %+v", decA.Usage)
	}

	// Verify LocalPreFilter handles obvious .edu, reputable news (cnn.com), and explicit casino while escalating ambiguous .com.
	if d, ok := LocalPreFilter(PageSnapshot{Domain: "ocw.mit.edu", Title: "Linear Algebra"}, false); !ok || !d.Allow || d.Scope != "domain" {
		t.Errorf("expected LocalPreFilter to allow .edu domain, got ok=%v dec=%+v", ok, d)
	}
	if d, ok := LocalPreFilter(PageSnapshot{Domain: "www.cnn.com", Title: "CNN Breaking News"}, false); !ok || !d.Allow || d.Category != "news" {
		t.Errorf("expected LocalPreFilter to allow cnn.com as news, got ok=%v dec=%+v", ok, d)
	}
	if d, ok := LocalPreFilter(PageSnapshot{Domain: "bet.example", TextExcerpt: "Play online casino and slot machine"}, false); !ok || d.Allow {
		t.Errorf("expected LocalPreFilter to fast-block explicit casino, got ok=%v dec=%+v", ok, d)
	}
	if _, ok := LocalPreFilter(PageSnapshot{Domain: "randomblog.com", Title: "Daily Post", TextExcerpt: "Just some general commentary."}, false); ok {
		t.Errorf("expected LocalPreFilter to escalate ambiguous .com page to LLM")
	}
	h := NewHeuristicInspector(config.AIConfig{Provider: "heuristic"})
	if d, err := h.Inspect(context.Background(), PageSnapshot{Domain: "www.cnn.com", URL: "https://www.cnn.com/", Title: "CNN"}); err != nil || !d.Allow || d.Category != "news" {
		t.Errorf("expected HeuristicInspector to allow cnn.com as news, got dec=%+v err=%v", d, err)
	}
}

func TestYouTubeMetadataExtractionJSONAndHTML(t *testing.T) {
	innerTubeJSON := `{
		"responseContext": {"visitorData": "` + strings.Repeat("tracking_junk_", 300) + `"},
		"videoDetails": {
			"videoId": "gameRev1234",
			"title": "Elden Ring DLC Full Video Game Review",
			"author": "GameSpot",
			"shortDescription": "Our full gameplay review of the new expansion.",
			"keywords": ["video game", "gaming", "review", "rpg"]
		},
		"microformat": {
			"playerMicroformatRenderer": {
				"category": "Gaming"
			}
		}
	}`
	snap := ExtractPage("https://www.youtube.com/watch?v=gameRev1234", "www.youtube.com", "application/json", 200, []byte(innerTubeJSON), 2400)
	if !snap.HasVideoMeta || snap.Title != "Elden Ring DLC Full Video Game Review" {
		t.Fatalf("failed to extract YouTube InnerTube metadata: %+v", snap)
	}
	if snap.OGType != "video:Gaming" || !strings.Contains(snap.TextExcerpt, "Category: Gaming") || !strings.Contains(snap.TextExcerpt, "Channel: GameSpot") {
		t.Errorf("unexpected YouTube excerpt/type: og=%q excerpt=%q", snap.OGType, snap.TextExcerpt)
	}

	watchHTML := `<!doctype html><html><head><title>YouTube</title></head><body><script>var ytInitialPlayerResponse = {"videoDetails":{"videoId":"mathLec1234","title":"Vectors | Essence of linear algebra","author":"3Blue1Brown","shortDescription":"An educational visual introduction to vectors and linear algebra."},"microformat":{"playerMicroformatRenderer":{"category":"Education"}}};</script></body></html>`
	snap2 := ExtractPage("https://www.youtube.com/watch?v=mathLec1234", "www.youtube.com", "text/html", 200, []byte(watchHTML), 2400)
	if !snap2.HasVideoMeta || snap2.Title != "Vectors | Essence of linear algebra" || snap2.OGType != "video:Education" {
		t.Fatalf("failed to extract ytInitialPlayerResponse from HTML: %+v", snap2)
	}
}

func TestGenericMultiPlayerVideoMetadataExtraction(t *testing.T) {
	// 1. Twitch GraphQL JSON response (stream title + game displayName + channel login).
	twitchGQL := `[{"data":{"user":{"login":"prostreamer","stream":{"title":"Ranked Valorant Gameplay Stream","game":{"displayName":"Valorant"}}}}}]`
	s1 := ExtractPage("https://www.twitch.tv/prostreamer", "gql.twitch.tv", "application/json", 200, []byte(twitchGQL), 2400)
	if !s1.HasVideoMeta || !strings.Contains(s1.TextExcerpt, "Valorant") || !strings.Contains(s1.TextExcerpt, "Ranked Valorant Gameplay Stream") {
		t.Fatalf("failed to extract Twitch GQL metadata: %+v", s1)
	}

	// 2. Vimeo player /config JSON (skips progressive/hls streaming noise, extracts video title & owner).
	vimeoCfg := `{"request":{"files":{"hls":{"cdns":{"akfire":{"url":"https://big.noise"}}}}},"video":{"id":123456,"title":"AP Physics: Wave Optics Lab","owner":{"name":"MIT Physics"}}}`
	s2 := ExtractPage("https://vimeo.com/123456", "player.vimeo.com", "application/json", 200, []byte(vimeoCfg), 2400)
	if !s2.HasVideoMeta || s2.Title != "AP Physics: Wave Optics Lab" || !strings.Contains(s2.TextExcerpt, "MIT Physics") {
		t.Fatalf("failed to extract Vimeo /config metadata: %+v", s2)
	}
	if strings.Contains(s2.TextExcerpt, "akfire") {
		t.Errorf("streaming noise leaked into Vimeo excerpt: %q", s2.TextExcerpt)
	}

	// 3. Dailymotion /player/metadata/video JSON.
	dmJSON := `{"title":"World War II Documentary Part 1","channel":"news","owner":{"screenname":"HistoryArchive"},"tags":["history","documentary"]}`
	s3 := ExtractPage("https://www.dailymotion.com/video/x8abcde", "www.dailymotion.com", "application/json", 200, []byte(dmJSON), 2400)
	if s3.Title != "World War II Documentary Part 1" || !strings.Contains(s3.TextExcerpt, "HistoryArchive") || !strings.Contains(s3.TextExcerpt, "documentary") {
		t.Fatalf("failed to extract Dailymotion metadata: %+v", s3)
	}

	// 4. Generic JSON-LD VideoObject inside HTML (Rumble, TED, PBS, PeerTube, blogs, etc.).
	jsonLDHTML := `<!doctype html><html><head><title>Video</title><script type="application/ld+json">{"@context":"https://schema.org","@type":"VideoObject","name":"How DNA Replication Works","description":"Animated molecular biology tutorial.","genre":"Education","author":{"name":"BioLab"}}</script></head><body><div id="app"></div></body></html>`
	s4 := ExtractPage("https://videos.example.org/watch/dna", "videos.example.org", "text/html", 200, []byte(jsonLDHTML), 2400)
	if !s4.HasVideoMeta || !strings.Contains(s4.TextExcerpt, "How DNA Replication Works") || !strings.Contains(s4.TextExcerpt, "molecular biology") {
		t.Fatalf("failed to extract JSON-LD VideoObject from HTML: %+v", s4)
	}

	// 5. Modern SPA hydration script (__UNIVERSAL_DATA_FOR_REHYDRATION__ / __NEXT_DATA__).
	nextHTML := `<!doctype html><html><head><title>Kick</title></head><body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"livestream":{"session_title":"Late Night Casino Slots","is_mature":true,"categories":[{"name":"Slots & Casino"}]}}}}</script></body></html>`
	s5 := ExtractPage("https://kick.com/gambler", "kick.com", "text/html", 200, []byte(nextHTML), 2400)
	if !s5.HasVideoMeta || !strings.Contains(s5.TextExcerpt, "Late Night Casino Slots") || !strings.Contains(s5.TextExcerpt, "Mature/AdultFlag: true") {
		t.Fatalf("failed to extract __NEXT_DATA__ video metadata: %+v", s5)
	}
}
