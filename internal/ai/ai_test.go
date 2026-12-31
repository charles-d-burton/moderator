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
