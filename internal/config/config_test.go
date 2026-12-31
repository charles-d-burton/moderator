package config

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveAutoDetectsPathsDNSAndAI(t *testing.T) {
	// Ensure no cloud API keys interfere with local Ollama probe test.
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("MODERATOR_AI_API_KEY", "")
	t.Setenv("GOOGLE_CLIENT_SECRET", "env-google-secret")

	// Mock local Ollama endpoint returning an installed model.
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]string{{"name": "qwen2.5:7b"}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ollama.Close()

	cfg := Default()
	cfg.DataDir = "/var/lib/moderator"
	cfg.EBPF.Enabled = true
	cfg.AI.Provider = "auto"
	cfg.AI.Endpoint = ollama.URL
	cfg.Auth.OIDCProviders = []OIDCProvider{{ID: "google", Type: "google", Enabled: true, ClientID: "cid"}}

	res := cfg.Resolve()

	if cfg.CA.CertPath != "/var/lib/moderator/ca/moderator-ca.crt" {
		t.Errorf("unexpected derived CA cert path: %q", cfg.CA.CertPath)
	}
	if cfg.Blocklist.CacheDir != "/var/lib/moderator/blocklists" {
		t.Errorf("unexpected derived blocklist cache dir: %q", cfg.Blocklist.CacheDir)
	}
	if cfg.Proxy.TransparentHTTPAddr != ":18080" || cfg.Proxy.TransparentHTTPSAddr != ":18443" {
		t.Errorf("expected TPROXY ports auto-enabled when eBPF enabled, got %q / %q", cfg.Proxy.TransparentHTTPAddr, cfg.Proxy.TransparentHTTPSAddr)
	}
	if res.AIProvider != "ollama" || res.AIModel != "qwen2.5:7b" {
		t.Errorf("expected auto-detected ollama/qwen2.5:7b, got %s/%s", res.AIProvider, res.AIModel)
	}
	if cfg.Auth.OIDCProviders[0].ClientSecret != "env-google-secret" {
		t.Errorf("expected GOOGLE_CLIENT_SECRET auto-resolved")
	}
	if !strings.HasPrefix(cfg.PublicURL, "http://") || cfg.Proxy.BlockPageReviewURL != cfg.PublicURL {
		t.Errorf("unexpected auto-resolved public URL: %q / review=%q", cfg.PublicURL, cfg.Proxy.BlockPageReviewURL)
	}
	if len(cfg.DNS.Upstreams) == 0 {
		t.Errorf("expected non-empty auto-resolved DNS upstreams")
	}
}

func TestDetectDNSUpstreamsSkipsLoopback(t *testing.T) {
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	content := "# systemd-resolved stub\nnameserver 127.0.0.53\nnameserver ::1\nnameserver 10.0.0.2\n"
	if err := os.WriteFile(resolv, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := detectDNSUpstreams(resolv)
	if len(got) != 1 || got[0] != "10.0.0.2:53" {
		t.Fatalf("expected [10.0.0.2:53], got %v", got)
	}
}
