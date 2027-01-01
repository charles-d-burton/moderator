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

func TestParseDurationExtendedSupportsDaysAndWeeks(t *testing.T) {
	cases := []struct {
		in   string
		want int64 // hours
	}{
		{"7d", 168},
		{"30d", 720},
		{"90days", 2160},
		{"1.5d", 36},
		{"2w", 336},
		{"1w2d12h", 228},
		{"6h", 6},
	}
	for _, tc := range cases {
		got, err := ParseDurationExtended(tc.in)
		if err != nil {
			t.Fatalf("ParseDurationExtended(%q) unexpected error: %v", tc.in, err)
		}
		if int64(got.Hours()) != tc.want {
			t.Errorf("ParseDurationExtended(%q) = %v, want %dh", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", "0d", "-5d", "10x", "days"} {
		if _, err := ParseDurationExtended(bad); err == nil {
			t.Errorf("ParseDurationExtended(%q) expected error, got nil", bad)
		}
	}

	p := PolicyConfig{DefaultCacheTTL: "30d", DomainCacheTTL: "90d", BlockedCacheTTL: "1d"}
	if p.DefaultCacheDuration().Hours() != 720 || p.DomainCacheDuration().Hours() != 2160 || p.BlockedCacheDuration().Hours() != 24 {
		t.Fatalf("unexpected policy durations: %v / %v / %v", p.DefaultCacheDuration(), p.DomainCacheDuration(), p.BlockedCacheDuration())
	}
}
