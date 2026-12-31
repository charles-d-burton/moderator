package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestEndToEndHTTPSMITMPageLevelAllowance(t *testing.T) {
	// 1. Local HTTPS origin server hosting BOTH an educational article and a gaming page on the same host!
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/science/mitosis":
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>Biology Research: Mitosis</title></head><body><h1>Cell Biology</h1><p>This university peer-reviewed research paper explains biology, chemistry, and cell division with citations.</p></body></html>`)
		case "/arcade/shooter":
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>Play Free Arcade Games</title></head><body><h1>Unblocked Games</h1><p>Play free arcade games and browser shooter game right now with cheat codes!</p></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	// 2. Wire Moderator stack in-memory with Heuristic AI inspector.
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auth, err := ca.LoadOrCreate(config.CAConfig{Organization: "Test School CA"})
	if err != nil {
		t.Fatalf("ca.LoadOrCreate: %v", err)
	}

	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	_ = lists.InjectFeedDomains(context.Background(), "hagezi-pro", []string{"blocked-by-hagezi.example"})

	aiCfg := config.AIConfig{Provider: "heuristic", MaxContentChars: 4000}
	ins, err := ai.NewConfigurableInspector(aiCfg)
	if err != nil {
		t.Fatalf("inspector: %v", err)
	}

	pCfg := config.Default().Policy
	eng := policy.NewEngine(pCfg, aiCfg, st, lists, ins, nil)

	proxyCfg := config.Default().Proxy
	proxyCfg.ExplicitAddr = ""
	proxySrv := NewServer(proxyCfg, aiCfg, auth, lists, eng, nil)
	// Allow proxy's upstream client to trust httptest's local self-signed origin cert.
	proxySrv.SetUpstreamTransport(&http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	})

	proxyHTTP := httptest.NewServer(proxySrv)
	defer proxyHTTP.Close()

	// 3. Configure a student HTTP client that trusts ONLY our Moderator Root CA and routes through the proxy!
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(auth.CertPEM()) {
		t.Fatalf("failed appending Moderator Root CA PEM")
	}
	proxyURL, _ := url.Parse(proxyHTTP.URL)
	studentClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	// Test A: Educational biology page on uncategorized HTTPS host -> AI ALLOWS!
	resp, err := studentClient.Get(origin.URL + "/science/mitosis")
	if err != nil {
		t.Fatalf("GET educational page via MITM proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for educational page, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "Cell Biology") {
		t.Fatalf("expected original page HTML untouched, got: %s", string(body))
	}
	if resp.Header.Get("X-Moderator-Verdict") != "allow" {
		t.Errorf("expected X-Moderator-Verdict=allow, got %q", resp.Header.Get("X-Moderator-Verdict"))
	}

	// Test B: Recreational gaming page on the EXACT SAME HTTPS host -> AI BLOCKS!
	resp2, err := studentClient.Get(origin.URL + "/arcade/shooter")
	if err != nil {
		t.Fatalf("GET gaming page via MITM proxy failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for gaming page on same domain, got %d", resp2.StatusCode)
	}
	if !strings.Contains(string(body2), "Request Teacher Review") {
		t.Errorf("expected Moderator block page with teacher review form")
	}

	// Test C: Hagezi blacklisted domain -> rejected at CONNECT stage before upstream dial!
	_, err = studentClient.Get("https://blocked-by-hagezi.example/page")
	if err == nil {
		t.Fatalf("expected error connecting to blacklisted domain")
	}
}
