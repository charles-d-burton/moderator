package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestEndToEndTLS13MITMCertMirroringAndPageLevelAllowance(t *testing.T) {
	// 1. Local TLS 1.3 HTTPS origin server hosting BOTH an educational article and a gaming page on the same host.
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		switch r.URL.Path {
		case "/science/mitosis":
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>Biology Research: Mitosis</title></head><body><h1>Cell Biology</h1><p>This university peer-reviewed research paper explains biology, chemistry, and cell division with citations.</p></body></html>`)
		case "/arcade/shooter":
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>Play Free Arcade Games</title></head><body><h1>Unblocked Games</h1><p>Play free arcade games and browser shooter game right now with cheat codes!</p></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	origin.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	origin.StartTLS()
	defer origin.Close()

	// Origin's cert pool represents trusted far-end public CAs for this test.
	originPool := x509.NewCertPool()
	originPool.AddCert(origin.Certificate())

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
	proxyCfg.BlockPageReviewURL = "http://localhost:9090"
	proxyCfg.StrictUpstreamTLS = true
	proxyCfg.StripAltSvc = true
	proxySrv := NewServer(proxyCfg, aiCfg, auth, lists, eng, nil)
	// Strictly validate upstream TLS 1.3 certs against originPool (NO InsecureSkipVerify!).
	proxySrv.SetUpstreamTransport(&http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    originPool,
		},
	})

	proxyHTTP := httptest.NewServer(proxySrv)
	defer proxyHTTP.Close()

	// Student client trusts ONLY our Moderator Root CA and speaks TLS 1.3 through the proxy.
	schoolPool := x509.NewCertPool()
	if !schoolPool.AppendCertsFromPEM(auth.CertPEM()) {
		t.Fatalf("failed appending Moderator Root CA PEM")
	}
	proxyURL, _ := url.Parse(proxyHTTP.URL)
	studentClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				RootCAs:    schoolPool,
			},
		},
	}

	// Test A: Educational biology page over TLS 1.3 -> ALLOWED, Alt-Svc stripped, cert extensions valid!
	resp, err := studentClient.Get(origin.URL + "/science/mitosis")
	if err != nil {
		t.Fatalf("GET educational page via TLS 1.3 MITM proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for educational page, got %d: %s", resp.StatusCode, string(body))
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 connection to client, got %v", resp.TLS)
	}
	leaf := resp.TLS.PeerCertificates[0]
	if len(leaf.SubjectKeyId) == 0 || len(leaf.AuthorityKeyId) == 0 {
		t.Errorf("expected SKI and AKI on mirrored leaf cert")
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("expected RFC 5280 ECDSA KeyUsageDigitalSignature only, got %v", leaf.KeyUsage)
	}
	if resp.Header.Get("Alt-Svc") != "" {
		t.Errorf("expected Alt-Svc header to be stripped, got %q", resp.Header.Get("Alt-Svc"))
	}
	if !strings.Contains(string(body), "Cell Biology") {
		t.Fatalf("expected original page HTML untouched, got: %s", string(body))
	}

	// Test B: Recreational gaming page on the EXACT SAME HTTPS host -> BLOCKED!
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

	// Test C: Untrusted far-end origin certificate MUST be rejected (never masked behind School Root CA!).
	rogueCA, err := ca.LoadOrCreate(config.CAConfig{Organization: "Rogue Untrusted CA"})
	if err != nil {
		t.Fatalf("rogue CA: %v", err)
	}
	rogueLeaf, err := rogueCA.CertForHost("127.0.0.1")
	if err != nil {
		t.Fatalf("rogue leaf: %v", err)
	}
	untrustedOrigin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "should never be reached")
	}))
	untrustedOrigin.TLS = &tls.Config{Certificates: []tls.Certificate{*rogueLeaf}}
	untrustedOrigin.StartTLS()
	defer untrustedOrigin.Close()
	if _, err := studentClient.Get(untrustedOrigin.URL + "/"); err == nil {
		t.Fatalf("expected proxy to refuse MITM on origin with untrusted far-end certificate")
	}

	// Test D: HaGeZi blacklisted domain -> returns HTTP 403 Material Design 3 Block Page
	// with exact blacklist rule & source (ZERO upstream dial — blocked-by-hagezi.example doesn't exist!).
	respBlk, err := studentClient.Get("https://blocked-by-hagezi.example/page")
	if err != nil {
		t.Fatalf("expected full Moderator block page over local TLS for blacklisted domain, got transport error: %v", err)
	}
	blkBody, _ := io.ReadAll(respBlk.Body)
	_ = respBlk.Body.Close()
	if respBlk.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for blacklisted domain, got %d", respBlk.StatusCode)
	}
	if respBlk.Header.Get("X-Moderator-Source") != "blacklist" || !strings.Contains(string(blkBody), "blocked-by-hagezi.example") || !strings.Contains(string(blkBody), "hagezi-pro") {
		t.Fatalf("expected blacklist block reason in response, got source=%q body=%s", respBlk.Header.Get("X-Moderator-Source"), string(blkBody))
	}
}

func TestStudentInspectingInterstitialAndSingleTokenCoalescing(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><head><title>Solar System Astronomy</title></head><body><h1>Planets</h1><p>Educational astronomy reference.</p></body></html>`)
	}))
	defer origin.Close()

	var aiCalls atomic.Int32
	slowAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aiCalls.Add(1)
		time.Sleep(250 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"content": `{"allow":true,"category":"academic","confidence":0.96,"reason":"Astronomy study page","scope":"page","suggested_ttl_seconds":3600}`,
			},
		})
	}))
	defer slowAI.Close()

	st, _ := store.Open(":memory:")
	defer st.Close()
	auth, _ := ca.LoadOrCreate(config.CAConfig{})
	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	aiCfg := config.AIConfig{Provider: "ollama", Model: "slow-llama", Endpoint: slowAI.URL, TimeoutSecs: 5}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)

	proxyCfg := config.Default().Proxy
	proxyCfg.ExplicitAddr = ""
	proxyCfg.InspectInterstitialEnabled = true
	proxyCfg.InspectInterstitialDelayMs = 40
	proxySrv := NewServer(proxyCfg, aiCfg, auth, lists, eng, nil)
	proxyHTTP := httptest.NewServer(proxySrv)
	defer proxyHTTP.Close()

	proxyURL, _ := url.Parse(proxyHTTP.URL)
	browser := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Request 1: Browser navigation (Accept: text/html) -> AI takes 250ms (> 40ms grace),
	// so student immediately sees the "Checking this page for class safety" interstitial!
	req1, _ := http.NewRequest(http.MethodGet, origin.URL+"/astronomy", nil)
	req1.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp1, err := browser.Do(req1)
	if err != nil {
		t.Fatalf("req1 failed: %v", err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.Header.Get("X-Moderator-Status") != "inspecting" || !strings.Contains(string(b1), "Checking this page for class safety") {
		t.Fatalf("expected student inspecting interstitial, got status=%q body=%s", resp1.Header.Get("X-Moderator-Status"), string(b1))
	}

	// Request 2: Student refreshes while AI is still running -> joins same job (no duplicate AI call!).
	req2, _ := http.NewRequest(http.MethodGet, origin.URL+"/astronomy", nil)
	req2.Header.Set("Accept", "text/html")
	resp2, err := browser.Do(req2)
	if err != nil {
		t.Fatalf("req2 failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()

	// Wait for background AI inspection to finish, then browser auto-refreshes -> gets real page from cache!
	time.Sleep(300 * time.Millisecond)
	req3, _ := http.NewRequest(http.MethodGet, origin.URL+"/astronomy", nil)
	req3.Header.Set("Accept", "text/html")
	resp3, err := browser.Do(req3)
	if err != nil {
		t.Fatalf("req3 failed: %v", err)
	}
	b3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || !strings.Contains(string(b3), "Educational astronomy reference") {
		t.Fatalf("expected real page after inspection completed, got %d: %s", resp3.StatusCode, string(b3))
	}
	if calls := aiCalls.Load(); calls != 1 {
		t.Fatalf("expected exactly 1 AI call across interstitial + refreshes + cache hit, got %d", calls)
	}
}

func TestWhitelistedDomainSkipsTLSMITM(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct origin TLS")
	}))
	defer origin.Close()

	originPool := x509.NewCertPool()
	originPool.AddCert(origin.Certificate())

	st, _ := store.Open(":memory:")
	defer st.Close()
	schoolCA, _ := ca.LoadOrCreate(config.CAConfig{Organization: "School District CA"})
	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)

	// Whitelist 127.0.0.1 (the test origin host) so it should skip TLS MITM completely.
	_, _ = st.AddRule(context.Background(), store.Rule{
		ListType:  store.ListWhitelist,
		Pattern:   "127.0.0.1",
		MatchType: store.MatchDomain,
	})
	_ = lists.ReloadRules(context.Background())

	aiCfg := config.AIConfig{Provider: "heuristic"}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)
	proxyCfg := config.Default().Proxy
	proxyCfg.ExplicitAddr = ""
	proxySrv := NewServer(proxyCfg, aiCfg, schoolCA, lists, eng, nil)
	proxyHTTP := httptest.NewServer(proxySrv)
	defer proxyHTTP.Close()

	proxyURL, _ := url.Parse(proxyHTTP.URL)
	// Client trusts ONLY the real origin cert (NOT the School Root CA!).
	// If Moderator tried to MITM, this TLS handshake would fail.
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: originPool},
		},
	}

	resp, err := client.Get(origin.URL + "/page")
	if err != nil {
		t.Fatalf("expected whitelisted domain to pass end-to-end TLS untouched (no MITM), got error: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "direct origin TLS" {
		t.Fatalf("unexpected body: %q", string(body))
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || !resp.TLS.PeerCertificates[0].Equal(origin.Certificate()) {
		t.Fatalf("expected original far-end TLS certificate untouched, got MITM cert")
	}
}

func TestProxySkipsLLMForNonPageNoiseAndStaticAssets(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, "console.log('ok');")
		case "/complete/search":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `["ocw",["ocw.mit.edu"]]`)
		case "/missing":
			http.NotFound(w, r)
		case "/ping":
			w.WriteHeader(http.StatusNoContent)
		case "/article":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>History Article</title></head><body><main><p>World history study guide for students.</p></main></body></html>`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer origin.Close()

	var llmCalls atomic.Int32
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"content": `{"allow":true,"category":"academic","confidence":0.94,"reason":"History study guide","scope":"page","suggested_ttl_seconds":3600}`,
			},
		})
	}))
	defer mockLLM.Close()

	st, _ := store.Open(":memory:")
	defer st.Close()
	schoolCA, _ := ca.LoadOrCreate(config.CAConfig{})
	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	aiCfg := config.AIConfig{Provider: "ollama", Model: "test", Endpoint: mockLLM.URL}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)

	proxyCfg := config.Default().Proxy
	proxyCfg.ExplicitAddr = ""
	proxyCfg.InspectInterstitialEnabled = false
	proxySrv := NewServer(proxyCfg, aiCfg, schoolCA, lists, eng, nil)
	proxyHTTP := httptest.NewServer(proxySrv)
	defer proxyHTTP.Close()

	proxyURL, _ := url.Parse(proxyHTTP.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// None of these should burn an LLM call:
	// 1) OPTIONS preflight
	reqOpt, _ := http.NewRequest(http.MethodOptions, origin.URL+"/article", nil)
	resp, err := client.Do(reqOpt)
	if err != nil {
		t.Fatalf("OPTIONS failed: %v", err)
	}
	_ = resp.Body.Close()

	// 2) HEAD check
	reqHead, _ := http.NewRequest(http.MethodHead, origin.URL+"/article", nil)
	resp, err = client.Do(reqHead)
	if err != nil {
		t.Fatalf("HEAD failed: %v", err)
	}
	_ = resp.Body.Close()

	// 3) Static JS asset without Referer
	reqJS, _ := http.NewRequest(http.MethodGet, origin.URL+"/app.js", nil)
	reqJS.Header.Set("Accept", "*/*")
	resp, err = client.Do(reqJS)
	if err != nil {
		t.Fatalf("GET /app.js failed: %v", err)
	}
	_ = resp.Body.Close()

	// 4) Browser search autocomplete JSON
	reqAuto, _ := http.NewRequest(http.MethodGet, origin.URL+"/complete/search?q=ocw", nil)
	reqAuto.Header.Set("Accept", "application/json")
	resp, err = client.Do(reqAuto)
	if err != nil {
		t.Fatalf("GET /complete/search failed: %v", err)
	}
	_ = resp.Body.Close()

	// 5) 404 Not Found
	resp, err = client.Get(origin.URL + "/missing")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /missing failed: status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 6) 204 No Content
	resp, err = client.Get(origin.URL + "/ping")
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("GET /ping failed: status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	if calls := llmCalls.Load(); calls != 0 {
		t.Fatalf("expected 0 LLM calls across OPTIONS/HEAD/JS/autocomplete/404/204, got %d", calls)
	}

	// 7) Actual HTML page SHOULD invoke the LLM exactly once.
	reqHTML, _ := http.NewRequest(http.MethodGet, origin.URL+"/article", nil)
	reqHTML.Header.Set("Accept", "text/html")
	resp, err = client.Do(reqHTML)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /article failed: err=%v", err)
	}
	_ = resp.Body.Close()
	if calls := llmCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 LLM call for real HTML article, got %d", calls)
	}
}

func TestYouTubeSPAPerVideoPlayerInspectionAllowAndBlock(t *testing.T) {
	// Mock YouTube origin serving /youtubei/v1/player for two different videos on the EXACT same URL path!
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody struct {
			VideoID string `json:"videoId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		w.Header().Set("Content-Type", "application/json")
		switch reqBody.VideoID {
		case "mathVid1234":
			_, _ = io.WriteString(w, `{"playabilityStatus":{"status":"OK"},"videoDetails":{"videoId":"mathVid1234","title":"Calculus Lecture: Derivatives","author":"MIT OpenCourseWare","shortDescription":"University calculus educational lecture on derivatives."},"microformat":{"playerMicroformatRenderer":{"category":"Education"}}}`)
		case "gameVid9999":
			_, _ = io.WriteString(w, `{"playabilityStatus":{"status":"OK"},"videoDetails":{"videoId":"gameVid9999","title":"Top 10 Video Game Reviews & Gameplay","author":"ArcadeHub","shortDescription":"Full video game review and gameplay walkthrough."},"microformat":{"playerMicroformatRenderer":{"category":"Gaming"}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	st, _ := store.Open(":memory:")
	defer st.Close()
	schoolCA, _ := ca.LoadOrCreate(config.CAConfig{})
	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	aiCfg := config.AIConfig{Provider: "heuristic", MaxContentChars: 2400}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)

	proxyCfg := config.Default().Proxy
	proxyCfg.ExplicitAddr = ""
	proxySrv := NewServer(proxyCfg, aiCfg, schoolCA, lists, eng, nil)

	// Invoke handleInspectedHTTP directly with Host=www.youtube.com pointing upstream at our mock origin.
	originURL, _ := url.Parse(origin.URL)
	proxySrv.SetUpstreamTransport(&http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", originURL.Host)
		},
	})

	// 1. Educational video via SPA POST /youtubei/v1/player -> ALLOWED!
	req1, _ := http.NewRequest(http.MethodPost, "http://www.youtube.com/youtubei/v1/player?prettyPrint=false", strings.NewReader(`{"videoId":"mathVid1234"}`))
	req1.Host = "www.youtube.com"
	req1.RemoteAddr = "10.100.0.15:12345"
	rec1 := httptest.NewRecorder()
	proxySrv.handleInspectedHTTP(rec1, req1, "http", "www.youtube.com")
	if rec1.Code != http.StatusOK || rec1.Header().Get("X-Moderator-Verdict") != "allow" || !strings.Contains(rec1.Body.String(), `"status":"OK"`) {
		t.Fatalf("expected educational YouTube video allowed, got code=%d verdict=%q body=%s", rec1.Code, rec1.Header().Get("X-Moderator-Verdict"), rec1.Body.String())
	}

	// 2. Gaming video via the EXACT SAME SPA POST /youtubei/v1/player URL -> MUST NOT hit mathVid1234's cache; MUST BLOCK with UNPLAYABLE JSON!
	req2, _ := http.NewRequest(http.MethodPost, "http://www.youtube.com/youtubei/v1/player?prettyPrint=false", strings.NewReader(`{"videoId":"gameVid9999"}`))
	req2.Host = "www.youtube.com"
	req2.RemoteAddr = "10.100.0.15:12345"
	rec2 := httptest.NewRecorder()
	proxySrv.handleInspectedHTTP(rec2, req2, "http", "www.youtube.com")
	if rec2.Header().Get("X-Moderator-Verdict") != "block" || !strings.Contains(rec2.Body.String(), `"status":"ERROR"`) || !strings.Contains(rec2.Body.String(), "Blocked by Moderator") {
		t.Fatalf("expected gaming YouTube video blocked inside SPA player, got code=%d verdict=%q body=%s", rec2.Code, rec2.Header().Get("X-Moderator-Verdict"), rec2.Body.String())
	}
}

func TestMultiVideoPlayerSPAPerItemInspectionTwitchVimeoAndGeneric(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/gql":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "sciencechannel") {
				_, _ = io.WriteString(w, `{"data":{"user":{"login":"sciencechannel","stream":{"title":"University Physics Lecture & Biology Research","game":{"displayName":"Science & Technology"}}}}}`)
			} else {
				_, _ = io.WriteString(w, `{"data":{"user":{"login":"gamer99","stream":{"title":"Full Video Game Review & Gameplay","game":{"displayName":"Gaming"}}}}}`)
			}
		case r.URL.Path == "/video/101010/config":
			_, _ = io.WriteString(w, `{"video":{"id":101010,"title":"Cell Biology Research Documentary","description":"Peer-reviewed university biology lesson.","owner":{"name":"ScienceLab"}}}`)
		case r.URL.Path == "/video/202020/config":
			_, _ = io.WriteString(w, `{"video":{"id":202020,"title":"Play Free Arcade Games Gameplay","description":"Browser shooter game walkthrough and cheat codes.","owner":{"name":"ArcadeZone"}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	st, _ := store.Open(":memory:")
	defer st.Close()
	schoolCA, _ := ca.LoadOrCreate(config.CAConfig{})
	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	aiCfg := config.AIConfig{Provider: "heuristic", MaxContentChars: 2400}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)
	proxyCfg := config.Default().Proxy
	proxyCfg.ExplicitAddr = ""
	proxySrv := NewServer(proxyCfg, aiCfg, schoolCA, lists, eng, nil)

	originURL, _ := url.Parse(origin.URL)
	proxySrv.SetUpstreamTransport(&http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", originURL.Host)
		},
	})

	// 1. Twitch GQL: science channel ALLOWED, gaming channel BLOCKED with 403 GraphQL JSON on the EXACT same /gql endpoint!
	twAllow, _ := http.NewRequest(http.MethodPost, "http://gql.twitch.tv/gql", strings.NewReader(`{"operationName":"StreamMetadata","variables":{"channelLogin":"sciencechannel"}}`))
	twAllow.Header.Set("Content-Type", "application/json")
	twAllow.Host = "gql.twitch.tv"
	twAllow.RemoteAddr = "10.100.0.15:1111"
	recTW1 := httptest.NewRecorder()
	proxySrv.handleInspectedHTTP(recTW1, twAllow, "http", "gql.twitch.tv")
	if recTW1.Code != http.StatusOK || recTW1.Header().Get("X-Moderator-Verdict") != "allow" {
		t.Fatalf("expected Twitch science channel allowed, got code=%d verdict=%q body=%s", recTW1.Code, recTW1.Header().Get("X-Moderator-Verdict"), recTW1.Body.String())
	}

	twBlock, _ := http.NewRequest(http.MethodPost, "http://gql.twitch.tv/gql", strings.NewReader(`{"operationName":"StreamMetadata","variables":{"channelLogin":"gamer99"}}`))
	twBlock.Header.Set("Content-Type", "application/json")
	twBlock.Host = "gql.twitch.tv"
	twBlock.RemoteAddr = "10.100.0.15:1111"
	recTW2 := httptest.NewRecorder()
	proxySrv.handleInspectedHTTP(recTW2, twBlock, "http", "gql.twitch.tv")
	if recTW2.Code != http.StatusForbidden || recTW2.Header().Get("X-Moderator-Verdict") != "block" || !strings.Contains(recTW2.Body.String(), `"errors"`) {
		t.Fatalf("expected Twitch gaming channel blocked with 403 GraphQL JSON, got code=%d verdict=%q body=%s", recTW2.Code, recTW2.Header().Get("X-Moderator-Verdict"), recTW2.Body.String())
	}

	// Follow-up Twitch PlaybackAccessToken for the blocked channel MUST hit cache and block immediately!
	twToken, _ := http.NewRequest(http.MethodPost, "http://gql.twitch.tv/gql", strings.NewReader(`{"operationName":"PlaybackAccessToken","variables":{"login":"gamer99"}}`))
	twToken.Header.Set("Content-Type", "application/json")
	twToken.Host = "gql.twitch.tv"
	twToken.RemoteAddr = "10.100.0.15:1111"
	recTW3 := httptest.NewRecorder()
	proxySrv.handleInspectedHTTP(recTW3, twToken, "http", "gql.twitch.tv")
	if recTW3.Code != http.StatusForbidden || recTW3.Header().Get("X-Moderator-Source") != "cache" {
		t.Fatalf("expected Twitch PlaybackAccessToken blocked from per-channel cache, got code=%d source=%q", recTW3.Code, recTW3.Header().Get("X-Moderator-Source"))
	}

	// 2. Vimeo player /config JSON: educational video allowed, gaming video blocked with 403 JSON!
	v1, _ := http.NewRequest(http.MethodGet, "http://player.vimeo.com/video/101010/config", nil)
	v1.Host = "player.vimeo.com"
	v1.RemoteAddr = "10.100.0.15:1111"
	recV1 := httptest.NewRecorder()
	proxySrv.handleInspectedHTTP(recV1, v1, "http", "player.vimeo.com")
	if recV1.Code != http.StatusOK || recV1.Header().Get("X-Moderator-Verdict") != "allow" {
		t.Fatalf("expected Vimeo educational video allowed, got code=%d verdict=%q", recV1.Code, recV1.Header().Get("X-Moderator-Verdict"))
	}

	v2, _ := http.NewRequest(http.MethodGet, "http://player.vimeo.com/video/202020/config", nil)
	v2.Host = "player.vimeo.com"
	v2.RemoteAddr = "10.100.0.15:1111"
	recV2 := httptest.NewRecorder()
	proxySrv.handleInspectedHTTP(recV2, v2, "http", "player.vimeo.com")
	if recV2.Code != http.StatusForbidden || recV2.Header().Get("X-Moderator-Verdict") != "block" {
		t.Fatalf("expected Vimeo gaming video blocked with 403 JSON, got code=%d verdict=%q body=%s", recV2.Code, recV2.Header().Get("X-Moderator-Verdict"), recV2.Body.String())
	}
}
