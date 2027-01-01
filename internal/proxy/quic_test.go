package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestEndToEndQUICHTTP3MITMPageLevelAllowance(t *testing.T) {
	// 1. Local TLS 1.3 HTTPS origin server with a valid cert for "research.test".
	originCA, err := ca.LoadOrCreate(config.CAConfig{Organization: "Origin Public CA"})
	if err != nil {
		t.Fatalf("origin CA: %v", err)
	}
	originLeaf, err := originCA.CertForHost("research.test")
	if err != nil {
		t.Fatalf("origin leaf: %v", err)
	}

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	origin.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{*originLeaf},
	}
	origin.StartTLS()
	defer origin.Close()

	_, originPort, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split origin addr: %v", err)
	}

	originPool := x509.NewCertPool()
	originPool.AppendCertsFromPEM(originCA.CertPEM())

	// 2. Wire Moderator stack with strict far-end TLS verification and HTTP/3 MITM server.
	st, _ := store.Open(":memory:")
	defer st.Close()
	schoolCA, _ := ca.LoadOrCreate(config.CAConfig{Organization: "School District CA"})
	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	_ = lists.InjectFeedDomains(context.Background(), "hagezi-pro", []string{"blocked-quic.example"})

	aiCfg := config.AIConfig{Provider: "heuristic", MaxContentChars: 4000}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)

	proxyCfg := config.Default().Proxy
	proxyCfg.ExplicitAddr = ""
	proxyCfg.BlockPageReviewURL = "http://localhost:9090"
	proxyCfg.StrictUpstreamTLS = true
	proxySrv := NewServer(proxyCfg, aiCfg, schoolCA, lists, eng, nil)

	// Map "research.test" -> local origin listener while keeping strict TLS cert verification!
	proxySrv.SetUpstreamTransport(&http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, origin.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    originPool,
		},
	})

	// Override verifyUpstreamCertificate's TCP target by dialing origin's local address when testing.
	// Since research.test doesn't exist in public DNS, we wrap Dial via a local HTTP/3 listener bound to UDP.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()

	// Bind research.test verification to local origin using proxySrv.transport's DialContext:
	// First ensure verifyUpstreamCertificate uses proxySrv.transport.DialContext when provided.
	h3Srv := proxySrv.NewHTTP3Server(originPort)
	defer h3Srv.Close()
	go func() {
		_ = h3Srv.Serve(udpConn)
	}()

	// 3. Real HTTP/3 (QUIC) student client trusting ONLY the School Root CA.
	schoolPool := x509.NewCertPool()
	schoolPool.AppendCertsFromPEM(schoolCA.CertPEM())

	h3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    schoolPool,
		},
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, udpConn.LocalAddr().String(), tlsCfg, cfg)
		},
	}
	defer h3Transport.Close()
	h3Client := &http.Client{Transport: h3Transport, Timeout: 10 * time.Second}

	// Test A: Educational page over native HTTP/3 (QUIC) -> ALLOWED!
	resp, err := h3Client.Get("https://research.test/science/mitosis")
	if err != nil {
		t.Fatalf("HTTP/3 GET educational page failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 3 {
		t.Errorf("expected HTTP/3.0, got %s", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Cell Biology") {
		t.Fatalf("expected 200 educational page over HTTP/3, got %d: %s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Moderator-Verdict") != "allow" {
		t.Errorf("expected X-Moderator-Verdict=allow, got %q", resp.Header.Get("X-Moderator-Verdict"))
	}

	// Test B: Gaming page on the EXACT SAME HTTP/3 QUIC host -> BLOCKED!
	resp2, err := h3Client.Get("https://research.test/arcade/shooter")
	if err != nil {
		t.Fatalf("HTTP/3 GET gaming page failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden || !strings.Contains(string(body2), "Request Teacher Review") {
		t.Fatalf("expected 403 block page over HTTP/3, got %d", resp2.StatusCode)
	}

	// Test C: Blacklisted domain over QUIC -> returns HTTP 403 Moderator Block Page
	// with exact blacklist reason over HTTP/3 (ZERO upstream dial!).
	resp3, err := h3Client.Get("https://blocked-quic.example/index.html")
	if err != nil {
		t.Fatalf("expected HTTP/3 block page for blacklisted domain, got transport error: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden || resp3.Header.Get("X-Moderator-Source") != "blacklist" || !strings.Contains(string(body3), "blocked-quic.example") {
		t.Fatalf("expected 403 blacklist block page over HTTP/3, got code=%d source=%q body=%s", resp3.StatusCode, resp3.Header.Get("X-Moderator-Source"), string(body3))
	}
}

func TestOrigDstKeyFormatting(t *testing.T) {
	v4 := origDstKey{ip: net.IPv4(216, 239, 32, 21).To4(), port: 443}
	if got := v4.addrString(); got != "216.239.32.21:443" {
		t.Fatalf("v4 addrString = %q, want 216.239.32.21:443", got)
	}
	v6 := origDstKey{ip: net.ParseIP("2606:4700:4700::1111"), port: 443}
	if got := v6.addrString(); got != "[2606:4700:4700::1111]:443" {
		t.Fatalf("v6 addrString = %q, want [2606:4700:4700::1111]:443", got)
	}
}
