package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/policy"
)

// StudentResolver maps a client IP or request headers (e.g. X-Moderator-Student)
// to a known student (studentID, studentEmail) for teacher-scoped audit visibility.
type StudentResolver func(clientIP string, r *http.Request) (int64, string)

type bgInspectOutcome struct {
	res       policy.Result
	redirect  *http.Response // non-nil if upstream returned 3xx redirect
	status    int
	headers   http.Header
	body      []byte
	truncated bool
	err       error
}

type bgInspectReq struct {
	key    string
	runFn  func() bgInspectOutcome
	respCh chan bgInspectOutcome
}

type bgInspectDone struct {
	key     string
	outcome bgInspectOutcome
}

// Server is Moderator's HTTP/HTTPS TLS 1.3-capable intercepting proxy supporting
// both explicit CONNECT proxy mode and Linux TPROXY transparent gateway mode.
// It strictly validates far-end TLS certificates before minting mirrored leaf
// certificates, and uses Go's http.Server for full streaming & WebSocket support.
type Server struct {
	cfg             config.ProxyConfig
	aiCfg           config.AIConfig
	authority       *ca.Authority
	lists           *blocklist.Manager
	engine          *policy.Engine
	transport       *http.Transport
	logger          *slog.Logger
	activeConn      atomic.Int64
	studentResolver atomic.Pointer[StudentResolver]
	bgInspectCh     chan bgInspectReq

	explicitSrv  *http.Server
	tproxyHTTP   net.Listener
	tproxyHTTP6  net.Listener
	tproxyHTTPS  net.Listener
	tproxyHTTPS6 net.Listener
	tproxyQUIC   net.PacketConn
	tproxyQUIC6  net.PacketConn
	quicSrv      io.Closer
	quicSrv6     io.Closer
}

func NewServer(
	cfg config.ProxyConfig,
	aiCfg config.AIConfig,
	authority *ca.Authority,
	lists *blocklist.Manager,
	engine *policy.Engine,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	timeout := time.Duration(cfg.UpstreamTimeoutSecs) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	sysRoots, _ := x509.SystemCertPool()
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS13,
			RootCAs:            sysRoots,
			InsecureSkipVerify: !cfg.StrictUpstreamTLS,
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
	s := &Server{
		cfg:         cfg,
		aiCfg:       aiCfg,
		authority:   authority,
		lists:       lists,
		engine:      engine,
		transport:   tr,
		logger:      logger,
		bgInspectCh: make(chan bgInspectReq, 64),
	}
	go s.runBgInspectCoordinator()
	return s
}

// runBgInspectCoordinator coalesces asynchronous browser page inspections using
// channels (zero mutexes) so auto-refreshes from the "Inspecting page..." interstitial
// never trigger duplicate upstream fetches or duplicate LLM token charges.
func (s *Server) runBgInspectCoordinator() {
	waiters := make(map[string][]chan bgInspectOutcome)
	doneCh := make(chan bgInspectDone, 64)

	for {
		select {
		case req := <-s.bgInspectCh:
			list, active := waiters[req.key]
			waiters[req.key] = append(list, req.respCh)
			if !active {
				key := req.key
				fn := req.runFn
				go func() {
					doneCh <- bgInspectDone{key: key, outcome: fn()}
				}()
			}
		case done := <-doneCh:
			for _, ch := range waiters[done.key] {
				select {
				case ch <- done.outcome:
				default:
				}
			}
			delete(waiters, done.key)
		}
	}
}

// SetUpstreamTransport allows tests or custom deployments to override the upstream RoundTripper/TLS config.
func (s *Server) SetUpstreamTransport(tr *http.Transport) {
	s.transport = tr
}

// SetStudentResolver registers a lock-free resolver that attributes traffic to enrolled students.
func (s *Server) SetStudentResolver(fn StudentResolver) {
	if fn == nil {
		s.studentResolver.Store(nil)
		return
	}
	s.studentResolver.Store(&fn)
}

func (s *Server) resolveStudent(clientIP string, r *http.Request) (int64, string) {
	if fnPtr := s.studentResolver.Load(); fnPtr != nil && *fnPtr != nil {
		return (*fnPtr)(clientIP, r)
	}
	return 0, ""
}

func (s *Server) ActiveConnections() int64 {
	return s.activeConn.Load()
}

// Start launches the configured explicit proxy and optional Linux TPROXY listeners.
func (s *Server) Start(ctx context.Context) error {
	if s.cfg.ExplicitAddr != "" {
		s.explicitSrv = &http.Server{
			Addr:              s.cfg.ExplicitAddr,
			Handler:           s,
			ReadHeaderTimeout: 15 * time.Second,
		}
		ln, err := net.Listen("tcp", s.cfg.ExplicitAddr)
		if err != nil {
			return fmt.Errorf("listen explicit proxy %s: %w", s.cfg.ExplicitAddr, err)
		}
		s.logger.Info("explicit HTTP/HTTPS TLS 1.3 MITM proxy listening", "addr", ln.Addr().String())
		go func() {
			if err := s.explicitSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("explicit proxy stopped", "err", err)
			}
		}()
	}

	if s.cfg.TransparentHTTPAddr != "" {
		if err := s.startTransparentHTTP(ctx, s.cfg.TransparentHTTPAddr); err != nil {
			return fmt.Errorf("start transparent HTTP listener: %w", err)
		}
	}
	if s.cfg.TransparentHTTPSAddr != "" {
		if err := s.startTransparentHTTPS(ctx, s.cfg.TransparentHTTPSAddr); err != nil {
			return fmt.Errorf("start transparent HTTPS listener: %w", err)
		}
	}
	if s.cfg.TransparentQUICAddr != "" {
		if err := s.startTransparentQUIC(ctx, s.cfg.TransparentQUICAddr); err != nil {
			return fmt.Errorf("start transparent QUIC/HTTP3 listener: %w", err)
		}
	}

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return nil
}

func (s *Server) Close() error {
	var errs []error
	if s.explicitSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		errs = append(errs, s.explicitSrv.Shutdown(ctx))
		cancel()
	}
	if s.tproxyHTTP != nil {
		errs = append(errs, s.tproxyHTTP.Close())
	}
	if s.tproxyHTTP6 != nil {
		errs = append(errs, s.tproxyHTTP6.Close())
	}
	if s.tproxyHTTPS != nil {
		errs = append(errs, s.tproxyHTTPS.Close())
	}
	if s.tproxyHTTPS6 != nil {
		errs = append(errs, s.tproxyHTTPS6.Close())
	}
	if s.quicSrv != nil {
		errs = append(errs, s.quicSrv.Close())
	}
	if s.quicSrv6 != nil {
		errs = append(errs, s.quicSrv6.Close())
	}
	if s.tproxyQUIC != nil {
		errs = append(errs, s.tproxyQUIC.Close())
	}
	if s.tproxyQUIC6 != nil {
		errs = append(errs, s.tproxyQUIC6.Close())
	}
	return errors.Join(errs...)
}

// ServeHTTP handles both explicit HTTP proxy requests and HTTPS CONNECT tunnels.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Host == "" && r.URL.Path == "/ca.crt" {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="moderator-ca.crt"`)
		_, _ = w.Write(s.authority.CertPEM())
		return
	}

	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}

	scheme := "http"
	if r.URL.Scheme != "" {
		scheme = r.URL.Scheme
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	s.handleInspectedHTTP(w, r, scheme, host)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	targetAddr := r.Host
	if _, _, splitErr := net.SplitHostPort(targetAddr); splitErr != nil {
		targetAddr = net.JoinHostPort(strings.Trim(targetAddr, "[]"), "443")
	}
	host, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = r.Host
	}
	domain := blocklist.NormalizeDomain(host)
	clientIP := clientIPFromAddr(r.RemoteAddr)
	studentID, studentEmail := s.resolveStudent(clientIP, r)

	// Stage 1: Blacklist fast-path — NEVER dial the blacklisted upstream server!
	// Instead, terminate TLS locally using the School Root CA and serve the full
	// Material Design 3 Moderator Block Page with the exact blacklist reason & review button.
	if blocked, matched, src := s.lists.CheckBlacklist(domain, "https://"+domain+"/"); blocked {
		res := policy.Result{
			Action:     policy.ActionBlock,
			Source:     "blacklist",
			Category:   src,
			Reason:     fmt.Sprintf("Matched blacklist rule %q (%s)", matched, src),
			Confidence: 1.0,
			Scope:      "domain",
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, http.MethodConnect, domain, "https://"+domain+"/", res, time.Since(start))
			http.Error(w, "Blocked by Moderator ("+res.Reason+")", http.StatusForbidden)
			return
		}
		clientConn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		s.activeConn.Add(1)
		defer func() {
			s.activeConn.Add(-1)
			_ = clientConn.Close()
		}()
		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		s.serveBlacklistBlockTLS(clientConn, host, clientIP, studentID, studentEmail, res, start)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	s.activeConn.Add(1)
	defer func() {
		s.activeConn.Add(-1)
		_ = clientConn.Close()
	}()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// TLS Bypass check: pinned cert domains (OCSP, MDM, school SSO) tunnel untouched.
	if s.lists.CheckBypass(domain) {
		s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, http.MethodConnect, domain, "https://"+domain+"/", policy.Result{
			Action:   policy.ActionAllow,
			Source:   "bypass",
			Category: "tls-bypass",
			Reason:   "Domain configured for TLS passthrough bypass",
		}, time.Since(start))
		s.tunnelRaw(clientConn, targetAddr)
		return
	}

	// Whitelisted & domain-remembered sites skip TLS MITM completely (zero interception!).
	if ok, res := s.engine.CheckDomainPassthrough(r.Context(), domain); ok {
		s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, "TLS-PASSTHROUGH", domain, "https://"+domain+"/", res, time.Since(start))
		s.tunnelRaw(clientConn, targetAddr)
		return
	}

	// Stage 4 required (uncategorized, mixed-content, or URL-prefix rules):
	// Perform strict far-end TLS 1.3 verification + cert mirroring + streaming MITM.
	s.serveMITMConn(clientConn, host, targetAddr, clientIP, studentID, studentEmail)
}

// verifyUpstreamCertificate connects to the real far-end origin over TLS 1.2/1.3,
// strictly validates its certificate chain against trusted roots, and returns
// its leaf x509.Certificate so Moderator can mirror its exact SANs and validity.
func (s *Server) verifyUpstreamCertificate(host, targetAddr string) (*x509.Certificate, error) {
	var baseTLS *tls.Config
	if s.transport != nil && s.transport.TLSClientConfig != nil {
		baseTLS = s.transport.TLSClientConfig.Clone()
	} else {
		sysRoots, _ := x509.SystemCertPool()
		baseTLS = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS13,
			RootCAs:            sysRoots,
			InsecureSkipVerify: !s.cfg.StrictUpstreamTLS,
		}
	}
	baseTLS.ServerName = host
	if baseTLS.MinVersion == 0 {
		baseTLS.MinVersion = tls.VersionTLS12
	}
	if baseTLS.MaxVersion == 0 {
		baseTLS.MaxVersion = tls.VersionTLS13
	}

	var rawConn net.Conn
	var err error
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if s.transport != nil && s.transport.DialContext != nil {
		rawConn, err = s.transport.DialContext(ctx, "tcp", targetAddr)
	} else {
		rawConn, err = (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", targetAddr)
	}
	if err != nil {
		return nil, err
	}
	conn := tls.Client(rawConn, baseTLS)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("upstream server presented no TLS certificate")
	}
	return state.PeerCertificates[0], nil
}

// serveBlacklistBlockTLS terminates TLS locally using a School Root CA leaf
// certificate WITHOUT ever dialing the blacklisted upstream server, and serves
// the full Material Design 3 Block Page (or JSON block response) with the exact
// blacklist rule, feed/category, reason, and "Request Teacher Review" button.
func (s *Server) serveBlacklistBlockTLS(
	clientConn net.Conn,
	host, clientIP string,
	studentID int64,
	studentEmail string,
	res policy.Result,
	start time.Time,
) {
	domain := blocklist.NormalizeDomain(host)
	tlsConn := tls.Server(clientConn, s.authority.TLSConfig(host))
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		// Record audit even if client aborted TLS (e.g. non-browser / pinned app).
		s.engine.RecordAuditForStudent(context.Background(), clientIP, studentID, studentEmail, "TLS-BLACKLIST", domain, "https://"+domain+"/", res, time.Since(start))
		_ = tlsConn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	var logged atomic.Bool
	ln := newOneShotListener(tlsConn)
	blkSrv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			reqHost := req.Host
			if reqHost == "" {
				reqHost = host
			}
			fullURL := fmt.Sprintf("https://%s%s", reqHost, req.URL.RequestURI())
			if !logged.Swap(true) {
				s.engine.RecordAuditForStudent(req.Context(), clientIP, studentID, studentEmail, req.Method, domain, fullURL, res, time.Since(start))
			}
			w.Header().Set("Connection", "close")
			s.writeAdaptiveBlockResponse(w, req, fullURL, domain, res, blockFormatHTML)
		}),
	}
	_ = blkSrv.Serve(ln)
	if !logged.Load() {
		s.engine.RecordAuditForStudent(context.Background(), clientIP, studentID, studentEmail, "TLS-BLACKLIST", domain, "https://"+domain+"/", res, time.Since(start))
	}
}

func (s *Server) serveMITMConn(clientConn net.Conn, host, targetAddr, clientIP string, studentID int64, studentEmail string) {
	start := time.Now()
	domain := blocklist.NormalizeDomain(host)

	// Step 1: Strictly verify the far-end origin certificate BEFORE minting a School CA leaf!
	// Never mask an expired, self-signed, or spoofed far-end certificate behind the trusted School CA.
	upstreamLeaf, err := s.verifyUpstreamCertificate(host, targetAddr)
	if err != nil {
		s.logger.Warn("far-end TLS verification failed; refusing to MITM untrusted origin",
			"host", host, "target", targetAddr, "err", err)
		s.engine.RecordAuditForStudent(context.Background(), clientIP, studentID, studentEmail, "TLS-VERIFY", domain, "https://"+domain+"/", policy.Result{
			Action:   policy.ActionBlock,
			Source:   "tls_verify_failed",
			Category: "security",
			Reason:   fmt.Sprintf("Far-end TLS certificate verification failed: %v", err),
		}, time.Since(start))
		return
	}

	// Step 2: TLS 1.3 handshake with the client using a leaf cert mirroring the far-end cert's SANs & validity.
	tlsConn := tls.Server(clientConn, s.authority.TLSConfigForUpstream(host, upstreamLeaf))
	_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		errMsg := err.Error()
		if strings.Contains(errMsg, "bad certificate") || strings.Contains(errMsg, "unknown certificate") || strings.Contains(errMsg, "certificate unknown") {
			s.logger.Warn("client rejected MITM cert (suspected certificate pinning — consider adding to TLS Bypass)",
				"host", host, "client_ip", clientIP, "err", err)
			s.engine.RecordAuditForStudent(context.Background(), clientIP, studentID, studentEmail, "TLS-PINNING", domain, "https://"+domain+"/", policy.Result{
				Action:   policy.ActionBlock,
				Source:   "tls_pinning",
				Category: "tls-bypass-candidate",
				Reason:   fmt.Sprintf("Client rejected inspection certificate (likely cert pinning); add %s to TLS Bypass if trusted", domain),
			}, time.Since(start))
		} else if !errors.Is(err, io.EOF) {
			s.logger.Warn("client TLS handshake failed during MITM", "host", host, "client_ip", clientIP, "err", err)
		}
		_ = tlsConn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	// Step 3: Serve the decrypted TLS 1.3 stream through Go's full stdlib http.Server
	// via a mutex-free channel oneShotListener (true streaming, range requests, WebSockets!).
	ln := newOneShotListener(tlsConn)
	mitmSrv := &http.Server{
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			req.RemoteAddr = clientIP
			if req.Host == "" {
				req.Host = targetAddr
			}
			s.handleInspectedHTTP(w, req, "https", req.Host)
		}),
	}
	_ = mitmSrv.Serve(ln)
}

func (s *Server) handleInspectedHTTP(w http.ResponseWriter, r *http.Request, scheme, hostHeader string) {
	start := time.Now()
	clientIP := clientIPFromAddr(r.RemoteAddr)
	studentID, studentEmail := s.resolveStudent(clientIP, r)

	hostOnly := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		hostOnly = h
	}
	domain := blocklist.NormalizeDomain(hostOnly)
	fullURL := fmt.Sprintf("%s://%s%s", scheme, hostHeader, r.URL.RequestURI())
	isMixed := s.engine.IsMixedContentDomain(domain)

	// Per-video & SPA media keying across ALL video/streaming/mixed platforms:
	// Normalizes YouTube (/watch, /shorts, /embed, POST /youtubei/v1/player),
	// Twitch (POST gql.twitch.tv/gql PlaybackAccessToken & metadata), Vimeo
	// (player.vimeo.com/video/<id>/config), Dailymotion (/player/metadata/video/<id>),
	// and generic mixed-content JSON/GraphQL POSTs so every individual video/channel
	// gets its own canonical cache key and player-appropriate block response.
	mediaTarget := resolveSPAMediaTarget(domain, r, isMixed)
	policyURL := fullURL
	if mediaTarget.policyURL != "" {
		policyURL = mediaTarget.policyURL
	}

	// Stages 1-3: Blacklist -> Whitelist -> Cached Verdict / Teacher Override.
	pre := s.engine.PreCheck(r.Context(), domain, policyURL)
	switch pre.Action {
	case policy.ActionBlock:
		s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, r.Method, domain, policyURL, pre, time.Since(start))
		s.writeAdaptiveBlockResponse(w, r, policyURL, domain, pre, mediaTarget.blockFormat)
		return

	case policy.ActionAllow:
		s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, r.Method, domain, policyURL, pre, time.Since(start))
		s.forwardDirect(w, r, scheme, hostHeader)
		return
	}

	// Non-content HTTP methods (HEAD, OPTIONS CORS preflights, TRACE) never contain
	// readable page content and have already passed Stage 1 Blacklist.
	if r.Method == http.MethodHead || r.Method == http.MethodOptions || r.Method == http.MethodTrace {
		s.engine.Counters.SubresourceSaved.Add(1)
		s.forwardDirect(w, r, scheme, hostHeader)
		return
	}

	// Zero-buffer static asset fast-path: non-blacklisted CSS/JS/img/font/media/manifest
	// assets stream directly without buffering or burning LLM tokens (even when Referer
	// is stripped by Referrer-Policy: no-referrer).
	if s.cfg.AllowSubresFromParent && isLikelySubresource(r) {
		s.engine.Counters.SubresourceSaved.Add(1)
		s.forwardDirect(w, r, scheme, hostHeader)
		return
	}

	// Allowed-parent XHR/Fetch/Worker fast-path: background JSON/API/worker calls made
	// by an already-allowed page on non-mixed domains skip redundant AI calls.
	if s.cfg.AllowSubresFromParent && isBackgroundSubresourceFetch(r) && !s.engine.IsMixedContentDomain(domain) {
		if s.hasAllowedParentContext(r) {
			s.engine.Counters.SubresourceSaved.Add(1)
			s.forwardDirect(w, r, scheme, hostHeader)
			return
		}
	}

	// Browser autocomplete, telemetry, and metadata endpoints (e.g. search suggest,
	// favicon, robots.txt, 204 beacons) that do not render HTML pages skip AI calls.
	if isBrowserNoiseRequest(r) {
		s.engine.Counters.SubresourceSaved.Add(1)
		s.forwardDirect(w, r, scheme, hostHeader)
		return
	}

	// Stage 4: Fetch upstream response and inspect page content with the AI agent.
	// For interactive browser HTML navigations, run asynchronously with a brief grace
	// window so slow AI calls show a calm "Checking this page..." interstitial instead
	// of leaving the student staring at a hung blank tab.
	if s.cfg.InspectInterstitialEnabled && isBrowserHTMLNavigation(r) {
		s.handleAsyncBrowserInspection(w, r, scheme, hostHeader, domain, fullURL, policyURL, pre.URLKey, clientIP, studentID, studentEmail, start)
		return
	}

	outReq, err := s.cloneUpstreamRequest(r, scheme, hostHeader, true)
	if err != nil {
		http.Error(w, "Bad gateway request", http.StatusBadGateway)
		return
	}
	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "Upstream unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Pass redirects and non-content/error statuses (204, 205, 304, 4xx, 5xx) directly
	// without wasting LLM tokens on error pages or empty acknowledgements.
	if (resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "") ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusResetContent ||
		resp.StatusCode == http.StatusNotModified ||
		resp.StatusCode >= 400 {
		s.engine.Counters.SubresourceSaved.Add(1)
		s.copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	maxInspect := s.cfg.MaxInspectBodyBytes
	if maxInspect <= 0 {
		maxInspect = 512 * 1024
	}
	// Video platforms & mixed SPAs (YouTube, TikTok, Twitch, Vimeo, Kick) embed
	// player JSON / hydration blobs that frequently exceed 512KB.
	if isMixed && maxInspect < 1536*1024 {
		maxInspect = 1536 * 1024
	}
	bufBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxInspect))
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		http.Error(w, "Error reading upstream body", http.StatusBadGateway)
		return
	}

	inspectBody := bufBytes
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		if gz, err := gzip.NewReader(bytes.NewReader(bufBytes)); err == nil {
			if decoded, derr := io.ReadAll(io.LimitReader(gz, maxInspect)); derr == nil {
				inspectBody = decoded
			}
			_ = gz.Close()
		}
	}

	// Never feed non-HTML binary assets (images, fonts, CSS, JS, audio/video streams)
	// or empty/stub non-HTML responses to a text AI classifier once they passed Stage 1 Blacklist.
	ct := resp.Header.Get("Content-Type")
	if isStaticMediaContentType(ct) || (len(inspectBody) == 0 && resp.StatusCode == http.StatusOK) {
		s.engine.Counters.SubresourceSaved.Add(1)
		s.copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		if len(bufBytes) > 0 {
			_, _ = w.Write(bufBytes)
		}
		_, _ = io.Copy(w, resp.Body)
		return
	}

	snap := ai.ExtractPage(policyURL, domain, ct, resp.StatusCode, inspectBody, s.engine.MaxContentChars())
	res := s.engine.EvaluateWithAI(r.Context(), snap)
	s.engine.RecordAuditForStudent(r.Context(), clientIP, studentID, studentEmail, r.Method, domain, policyURL, res, time.Since(start))

	if res.Action != policy.ActionAllow {
		fmtKind := mediaTarget.blockFormat
		if fmtKind == blockFormatHTML && strings.Contains(strings.ToLower(ct), "json") {
			fmtKind = blockFormatJSON
		}
		s.writeAdaptiveBlockResponse(w, r, policyURL, domain, res, fmtKind)
		return
	}

	// Page ALLOWED by AI -> stream buffered bytes + remaining upstream body directly!
	s.copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("X-Moderator-Verdict", "allow")
	w.Header().Set("X-Moderator-Category", res.Category)
	w.WriteHeader(resp.StatusCode)
	if len(bufBytes) > 0 {
		_, _ = w.Write(bufBytes)
	}
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) forwardDirect(w http.ResponseWriter, r *http.Request, scheme, hostHeader string) {
	// Support WebSocket upgrades transparently over TLS MITM.
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		s.forwardWebSocket(w, r, scheme, hostHeader)
		return
	}
	outReq, err := s.cloneUpstreamRequest(r, scheme, hostHeader, false)
	if err != nil {
		http.Error(w, "Bad gateway request", http.StatusBadGateway)
		return
	}
	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "Upstream unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	s.copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) forwardWebSocket(w http.ResponseWriter, r *http.Request, scheme, hostHeader string) {
	targetAddr := hostHeader
	if _, _, splitErr := net.SplitHostPort(targetAddr); splitErr != nil {
		port := "80"
		if scheme == "https" {
			port = "443"
		}
		targetAddr = net.JoinHostPort(strings.Trim(targetAddr, "[]"), port)
	}
	var upstream net.Conn
	var err error
	if scheme == "https" {
		hostOnly, _, _ := net.SplitHostPort(targetAddr)
		tlsCfg := s.transport.TLSClientConfig.Clone()
		tlsCfg.ServerName = hostOnly
		upstream, err = tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", targetAddr, tlsCfg)
	} else {
		upstream, err = net.DialTimeout("tcp", targetAddr, 10*time.Second)
	}
	if err != nil {
		http.Error(w, "WebSocket upstream error", http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if err := r.Write(upstream); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(upstream, brw)
	})
	wg.Go(func() {
		_, _ = io.Copy(clientConn, upstream)
	})
	wg.Wait()
}

func (s *Server) cloneUpstreamRequest(r *http.Request, scheme, hostHeader string, forInspection bool) (*http.Request, error) {
	u := *r.URL
	u.Scheme = scheme
	u.Host = hostHeader
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), r.Body)
	if err != nil {
		return nil, err
	}
	outReq.Header = r.Header.Clone()
	outReq.Host = hostHeader
	removeHopByHopHeaders(outReq.Header)
	if forInspection {
		outReq.Header.Set("Accept-Encoding", "gzip, identity")
	}
	return outReq, nil
}

func (s *Server) copyResponseHeaders(dst, src http.Header) {
	for k, vv := range src {
		if isHopByHop(k) {
			continue
		}
		// Strip Alt-Svc so browsers don't silently upgrade to UDP/443 QUIC and bypass TCP inspection.
		if s.cfg.StripAltSvc && strings.EqualFold(k, "Alt-Svc") {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func (s *Server) handleAsyncBrowserInspection(
	w http.ResponseWriter,
	r *http.Request,
	scheme, hostHeader, domain, fullURL, policyURL, urlKey, clientIP string,
	studentID int64,
	studentEmail string,
	start time.Time,
) {
	// Clone request headers with background context so upstream fetch + AI completes
	// even after we send the "Inspecting page..." interstitial to the browser.
	bgHeaders := r.Header.Clone()
	removeHopByHopHeaders(bgHeaders)
	bgHeaders.Set("Accept-Encoding", "gzip, identity")
	method := r.Method

	respCh := make(chan bgInspectOutcome, 1)
	s.bgInspectCh <- bgInspectReq{
		key: urlKey,
		runFn: func() bgInspectOutcome {
			timeout := time.Duration(s.cfg.UpstreamTimeoutSecs+s.aiCfg.TimeoutSecs+10) * time.Second
			if timeout < 25*time.Second {
				timeout = 25 * time.Second
			}
			bgCtx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			outReq, err := http.NewRequestWithContext(bgCtx, method, fullURL, nil)
			if err != nil {
				return bgInspectOutcome{err: err}
			}
			outReq.Header = bgHeaders
			outReq.Host = hostHeader

			resp, err := s.transport.RoundTrip(outReq)
			if err != nil {
				return bgInspectOutcome{err: err}
			}
			defer resp.Body.Close()

			if (resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "") ||
				resp.StatusCode == http.StatusNoContent ||
				resp.StatusCode == http.StatusResetContent ||
				resp.StatusCode == http.StatusNotModified ||
				resp.StatusCode >= 400 {
				s.engine.Counters.SubresourceSaved.Add(1)
				errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				return bgInspectOutcome{
					status:  resp.StatusCode,
					headers: resp.Header.Clone(),
					body:    errBody,
					res:     policy.Result{Action: policy.ActionAllow, Source: "passthrough_status"},
				}
			}

			maxInspect := s.cfg.MaxInspectBodyBytes
			if maxInspect <= 0 {
				maxInspect = 512 * 1024
			}
			if s.engine.IsMixedContentDomain(domain) && maxInspect < 1536*1024 {
				maxInspect = 1536 * 1024
			}
			bufBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxInspect+1))
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return bgInspectOutcome{err: readErr}
			}
			truncated := int64(len(bufBytes)) > maxInspect
			if truncated {
				bufBytes = bufBytes[:maxInspect]
			}

			inspectBody := bufBytes
			if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
				if gz, gerr := gzip.NewReader(bytes.NewReader(bufBytes)); gerr == nil {
					if decoded, derr := io.ReadAll(io.LimitReader(gz, maxInspect)); derr == nil {
						inspectBody = decoded
					}
					_ = gz.Close()
				}
			}

			ct := resp.Header.Get("Content-Type")
			if isStaticMediaContentType(ct) || (len(inspectBody) == 0 && resp.StatusCode == http.StatusOK) {
				s.engine.Counters.SubresourceSaved.Add(1)
				return bgInspectOutcome{
					res:       policy.Result{Action: policy.ActionAllow, Source: "static_asset", Category: "media"},
					status:    resp.StatusCode,
					headers:   resp.Header.Clone(),
					body:      bufBytes,
					truncated: truncated,
				}
			}
			snap := ai.ExtractPage(policyURL, domain, ct, resp.StatusCode, inspectBody, s.engine.MaxContentChars())
			res := s.engine.EvaluateWithAI(bgCtx, snap)
			s.engine.RecordAuditForStudent(bgCtx, clientIP, studentID, studentEmail, method, domain, policyURL, res, time.Since(start))

			return bgInspectOutcome{
				res:       res,
				status:    resp.StatusCode,
				headers:   resp.Header.Clone(),
				body:      bufBytes,
				truncated: truncated,
			}
		},
		respCh: respCh,
	}

	delay := time.Duration(s.cfg.InspectInterstitialDelayMs) * time.Millisecond
	if delay < 0 {
		delay = 350 * time.Millisecond
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case out := <-respCh:
		if out.err != nil {
			s.logger.Warn("upstream fetch failed during browser inspection", "url", fullURL, "err", out.err)
			http.Error(w, "Upstream unreachable: "+out.err.Error(), http.StatusBadGateway)
			return
		}
		if out.res.Action != policy.ActionAllow {
			s.writeBlockResponse(w, fullURL, domain, out.res)
			return
		}
		if out.truncated {
			// Full response exceeded inspection buffer; stream the complete page directly now that it's approved.
			s.forwardDirect(w, r, scheme, hostHeader)
			return
		}
		s.copyResponseHeaders(w.Header(), out.headers)
		w.Header().Del("Content-Length")
		if out.res.Source != "redirect" && out.res.Source != "passthrough_status" {
			w.Header().Set("X-Moderator-Verdict", "allow")
			w.Header().Set("X-Moderator-Category", out.res.Category)
		}
		w.WriteHeader(out.status)
		if len(out.body) > 0 {
			_, _ = w.Write(out.body)
		}
	case <-timer.C:
		// AI is still evaluating — show the student a clear, auto-refreshing "Checking page..." page.
		s.writeInspectingResponse(w, fullURL, domain)
	case <-r.Context().Done():
		return
	}
}

func (s *Server) writeInspectingResponse(w http.ResponseWriter, rawURL, domain string) {
	body := RenderInspectingPage(rawURL, domain)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Retry-After", "2")
	w.Header().Set("X-Moderator-Status", "inspecting")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func isBrowserHTMLNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if !strings.Contains(accept, "text/html") {
		return false
	}
	dest := strings.ToLower(r.Header.Get("Sec-Fetch-Dest"))
	if dest != "" && dest != "document" {
		return false
	}
	return true
}

func (s *Server) writeBlockResponse(w http.ResponseWriter, rawURL, domain string, res policy.Result) {
	body := RenderBlockPage(rawURL, domain, res, s.cfg.BlockPageReviewURL)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Moderator-Verdict", "block")
	w.Header().Set("X-Moderator-Source", res.Source)
	w.Header().Set("X-Moderator-Category", res.Category)
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(body)
}

type blockFormatKind uint8

const (
	blockFormatHTML blockFormatKind = iota
	blockFormatJSON
	blockFormatYouTubePlayer
)

type spaMediaTarget struct {
	policyURL   string
	blockFormat blockFormatKind
}

func (s *Server) writeAdaptiveBlockResponse(w http.ResponseWriter, r *http.Request, rawURL, domain string, res policy.Result, kind blockFormatKind) {
	switch kind {
	case blockFormatYouTubePlayer:
		s.writeYouTubePlayerBlockResponse(w, res)
		return
	case blockFormatJSON:
		s.writeJSONBlockResponse(w, res)
		return
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		s.writeJSONBlockResponse(w, res)
		return
	}
	s.writeBlockResponse(w, rawURL, domain, res)
}

func (s *Server) writeJSONBlockResponse(w http.ResponseWriter, res policy.Result) {
	msg := fmt.Sprintf("Blocked by Moderator (%s): %s", res.Category, res.Reason)
	payload := map[string]any{
		"error":    "blocked_by_moderator",
		"category": res.Category,
		"reason":   res.Reason,
		"errors":   []map[string]string{{"message": msg}},
	}
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Moderator-Verdict", "block")
	w.Header().Set("X-Moderator-Source", res.Source)
	w.Header().Set("X-Moderator-Category", res.Category)
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(raw)
}

// writeYouTubePlayerBlockResponse returns a native YouTube InnerTube UNPLAYABLE
// JSON payload so YouTube's SPA player immediately blocks playback and shows
// Moderator's exact reason inside the video frame.
func (s *Server) writeYouTubePlayerBlockResponse(w http.ResponseWriter, res policy.Result) {
	headline := fmt.Sprintf("Blocked by Moderator (%s)", res.Category)
	payload := map[string]any{
		"playabilityStatus": map[string]any{
			"status": "ERROR",
			"reason": headline + ": " + res.Reason,
			"errorScreen": map[string]any{
				"playerErrorMessageRenderer": map[string]any{
					"reason":    map[string]string{"simpleText": headline},
					"subreason": map[string]string{"simpleText": res.Reason},
				},
			},
		},
	}
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Moderator-Verdict", "block")
	w.Header().Set("X-Moderator-Source", res.Source)
	w.Header().Set("X-Moderator-Category", res.Category)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func isYouTubeHost(domain string) bool {
	d := strings.ToLower(domain)
	return d == "youtube.com" || strings.HasSuffix(d, ".youtube.com") || d == "youtu.be"
}

func isDomainOrSub(domain, root string) bool {
	d := strings.ToLower(domain)
	return d == root || strings.HasSuffix(d, "."+root)
}

// resolveSPAMediaTarget normalizes individual video/stream/channel requests across
// YouTube, Twitch, Vimeo, Dailymotion, and generic mixed-content JSON/GraphQL SPAs
// so every video/channel gets a unique, canonical cache key and appropriate block format.
func resolveSPAMediaTarget(domain string, r *http.Request, isMixed bool) spaMediaTarget {
	p := r.URL.Path

	// 1. YouTube (/watch, /shorts, /embed, POST /youtubei/v1/player, Shorts /reel_item_watch)
	if isYouTubeHost(domain) {
		if ytID, isPlayer := extractYouTubeVideoTarget(domain, r); ytID != "" {
			kind := blockFormatHTML
			if isPlayer {
				kind = blockFormatYouTubePlayer
			}
			return spaMediaTarget{
				policyURL:   "https://www.youtube.com/watch?v=" + ytID,
				blockFormat: kind,
			}
		}
	}

	// 2. Vimeo (vimeo.com/<id>, player.vimeo.com/video/<id>, player.vimeo.com/video/<id>/config)
	if isDomainOrSub(domain, "vimeo.com") {
		if vid, isJSON := extractVimeoVideoTarget(p); vid != "" {
			kind := blockFormatHTML
			if isJSON {
				kind = blockFormatJSON
			}
			return spaMediaTarget{
				policyURL:   "https://vimeo.com/" + vid,
				blockFormat: kind,
			}
		}
	}

	// 3. Dailymotion (/video/<id>, /embed/video/<id>, /player/metadata/video/<id>)
	if isDomainOrSub(domain, "dailymotion.com") {
		if vid, isJSON := extractDailymotionVideoTarget(p); vid != "" {
			kind := blockFormatHTML
			if isJSON {
				kind = blockFormatJSON
			}
			return spaMediaTarget{
				policyURL:   "https://www.dailymotion.com/video/" + vid,
				blockFormat: kind,
			}
		}
	}

	// 4. Twitch GraphQL SPA API (POST gql.twitch.tv/gql) -> map channel/VOD/clip
	//    across BOTH metadata queries AND PlaybackAccessToken to one canonical URL!
	if isDomainOrSub(domain, "twitch.tv") && r.Method == http.MethodPost && strings.Contains(strings.ToLower(p), "/gql") {
		if reqBody := readAndRestoreRequestBody(r, 64*1024); len(reqBody) > 0 {
			if canonical := extractTwitchGQLTarget(reqBody); canonical != "" {
				return spaMediaTarget{
					policyURL:   canonical,
					blockFormat: blockFormatJSON,
				}
			}
		}
	}

	// 5. Generic mixed-content SPA JSON/GraphQL POST keying (Kick, TikTok, Rumble,
	//    Odysee, Bilibili, PeerTube, Reddit, X, etc.): never let two distinct videos
	//    or posts on the same POST endpoint collide on one cache key!
	if isMixed && r.Method == http.MethodPost && isJSONRequest(r) {
		if reqBody := readAndRestoreRequestBody(r, 64*1024); len(reqBody) > 0 {
			if keySuffix := extractGenericSPAItemKey(reqBody); keySuffix != "" {
				return spaMediaTarget{
					policyURL:   fmt.Sprintf("https://%s%s?moderator_item=%s", domain, p, keySuffix),
					blockFormat: blockFormatJSON,
				}
			}
		}
	}

	return spaMediaTarget{}
}

func readAndRestoreRequestBody(r *http.Request, limit int64) []byte {
	if r.Body == nil {
		return nil
	}
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, limit))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(reqBody))
	r.ContentLength = int64(len(reqBody))
	if err != nil {
		return nil
	}
	return reqBody
}

func isJSONRequest(r *http.Request) bool {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.Contains(ct, "json") || strings.Contains(ct, "graphql")
}

// extractYouTubeVideoTarget extracts a canonical YouTube videoId from:
//   - POST /youtubei/v1/player (SPA video playback)
//   - POST /youtubei/v1/reel/reel_item_watch (SPA Shorts playback)
//   - GET /watch?v=<id>, GET /shorts/<id>, GET /embed/<id>, or youtu.be/<id>
func extractYouTubeVideoTarget(domain string, r *http.Request) (string, bool) {
	if !isYouTubeHost(domain) {
		return "", false
	}
	p := r.URL.Path
	if r.Method == http.MethodPost && (strings.HasPrefix(p, "/youtubei/v1/player") || strings.HasPrefix(p, "/youtubei/v1/reel/reel_item_watch")) {
		reqBody := readAndRestoreRequestBody(r, 64*1024)
		if len(reqBody) == 0 {
			return "", false
		}
		var body struct {
			VideoID       string `json:"videoId"`
			PlayerRequest struct {
				VideoID string `json:"videoId"`
			} `json:"playerRequest"`
		}
		if err := json.Unmarshal(reqBody, &body); err == nil {
			vid := strings.TrimSpace(body.VideoID)
			if vid == "" {
				vid = strings.TrimSpace(body.PlayerRequest.VideoID)
			}
			if isValidMediaID(vid) {
				return vid, true
			}
		}
		return "", false
	}
	if p == "/watch" {
		if vid := strings.TrimSpace(r.URL.Query().Get("v")); isValidMediaID(vid) {
			return vid, false
		}
	}
	for _, prefix := range []string{"/shorts/", "/embed/", "/live/"} {
		if strings.HasPrefix(p, prefix) {
			seg := firstPathSeg(strings.TrimPrefix(p, prefix))
			if isValidMediaID(seg) {
				return seg, false
			}
		}
	}
	if strings.EqualFold(domain, "youtu.be") {
		seg := firstPathSeg(strings.TrimPrefix(p, "/"))
		if isValidMediaID(seg) {
			return seg, false
		}
	}
	return "", false
}

func extractVimeoVideoTarget(p string) (string, bool) {
	if strings.HasPrefix(p, "/video/") {
		rest := strings.TrimPrefix(p, "/video/")
		seg := firstPathSeg(rest)
		if isNumericID(seg) {
			isJSON := strings.HasSuffix(p, "/config")
			return seg, isJSON
		}
	}
	seg := firstPathSeg(strings.TrimPrefix(p, "/"))
	if isNumericID(seg) {
		return seg, false
	}
	return "", false
}

func extractDailymotionVideoTarget(p string) (string, bool) {
	if strings.HasPrefix(p, "/player/metadata/video/") {
		seg := firstPathSeg(strings.TrimPrefix(p, "/player/metadata/video/"))
		if isValidMediaID(seg) {
			return seg, true
		}
	}
	for _, prefix := range []string{"/embed/video/", "/video/"} {
		if strings.HasPrefix(p, prefix) {
			seg := firstPathSeg(strings.TrimPrefix(p, prefix))
			if isValidMediaID(seg) {
				return seg, false
			}
		}
	}
	return "", false
}

func extractTwitchGQLTarget(reqBody []byte) string {
	type gqlOp struct {
		OperationName string         `json:"operationName"`
		Variables     map[string]any `json:"variables"`
	}
	var ops []gqlOp
	trimmed := bytes.TrimSpace(reqBody)
	if len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &ops); err != nil {
			return ""
		}
	} else {
		var single gqlOp
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return ""
		}
		ops = []gqlOp{single}
	}
	for _, op := range ops {
		vars := op.Variables
		if len(vars) == 0 {
			continue
		}
		for _, k := range []string{"vodID", "videoID", "videoId"} {
			if s, ok := vars[k].(string); ok && isValidMediaID(strings.TrimSpace(s)) {
				return "https://www.twitch.tv/videos/" + strings.TrimSpace(s)
			}
		}
		for _, k := range []string{"slug", "clipSlug"} {
			if s, ok := vars[k].(string); ok && isValidMediaID(strings.TrimSpace(s)) {
				return "https://clips.twitch.tv/" + strings.TrimSpace(s)
			}
		}
		for _, k := range []string{"login", "channelLogin", "channelName"} {
			if s, ok := vars[k].(string); ok && isValidMediaID(strings.TrimSpace(s)) {
				return "https://www.twitch.tv/" + strings.ToLower(strings.TrimSpace(s))
			}
		}
	}
	return ""
}

func extractGenericSPAItemKey(reqBody []byte) string {
	var parsed any
	if err := json.Unmarshal(bytes.TrimSpace(reqBody), &parsed); err != nil {
		return ""
	}
	// Try to find a clear content identifier first (videoId, itemId, slug, etc.).
	if obj, ok := parsed.(map[string]any); ok {
		for _, k := range []string{"videoId", "video_id", "mediaId", "itemId", "clipId", "postId", "slug", "channel", "id"} {
			if s, ok := obj[k].(string); ok && isValidMediaID(strings.TrimSpace(s)) {
				return k + "_" + strings.TrimSpace(s)
			}
		}
		if vars, ok := obj["variables"].(map[string]any); ok {
			for _, k := range []string{"videoId", "videoID", "vodID", "mediaId", "itemId", "clipId", "slug", "login", "channelLogin", "id"} {
				if s, ok := vars[k].(string); ok && isValidMediaID(strings.TrimSpace(s)) {
					return k + "_" + strings.TrimSpace(s)
				}
			}
		}
	}
	// Fallback: short SHA-256 of the normalized JSON request body so distinct POSTs don't collide.
	sum := sha256.Sum256(bytes.TrimSpace(reqBody))
	return hex.EncodeToString(sum[:8])
}

func firstPathSeg(s string) string {
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		return s[:idx]
	}
	return s
}

func isNumericID(s string) bool {
	if len(s) < 4 || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidMediaID(s string) bool {
	if len(s) < 2 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func (s *Server) tunnelRaw(clientConn net.Conn, targetAddr string) {
	upstream, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		s.logger.Warn("direct TLS passthrough dial failed", "target", targetAddr, "err", err)
		return
	}
	defer upstream.Close()

	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	})
	wg.Go(func() {
		_, _ = io.Copy(clientConn, upstream)
	})
	wg.Wait()
}

func isStaticMediaContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	for _, prefix := range []string{"image/", "font/", "audio/", "video/"} {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	switch ct {
	case "text/css", "text/javascript", "application/javascript", "application/x-javascript",
		"application/font-woff", "application/font-woff2", "application/wasm", "application/octet-stream":
		return true
	}
	return false
}

func isLikelySubresource(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	dest := strings.ToLower(r.Header.Get("Sec-Fetch-Dest"))
	switch dest {
	case "document", "iframe", "frame", "object", "embed":
		return false
	case "style", "script", "image", "font", "manifest", "audio", "video", "track":
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return false
	}
	ext := strings.ToLower(path.Ext(r.URL.Path))
	switch ext {
	case ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".map", ".mp4", ".webm", ".m4s", ".m4a", ".mp3", ".ogg", ".ts", ".wasm":
		return true
	}
	return false
}

func isBackgroundSubresourceFetch(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return false
	}
	switch strings.ToLower(r.Header.Get("Sec-Fetch-Dest")) {
	case "empty", "worker", "sharedworker", "serviceworker", "report", "xslt":
		return true
	}
	return false
}

func (s *Server) hasAllowedParentContext(r *http.Request) bool {
	if ref := r.Header.Get("Referer"); ref != "" && s.engine.IsURLAllowedCached(r.Context(), ref) {
		return true
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "null" && s.engine.IsURLAllowedCached(r.Context(), origin+"/") {
		return true
	}
	return false
}

func isBrowserNoiseRequest(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return false
	}
	p := strings.ToLower(r.URL.Path)
	switch p {
	case "/favicon.ico", "/robots.txt", "/manifest.json", "/site.webmanifest", "/sitemap.xml",
		"/generate_204", "/gen_204", "/success.txt", "/complete/search", "/api/v1/suggest",
		"/csp-report", "/beacon", "/ping", "/log", "/.well-known/security.txt":
		return true
	}
	if strings.HasPrefix(p, "/$rpc/") ||
		strings.Contains(p, "/multi-watch/") ||
		strings.HasPrefix(p, "/api/stats/") ||
		strings.HasPrefix(p, "/youtubei/v1/log_event") ||
		strings.HasPrefix(p, "/youtubei/v1/att/") ||
		strings.HasPrefix(p, "/youtubei/v1/guide") ||
		strings.HasPrefix(p, "/youtubei/v1/notification/") ||
		strings.HasPrefix(p, "/youtubei/v1/account/") ||
		strings.HasPrefix(p, "/youtubei/v1/updated_metadata") ||
		strings.HasPrefix(p, "/ptracking") ||
		strings.HasPrefix(p, "/pcs/activeview") ||
		strings.HasSuffix(p, "/channel") ||
		strings.HasSuffix(p, "/generate_204") ||
		strings.HasSuffix(p, "/complete/search") ||
		strings.HasSuffix(p, "/suggest") ||
		strings.HasSuffix(p, "/ping") {
		return true
	}
	rawQ := strings.ToLower(r.URL.RawQuery)
	if strings.Contains(rawQ, "type=xmlhttp") || strings.Contains(rawQ, "rid=rpc") {
		return true
	}
	return false
}

func removeHopByHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

func isHopByHop(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func clientIPFromAddr(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// oneShotListener yields a single hijacked/TPROXY net.Conn to http.Server using
// channels (zero mutexes), waiting until the connection closes before ending Serve
// so keep-alive, streaming, and WebSockets run cleanly to completion.
type oneShotListener struct {
	connCh   chan net.Conn
	doneCh   chan struct{}
	addr     net.Addr
	closeOnce sync.Once
}

type trackedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.onClose)
	return err
}

func newOneShotListener(conn net.Conn) *oneShotListener {
	doneCh := make(chan struct{})
	l := &oneShotListener{
		connCh: make(chan net.Conn, 1),
		doneCh: doneCh,
		addr:   conn.LocalAddr(),
	}
	l.connCh <- &trackedConn{
		Conn: conn,
		onClose: func() {
			l.closeOnce.Do(func() { close(l.doneCh) })
		},
	}
	close(l.connCh)
	return l
}

func (l *oneShotListener) Accept() (net.Conn, error) {
	conn, ok := <-l.connCh
	if ok {
		return conn, nil
	}
	<-l.doneCh
	return nil, net.ErrClosed
}

func (l *oneShotListener) Close() error {
	l.closeOnce.Do(func() { close(l.doneCh) })
	return nil
}

func (l *oneShotListener) Addr() net.Addr {
	return l.addr
}
