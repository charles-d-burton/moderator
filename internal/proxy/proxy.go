package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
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

// Server is Moderator's HTTP/HTTPS TLS-intercepting proxy supporting both
// explicit CONNECT proxy mode and Linux TPROXY transparent gateway mode.
type Server struct {
	cfg        config.ProxyConfig
	aiCfg      config.AIConfig
	authority  *ca.Authority
	lists      *blocklist.Manager
	engine     *policy.Engine
	transport  *http.Transport
	logger     *slog.Logger
	activeConn atomic.Int64

	explicitSrv *http.Server
	tproxyHTTP  net.Listener
	tproxyHTTPS net.Listener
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
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          256,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DisableCompression:    false,
	}
	return &Server{
		cfg:       cfg,
		aiCfg:     aiCfg,
		authority: authority,
		lists:     lists,
		engine:    engine,
		transport: tr,
		logger:    logger,
	}
}

// SetUpstreamTransport allows tests to inject a custom RoundTripper/TLS config.
func (s *Server) SetUpstreamTransport(tr *http.Transport) {
	s.transport = tr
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
		s.logger.Info("explicit HTTP/HTTPS MITM proxy listening", "addr", ln.Addr().String())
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
	if s.tproxyHTTPS != nil {
		errs = append(errs, s.tproxyHTTPS.Close())
	}
	return errors.Join(errs...)
}

// ServeHTTP handles both explicit HTTP proxy requests and HTTPS CONNECT tunnels.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Convenience endpoint: allow downloading the School Root CA directly from the proxy.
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
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":443"
	}
	host, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = r.Host
	}
	domain := blocklist.NormalizeDomain(host)
	clientIP := clientIPFromAddr(r.RemoteAddr)

	// Stage 1: Blacklist fast-drop BEFORE TLS handshake or upstream dial.
	if blocked, matched, src := s.lists.CheckBlacklist(domain, "https://"+domain+"/"); blocked {
		res := policy.Result{
			Action:     policy.ActionBlock,
			Source:     "blacklist",
			Category:   src,
			Reason:     fmt.Sprintf("CONNECT blocked by blacklist %q (%s)", matched, src),
			Confidence: 1.0,
			Scope:      "domain",
		}
		s.engine.RecordAudit(r.Context(), clientIP, http.MethodConnect, domain, "https://"+domain+"/", res, time.Since(start))
		http.Error(w, "Blocked by Moderator ("+res.Reason+")", http.StatusForbidden)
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

	// Acknowledge tunnel establishment.
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// TLS Bypass check: pinned cert domains (OCSP, MDM, school SSO) tunnel untouched.
	if s.lists.CheckBypass(domain) {
		s.engine.RecordAudit(r.Context(), clientIP, http.MethodConnect, domain, "https://"+domain+"/", policy.Result{
			Action:   policy.ActionAllow,
			Source:   "bypass",
			Category: "tls-bypass",
			Reason:   "Domain configured for TLS passthrough bypass",
		}, time.Since(start))
		s.tunnelRaw(clientConn, targetAddr)
		return
	}

	// Perform TLS MITM with dynamically minted leaf certificate for host.
	s.serveMITMConn(clientConn, host, targetAddr, clientIP)
}

func (s *Server) serveMITMConn(clientConn net.Conn, host, targetAddr, clientIP string) {
	tlsConn := tls.Server(clientConn, s.authority.TLSConfig(host))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.RemoteAddr = clientIP
		if req.Host == "" {
			req.Host = targetAddr
		}

		// Wrap tlsConn as a minimal ResponseWriter for the decrypted HTTP/1.1 request.
		rw := newConnResponseWriter(tlsConn, req)
		s.handleInspectedHTTP(rw, req, "https", req.Host)
		_ = req.Body.Close()
		if err := rw.finish(); err != nil {
			return
		}
		if req.Close || strings.EqualFold(req.Header.Get("Connection"), "close") {
			return
		}
	}
}

func (s *Server) handleInspectedHTTP(w http.ResponseWriter, r *http.Request, scheme, hostHeader string) {
	start := time.Now()
	clientIP := clientIPFromAddr(r.RemoteAddr)
	hostOnly := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		hostOnly = h
	}
	domain := blocklist.NormalizeDomain(hostOnly)
	fullURL := fmt.Sprintf("%s://%s%s", scheme, hostHeader, r.URL.RequestURI())

	// Stages 1-3: Blacklist -> Whitelist -> Cached Verdict / Teacher Override.
	pre := s.engine.PreCheck(r.Context(), domain, fullURL)
	switch pre.Action {
	case policy.ActionBlock:
		s.engine.RecordAudit(r.Context(), clientIP, r.Method, domain, fullURL, pre, time.Since(start))
		s.writeBlockResponse(w, fullURL, domain, pre)
		return

	case policy.ActionAllow:
		s.engine.RecordAudit(r.Context(), clientIP, r.Method, domain, fullURL, pre, time.Since(start))
		s.forwardDirect(w, r, scheme, hostHeader)
		return
	}

	// Smart subresource fast-path: non-blacklisted CSS/JS/img/font assets loaded
	// by an already-allowed parent page don't trigger redundant LLM evaluations.
	if s.cfg.AllowSubresFromParent && isLikelySubresource(r) {
		if ref := r.Header.Get("Referer"); ref != "" && s.engine.IsURLAllowedCached(r.Context(), ref) {
			s.forwardDirect(w, r, scheme, hostHeader)
			return
		}
	}

	// Stage 4: Fetch upstream response and inspect page content with the AI agent!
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

	// Pass redirects through so the browser navigates to the destination URL (which will be checked).
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
		copyHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	maxInspect := s.cfg.MaxInspectBodyBytes
	if maxInspect <= 0 {
		maxInspect = 512 * 1024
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

	ct := resp.Header.Get("Content-Type")
	snap := ai.ExtractPage(fullURL, domain, ct, resp.StatusCode, inspectBody, s.aiCfg.MaxContentChars)
	res := s.engine.EvaluateWithAI(r.Context(), snap)
	s.engine.RecordAudit(r.Context(), clientIP, r.Method, domain, fullURL, res, time.Since(start))

	if res.Action != policy.ActionAllow {
		s.writeBlockResponse(w, fullURL, domain, res)
		return
	}

	// Page ALLOWED by AI -> forward original headers, buffered bytes, and any remaining body untouched!
	copyHeaders(w.Header(), resp.Header)
	w.Header().Set("X-Moderator-Verdict", "allow")
	w.Header().Set("X-Moderator-Category", res.Category)
	w.WriteHeader(resp.StatusCode)
	if len(bufBytes) > 0 {
		_, _ = w.Write(bufBytes)
	}
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) forwardDirect(w http.ResponseWriter, r *http.Request, scheme, hostHeader string) {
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
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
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
		// Request uncompressed or gzip so HTML extraction works without brotli/zstd decoding.
		outReq.Header.Set("Accept-Encoding", "gzip, identity")
	}
	return outReq, nil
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

func (s *Server) tunnelRaw(clientConn net.Conn, targetAddr string) {
	upstream, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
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

func isLikelySubresource(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	dest := strings.ToLower(r.Header.Get("Sec-Fetch-Dest"))
	switch dest {
	case "document", "iframe", "frame", "object", "embed":
		return false
	case "style", "script", "image", "font", "manifest", "audio", "track":
		return true
	}
	ext := strings.ToLower(path.Ext(r.URL.Path))
	switch ext {
	case ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".map":
		return true
	}
	return false
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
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

// connResponseWriter writes a single HTTP/1.1 response directly onto a hijacked TLS connection.
type connResponseWriter struct {
	conn        net.Conn
	req         *http.Request
	header      http.Header
	statusCode  int
	wroteHeader bool
	buf         bytes.Buffer
}

func newConnResponseWriter(conn net.Conn, req *http.Request) *connResponseWriter {
	return &connResponseWriter{
		conn:   conn,
		req:    req,
		header: make(http.Header),
	}
}

func (c *connResponseWriter) Header() http.Header {
	return c.header
}

func (c *connResponseWriter) WriteHeader(code int) {
	if c.wroteHeader {
		return
	}
	c.statusCode = code
	c.wroteHeader = true
}

func (c *connResponseWriter) Write(p []byte) (int, error) {
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}
	return c.buf.Write(p)
}

func (c *connResponseWriter) finish() error {
	if !c.wroteHeader {
		c.statusCode = http.StatusOK
	}
	resp := &http.Response{
		StatusCode:    c.statusCode,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        c.header,
		Body:          io.NopCloser(bytes.NewReader(c.buf.Bytes())),
		ContentLength: int64(c.buf.Len()),
		Request:       c.req,
	}
	resp.Header.Del("Transfer-Encoding")
	resp.Header.Set("Content-Length", fmt.Sprintf("%d", c.buf.Len()))
	return resp.Write(c.conn)
}
