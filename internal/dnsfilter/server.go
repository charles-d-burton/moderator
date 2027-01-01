package dnsfilter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/ebpfctrl"
	"github.com/charles-d-burton/moderator/internal/store"
)

// Server is a forwarding DNS filter that enforces Hagezi + custom blacklists
// (including CNAME cloaking) and updates eBPF kernel fast-path maps.
type Server struct {
	cfg      config.DNSConfig
	ebpfCfg  config.EBPFConfig
	lists    *blocklist.Manager
	store    *store.Store
	ebpfCtrl *ebpfctrl.Controller
	logger   *slog.Logger

	udpServer  *dns.Server
	tcpServer  *dns.Server
	udpServer6 *dns.Server
	tcpServer6 *dns.Server
	client     *dns.Client
}

func NewServer(
	cfg config.DNSConfig,
	ebpfCfg config.EBPFConfig,
	lists *blocklist.Manager,
	st *store.Store,
	ebpfCtrl *ebpfctrl.Controller,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		cfg:      cfg,
		ebpfCfg:  ebpfCfg,
		lists:    lists,
		store:    st,
		ebpfCtrl: ebpfCtrl,
		logger:   logger,
		client:   &dns.Client{Timeout: 5 * time.Second},
	}
}

func (s *Server) Start(ctx context.Context) error {
	if !s.cfg.Enabled {
		s.logger.Info("DNS filter disabled by configuration")
		return nil
	}

	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.HandleDNS)

	s.udpServer = &dns.Server{Addr: s.cfg.ListenAddr, Net: "udp", Handler: mux}
	s.tcpServer = &dns.Server{Addr: s.cfg.ListenAddr, Net: "tcp", Handler: mux}

	errCh := make(chan error, 2)
	go func() {
		if err := s.udpServer.ListenAndServe(); err != nil && ctx.Err() == nil {
			errCh <- fmt.Errorf("dns udp: %w", err)
		}
	}()
	go func() {
		if err := s.tcpServer.ListenAndServe(); err != nil && ctx.Err() == nil {
			errCh <- fmt.Errorf("dns tcp: %w", err)
		}
	}()

	// If ListenAddr is bound specifically to the IPv4 WireGuard gateway IP (10.100.0.1:<port>),
	// best-effort also bind its companion IPv6 ULA gateway address ([fd00:100::1]:<port>)
	// so dual-stack WireGuard clients can query DNS over both IPv4 and IPv6.
	if host, port, err := net.SplitHostPort(s.cfg.ListenAddr); err == nil && host == "10.100.0.1" {
		addr6 := net.JoinHostPort("fd00:100::1", port)
		if pc, lerr := net.ListenPacket("udp6", addr6); lerr == nil {
			s.udpServer6 = &dns.Server{PacketConn: pc, Handler: mux}
			go func() { _ = s.udpServer6.ActivateAndServe() }()
			if ln, terr := net.Listen("tcp6", addr6); terr == nil {
				s.tcpServer6 = &dns.Server{Listener: ln, Handler: mux}
				go func() { _ = s.tcpServer6.ActivateAndServe() }()
			}
			s.logger.Info("DNS filter dual-stack IPv6 listener active", "addr", addr6)
		}
	}

	s.logger.Info("DNS filter listening", "addr", s.cfg.ListenAddr, "upstreams", s.cfg.Upstreams)

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	select {
	case err := <-errCh:
		return err
	case <-time.After(150 * time.Millisecond):
		return nil
	}
}

func (s *Server) Close() error {
	var errs []error
	if s.udpServer != nil {
		errs = append(errs, s.udpServer.Shutdown())
	}
	if s.tcpServer != nil {
		errs = append(errs, s.tcpServer.Shutdown())
	}
	if s.udpServer6 != nil {
		errs = append(errs, s.udpServer6.Shutdown())
	}
	if s.tcpServer6 != nil {
		errs = append(errs, s.tcpServer6.Shutdown())
	}
	return errors.Join(errs...)
}

// HandleDNS processes a single DNS request (exported for direct unit testing).
func (s *Server) HandleDNS(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	if len(r.Question) == 0 {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeFormatError)
		_ = w.WriteMsg(m)
		return
	}

	q := r.Question[0]
	domain := blocklist.NormalizeDomain(q.Name)
	clientIP := remoteIP(w.RemoteAddr())

	// Stage 1: Blacklist check at DNS layer (fast drop before any upstream query).
	if blocked, matched, src := s.lists.CheckBlacklist(domain, ""); blocked {
		resp := s.buildBlockedReply(r, q)
		_ = w.WriteMsg(resp)
		s.logDNSBlock(clientIP, domain, fmt.Sprintf("DNS blacklist match %q (%s)", matched, src), src, time.Since(start))
		return
	}

	// Forward to configured upstream DNS servers.
	resp, err := s.exchangeUpstream(r)
	if err != nil {
		fail := new(dns.Msg)
		fail.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(fail)
		return
	}

	// Inspect CNAME targets in upstream response to defeat CNAME cloaking.
	for _, rr := range resp.Answer {
		if cname, ok := rr.(*dns.CNAME); ok {
			target := blocklist.NormalizeDomain(cname.Target)
			if blocked, matched, src := s.lists.CheckBlacklist(target, ""); blocked {
				s.lists.RecordDynamicBlock(domain, fmt.Sprintf("CNAME %s -> %s", target, matched), src, 5*time.Minute)
				s.pushBlockedIPs(resp)
				blockedResp := s.buildBlockedReply(r, q)
				_ = w.WriteMsg(blockedResp)
				s.logDNSBlock(clientIP, domain, fmt.Sprintf("DNS CNAME cloaking match %q -> %q (%s)", target, matched, src), src, time.Since(start))
				return
			}
		}
	}

	// If domain is configured for TLS bypass (e.g., OCSP/MDM/school SSO),
	// program its resolved IPv4 addresses into eBPF bypass_ips map so TC skips MITM.
	if s.ebpfCtrl != nil && s.lists.CheckBypass(domain) {
		s.pushBypassIPs(resp)
	}

	_ = w.WriteMsg(resp)
}

func (s *Server) exchangeUpstream(r *dns.Msg) (*dns.Msg, error) {
	upstreams := s.cfg.Upstreams
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53"}
	}
	var lastErr error
	for _, up := range upstreams {
		resp, _, err := s.client.Exchange(r, up)
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream DNS servers available")
	}
	return nil, lastErr
}

func (s *Server) buildBlockedReply(r *dns.Msg, q dns.Question) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	if s.cfg.SinkholeIP != "" {
		parsed := net.ParseIP(s.cfg.SinkholeIP)
		if q.Qtype == dns.TypeA && parsed != nil && parsed.To4() != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				A: parsed.To4(),
			})
			return m
		}
		if q.Qtype == dns.TypeAAAA && parsed != nil {
			v6 := parsed.To16()
			if parsed.To4() != nil {
				if parsed.Equal(net.IPv4zero) {
					v6 = net.IPv6zero // Explicit 0.0.0.0 sinkhole -> ::
				} else {
					// Routable non-local ULA block-page sinkhole IPv6 companion so IPv6
					// browsers hit TPROXY :18080/:18443 and see the Moderator Block Page!
					v6 = net.ParseIP("fd00:100:ffff::1")
				}
			}
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    30,
				},
				AAAA: v6,
			})
			return m
		}
	}
	m.SetRcode(r, dns.RcodeNameError) // NXDOMAIN
	return m
}

func (s *Server) pushBypassIPs(resp *dns.Msg) {
	maxTTL := time.Duration(s.ebpfCfg.BypassTTLSecs) * time.Second
	if maxTTL <= 0 {
		maxTTL = 5 * time.Minute
	}
	for _, rr := range resp.Answer {
		switch rec := rr.(type) {
		case *dns.A:
			if rec.A != nil {
				ttl := time.Duration(rec.Hdr.Ttl) * time.Second
				if ttl <= 0 || ttl > maxTTL {
					ttl = maxTTL
				}
				_ = s.ebpfCtrl.AddBypassIP(rec.A, ttl)
			}
		case *dns.AAAA:
			if rec.AAAA != nil {
				ttl := time.Duration(rec.Hdr.Ttl) * time.Second
				if ttl <= 0 || ttl > maxTTL {
					ttl = maxTTL
				}
				_ = s.ebpfCtrl.AddBypassIP(rec.AAAA, ttl)
			}
		}
	}
}

func (s *Server) pushBlockedIPs(resp *dns.Msg) {
	if s.ebpfCtrl == nil || !s.ebpfCfg.BlockIPOnDNS {
		return
	}
	for _, rr := range resp.Answer {
		switch rec := rr.(type) {
		case *dns.A:
			if rec.A != nil {
				_ = s.ebpfCtrl.AddBlockedIP(rec.A, 10*time.Minute)
			}
		case *dns.AAAA:
			if rec.AAAA != nil {
				_ = s.ebpfCtrl.AddBlockedIP(rec.AAAA, 10*time.Minute)
			}
		}
	}
}

func (s *Server) logDNSBlock(clientIP, domain, reason, category string, latency time.Duration) {
	if s.store == nil {
		return
	}
	_ = s.store.LogAudit(context.Background(), store.AuditEntry{
		Timestamp:  time.Now().UTC(),
		ClientIP:   clientIP,
		Method:     "DNS",
		Domain:     domain,
		URL:        "dns://" + domain,
		Action:     "block",
		Source:     "dns_blacklist",
		Category:   category,
		Reason:     reason,
		Confidence: 1.0,
		LatencyMs:  latency.Milliseconds(),
	})
}

func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s := addr.String()
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.TrimSpace(s)
}
