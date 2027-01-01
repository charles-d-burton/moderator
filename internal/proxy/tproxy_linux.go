package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/policy"
)

const (
	ipTransparent   = 19 // Linux SOL_IP IP_TRANSPARENT
	ipv6V6Only      = 26 // Linux SOL_IPV6 IPV6_V6ONLY
	ipv6Transparent = 75 // Linux SOL_IPV6 IPV6_TRANSPARENT
)

// listenTransparentV4 binds an explicit AF_INET IP_TRANSPARENT listener.
// Linux nftables `tproxy ip to :port` requires an AF_INET socket (it will NOT
// match a dual-stack AF_INET6 [::]:port socket).
func listenTransparentV4(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.Listen(ctx, "tcp4", addr)
}

// listenTransparentV6 binds an explicit AF_INET6 IPV6_V6ONLY + IPV6_TRANSPARENT
// listener for Linux nftables `tproxy ip6 to :port`.
func listenTransparentV6(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6V6Only, 1); e != nil {
					sockErr = e
					return
				}
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6Transparent, 1)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.Listen(ctx, "tcp6", addr)
}

// startTransparentHTTP binds dedicated IPv4 and IPv6 Linux TPROXY sockets
// redirected from port 80 by Moderator's TC eBPF program (`skb->mark = proxy_mark`).
func (s *Server) startTransparentHTTP(ctx context.Context, addr string) error {
	ln4, err := listenTransparentV4(ctx, addr)
	if err != nil {
		return err
	}
	s.tproxyHTTP = ln4
	s.logger.Info("transparent TPROXY HTTP IPv4 listener active", "addr", ln4.Addr().String())
	go s.acceptTransparentLoop(ctx, ln4, s.handleTransparentHTTPConn)

	if ln6, err6 := listenTransparentV6(ctx, addr); err6 == nil {
		s.tproxyHTTP6 = ln6
		s.logger.Info("transparent TPROXY HTTP IPv6 listener active", "addr", ln6.Addr().String())
		go s.acceptTransparentLoop(ctx, ln6, s.handleTransparentHTTPConn)
	}
	return nil
}

func (s *Server) acceptTransparentLoop(ctx context.Context, ln net.Listener, handler func(net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		go handler(conn)
	}
}

func (s *Server) handleTransparentHTTPConn(conn net.Conn) {
	s.activeConn.Add(1)
	defer func() {
		s.activeConn.Add(-1)
		_ = conn.Close()
	}()

	clientIP := clientIPFromAddr(conn.RemoteAddr().String())
	origDst := conn.LocalAddr().String()

	srv := &http.Server{
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			req.RemoteAddr = clientIP
			host := req.Host
			if host == "" {
				host = origDst
			}
			s.handleInspectedHTTP(w, req, "http", host)
		}),
	}
	_ = srv.Serve(newOneShotListener(conn))
}

// startTransparentHTTPS binds dedicated IPv4 and IPv6 Linux TPROXY sockets
// redirected from port 443 by Moderator's TC eBPF program, peeks the TLS 1.3
// ClientHello SNI, checks Blacklist/Bypass/Whitelist passthrough, verifies the
// far-end cert, and runs streaming TLS 1.3 MITM only when page inspection is needed.
func (s *Server) startTransparentHTTPS(ctx context.Context, addr string) error {
	ln4, err := listenTransparentV4(ctx, addr)
	if err != nil {
		return err
	}
	s.tproxyHTTPS = ln4
	s.logger.Info("transparent TPROXY HTTPS IPv4 listener active", "addr", ln4.Addr().String())
	go s.acceptTransparentLoop(ctx, ln4, s.handleTransparentHTTPSConn)

	if ln6, err6 := listenTransparentV6(ctx, addr); err6 == nil {
		s.tproxyHTTPS6 = ln6
		s.logger.Info("transparent TPROXY HTTPS IPv6 listener active", "addr", ln6.Addr().String())
		go s.acceptTransparentLoop(ctx, ln6, s.handleTransparentHTTPSConn)
	}
	return nil
}

func (s *Server) handleTransparentHTTPSConn(conn net.Conn) {
	s.activeConn.Add(1)
	defer func() {
		s.activeConn.Add(-1)
		_ = conn.Close()
	}()

	start := time.Now()
	clientIP := clientIPFromAddr(conn.RemoteAddr().String())
	studentID, studentEmail := s.resolveStudent(clientIP, nil)
	origDst := conn.LocalAddr().String()

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	sni, replayConn, err := PeekClientHelloSNI(conn)
	_ = conn.SetReadDeadline(time.Time{})

	host := sni
	targetAddr := origDst
	if host != "" {
		targetAddr = net.JoinHostPort(host, "443")
	} else {
		if h, _, splitErr := net.SplitHostPort(origDst); splitErr == nil {
			host = h
		} else {
			host = origDst
		}
	}
	domain := blocklist.NormalizeDomain(host)

	// Stage 1: Blacklist fast-path at SNI layer — NEVER dial the blacklisted upstream!
	// Terminate TLS locally with the School Root CA and serve the full Moderator Block Page
	// explaining the exact blacklist rule and feed/category.
	if blocked, matched, src := s.lists.CheckBlacklist(domain, "https://"+domain+"/"); blocked {
		res := policy.Result{
			Action:     policy.ActionBlock,
			Source:     "blacklist",
			Category:   src,
			Reason:     fmt.Sprintf("Matched blacklist rule %q (%s)", matched, src),
			Confidence: 1.0,
			Scope:      "domain",
		}
		if err == nil {
			s.serveBlacklistBlockTLS(replayConn, host, clientIP, studentID, studentEmail, res, start)
		} else {
			s.engine.RecordAuditForStudent(context.Background(), clientIP, studentID, studentEmail, "TPROXY-TLS", domain, "https://"+domain+"/", res, time.Since(start))
		}
		return
	}

	// If not TLS or configured for TLS bypass, splice raw TCP tunnel to original destination.
	if err != nil || s.lists.CheckBypass(domain) {
		if err != nil {
			s.logger.Warn("non-TLS or unreadable ClientHello on TPROXY 443; splicing raw tunnel", "orig_dst", origDst, "err", err)
		}
		s.tunnelRaw(replayConn, targetAddr)
		return
	}

	// Whitelisted & whole-domain remembered sites skip TLS MITM completely (zero interception!).
	if ok, res := s.engine.CheckDomainPassthrough(context.Background(), domain); ok {
		s.engine.RecordAuditForStudent(context.Background(), clientIP, studentID, studentEmail, "TLS-PASSTHROUGH", domain, "https://"+domain+"/", res, time.Since(start))
		s.tunnelRaw(replayConn, targetAddr)
		return
	}

	s.serveMITMConn(replayConn, host, targetAddr, clientIP, studentID, studentEmail)
}
