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
	ipv6Transparent = 75 // Linux SOL_IPV6 IPV6_TRANSPARENT
)

func listenTransparent(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				v4Err := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1)
				v6Err := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6Transparent, 1)
				if v4Err != nil && v6Err != nil {
					sockErr = v4Err
				}
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	// Listen on dual-stack "tcp" (IPv4 + IPv6) so both IPv4 and IPv6 TPROXY flows work.
	return lc.Listen(ctx, "tcp", addr)
}

// startTransparentHTTP accepts Linux TPROXY connections redirected from port 80
// by Moderator's TC eBPF program (`skb->mark = proxy_mark`).
func (s *Server) startTransparentHTTP(ctx context.Context, addr string) error {
	ln, err := listenTransparent(ctx, addr)
	if err != nil {
		return err
	}
	s.tproxyHTTP = ln
	s.logger.Info("transparent TPROXY HTTP listener active", "addr", ln.Addr().String())

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				continue
			}
			go s.handleTransparentHTTPConn(conn)
		}
	}()
	return nil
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

// startTransparentHTTPS accepts Linux TPROXY connections redirected from port 443
// by Moderator's TC eBPF program, peeks the TLS 1.3 ClientHello SNI, checks
// Blacklist/Bypass, verifies the far-end cert, and runs streaming TLS 1.3 MITM.
func (s *Server) startTransparentHTTPS(ctx context.Context, addr string) error {
	ln, err := listenTransparent(ctx, addr)
	if err != nil {
		return err
	}
	s.tproxyHTTPS = ln
	s.logger.Info("transparent TPROXY HTTPS listener active", "addr", ln.Addr().String())

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				continue
			}
			go s.handleTransparentHTTPSConn(conn)
		}
	}()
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

	// Stage 1: Blacklist fast-drop at SNI layer before MITM or upstream dial.
	if blocked, matched, src := s.lists.CheckBlacklist(domain, "https://"+domain+"/"); blocked {
		s.engine.RecordAuditForStudent(context.Background(), clientIP, studentID, studentEmail, "TPROXY-TLS", domain, "https://"+domain+"/", policy.Result{
			Action:     policy.ActionBlock,
			Source:     "blacklist",
			Category:   src,
			Reason:     fmt.Sprintf("Transparent TLS SNI blocked by blacklist %q (%s)", matched, src),
			Confidence: 1.0,
			Scope:      "domain",
		}, time.Since(start))
		return
	}

	// If not TLS or configured for TLS bypass, splice raw TCP tunnel to original destination.
	if err != nil || s.lists.CheckBypass(domain) {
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
