package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/policy"
)

const ipTransparent = 19 // Linux IP_TRANSPARENT socket option

func listenTransparent(ctx context.Context, addr string) (net.Listener, error) {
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
	br := bufio.NewReader(conn)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.RemoteAddr = clientIP
		host := req.Host
		if host == "" {
			host = origDst
		}
		rw := newConnResponseWriter(conn, req)
		s.handleInspectedHTTP(rw, req, "http", host)
		_ = req.Body.Close()
		if err := rw.finish(); err != nil {
			return
		}
		if req.Close || strings.EqualFold(req.Header.Get("Connection"), "close") {
			return
		}
	}
}

// startTransparentHTTPS accepts Linux TPROXY connections redirected from port 443
// by Moderator's TC eBPF program, peeks the TLS ClientHello SNI, checks
// Blacklist/Bypass, and hands off to the TLS MITM inspector.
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
		s.engine.RecordAudit(context.Background(), clientIP, "TPROXY-TLS", domain, "https://"+domain+"/", policy.Result{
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

	s.serveMITMConn(replayConn, host, targetAddr, clientIP)
}
