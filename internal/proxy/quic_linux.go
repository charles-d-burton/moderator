package proxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/policy"
)

const (
	soReusePort         = 15 // Linux SOL_SOCKET SO_REUSEPORT
	ipPktInfo           = 8  // Linux SOL_IP IP_PKTINFO
	ipRecvOrigDstAddr   = 20 // Linux SOL_IP IP_RECVORIGDSTADDR / IP_ORIGDSTADDR
	ipv6RecvPktInfo     = 49 // Linux SOL_IPV6 IPV6_RECVPKTINFO
	ipv6RecvOrigDstAddr = 74 // Linux SOL_IPV6 IPV6_RECVORIGDSTADDR / IPV6_ORIGDSTADDR
)

type origDstKey struct {
	ip   net.IP
	port uint16
}

func (k origDstKey) addrString() string {
	return net.JoinHostPort(k.ip.String(), fmt.Sprintf("%d", k.port))
}

const maxOrigDstEntries = 32768

type cachedOrigDst struct {
	key        origDstKey
	lastSeenNs atomic.Int64
}

type cachedReplySock struct {
	conn       *net.UDPConn
	lastUsedNs atomic.Int64
}

type udpDatagram struct {
	data []byte
	addr *net.UDPAddr
	err  error
}

// transparentUDPConn wraps an explicit IPv4 or IPv6 Linux IP_TRANSPARENT UDP
// socket so quic-go can transparently intercept QUIC/HTTP/3 packets redirected
// by eBPF + nftables TPROXY.
//
// How Linux UDP TPROXY works across packets #1..N:
//   - Packet #1 arrives on the :18443 wildcard TPROXY socket with IP_RECVORIGDSTADDR.
//   - When replying, we bind a cached IP_TRANSPARENT reply socket directly to
//     origIP:origPort (e.g. 216.239.32.21:443) so replies carry exact source port 443.
//   - Once that origIP:443 socket exists, Linux nf_tproxy_get_sock delivers subsequent
//     packets #2..N directly to that socket! Therefore every reply socket runs a
//     lightweight reader goroutine that fans incoming datagrams into recvCh alongside
//     the main :18443 reader, so quic-go sees 100% of every QUIC connection seamlessly.
//
// Uses lock-free sync.Map + atomic.Int64 + channels — zero mutexes.
type transparentUDPConn struct {
	udp          *net.UDPConn
	isV6         bool
	origDst      sync.Map // clientAddr.String() -> *cachedOrigDst
	origDstCount atomic.Int64
	replySocks   sync.Map // origDstKey.addrString() -> *cachedReplySock
	recvCh       chan udpDatagram
	readDeadline atomic.Int64 // UnixNano, 0 = no deadline
	closeCh      chan struct{}
	closeOnce    sync.Once
}

func newTransparentUDPConn(uc *net.UDPConn, isV6 bool) *transparentUDPConn {
	t := &transparentUDPConn{
		udp:     uc,
		isV6:    isV6,
		recvCh:  make(chan udpDatagram, 512),
		closeCh: make(chan struct{}),
	}
	go t.readMainLoop()
	go t.reapIdleReplySockets()
	return t
}

func listenTransparentUDPV4(ctx context.Context, addr string) (*transparentUDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1); e != nil {
					sockErr = e
					return
				}
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipRecvOrigDstAddr, 1); e != nil {
					sockErr = e
					return
				}
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipPktInfo, 1)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("expected *net.UDPConn")
	}
	return newTransparentUDPConn(uc, false), nil
}

func listenTransparentUDPV6(ctx context.Context, addr string) (*transparentUDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6V6Only, 1); e != nil {
					sockErr = e
					return
				}
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6Transparent, 1); e != nil {
					sockErr = e
					return
				}
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6RecvOrigDstAddr, 1); e != nil {
					sockErr = e
					return
				}
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6RecvPktInfo, 1)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp6", addr)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("expected *net.UDPConn")
	}
	return newTransparentUDPConn(uc, true), nil
}

func (t *transparentUDPConn) recordOrigDst(raddr *net.UDPAddr, orig origDstKey) {
	if raddr == nil {
		return
	}
	nowNs := time.Now().UnixNano()
	clientKey := raddr.String()
	if raw, exists := t.origDst.Load(clientKey); exists {
		entry := raw.(*cachedOrigDst)
		entry.lastSeenNs.Store(nowNs)
		return
	}
	if t.origDstCount.Load() >= maxOrigDstEntries {
		t.origDst.Clear()
		t.origDstCount.Store(0)
	}
	entry := &cachedOrigDst{key: orig}
	entry.lastSeenNs.Store(nowNs)
	if _, existed := t.origDst.Swap(clientKey, entry); !existed {
		t.origDstCount.Add(1)
	}
}

func (t *transparentUDPConn) readMainLoop() {
	buf := make([]byte, 65536)
	oob := make([]byte, 512)
	for {
		n, oobn, _, raddr, err := t.udp.ReadMsgUDP(buf, oob)
		if err != nil {
			select {
			case <-t.closeCh:
				return
			case t.recvCh <- udpDatagram{err: err}:
				return
			}
		}
		if orig, ok := parseOrigDstAddr(oob[:oobn]); ok {
			t.recordOrigDst(raddr, orig)
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case t.recvCh <- udpDatagram{data: pkt, addr: raddr}:
		case <-t.closeCh:
			return
		default:
			// Drop under extreme burst pressure rather than deadlocking the socket reader.
		}
	}
}

func (t *transparentUDPConn) readReplySockLoop(entry *cachedReplySock, orig origDstKey) {
	buf := make([]byte, 65536)
	for {
		n, raddr, err := entry.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		entry.lastUsedNs.Store(time.Now().UnixNano())
		t.recordOrigDst(raddr, orig)
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case t.recvCh <- udpDatagram{data: pkt, addr: raddr}:
		case <-t.closeCh:
			return
		default:
		}
	}
}

func (t *transparentUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	dl := t.readDeadline.Load()
	if dl > 0 {
		wait := time.Until(time.Unix(0, dl))
		if wait <= 0 {
			return 0, nil, osTimeoutErr{}
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case pkt := <-t.recvCh:
			if pkt.err != nil {
				return 0, nil, pkt.err
			}
			n := copy(p, pkt.data)
			return n, pkt.addr, nil
		case <-timer.C:
			return 0, nil, osTimeoutErr{}
		case <-t.closeCh:
			return 0, nil, net.ErrClosed
		}
	}

	select {
	case pkt := <-t.recvCh:
		if pkt.err != nil {
			return 0, nil, pkt.err
		}
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-t.closeCh:
		return 0, nil, net.ErrClosed
	}
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

func (t *transparentUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	uaddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return t.udp.WriteTo(p, addr)
	}
	if raw, found := t.origDst.Load(uaddr.String()); found {
		entry := raw.(*cachedOrigDst)
		entry.lastSeenNs.Store(time.Now().UnixNano())
		if sock, err := t.getOrCreateReplySock(entry.key); err == nil {
			return sock.WriteToUDP(p, uaddr)
		}
	}
	return t.udp.WriteToUDP(p, uaddr)
}

func (t *transparentUDPConn) getOrCreateReplySock(orig origDstKey) (*net.UDPConn, error) {
	key := orig.addrString()
	nowNs := time.Now().UnixNano()
	if raw, ok := t.replySocks.Load(key); ok {
		entry := raw.(*cachedReplySock)
		entry.lastUsedNs.Store(nowNs)
		return entry.conn, nil
	}

	network := "udp4"
	if orig.ip.To4() == nil {
		network = "udp6"
	}
	lc := net.ListenConfig{
		Control: func(netw, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
				if network == "udp6" {
					_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6V6Only, 1)
					sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6Transparent, 1)
				} else {
					sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1)
				}
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, key)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("expected *net.UDPConn for transparent reply")
	}
	entry := &cachedReplySock{conn: uc}
	entry.lastUsedNs.Store(nowNs)
	actual, loaded := t.replySocks.LoadOrStore(key, entry)
	if loaded {
		_ = uc.Close()
		existing := actual.(*cachedReplySock)
		existing.lastUsedNs.Store(nowNs)
		return existing.conn, nil
	}
	// Start reading from this origIP:443 socket immediately so Linux nf_tproxy
	// packets #2..N delivered to this exact-match socket feed right into quic-go!
	go t.readReplySockLoop(entry, orig)
	return uc, nil
}

func (t *transparentUDPConn) reapIdleReplySockets() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.closeCh:
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-2 * time.Minute).UnixNano()
			t.replySocks.Range(func(k, v any) bool {
				entry := v.(*cachedReplySock)
				if entry.lastUsedNs.Load() < cutoff {
					if _, loaded := t.replySocks.LoadAndDelete(k); loaded {
						_ = entry.conn.Close()
					}
				}
				return true
			})
			t.origDst.Range(func(k, v any) bool {
				if v.(*cachedOrigDst).lastSeenNs.Load() < cutoff {
					if _, loaded := t.origDst.LoadAndDelete(k); loaded {
						t.origDstCount.Add(-1)
					}
				}
				return true
			})
		}
	}
}

func (t *transparentUDPConn) Close() error {
	t.closeOnce.Do(func() { close(t.closeCh) })
	t.replySocks.Range(func(k, v any) bool {
		if _, loaded := t.replySocks.LoadAndDelete(k); loaded {
			_ = v.(*cachedReplySock).conn.Close()
		}
		return true
	})
	return t.udp.Close()
}
func (t *transparentUDPConn) LocalAddr() net.Addr { return t.udp.LocalAddr() }
func (t *transparentUDPConn) SetDeadline(dl time.Time) error {
	_ = t.SetReadDeadline(dl)
	return t.SetWriteDeadline(dl)
}
func (t *transparentUDPConn) SetReadDeadline(dl time.Time) error {
	if dl.IsZero() {
		t.readDeadline.Store(0)
	} else {
		t.readDeadline.Store(dl.UnixNano())
	}
	return nil
}
func (t *transparentUDPConn) SetWriteDeadline(dl time.Time) error {
	return t.udp.SetWriteDeadline(dl)
}

// SetReadBuffer, SetWriteBuffer, and SyscallConn allow quic-go to size UDP
// socket buffers (SO_RCVBUF/SO_SNDBUF) and enable DPLPMTUD without logging
// warnings, while intentionally omitting ReadMsgUDP/WriteMsgUDP so quic-go
// keeps routing datagrams through our TPROXY ReadFrom/WriteTo hooks.
func (t *transparentUDPConn) SetReadBuffer(bytes int) error  { return t.udp.SetReadBuffer(bytes) }
func (t *transparentUDPConn) SetWriteBuffer(bytes int) error { return t.udp.SetWriteBuffer(bytes) }
func (t *transparentUDPConn) SyscallConn() (syscall.RawConn, error) {
	return t.udp.SyscallConn()
}

func parseOrigDstAddr(oob []byte) (origDstKey, bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return origDstKey{}, false
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_IP && m.Header.Type == ipRecvOrigDstAddr && len(m.Data) >= 8 {
			// struct sockaddr_in: family(2), port_be(2), sin_addr(4)
			port := binary.BigEndian.Uint16(m.Data[2:4])
			ip := make(net.IP, 4)
			copy(ip, m.Data[4:8])
			return origDstKey{ip: ip, port: port}, true
		}
		if m.Header.Level == syscall.SOL_IPV6 && m.Header.Type == ipv6RecvOrigDstAddr && len(m.Data) >= 24 {
			// struct sockaddr_in6: family(2), port_be(2), flowinfo(4), sin6_addr(16)
			port := binary.BigEndian.Uint16(m.Data[2:4])
			ip := make(net.IP, 16)
			copy(ip, m.Data[8:24])
			return origDstKey{ip: ip, port: port}, true
		}
	}
	return origDstKey{}, false
}

// startTransparentQUIC binds dedicated IPv4 and IPv6 Linux IP_TRANSPARENT UDP
// sockets and serves native HTTP/3 (QUIC) MITM traffic redirected by eBPF.
func (s *Server) startTransparentQUIC(ctx context.Context, addr string) error {
	pc4, err := listenTransparentUDPV4(ctx, addr)
	if err != nil {
		return err
	}
	s.tproxyQUIC = pc4
	h3Srv4 := s.NewHTTP3Server("")
	s.quicSrv = h3Srv4
	s.logger.Info("transparent TPROXY QUIC/HTTP3 IPv4 MITM listener active", "addr", pc4.LocalAddr().String())
	go func() {
		if err := h3Srv4.Serve(pc4); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			s.logger.Error("transparent QUIC/HTTP3 IPv4 listener stopped", "err", err)
		}
	}()

	if pc6, err6 := listenTransparentUDPV6(ctx, addr); err6 == nil {
		s.tproxyQUIC6 = pc6
		h3Srv6 := s.NewHTTP3Server("")
		s.quicSrv6 = h3Srv6
		s.logger.Info("transparent TPROXY QUIC/HTTP3 IPv6 MITM listener active", "addr", pc6.LocalAddr().String())
		go func() {
			if err := h3Srv6.Serve(pc6); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
				s.logger.Error("transparent QUIC/HTTP3 IPv6 listener stopped", "err", err)
			}
		}()
	}
	return nil
}

// NewHTTP3Server constructs a QUIC / HTTP/3 MITM server that strictly verifies
// every far-end origin certificate during GetCertificate, mirrors its SANs &
// validity onto a School Root CA leaf cert, and routes decrypted HTTP/3 requests
// into Moderator's exact policy & AI inspection pipeline.
// upstreamPortOverride may be "" (defaults to "443") or a local test port.
func (s *Server) NewHTTP3Server(upstreamPortOverride string) *http3.Server {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{http3.NextProtoH3},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			start := time.Now()
			host := hello.ServerName
			if host == "" {
				return nil, errors.New("QUIC ClientHello missing SNI")
			}
			domain := blocklist.NormalizeDomain(host)

			// Stage 1: Blacklist fast-drop during QUIC TLS 1.3 handshake.
			if blocked, matched, src := s.lists.CheckBlacklist(domain, "https://"+domain+"/"); blocked {
				s.engine.RecordAudit(context.Background(), "", "QUIC-TLS", domain, "https://"+domain+"/", policy.Result{
					Action:     policy.ActionBlock,
					Source:     "blacklist",
					Category:   src,
					Reason:     fmt.Sprintf("QUIC/HTTP3 SNI blocked by blacklist %q (%s)", matched, src),
					Confidence: 1.0,
					Scope:      "domain",
				}, time.Since(start))
				return nil, fmt.Errorf("blocked by Moderator blacklist (%s)", matched)
			}

			// Step 2: Strictly verify far-end origin TLS 1.3 cert BEFORE minting leaf cert!
			port := upstreamPortOverride
			if port == "" {
				port = "443"
			}
			targetAddr := net.JoinHostPort(host, port)
			upstreamLeaf, err := s.verifyUpstreamCertificate(host, targetAddr)
			if err != nil {
				s.logger.Warn("far-end TLS verification failed for QUIC/HTTP3; refusing to MITM untrusted origin",
					"host", host, "target", targetAddr, "err", err)
				s.engine.RecordAudit(context.Background(), "", "QUIC-TLS-VERIFY", domain, "https://"+domain+"/", policy.Result{
					Action:   policy.ActionBlock,
					Source:   "tls_verify_failed",
					Category: "security",
					Reason:   fmt.Sprintf("Far-end TLS verification failed (HTTP/3): %v", err),
				}, time.Since(start))
				return nil, err
			}

			// Step 3: Mint mirrored School Root CA leaf cert with far-end SANs & clamped validity.
			return s.authority.CertForHostFromUpstream(host, upstreamLeaf)
		},
	}

	return &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(tlsCfg),
		QUICConfig: &quic.Config{
			MaxIdleTimeout: 60 * time.Second,
			Allow0RTT:      false, // Require full verified TLS 1.3 handshake before serving HTTP/3 requests
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.activeConn.Add(1)
			defer s.activeConn.Add(-1)

			hostHeader := r.Host
			if upstreamPortOverride != "" {
				h := hostHeader
				if splitH, _, err := net.SplitHostPort(hostHeader); err == nil {
					h = splitH
				}
				hostHeader = net.JoinHostPort(h, upstreamPortOverride)
			}
			s.handleInspectedHTTP(w, r, "https", hostHeader)
		}),
	}
}
