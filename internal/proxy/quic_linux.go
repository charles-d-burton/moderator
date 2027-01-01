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
	"syscall"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/policy"
)

const (
	ipPktInfo           = 8  // Linux SOL_IP IP_PKTINFO
	ipRecvOrigDstAddr   = 20 // Linux SOL_IP IP_RECVORIGDSTADDR / IP_ORIGDSTADDR
	ipv6RecvPktInfo     = 49 // Linux SOL_IPV6 IPV6_RECVPKTINFO
	ipv6PktInfo         = 50 // Linux SOL_IPV6 IPV6_PKTINFO
	ipv6RecvOrigDstAddr = 74 // Linux SOL_IPV6 IPV6_RECVORIGDSTADDR / IPV6_ORIGDSTADDR
)

// transparentUDPConn wraps a Linux dual-stack IP_TRANSPARENT / IPV6_TRANSPARENT
// UDP socket so quic-go can transparently intercept IPv4 & IPv6 QUIC/HTTP/3 packets
// redirected by eBPF + nftables TPROXY. It extracts each client's original destination
// IP via IP_RECVORIGDSTADDR / IPV6_RECVORIGDSTADDR and replies with IP_PKTINFO /
// IPV6_PKTINFO so return datagrams carry the expected source IP.
// Uses a lock-free sync.Map (HashTrieMap) — zero mutexes.
type transparentUDPConn struct {
	udp     *net.UDPConn
	origDst sync.Map // clientAddr.String() -> net.IP original destination IP (IPv4 or IPv6)
}

func listenTransparentUDP(ctx context.Context, addr string) (*transparentUDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				v4Err := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1)
				v6Err := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6Transparent, 1)
				if v4Err != nil && v6Err != nil {
					sockErr = v4Err
					return
				}
				// Enable IPv4 original-destination & pktinfo (best-effort on IPv6-only sockets)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipRecvOrigDstAddr, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipPktInfo, 1)
				// Enable IPv6 original-destination & pktinfo (best-effort on IPv4-only sockets)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6RecvOrigDstAddr, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6RecvPktInfo, 1)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("expected *net.UDPConn")
	}
	return &transparentUDPConn{udp: uc}, nil
}

func (t *transparentUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	oob := make([]byte, 512)
	n, oobn, _, raddr, err := t.udp.ReadMsgUDP(p, oob)
	if err != nil {
		return n, raddr, err
	}
	if origIP, ok := parseOrigDstIP(oob[:oobn]); ok && raddr != nil {
		t.origDst.Store(raddr.String(), origIP)
	}
	return n, raddr, nil
}

func (t *transparentUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	uaddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return t.udp.WriteTo(p, addr)
	}
	if raw, found := t.origDst.Load(uaddr.String()); found {
		srcIP := raw.(net.IP)
		if v4 := srcIP.To4(); v4 != nil {
			var ip4 [4]byte
			copy(ip4[:], v4)
			oob := buildIPv4PktInfoOOB(ip4)
			n, _, err := t.udp.WriteMsgUDP(p, oob, uaddr)
			return n, err
		}
		if v6 := srcIP.To16(); v6 != nil {
			var ip6 [16]byte
			copy(ip6[:], v6)
			oob := buildIPv6PktInfoOOB(ip6)
			n, _, err := t.udp.WriteMsgUDP(p, oob, uaddr)
			return n, err
		}
	}
	return t.udp.WriteToUDP(p, uaddr)
}

func (t *transparentUDPConn) Close() error                       { return t.udp.Close() }
func (t *transparentUDPConn) LocalAddr() net.Addr                { return t.udp.LocalAddr() }
func (t *transparentUDPConn) SetDeadline(dl time.Time) error     { return t.udp.SetDeadline(dl) }
func (t *transparentUDPConn) SetReadDeadline(dl time.Time) error { return t.udp.SetReadDeadline(dl) }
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

func parseOrigDstIP(oob []byte) (net.IP, bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, false
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_IP && m.Header.Type == ipRecvOrigDstAddr && len(m.Data) >= 8 {
			// struct sockaddr_in: family(2), port(2), sin_addr(4)
			ip := make(net.IP, 4)
			copy(ip, m.Data[4:8])
			return ip, true
		}
		if m.Header.Level == syscall.SOL_IPV6 && m.Header.Type == ipv6RecvOrigDstAddr && len(m.Data) >= 24 {
			// struct sockaddr_in6: family(2), port(2), flowinfo(4), sin6_addr(16)
			ip := make(net.IP, 16)
			copy(ip, m.Data[8:24])
			return ip, true
		}
	}
	return nil, false
}

func buildIPv4PktInfoOOB(srcIP [4]byte) []byte {
	// struct in_pktinfo { int ipi_ifindex; struct in_addr ipi_spec_dst; struct in_addr ipi_addr; }
	var info [12]byte
	copy(info[4:8], srcIP[:])
	cmsgLen := syscall.CmsgLen(len(info))
	buf := make([]byte, syscall.CmsgSpace(len(info)))
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level = syscall.SOL_IP
	hdr.Type = ipPktInfo
	hdr.SetLen(cmsgLen)
	offset := syscall.CmsgLen(0)
	copy(buf[offset:offset+len(info)], info[:])
	// Ensure byte order safety for unused int field.
	binary.NativeEndian.PutUint32(buf[offset:offset+4], 0)
	return buf
}

func buildIPv6PktInfoOOB(srcIP [16]byte) []byte {
	// struct in6_pktinfo { struct in6_addr ipi6_addr (16); unsigned int ipi6_ifindex (4); }
	var info [20]byte
	copy(info[0:16], srcIP[:])
	cmsgLen := syscall.CmsgLen(len(info))
	buf := make([]byte, syscall.CmsgSpace(len(info)))
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level = syscall.SOL_IPV6
	hdr.Type = ipv6PktInfo
	hdr.SetLen(cmsgLen)
	offset := syscall.CmsgLen(0)
	copy(buf[offset:offset+len(info)], info[:])
	binary.NativeEndian.PutUint32(buf[offset+16:offset+20], 0)
	return buf
}

// startTransparentQUIC binds a Linux IP_TRANSPARENT UDP socket and serves native
// HTTP/3 (QUIC) MITM traffic redirected by Moderator's TC eBPF program.
func (s *Server) startTransparentQUIC(ctx context.Context, addr string) error {
	pc, err := listenTransparentUDP(ctx, addr)
	if err != nil {
		return err
	}
	s.tproxyQUIC = pc
	h3Srv := s.NewHTTP3Server("")
	s.quicSrv = h3Srv
	s.logger.Info("transparent TPROXY QUIC/HTTP3 MITM listener active", "addr", pc.LocalAddr().String())

	go func() {
		if err := h3Srv.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			s.logger.Error("transparent QUIC/HTTP3 listener stopped", "err", err)
		}
	}()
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
