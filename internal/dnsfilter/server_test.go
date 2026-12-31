package dnsfilter

import (
	"context"
	"net"
	"testing"

	"github.com/miekg/dns"

	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

type fakeDNSWriter struct {
	reply *dns.Msg
}

func (f *fakeDNSWriter) LocalAddr() net.Addr       { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53} }
func (f *fakeDNSWriter) RemoteAddr() net.Addr      { return &net.UDPAddr{IP: net.IPv4(10, 0, 0, 42), Port: 54321} }
func (f *fakeDNSWriter) WriteMsg(m *dns.Msg) error { f.reply = m; return nil }
func (f *fakeDNSWriter) Write(b []byte) (int, error) { return len(b), nil }
func (f *fakeDNSWriter) Close() error              { return nil }
func (f *fakeDNSWriter) TsigStatus() error         { return nil }
func (f *fakeDNSWriter) TsigTimersOnly(bool)       {}
func (f *fakeDNSWriter) Hijack()                   {}

func TestDNSFilterBlocksBlacklistedDomain(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	_ = lists.InjectFeedDomains(context.Background(), "hagezi-pro", []string{"ads.badtracker.example"})

	srv := NewServer(config.DNSConfig{Enabled: true}, config.EBPFConfig{}, lists, st, nil, nil)

	req := new(dns.Msg)
	req.SetQuestion("sub.ads.badtracker.example.", dns.TypeA)
	w := &fakeDNSWriter{}

	srv.HandleDNS(w, req)

	if w.reply == nil {
		t.Fatalf("expected DNS reply")
	}
	if w.reply.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN (%d), got %d", dns.RcodeNameError, w.reply.Rcode)
	}
}
