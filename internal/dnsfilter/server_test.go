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

	// Verify IPv6 AAAA query is also blocked (and sinkholed to :: when SinkholeIP is set).
	req6 := new(dns.Msg)
	req6.SetQuestion("sub.ads.badtracker.example.", dns.TypeAAAA)
	w6 := &fakeDNSWriter{}
	srv.HandleDNS(w6, req6)
	if w6.reply == nil || w6.reply.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for IPv6 AAAA query, got %+v", w6.reply)
	}

	sinkSrv := NewServer(config.DNSConfig{Enabled: true, SinkholeIP: "0.0.0.0"}, config.EBPFConfig{}, lists, st, nil, nil)
	wSink := &fakeDNSWriter{}
	sinkSrv.HandleDNS(wSink, req6)
	if wSink.reply == nil || len(wSink.reply.Answer) != 1 {
		t.Fatalf("expected IPv6 AAAA sinkhole answer, got %+v", wSink.reply)
	}
	aaaa, ok := wSink.reply.Answer[0].(*dns.AAAA)
	if !ok || !aaaa.AAAA.Equal(net.IPv6zero) {
		t.Fatalf("expected AAAA :: sinkhole, got %+v", wSink.reply.Answer[0])
	}

	// Verify gateway block-page sinkhole mode (198.18.0.1 / fd00:100:ffff::1) routes
	// blacklisted IPv4 & IPv6 web requests to TPROXY so browsers show the full block page!
	bpSrv := NewServer(config.DNSConfig{Enabled: true, SinkholeIP: "198.18.0.1"}, config.EBPFConfig{}, lists, st, nil, nil)
	wBP4 := &fakeDNSWriter{}
	bpSrv.HandleDNS(wBP4, req)
	if wBP4.reply == nil || len(wBP4.reply.Answer) != 1 || !wBP4.reply.Answer[0].(*dns.A).A.Equal(net.ParseIP("198.18.0.1")) {
		t.Fatalf("expected A 198.18.0.1 block-page sinkhole, got %+v", wBP4.reply)
	}
	wBP6 := &fakeDNSWriter{}
	bpSrv.HandleDNS(wBP6, req6)
	if wBP6.reply == nil || len(wBP6.reply.Answer) != 1 || !wBP6.reply.Answer[0].(*dns.AAAA).AAAA.Equal(net.ParseIP("fd00:100:ffff::1")) {
		t.Fatalf("expected AAAA fd00:100:ffff::1 block-page sinkhole, got %+v", wBP6.reply)
	}
}
