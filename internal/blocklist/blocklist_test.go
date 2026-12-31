package blocklist

import (
	"context"
	"strings"
	"testing"

	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestParseFeedAllHageziFormats(t *testing.T) {
	sample := `
# HaGeZi Multi PRO DNS Blocklist
! Comment line
0.0.0.0 localhost
0.0.0.0 tracker.ads.example.com
127.0.0.1 malware.badsite.org # inline comment
*.telemetry.evil.net
||phishing.scam.io^
plain-domain.xyz
@@||allowed-exception.com^
192.168.1.1
`
	domains, err := ParseFeed(strings.NewReader(sample), "auto")
	if err != nil {
		t.Fatalf("ParseFeed error: %v", err)
	}
	want := []string{
		"tracker.ads.example.com",
		"malware.badsite.org",
		"telemetry.evil.net",
		"phishing.scam.io",
		"plain-domain.xyz",
	}
	if len(domains) != len(want) {
		t.Fatalf("got %d domains (%v), want %d (%v)", len(domains), domains, len(want), want)
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Errorf("domains[%d] = %q, want %q", i, domains[i], want[i])
		}
	}
}

func TestDomainTrieSuffixMatching(t *testing.T) {
	tr := NewDomainTrie()
	tr.Insert("ads.example.com", "hagezi-pro")
	tr.Insert("badsite.org", "hagezi-tif")

	cases := []struct {
		domain      string
		wantMatch   bool
		wantPattern string
		wantSource  string
	}{
		{"ads.example.com", true, "ads.example.com", "hagezi-pro"},
		{"sub.deep.ads.example.com", true, "ads.example.com", "hagezi-pro"},
		{"example.com", false, "", ""},
		{"notbadsite.org", false, "", ""},
		{"sub.badsite.org", true, "badsite.org", "hagezi-tif"},
	}

	for _, tc := range cases {
		ok, pat, src := tr.Match(tc.domain)
		if ok != tc.wantMatch || pat != tc.wantPattern || src != tc.wantSource {
			t.Errorf("Match(%q) = (%v, %q, %q), want (%v, %q, %q)",
				tc.domain, ok, pat, src, tc.wantMatch, tc.wantPattern, tc.wantSource)
		}
	}
}

func TestManagerBlacklistWhitelistBypass(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	mgr := NewManager(config.BlocklistConfig{}, st, nil)
	ctx := context.Background()

	if err := mgr.InjectFeedDomains(ctx, "hagezi-pro", []string{"doubleclick.net", "evil.example"}); err != nil {
		t.Fatalf("InjectFeedDomains: %v", err)
	}
	_, _ = st.AddRule(ctx, store.Rule{ListType: store.ListWhitelist, Pattern: "khanacademy.org"})
	_, _ = st.AddRule(ctx, store.Rule{ListType: store.ListWhitelist, Pattern: "mixed.edu/science/"})
	_, _ = st.AddRule(ctx, store.Rule{ListType: store.ListBypass, Pattern: "ocsp.digicert.com"})
	if err := mgr.ReloadRules(ctx); err != nil {
		t.Fatalf("ReloadRules: %v", err)
	}

	if ok, _, src := mgr.CheckBlacklist("ad.doubleclick.net", "https://ad.doubleclick.net/x"); !ok || src != "hagezi-pro" {
		t.Fatalf("expected doubleclick blocked by hagezi-pro, got ok=%v src=%q", ok, src)
	}
	if ok, _, _ := mgr.CheckWhitelist("www.khanacademy.org", "https://www.khanacademy.org/math"); !ok {
		t.Fatalf("expected khanacademy whitelisted")
	}
	if ok, _, _ := mgr.CheckWhitelist("mixed.edu", "https://mixed.edu/science/biology"); !ok {
		t.Fatalf("expected URL prefix whitelist match")
	}
	if ok, _, _ := mgr.CheckWhitelist("mixed.edu", "https://mixed.edu/games/arcade"); ok {
		t.Fatalf("did not expect non-matching URL prefix to be whitelisted")
	}
	if !mgr.CheckBypass("ocsp.digicert.com") {
		t.Fatalf("expected bypass domain match")
	}
}
