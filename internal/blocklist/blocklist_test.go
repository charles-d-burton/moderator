package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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

func TestSelectableCategoryFeedsAndConditionalETagSync(t *testing.T) {
	var hits atomic.Int32
	var notModCount atomic.Int32
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1-etag"` {
			notModCount.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1-etag"`)
		_, _ = w.Write([]byte("casino.badbet.example\npoker.badbet.example\n"))
	}))
	defer feedSrv.Close()

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	mgr := NewManager(config.BlocklistConfig{CacheDir: t.TempDir()}, st, nil)

	_ = st.SeedFeed(ctx, store.FeedStatus{
		Name:     "test-gambling",
		Category: "gambling",
		URL:      feedSrv.URL,
		Format:   "domains",
		Enabled:  true,
	})

	// First sync downloads the feed and caches its ETag.
	if err := mgr.SyncAll(ctx); err != nil {
		t.Fatalf("first SyncAll: %v", err)
	}
	if ok, _, _ := mgr.CheckBlacklist("sub.casino.badbet.example", ""); !ok {
		t.Fatalf("expected gambling domain blocked after sync")
	}

	// Second sync sends If-None-Match -> receives 304 Not Modified!
	if err := mgr.SyncAll(ctx); err != nil {
		t.Fatalf("second SyncAll: %v", err)
	}
	if notModCount.Load() != 1 {
		t.Fatalf("expected 1 conditional 304 Not Modified hit, got %d", notModCount.Load())
	}

	// Disabling the "gambling" category immediately removes those domains from active trie!
	if err := mgr.SetCategoryEnabled(ctx, "gambling", false); err != nil {
		t.Fatalf("SetCategoryEnabled: %v", err)
	}
	if ok, _, _ := mgr.CheckBlacklist("sub.casino.badbet.example", ""); ok {
		t.Fatalf("expected gambling domain unblocked immediately after disabling category")
	}
}

func TestSeedFeedMigratesURLWhilePreservingEnabledToggle(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	// Seed an older URL and disable it (simulating an existing DB where admin toggled it off).
	if err := st.SeedFeed(ctx, store.FeedStatus{
		Name:     "hagezi-pro",
		Category: "ads_trackers",
		URL:      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt",
		Format:   "domains",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("initial SeedFeed: %v", err)
	}
	if err := st.SetFeedEnabled(ctx, "hagezi-pro", false); err != nil {
		t.Fatalf("SetFeedEnabled: %v", err)
	}

	// Re-seeding the catalog should update the URL to wildcard/pro-onlydomains.txt
	// while keeping Enabled == false!
	mgr := NewManager(config.BlocklistConfig{CacheDir: t.TempDir()}, st, nil)
	if err := mgr.SeedCatalog(ctx); err != nil {
		t.Fatalf("SeedCatalog: %v", err)
	}

	feeds, err := st.ListFeedStatuses(ctx)
	if err != nil {
		t.Fatalf("ListFeedStatuses: %v", err)
	}
	var found *store.FeedStatus
	for i := range feeds {
		if !strings.Contains(feeds[i].URL, "/wildcard/") || !strings.HasSuffix(feeds[i].URL, "-onlydomains.txt") {
			t.Errorf("catalog feed %q has unexpected URL %q", feeds[i].Name, feeds[i].URL)
		}
		if feeds[i].Name == "hagezi-pro" {
			found = &feeds[i]
		}
	}
	if found == nil {
		t.Fatalf("hagezi-pro not found after SeedCatalog")
	}
	if found.Enabled {
		t.Errorf("expected SeedCatalog to preserve admin Enabled=false toggle, got true")
	}
	wantURL := "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"
	if found.URL != wantURL {
		t.Errorf("migrated URL = %q, want %q", found.URL, wantURL)
	}
}
