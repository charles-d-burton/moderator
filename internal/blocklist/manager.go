package blocklist

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

// RuleSnapshot holds an immutable, lock-free snapshot of all compiled domain
// tries and URL-prefix rules for fast O(labels) lookups on the hot path.
type RuleSnapshot struct {
	FeedBlacklist     *DomainTrie
	CustomBlacklist   *DomainTrie
	BlacklistPrefixes []string
	Whitelist         *DomainTrie
	WhitelistPrefixes []string
	BypassDomains     *DomainTrie
	FeedDomainCount   int
}

type cacheOpKind uint8

const (
	cacheOpSet cacheOpKind = iota
	cacheOpGetCount
	cacheOpSnapshotFeeds
)

type cacheReq struct {
	kind      cacheOpKind
	feedName  string
	domains   []string
	countResp chan int
	mapResp   chan map[string][]string
	done      chan struct{}
}

// Manager maintains Hagezi/external blocklist feeds and custom teacher rules
// using a channel-owned state actor and an atomic.Pointer snapshot (no mutexes).
type Manager struct {
	cfg      config.BlocklistConfig
	store    *store.Store
	client   *http.Client
	logger   *slog.Logger
	snapshot atomic.Pointer[RuleSnapshot]
	cacheCh  chan cacheReq
}

func NewManager(cfg config.BlocklistConfig, st *store.Store, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	m := &Manager{
		cfg:     cfg,
		store:   st,
		client:  &http.Client{Timeout: 45 * time.Second},
		logger:  logger,
		cacheCh: make(chan cacheReq, 16),
	}
	m.snapshot.Store(&RuleSnapshot{
		FeedBlacklist:   NewDomainTrie(),
		CustomBlacklist: NewDomainTrie(),
		Whitelist:       NewDomainTrie(),
		BypassDomains:   NewDomainTrie(),
	})
	go m.runCacheActor()
	return m
}

// runCacheActor exclusively owns the feedCache map so no mutex is needed.
func (m *Manager) runCacheActor() {
	feedCache := make(map[string][]string)
	for req := range m.cacheCh {
		switch req.kind {
		case cacheOpSet:
			feedCache[req.feedName] = req.domains
			if req.done != nil {
				close(req.done)
			}
		case cacheOpGetCount:
			req.countResp <- len(feedCache[req.feedName])
		case cacheOpSnapshotFeeds:
			cp := make(map[string][]string, len(feedCache))
			for k, v := range feedCache {
				cp[k] = v
			}
			req.mapResp <- cp
		}
	}
}

func (m *Manager) setFeedDomains(feedName string, domains []string) {
	done := make(chan struct{})
	m.cacheCh <- cacheReq{kind: cacheOpSet, feedName: feedName, domains: domains, done: done}
	<-done
}

func (m *Manager) getFeedCount(feedName string) int {
	ch := make(chan int, 1)
	m.cacheCh <- cacheReq{kind: cacheOpGetCount, feedName: feedName, countResp: ch}
	return <-ch
}

func (m *Manager) snapshotFeeds() map[string][]string {
	ch := make(chan map[string][]string, 1)
	m.cacheCh <- cacheReq{kind: cacheOpSnapshotFeeds, mapResp: ch}
	return <-ch
}

// LoadCachedFeeds loads any previously cached feed files from disk so startup
// works instantaneously and offline, then rebuilds the snapshot with DB rules.
func (m *Manager) LoadCachedFeeds(ctx context.Context) error {
	for _, feed := range m.cfg.Feeds {
		if !feed.Enabled {
			continue
		}
		path := m.cachePath(feed.Name)
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		domains, parseErr := ParseFeed(f, feed.Format)
		_ = f.Close()
		if parseErr != nil {
			m.logger.Warn("failed parsing cached blocklist", "feed", feed.Name, "err", parseErr)
			continue
		}
		m.setFeedDomains(feed.Name, domains)
		m.logger.Info("loaded cached blocklist feed", "feed", feed.Name, "domains", len(domains))
	}

	return m.ReloadRules(ctx)
}

// SyncAll downloads all enabled feeds (e.g. Hagezi DNS blocklists), saves them
// to the local cache dir, updates feed statuses in SQLite, and atomically swaps
// the compiled trie snapshot.
func (m *Manager) SyncAll(ctx context.Context) error {
	if m.cfg.CacheDir != "" {
		if err := os.MkdirAll(m.cfg.CacheDir, 0o755); err != nil {
			return fmt.Errorf("create blocklist cache dir: %w", err)
		}
	}

	var firstErr error
	for _, feed := range m.cfg.Feeds {
		st := store.FeedStatus{
			Name:    feed.Name,
			URL:     feed.URL,
			Format:  feed.Format,
			Enabled: feed.Enabled,
		}
		if !feed.Enabled {
			_ = m.store.UpsertFeedStatus(ctx, st)
			continue
		}

		domains, err := m.fetchFeed(ctx, feed)
		now := time.Now().UTC()
		if err != nil {
			m.logger.Warn("blocklist sync failed", "feed", feed.Name, "url", feed.URL, "err", err)
			st.LastError = err.Error()
			st.EntryCount = int64(m.getFeedCount(feed.Name))
			_ = m.store.UpsertFeedStatus(ctx, st)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		m.setFeedDomains(feed.Name, domains)

		st.EntryCount = int64(len(domains))
		st.LastSync = &now
		st.LastError = ""
		_ = m.store.UpsertFeedStatus(ctx, st)
		m.logger.Info("synced blocklist feed", "feed", feed.Name, "domains", len(domains))
	}

	if err := m.ReloadRules(ctx); err != nil {
		return err
	}
	return firstErr
}

func (m *Manager) fetchFeed(ctx context.Context, feed config.BlocklistFeed) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feed.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Moderator-School-Filter/1.0")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP %d from %s", resp.StatusCode, feed.URL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
	if err != nil {
		return nil, err
	}
	domains, err := ParseFeed(bytes.NewReader(data), feed.Format)
	if err != nil {
		return nil, err
	}
	if m.cfg.CacheDir != "" {
		tmp := m.cachePath(feed.Name) + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err == nil {
			_ = os.Rename(tmp, m.cachePath(feed.Name))
		}
	}
	return domains, nil
}

// StartBackgroundSync periodically refreshes blocklist feeds until ctx is cancelled.
func (m *Manager) StartBackgroundSync(ctx context.Context) {
	interval := m.cfg.SyncDuration()
	go func() {
		_ = m.SyncAll(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = m.SyncAll(ctx)
			}
		}
	}()
}

// ReloadRules compiles all feeds + DB rules into a fresh RuleSnapshot and swaps it atomically.
func (m *Manager) ReloadRules(ctx context.Context) error {
	rules, err := m.store.ListRules(ctx, "")
	if err != nil {
		return fmt.Errorf("load rules: %w", err)
	}

	snap := &RuleSnapshot{
		FeedBlacklist:   NewDomainTrie(),
		CustomBlacklist: NewDomainTrie(),
		Whitelist:       NewDomainTrie(),
		BypassDomains:   NewDomainTrie(),
	}

	for feedName, domains := range m.snapshotFeeds() {
		for _, d := range domains {
			snap.FeedBlacklist.Insert(d, feedName)
		}
	}
	snap.FeedDomainCount = snap.FeedBlacklist.Count()

	for _, r := range rules {
		switch r.ListType {
		case store.ListBlacklist:
			if r.MatchType == store.MatchURLPrefix {
				snap.BlacklistPrefixes = append(snap.BlacklistPrefixes, normalizeURLPattern(r.Pattern))
			} else {
				snap.CustomBlacklist.Insert(r.Pattern, "custom-blacklist")
			}
		case store.ListWhitelist:
			if r.MatchType == store.MatchURLPrefix {
				snap.WhitelistPrefixes = append(snap.WhitelistPrefixes, normalizeURLPattern(r.Pattern))
			} else {
				snap.Whitelist.Insert(r.Pattern, "whitelist")
			}
		case store.ListBypass:
			snap.BypassDomains.Insert(r.Pattern, "bypass")
		}
	}

	m.snapshot.Store(snap)
	return nil
}

// InjectFeedDomains is useful for testing or loading local static lists directly.
func (m *Manager) InjectFeedDomains(ctx context.Context, feedName string, domains []string) error {
	m.setFeedDomains(feedName, domains)
	return m.ReloadRules(ctx)
}

func (m *Manager) Snapshot() *RuleSnapshot {
	return m.snapshot.Load()
}

// CheckBlacklist checks custom blacklist (URL prefix + domain) and Hagezi feeds.
func (m *Manager) CheckBlacklist(domain, rawURL string) (bool, string, string) {
	snap := m.snapshot.Load()
	normURL := normalizeURLForMatch(rawURL)
	for _, p := range snap.BlacklistPrefixes {
		if strings.HasPrefix(normURL, p) {
			return true, p, "custom-blacklist-url"
		}
	}
	if ok, matched, src := snap.CustomBlacklist.Match(domain); ok {
		return true, matched, src
	}
	if ok, matched, src := snap.FeedBlacklist.Match(domain); ok {
		return true, matched, src
	}
	return false, "", ""
}

// CheckWhitelist checks URL prefix and domain whitelist rules.
func (m *Manager) CheckWhitelist(domain, rawURL string) (bool, string, string) {
	snap := m.snapshot.Load()
	normURL := normalizeURLForMatch(rawURL)
	for _, p := range snap.WhitelistPrefixes {
		if strings.HasPrefix(normURL, p) {
			return true, p, "whitelist-url"
		}
	}
	if ok, matched, src := snap.Whitelist.Match(domain); ok {
		return true, matched, src
	}
	return false, "", ""
}

// CheckBypass returns true if the domain should bypass TLS MITM inspection.
func (m *Manager) CheckBypass(domain string) bool {
	snap := m.snapshot.Load()
	ok, _, _ := snap.BypassDomains.Match(domain)
	return ok
}

func (m *Manager) FeedDomainCount() int {
	return m.snapshot.Load().FeedDomainCount
}

func (m *Manager) cachePath(feedName string) string {
	safe := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(feedName)
	return filepath.Join(m.cfg.CacheDir, safe+".txt")
}

func normalizeURLPattern(p string) string {
	p = strings.TrimSpace(strings.ToLower(p))
	p = strings.TrimPrefix(p, "https://")
	p = strings.TrimPrefix(p, "http://")
	return p
}

func normalizeURLForMatch(u string) string {
	u = strings.TrimSpace(strings.ToLower(u))
	u = strings.TrimPrefix(u, "https://")
	u = strings.TrimPrefix(u, "http://")
	return u
}
