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
	"sync"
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
	cacheOpDelete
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

type dynamicBlockEntry struct {
	matched   string
	source    string
	expiresAt time.Time
}

// Manager maintains selectable categorized HaGeZi/external blocklist feeds and
// custom teacher rules using a channel-owned state actor and atomic.Pointer
// snapshots (zero mutexes).
type Manager struct {
	cfg            config.BlocklistConfig
	store          *store.Store
	client         *http.Client
	logger         *slog.Logger
	snapshot       atomic.Pointer[RuleSnapshot]
	cacheCh        chan cacheReq
	dynamicBlocks  sync.Map // normalized domain -> *dynamicBlockEntry (bounded at 8192)
	dynamicCount   atomic.Int64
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
		cacheCh: make(chan cacheReq, 32),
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

func (m *Manager) runCacheActor() {
	feedCache := make(map[string][]string)
	for req := range m.cacheCh {
		switch req.kind {
		case cacheOpSet:
			feedCache[req.feedName] = req.domains
			if req.done != nil {
				close(req.done)
			}
		case cacheOpDelete:
			delete(feedCache, req.feedName)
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

func (m *Manager) deleteFeedDomains(feedName string) {
	done := make(chan struct{})
	m.cacheCh <- cacheReq{kind: cacheOpDelete, feedName: feedName, done: done}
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

// SeedCatalog populates SQLite with the built-in selectable HaGeZi category
// catalog plus any custom feeds from config.yaml (preserving existing admin toggles).
func (m *Manager) SeedCatalog(ctx context.Context) error {
	for _, f := range DefaultHageziCatalog() {
		if err := m.store.SeedFeed(ctx, f); err != nil {
			return err
		}
	}
	for _, f := range m.cfg.Feeds {
		cat := f.Category
		if cat == "" {
			cat = "custom"
		}
		if err := m.store.SeedFeed(ctx, store.FeedStatus{
			Name:        f.Name,
			Category:    cat,
			Description: f.Description,
			URL:         f.URL,
			Format:      f.Format,
			Enabled:     f.Enabled,
		}); err != nil {
			return err
		}
	}
	return nil
}

// LoadCachedFeeds loads any previously cached enabled feed files from disk so
// startup works instantaneously and offline, then rebuilds the snapshot with DB rules.
func (m *Manager) LoadCachedFeeds(ctx context.Context) error {
	feeds, err := m.store.ListFeedStatuses(ctx)
	if err != nil {
		return err
	}
	for _, feed := range feeds {
		if !feed.Enabled {
			m.deleteFeedDomains(feed.Name)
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
		m.logger.Info("loaded cached blocklist feed", "feed", feed.Name, "category", feed.Category, "domains", len(domains))
	}
	return m.ReloadRules(ctx)
}

// SetFeedEnabled enables or disables a single blocklist feed by name and updates
// the active trie snapshot immediately (syncing in the background if newly enabled).
func (m *Manager) SetFeedEnabled(ctx context.Context, name string, enabled bool) error {
	if err := m.store.SetFeedEnabled(ctx, name, enabled); err != nil {
		return err
	}
	if !enabled {
		m.deleteFeedDomains(name)
		return m.ReloadRules(ctx)
	}
	// Load from disk cache immediately if present, then sync latest if online.
	_ = m.LoadCachedFeeds(ctx)
	return nil
}

// SetCategoryEnabled enables or disables all blocklist feeds in a category (e.g. adult, gambling, social, security).
func (m *Manager) SetCategoryEnabled(ctx context.Context, category string, enabled bool) error {
	if err := m.store.SetCategoryEnabled(ctx, category, enabled); err != nil {
		return err
	}
	return m.LoadCachedFeeds(ctx)
}

// SyncAll downloads all enabled feeds from SQLite using conditional HTTP ETag /
// Last-Modified headers so unchanged lists return 304 Not Modified cleanly.
func (m *Manager) SyncAll(ctx context.Context) error {
	if m.cfg.CacheDir != "" {
		if err := os.MkdirAll(m.cfg.CacheDir, 0o755); err != nil {
			return fmt.Errorf("create blocklist cache dir: %w", err)
		}
	}

	feeds, err := m.store.ListFeedStatuses(ctx)
	if err != nil {
		return err
	}

	var firstErr error
	for _, feed := range feeds {
		if !feed.Enabled {
			m.deleteFeedDomains(feed.Name)
			continue
		}

		res, err := m.fetchFeedConditional(ctx, feed)
		now := time.Now().UTC()
		if err != nil {
			m.logger.Warn("blocklist sync failed", "feed", feed.Name, "url", feed.URL, "err", err)
			feed.LastError = err.Error()
			feed.EntryCount = int64(m.getFeedCount(feed.Name))
			_ = m.store.UpsertFeedStatus(ctx, feed)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		if res.notModified {
			// Ensure cached file is loaded in memory if not already present.
			if m.getFeedCount(feed.Name) == 0 {
				if f, oerr := os.Open(m.cachePath(feed.Name)); oerr == nil {
					if domains, perr := ParseFeed(f, feed.Format); perr == nil {
						m.setFeedDomains(feed.Name, domains)
					}
					_ = f.Close()
				}
			}
			feed.EntryCount = int64(m.getFeedCount(feed.Name))
			feed.LastSync = &now
			feed.LastError = ""
			_ = m.store.UpsertFeedStatus(ctx, feed)
			m.logger.Info("blocklist feed up to date (304)", "feed", feed.Name, "domains", feed.EntryCount)
			continue
		}

		m.setFeedDomains(feed.Name, res.domains)
		feed.EntryCount = int64(len(res.domains))
		feed.ETag = res.etag
		feed.LastModified = res.lastModified
		feed.LastSync = &now
		feed.LastError = ""
		_ = m.store.UpsertFeedStatus(ctx, feed)
		m.logger.Info("synced blocklist feed", "feed", feed.Name, "category", feed.Category, "domains", len(res.domains))
	}

	if err := m.ReloadRules(ctx); err != nil {
		return err
	}
	return firstErr
}

type fetchResult struct {
	domains      []string
	etag         string
	lastModified string
	notModified  bool
}

func (m *Manager) fetchFeedConditional(ctx context.Context, feed store.FeedStatus) (fetchResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feed.URL, nil)
	if err != nil {
		return fetchResult{}, err
	}
	req.Header.Set("User-Agent", "Moderator-School-Filter/1.0")
	// Only send conditional headers if we already have cached domains on disk or in memory.
	hasCache := m.getFeedCount(feed.Name) > 0
	if !hasCache && m.cfg.CacheDir != "" {
		if _, err := os.Stat(m.cachePath(feed.Name)); err == nil {
			hasCache = true
		}
	}
	if hasCache {
		if feed.ETag != "" {
			req.Header.Set("If-None-Match", feed.ETag)
		}
		if feed.LastModified != "" {
			req.Header.Set("If-Modified-Since", feed.LastModified)
		}
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return fetchResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return fetchResult{notModified: true}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return fetchResult{}, fmt.Errorf("unexpected HTTP %d from %s", resp.StatusCode, feed.URL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
	if err != nil {
		return fetchResult{}, err
	}
	domains, err := ParseFeed(bytes.NewReader(data), feed.Format)
	if err != nil {
		return fetchResult{}, err
	}
	if m.cfg.CacheDir != "" {
		tmp := m.cachePath(feed.Name) + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err == nil {
			_ = os.Rename(tmp, m.cachePath(feed.Name))
		}
	}
	return fetchResult{
		domains:      domains,
		etag:         resp.Header.Get("ETag"),
		lastModified: resp.Header.Get("Last-Modified"),
	}, nil
}

// StartBackgroundSync periodically auto-updates enabled blocklists until ctx is cancelled.
func (m *Manager) StartBackgroundSync(ctx context.Context) {
	if !m.cfg.AutoUpdate {
		m.logger.Info("blocklist auto-update disabled by configuration")
		return
	}
	interval := m.cfg.SyncDuration()
	m.logger.Info("blocklist automatic updater started", "interval", interval.String())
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

// ReloadRules compiles all enabled feeds + DB rules into a fresh RuleSnapshot and swaps it atomically.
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

// CheckBlacklist checks custom blacklist (URL prefix + domain) and HaGeZi feeds.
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
	// Check dynamic CNAME-cloaking blocks recorded by the DNS filter so the HTTP/HTTPS
	// proxy serves the exact CNAME block reason on the Moderator block page.
	if raw, ok := m.dynamicBlocks.Load(NormalizeDomain(domain)); ok {
		entry := raw.(*dynamicBlockEntry)
		if time.Now().UTC().Before(entry.expiresAt) {
			return true, entry.matched, entry.source
		}
		if _, loaded := m.dynamicBlocks.LoadAndDelete(NormalizeDomain(domain)); loaded {
			m.dynamicCount.Add(-1)
		}
	}
	return false, "", ""
}

// RecordDynamicBlock stores a temporary lock-free block reason (e.g. DNS CNAME cloaking)
// so when the browser connects over HTTP/HTTPS/QUIC it receives a full Moderator block page
// explaining the exact CNAME match.
func (m *Manager) RecordDynamicBlock(domain, matched, source string, ttl time.Duration) {
	d := NormalizeDomain(domain)
	if d == "" {
		return
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if m.dynamicCount.Load() >= 8192 {
		m.dynamicBlocks.Clear()
		m.dynamicCount.Store(0)
	}
	if _, existed := m.dynamicBlocks.Swap(d, &dynamicBlockEntry{
		matched:   matched,
		source:    source,
		expiresAt: time.Now().UTC().Add(ttl),
	}); !existed {
		m.dynamicCount.Add(1)
	}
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

// CheckDomainWhitelist checks domain-level whitelist rules only (excluding URL-prefix rules).
func (m *Manager) CheckDomainWhitelist(domain string) (bool, string) {
	snap := m.snapshot.Load()
	ok, matched, _ := snap.Whitelist.Match(domain)
	return ok, matched
}

// HasBlacklistPrefixForDomain reports whether any URL-prefix blacklist rule targets
// domain (or a parent/subdomain of domain), meaning path-level inspection is required.
func (m *Manager) HasBlacklistPrefixForDomain(domain string) bool {
	snap := m.snapshot.Load()
	if len(snap.BlacklistPrefixes) == 0 {
		return false
	}
	d := NormalizeDomain(domain)
	for _, p := range snap.BlacklistPrefixes {
		host := p
		if idx := strings.IndexByte(host, '/'); idx >= 0 {
			host = host[:idx]
		}
		if host == d || strings.HasSuffix(d, "."+host) {
			return true
		}
	}
	return false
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
