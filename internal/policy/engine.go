package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

type Action string

const (
	ActionAllow  Action = "allow"
	ActionBlock  Action = "block"
	ActionNeedAI Action = "need_ai"
)

// Result describes the policy engine's evaluation for a request.
type Result struct {
	Action     Action  `json:"action"`
	Source     string  `json:"source"` // blacklist, whitelist, cache, ai_promoted, teacher_override, ai
	Category   string  `json:"category"`
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence"`
	Scope      string  `json:"scope"`
	URLKey     string  `json:"url_key"`
}

// LiveCounters holds lock-free atomic telemetry updated on every request.
type LiveCounters struct {
	Evaluations      atomic.Uint64
	BlacklistHit     atomic.Uint64
	WhitelistHit     atomic.Uint64
	L1CacheHit       atomic.Uint64
	SavedAICalls     atomic.Uint64
	PreFilterSaved   atomic.Uint64
	ContentHashSaved atomic.Uint64
	SubresourceSaved atomic.Uint64
	BudgetFallback   atomic.Uint64
	DomainsPromoted  atomic.Uint64
	AIAllowed        atomic.Uint64
	AIBlocked        atomic.Uint64
	LLMCalls         atomic.Uint64
	PromptTokens     atomic.Uint64
	CompletionTokens atomic.Uint64
	CachedTokens     atomic.Uint64
}

// lockFreeBudget enforces per-minute call caps and daily UTC token budgets
// using pure atomic CompareAndSwap operations (zero mutexes).
type lockFreeBudget struct {
	minuteSlot atomic.Int64
	minuteCnt  atomic.Int64
	daySlot    atomic.Int64
	dayTokens  atomic.Int64
}

func (b *lockFreeBudget) tryConsumeCall(maxPerMin int, dailyBudget int64) (allowed bool, reason string) {
	now := time.Now().UTC()
	curDay := now.Unix() / 86400
	if prev := b.daySlot.Load(); prev != curDay {
		if b.daySlot.CompareAndSwap(prev, curDay) {
			b.dayTokens.Store(0)
		}
	}
	if dailyBudget > 0 && b.dayTokens.Load() >= dailyBudget {
		return false, "daily_token_budget"
	}
	if maxPerMin > 0 {
		curMin := now.Unix() / 60
		if prev := b.minuteSlot.Load(); prev != curMin {
			if b.minuteSlot.CompareAndSwap(prev, curMin) {
				b.minuteCnt.Store(0)
			}
		}
		if b.minuteCnt.Add(1) > int64(maxPerMin) {
			b.minuteCnt.Add(-1)
			return false, "rate_limit"
		}
	}
	return true, ""
}

func (b *lockFreeBudget) addTokens(tokens int64) {
	if tokens <= 0 {
		return
	}
	curDay := time.Now().UTC().Unix() / 86400
	if prev := b.daySlot.Load(); prev != curDay {
		if b.daySlot.CompareAndSwap(prev, curDay) {
			b.dayTokens.Store(0)
		}
	}
	b.dayTokens.Add(tokens)
}

func (b *lockFreeBudget) dailyTokensUsed() int64 {
	curDay := time.Now().UTC().Unix() / 86400
	if b.daySlot.Load() != curDay {
		return 0
	}
	return b.dayTokens.Load()
}

type cachedVerdict struct {
	verdict   store.Verdict
	expiresAt time.Time
}

type flightReq struct {
	key    string
	page   ai.PageSnapshot
	respCh chan Result
}

type flightDone struct {
	key string
	res Result
}

// Engine executes the strict evaluation order:
//   1. Blacklist (HaGeZi DNS blocklists + custom school blacklists) -> BLOCK
//   2. Whitelist (school/teacher domain & URL allowlists) -> ALLOW
//   3. Remembered verdicts & teacher overrides (lock-free HashTrieMap L1 -> SQLite L2,
//      checking page-level first then domain-level memory) -> saves AI tokens!
//   4. Configurable AI agent content inspection -> ALLOW or BLOCK (remembered persistently)
//
// Concurrent AI evaluations for the same URL are coalesced via a channel-based
// CSP coordinator goroutine (zero mutexes anywhere).
type cacheTTLState struct {
	DefaultTTL string `json:"default_cache_ttl"`
	DomainTTL  string `json:"domain_cache_ttl"`
	BlockedTTL string `json:"blocked_cache_ttl"`
	defaultDur time.Duration
	domainDur  time.Duration
	blockedDur time.Duration
}

// CacheTTLSettings holds the active cache TTL strings (supporting d, w, h, m, s).
type CacheTTLSettings struct {
	DefaultCacheTTL string `json:"default_cache_ttl"`
	DomainCacheTTL  string `json:"domain_cache_ttl"`
	BlockedCacheTTL string `json:"blocked_cache_ttl"`
}

type Engine struct {
	cfg              config.PolicyConfig
	aiCfg            config.AIConfig
	store            *store.Store
	lists            *blocklist.Manager
	mixedTrie        *blocklist.DomainTrie
	inspector        *ai.ConfigurableInspector
	logger           *slog.Logger
	flightCh         chan flightReq
	l1Cache          sync.Map // urlKey -> *cachedVerdict (lock-free HashTrieMap in Go 1.24+)
	l1Size           atomic.Int64
	contentHashCache sync.Map // sha256(domain+content) -> *cachedVerdict (bounded at 8192)
	contentHashSize  atomic.Int64
	ttls             atomic.Pointer[cacheTTLState]
	budget           lockFreeBudget
	Counters         LiveCounters
}

func NewEngine(
	cfg config.PolicyConfig,
	aiCfg config.AIConfig,
	st *store.Store,
	lists *blocklist.Manager,
	inspector *ai.ConfigurableInspector,
	logger *slog.Logger,
) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	mixed := blocklist.NewDomainTrie()
	for _, d := range cfg.MixedContentDomains {
		mixed.Insert(d, "mixed")
	}
	e := &Engine{
		cfg:       cfg,
		aiCfg:     aiCfg,
		store:     st,
		lists:     lists,
		mixedTrie: mixed,
		inspector: inspector,
		logger:    logger,
		flightCh:  make(chan flightReq, 64),
	}
	e.ttls.Store(&cacheTTLState{
		DefaultTTL: nonEmptyOr(cfg.DefaultCacheTTL, "7d"),
		DomainTTL:  nonEmptyOr(cfg.DomainCacheTTL, "14d"),
		BlockedTTL: nonEmptyOr(cfg.BlockedCacheTTL, "6h"),
		defaultDur: cfg.DefaultCacheDuration(),
		domainDur:  cfg.DomainCacheDuration(),
		blockedDur: cfg.BlockedCacheDuration(),
	})
	go e.runFlightCoordinator()
	return e
}

func nonEmptyOr(s, fallback string) string {
	if strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return fallback
}

// CacheTTLs returns the active page, domain, and blocked cache TTL strings lock-free.
func (e *Engine) CacheTTLs() CacheTTLSettings {
	st := e.ttls.Load()
	return CacheTTLSettings{
		DefaultCacheTTL: st.DefaultTTL,
		DomainCacheTTL:  st.DomainTTL,
		BlockedCacheTTL: st.BlockedTTL,
	}
}

// UpdateCacheTTLs validates and atomically updates cache TTLs (supporting days "7d",
// weeks "2w", hours "6h", etc.) without restarting Moderator.
func (e *Engine) UpdateCacheTTLs(defaultTTL, domainTTL, blockedTTL string) (CacheTTLSettings, error) {
	cur := e.ttls.Load()
	next := *cur
	if s := strings.TrimSpace(defaultTTL); s != "" {
		d, err := config.ParseDurationExtended(s)
		if err != nil {
			return CacheTTLSettings{}, fmt.Errorf("invalid default_cache_ttl %q: %w", s, err)
		}
		next.DefaultTTL = s
		next.defaultDur = d
	}
	if s := strings.TrimSpace(domainTTL); s != "" {
		d, err := config.ParseDurationExtended(s)
		if err != nil {
			return CacheTTLSettings{}, fmt.Errorf("invalid domain_cache_ttl %q: %w", s, err)
		}
		next.DomainTTL = s
		next.domainDur = d
	}
	if s := strings.TrimSpace(blockedTTL); s != "" {
		d, err := config.ParseDurationExtended(s)
		if err != nil {
			return CacheTTLSettings{}, fmt.Errorf("invalid blocked_cache_ttl %q: %w", s, err)
		}
		next.BlockedTTL = s
		next.blockedDur = d
	}
	e.ttls.Store(&next)
	return e.CacheTTLs(), nil
}

// WarmCache pre-loads unexpired remembered verdicts from SQLite into the lock-free
// L1 HashTrieMap on startup so previously allowed sites and pages cost 0 AI tokens
// immediately after restarts.
func (e *Engine) WarmCache(ctx context.Context) (int, error) {
	verdicts, err := e.store.ListActiveVerdicts(ctx, 8192)
	if err != nil {
		return 0, err
	}
	for _, v := range verdicts {
		e.putL1(v)
	}
	if len(verdicts) > 0 {
		e.logger.Info("warmed lock-free verdict memory from SQLite", "remembered_verdicts", len(verdicts))
	}
	return len(verdicts), nil
}

// runFlightCoordinator coalesces concurrent AI evaluations for identical URL keys using channels.
func (e *Engine) runFlightCoordinator() {
	waiters := make(map[string][]chan Result)
	doneCh := make(chan flightDone, 64)

	for {
		select {
		case req := <-e.flightCh:
			list, active := waiters[req.key]
			waiters[req.key] = append(list, req.respCh)
			if !active {
				key := req.key
				page := req.page
				go func() {
					timeout := time.Duration(e.inspector.Config().TimeoutSecs) * time.Second
					if timeout <= 0 {
						timeout = 15 * time.Second
					}
					evalCtx, cancel := context.WithTimeout(context.Background(), timeout+5*time.Second)
					defer cancel()
					res := e.runAIEvaluation(evalCtx, key, page)
					doneCh <- flightDone{key: key, res: res}
				}()
			}

		case done := <-doneCh:
			for _, ch := range waiters[done.key] {
				ch <- done.res
			}
			delete(waiters, done.key)
		}
	}
}

// MaxContentChars returns the currently active maximum extracted character count
// from the live inspector config.
func (e *Engine) MaxContentChars() int {
	if c := e.inspector.Config().MaxContentChars; c > 0 {
		return c
	}
	return 2400
}

// DailyTokensUsed returns the number of LLM tokens consumed in the current UTC day.
func (e *Engine) DailyTokensUsed() int64 {
	return e.budget.dailyTokensUsed()
}

// InvalidateCache removes a single key (or clears L1 & content-hash caches if key == "") after overrides.
func (e *Engine) InvalidateCache(urlKey string) {
	if urlKey == "" {
		e.l1Cache.Clear()
		e.l1Size.Store(0)
		e.contentHashCache.Clear()
		e.contentHashSize.Store(0)
		return
	}
	if _, loaded := e.l1Cache.LoadAndDelete(urlKey); loaded {
		e.l1Size.Add(-1)
	}
}

func (e *Engine) putContentHash(hash string, v store.Verdict) {
	if hash == "" {
		return
	}
	if e.contentHashSize.Load() > 8192 {
		e.contentHashCache.Clear()
		e.contentHashSize.Store(0)
	}
	if _, existed := e.contentHashCache.Swap(hash, &cachedVerdict{
		verdict:   v,
		expiresAt: v.ExpiresAt,
	}); !existed {
		e.contentHashSize.Add(1)
	}
}

func (e *Engine) lookupContentHash(hash string) *store.Verdict {
	if hash == "" {
		return nil
	}
	now := time.Now().UTC()
	if raw, ok := e.contentHashCache.Load(hash); ok {
		cv := raw.(*cachedVerdict)
		if now.Before(cv.expiresAt) {
			v := cv.verdict
			return &v
		}
		if _, loaded := e.contentHashCache.LoadAndDelete(hash); loaded {
			e.contentHashSize.Add(-1)
		}
	}
	return nil
}

func contentSignature(domain string, page ai.PageSnapshot) string {
	excerpt := strings.TrimSpace(page.TextExcerpt)
	title := strings.TrimSpace(page.Title)
	if len(excerpt) < 80 && len(title) < 16 {
		return ""
	}
	if len(excerpt) > 1024 {
		excerpt = excerpt[:1024]
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write([]byte(title))
	h.Write([]byte{0})
	h.Write([]byte(strings.Join(page.Headings, "|")))
	h.Write([]byte{0})
	h.Write([]byte(excerpt))
	return hex.EncodeToString(h.Sum(nil))
}

func (e *Engine) putL1(v store.Verdict) {
	if e.l1Size.Load() > 16384 {
		e.l1Cache.Clear()
		e.l1Size.Store(0)
	}
	if _, existed := e.l1Cache.Swap(v.URLKey, &cachedVerdict{
		verdict:   v,
		expiresAt: v.ExpiresAt,
	}); !existed {
		e.l1Size.Add(1)
	}
}

func (e *Engine) lookupVerdict(ctx context.Context, key string) *store.Verdict {
	now := time.Now().UTC()
	if raw, ok := e.l1Cache.Load(key); ok {
		cv := raw.(*cachedVerdict)
		if now.Before(cv.expiresAt) {
			e.Counters.L1CacheHit.Add(1)
			v := cv.verdict
			return &v
		}
		if _, loaded := e.l1Cache.LoadAndDelete(key); loaded {
			e.l1Size.Add(-1)
		}
	}
	v, err := e.store.GetVerdict(ctx, key)
	if err != nil || v == nil {
		return nil
	}
	e.putL1(*v)
	return v
}

// IsMixedContentDomain returns true if domain belongs to a user-generated / mixed
// platform (YouTube, Reddit, Medium, etc.) that must always stay page-level.
func (e *Engine) IsMixedContentDomain(domain string) bool {
	ok, _, _ := e.mixedTrie.Match(domain)
	return ok
}

// SeedInitialRules inserts configured initial whitelist, blacklist, and bypass rules into SQLite.
func (e *Engine) SeedInitialRules(ctx context.Context) error {
	for _, d := range e.cfg.InitialWhitelist {
		_, _ = e.store.AddRule(ctx, store.Rule{
			ListType: store.ListWhitelist,
			Pattern:  d,
			Notes:    "Initial school whitelist",
			AddedBy:  "config",
		})
	}
	for _, d := range e.cfg.InitialBlacklist {
		_, _ = e.store.AddRule(ctx, store.Rule{
			ListType: store.ListBlacklist,
			Pattern:  d,
			Notes:    "Initial school blacklist",
			AddedBy:  "config",
		})
	}
	for _, d := range e.cfg.InitialBypassDomains {
		_, _ = e.store.AddRule(ctx, store.Rule{
			ListType: store.ListBypass,
			Pattern:  d,
			Notes:    "Initial TLS bypass",
			AddedBy:  "config",
		})
	}
	return e.lists.ReloadRules(ctx)
}

// PreCheck evaluates Stages 1-3 (Blacklist -> Whitelist -> Remembered Verdicts / Overrides)
// without fetching page content. If ActionNeedAI is returned, the caller should
// fetch/inspect the response body and call EvaluateWithAI.
func (e *Engine) PreCheck(ctx context.Context, domain, rawURL string) Result {
	e.Counters.Evaluations.Add(1)
	domain = blocklist.NormalizeDomain(domain)
	urlKey := NormalizeURLKey(rawURL, domain)

	// Stage 1: Blacklist ALWAYS takes precedence.
	if blocked, matched, src := e.lists.CheckBlacklist(domain, rawURL); blocked {
		e.Counters.BlacklistHit.Add(1)
		return Result{
			Action:     ActionBlock,
			Source:     "blacklist",
			Category:   src,
			Reason:     fmt.Sprintf("Matched blacklist rule %q (%s)", matched, src),
			Confidence: 1.0,
			Scope:      "domain",
			URLKey:     urlKey,
		}
	}

	// Stage 2: Whitelist.
	if allowed, matched, src := e.lists.CheckWhitelist(domain, rawURL); allowed {
		e.Counters.WhitelistHit.Add(1)
		return Result{
			Action:     ActionAllow,
			Source:     "whitelist",
			Category:   src,
			Reason:     fmt.Sprintf("Matched whitelist rule %q", matched),
			Confidence: 1.0,
			Scope:      "domain",
			URLKey:     urlKey,
		}
	}

	// Stage 3a: Exact page-level remembered verdict or teacher override.
	if v := e.lookupVerdict(ctx, urlKey); v != nil {
		e.Counters.SavedAICalls.Add(1)
		src := "cache"
		if v.Source == "teacher_override" {
			src = "teacher_override"
		}
		return Result{
			Action:     Action(v.Action),
			Source:     src,
			Category:   v.Category,
			Reason:     v.Reason,
			Confidence: v.Confidence,
			Scope:      v.Scope,
			URLKey:     urlKey,
		}
	}

	// Stage 3b: Domain-level remembered verdict (e.g. AI classified entire news/docs domain,
	// or auto-promoted after N consistently educational pages on a non-mixed domain).
	domainKey := "domain:" + domain
	if v := e.lookupVerdict(ctx, domainKey); v != nil && v.Scope == "domain" {
		e.Counters.SavedAICalls.Add(1)
		src := "cache"
		if v.Source == "teacher_override" {
			src = "teacher_override"
		}
		return Result{
			Action:     Action(v.Action),
			Source:     src,
			Category:   v.Category,
			Reason:     v.Reason,
			Confidence: v.Confidence,
			Scope:      v.Scope,
			URLKey:     domainKey,
		}
	}

	// Stage 4 required: neither blacklisted, whitelisted, nor remembered.
	return Result{
		Action: ActionNeedAI,
		URLKey: urlKey,
	}
}

// CheckDomainPassthrough reports whether a TLS connection to domain can skip
// TLS MITM completely and be spliced end-to-end untouched.
// It returns true ONLY when:
//   - domain is NOT blacklisted and has NO URL-prefix blacklist rules requiring path inspection, AND
//   - domain is either on the domain-level Whitelist OR has an active domain-wide remembered
//     allow verdict (never for mixed-content platforms like YouTube or Reddit).
func (e *Engine) CheckDomainPassthrough(ctx context.Context, domain string) (bool, Result) {
	domain = blocklist.NormalizeDomain(domain)
	if domain == "" {
		return false, Result{}
	}
	if blocked, _, _ := e.lists.CheckBlacklist(domain, "https://"+domain+"/"); blocked {
		return false, Result{}
	}
	if e.lists.HasBlacklistPrefixForDomain(domain) {
		return false, Result{}
	}
	if allowed, matched := e.lists.CheckDomainWhitelist(domain); allowed {
		e.Counters.Evaluations.Add(1)
		e.Counters.WhitelistHit.Add(1)
		return true, Result{
			Action:     ActionAllow,
			Source:     "whitelist",
			Category:   "whitelist",
			Reason:     fmt.Sprintf("Whitelisted domain %q — direct TLS passthrough (no MITM)", matched),
			Confidence: 1.0,
			Scope:      "domain",
			URLKey:     "domain:" + domain,
		}
	}
	if e.IsMixedContentDomain(domain) {
		return false, Result{}
	}
	domainKey := "domain:" + domain
	if v := e.lookupVerdict(ctx, domainKey); v != nil && v.Scope == "domain" && v.Action == string(ActionAllow) {
		e.Counters.Evaluations.Add(1)
		e.Counters.SavedAICalls.Add(1)
		src := "cache"
		if v.Source == "teacher_override" {
			src = "teacher_override"
		}
		return true, Result{
			Action:     ActionAllow,
			Source:     src,
			Category:   v.Category,
			Reason:     v.Reason + " — direct TLS passthrough (no MITM)",
			Confidence: v.Confidence,
			Scope:      "domain",
			URLKey:     domainKey,
		}
	}
	return false, Result{}
}

// IsURLAllowedCached checks whether a Referer URL is whitelisted or has a cached allow verdict.
func (e *Engine) IsURLAllowedCached(ctx context.Context, rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	res := e.PreCheck(ctx, u.Hostname(), rawURL)
	return res.Action == ActionAllow
}

// EvaluateWithAI runs Stage 4 (AI content inspection) via the channel singleflight coordinator.
func (e *Engine) EvaluateWithAI(ctx context.Context, page ai.PageSnapshot) Result {
	domain := blocklist.NormalizeDomain(page.Domain)
	urlKey := NormalizeURLKey(page.URL, domain)

	respCh := make(chan Result, 1)
	e.flightCh <- flightReq{key: urlKey, page: page, respCh: respCh}

	select {
	case res := <-respCh:
		return res
	case <-ctx.Done():
		return e.fallbackOnError(urlKey, ctx.Err())
	}
}

func (e *Engine) runAIEvaluation(ctx context.Context, urlKey string, page ai.PageSnapshot) Result {
	domain := blocklist.NormalizeDomain(page.Domain)
	mixed := e.IsMixedContentDomain(domain)
	liveCfg := e.inspector.Config()
	isRemoteLLM := !strings.EqualFold(strings.TrimSpace(liveCfg.Provider), "heuristic") && strings.TrimSpace(liveCfg.Provider) != ""

	// Optimization 1: Canonical URL cache hit!
	// If HTML declared <link rel="canonical"> on the same domain, check cached verdicts
	// under the canonical URL BEFORE calling the LLM.
	canonicalKey := ""
	if page.CanonicalURL != "" {
		if cu, err := url.Parse(page.CanonicalURL); err == nil && blocklist.NormalizeDomain(cu.Hostname()) == domain {
			ck := NormalizeURLKey(page.CanonicalURL, domain)
			if ck != urlKey {
				canonicalKey = ck
				if v := e.lookupVerdict(ctx, canonicalKey); v != nil {
					e.Counters.SavedAICalls.Add(1)
					alias := *v
					alias.URLKey = urlKey
					e.putL1(alias)
					return Result{
						Action:     Action(v.Action),
						Source:     "cache",
						Category:   v.Category,
						Reason:     v.Reason,
						Confidence: v.Confidence,
						Scope:      v.Scope,
						URLKey:     canonicalKey,
					}
				}
			}
		}
	}

	// Optimization 2: Content-hash deduplication!
	// Pages with identical extracted title/headings/body on the same domain (e.g., session params,
	// AMP mirrors, pagination duplicates) reuse the prior verdict with 0 LLM tokens.
	sig := contentSignature(domain, page)
	if v := e.lookupContentHash(sig); v != nil {
		e.Counters.SavedAICalls.Add(1)
		e.Counters.ContentHashSaved.Add(1)
		alias := *v
		alias.URLKey = urlKey
		e.putL1(alias)
		return Result{
			Action:     Action(v.Action),
			Source:     "cache",
			Category:   v.Category,
			Reason:     v.Reason,
			Confidence: v.Confidence,
			Scope:      v.Scope,
			URLKey:     urlKey,
		}
	}

	var dec ai.Decision
	var err error
	source := "ai"
	providerLabel := e.inspector.Name()

	// Optimization 3: Two-tier Local Pre-Filter (when using a real LLM).
	// Resolves unambiguous explicit unsafe pages and clean .edu/.gov domains with 0 LLM tokens!
	if isRemoteLLM && liveCfg.LocalPreFilterEnabled() {
		if preDec, matched := ai.LocalPreFilter(page, mixed); matched {
			dec = preDec
			source = "pre_filter"
			providerLabel = "local:pre_filter"
			e.Counters.SavedAICalls.Add(1)
			e.Counters.PreFilterSaved.Add(1)
		}
	}

	// Optimization 4: Per-minute call cap & daily token budget guardrails.
	if source == "ai" {
		if isRemoteLLM {
			if ok, budgetReason := e.budget.tryConsumeCall(liveCfg.MaxCallsPerMinute, liveCfg.DailyTokenBudget); !ok {
				e.Counters.BudgetFallback.Add(1)
				e.Counters.SavedAICalls.Add(1)
				e.logger.Warn("LLM budget/rate guardrail triggered; falling back to local heuristic",
					"reason", budgetReason,
					"url", page.URL,
					"daily_tokens_used", e.budget.dailyTokensUsed(),
					"daily_token_budget", liveCfg.DailyTokenBudget,
					"max_calls_per_minute", liveCfg.MaxCallsPerMinute,
				)
				h := ai.NewHeuristicInspector(liveCfg)
				dec, err = h.Inspect(ctx, page)
				source = "ai_budget_fallback"
				providerLabel = "heuristic:budget_fallback"
			} else {
				dec, err = e.inspector.Inspect(ctx, page)
				if err == nil {
					e.Counters.LLMCalls.Add(1)
					if dec.Usage.PromptTokens > 0 {
						e.Counters.PromptTokens.Add(uint64(dec.Usage.PromptTokens))
					}
					if dec.Usage.CompletionTokens > 0 {
						e.Counters.CompletionTokens.Add(uint64(dec.Usage.CompletionTokens))
					}
					if dec.Usage.CachedTokens > 0 {
						e.Counters.CachedTokens.Add(uint64(dec.Usage.CachedTokens))
					}
					e.budget.addTokens(dec.Usage.PromptTokens + dec.Usage.CompletionTokens)
				}
			}
		} else {
			dec, err = e.inspector.Inspect(ctx, page)
		}
	}

	if err != nil {
		e.logger.Warn("AI inspection failed", "url", page.URL, "provider", providerLabel, "err", err)
		return e.fallbackOnError(urlKey, err)
	}

	action := ActionBlock
	reason := dec.Reason
	if dec.Allow {
		if dec.Confidence >= e.cfg.MinConfidenceToAllow || dec.Confidence == 0 {
			action = ActionAllow
		} else {
			reason = fmt.Sprintf("AI confidence (%.2f) below minimum allow threshold (%.2f): %s",
				dec.Confidence, e.cfg.MinConfidenceToAllow, dec.Reason)
		}
	}

	if action == ActionAllow {
		e.Counters.AIAllowed.Add(1)
	} else {
		e.Counters.AIBlocked.Add(1)
	}

	e.logger.Info("AI inspected page",
		"provider", providerLabel,
		"source", source,
		"action", string(action),
		"domain", domain,
		"url", page.URL,
		"category", dec.Category,
		"confidence", dec.Confidence,
		"prompt_tokens", dec.Usage.PromptTokens,
		"completion_tokens", dec.Usage.CompletionTokens,
		"cached_tokens", dec.Usage.CachedTokens,
		"reason", reason,
	)

	scope := dec.Scope
	// Mixed platforms (YouTube, Reddit, Medium, etc.) NEVER remember domain-wide verdicts.
	if mixed || scope != "domain" {
		scope = "page"
	}

	activeTTLs := e.ttls.Load()
	ttl := activeTTLs.defaultDur
	if action == ActionBlock {
		ttl = activeTTLs.blockedDur
	} else if scope == "domain" {
		ttl = activeTTLs.domainDur
	}
	if dec.SuggestedTTLSeconds > 60 {
		suggested := time.Duration(dec.SuggestedTTLSeconds) * time.Second
		if suggested > ttl && action == ActionAllow {
			// Keep at least configured memory duration for allowed content so tokens aren't wasted.
		} else if action == ActionBlock && suggested < ttl {
			ttl = suggested
		}
	}

	saveKey := urlKey
	if scope == "domain" {
		saveKey = "domain:" + domain
	}

	verdict := store.Verdict{
		URLKey:     saveKey,
		Domain:     domain,
		Action:     string(action),
		Source:     source,
		Category:   dec.Category,
		Confidence: dec.Confidence,
		Reason:     reason,
		Scope:      scope,
		ExpiresAt:  time.Now().UTC().Add(ttl),
	}
	_ = e.store.SaveVerdict(ctx, verdict)
	e.putL1(verdict)
	if canonicalKey != "" && scope == "page" {
		canonVerdict := verdict
		canonVerdict.URLKey = canonicalKey
		_ = e.store.SaveVerdict(ctx, canonVerdict)
		e.putL1(canonVerdict)
	}
	if sig != "" {
		e.putContentHash(sig, verdict)
	}

	// Token-saving smart domain auto-promotion:
	// On non-mixed domains, once N distinct pages have been allowed with 0 blocked pages,
	// remember the entire domain so future pages across the school cost 0 AI tokens!
	if action == ActionAllow && scope == "page" && !mixed && e.cfg.DomainPromoteThreshold > 0 {
		if allowedCnt, blockedCnt, err := e.store.DomainVerdictCounts(ctx, domain); err == nil &&
			allowedCnt >= e.cfg.DomainPromoteThreshold && blockedCnt == 0 {
			domKey := "domain:" + domain
			domVerdict := store.Verdict{
				URLKey:     domKey,
				Domain:     domain,
				Action:     string(ActionAllow),
				Source:     "ai_promoted",
				Category:   dec.Category,
				Confidence: dec.Confidence,
				Reason:     fmt.Sprintf("Auto-remembered domain after %d consistently approved pages (%s)", allowedCnt, dec.Category),
				Scope:      "domain",
				ExpiresAt:  time.Now().UTC().Add(activeTTLs.domainDur),
			}
			_ = e.store.SaveVerdict(ctx, domVerdict)
			e.putL1(domVerdict)
			e.Counters.DomainsPromoted.Add(1)
			e.logger.Info("auto-remembered domain to save AI tokens", "domain", domain, "approved_pages", allowedCnt, "category", dec.Category)
		}
	}

	// Safety guardrail: if any page on a domain is blocked, revoke any prior ai_promoted domain memory.
	if action == ActionBlock && !mixed {
		domKey := "domain:" + domain
		if existing := e.lookupVerdict(ctx, domKey); existing != nil && existing.Source == "ai_promoted" {
			_ = e.store.DeleteVerdict(ctx, domKey)
			e.InvalidateCache(domKey)
		}
	}

	return Result{
		Action:     action,
		Source:     source,
		Category:   dec.Category,
		Reason:     reason,
		Confidence: dec.Confidence,
		Scope:      scope,
		URLKey:     saveKey,
	}
}

func (e *Engine) fallbackOnError(urlKey string, err error) Result {
	if e.cfg.FailClosed {
		return Result{
			Action:     ActionBlock,
			Source:     "ai_error",
			Category:   "error",
			Reason:     fmt.Sprintf("AI inspection unavailable (fail-closed policy): %v", err),
			Confidence: 0,
			Scope:      "page",
			URLKey:     urlKey,
		}
	}
	return Result{
		Action:     ActionAllow,
		Source:     "ai_error",
		Category:   "error",
		Reason:     fmt.Sprintf("AI inspection unavailable (fail-open policy): %v", err),
		Confidence: 0,
		Scope:      "page",
		URLKey:     urlKey,
	}
}

// RecordAudit writes a decision audit entry.
func (e *Engine) RecordAudit(ctx context.Context, clientIP, method, domain, rawURL string, res Result, latency time.Duration) {
	e.RecordAuditForStudent(ctx, clientIP, 0, "", method, domain, rawURL, res, latency)
}

// RecordAuditForStudent writes a decision audit entry attributed to a specific student when known.
func (e *Engine) RecordAuditForStudent(ctx context.Context, clientIP string, studentID int64, studentEmail, method, domain, rawURL string, res Result, latency time.Duration) {
	_ = e.store.LogAudit(ctx, store.AuditEntry{
		Timestamp:    time.Now().UTC(),
		ClientIP:     clientIP,
		StudentID:    studentID,
		StudentEmail: studentEmail,
		Method:       method,
		Domain:       blocklist.NormalizeDomain(domain),
		URL:          rawURL,
		Action:       string(res.Action),
		Source:       res.Source,
		Category:     res.Category,
		Reason:       res.Reason,
		Confidence:   res.Confidence,
		LatencyMs:    latency.Milliseconds(),
	})
}

// SimulateURL runs the complete evaluation pipeline (including fetching the page if uncategorized)
// so teachers can preview how Moderator treats any URL from the dashboard.
func (e *Engine) SimulateURL(ctx context.Context, rawURL string) (Result, *ai.PageSnapshot, error) {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return Result{}, nil, fmt.Errorf("invalid URL %q", rawURL)
	}
	domain := blocklist.NormalizeDomain(u.Hostname())

	pre := e.PreCheck(ctx, domain, rawURL)
	if pre.Action != ActionNeedAI {
		return pre, nil, nil
	}

	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return Result{}, nil, err
	}
	req.Header.Set("User-Agent", "Moderator-School-Inspector/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return e.fallbackOnError(pre.URLKey, err), nil, nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	snap := ai.ExtractPage(rawURL, domain, resp.Header.Get("Content-Type"), resp.StatusCode, body, e.inspector.Config().MaxContentChars)
	res := e.EvaluateWithAI(ctx, snap)
	return res, &snap, nil
}

// NormalizeURLKey builds a stable page-level cache key preserving significant
// content-identifying query params while stripping noisy tracking params.
func NormalizeURLKey(rawURL, fallbackDomain string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return blocklist.NormalizeDomain(fallbackDomain) + "/"
	}
	host := blocklist.NormalizeDomain(u.Hostname())
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if len(path) > 1 {
		path = strings.TrimRight(path, "/")
	}

	q := u.Query()
	if len(q) == 0 {
		return host + path
	}

	keepKeys := make([]string, 0, len(q))
	for k := range q {
		if isNoisyQueryParam(strings.ToLower(k)) {
			continue
		}
		keepKeys = append(keepKeys, k)
	}
	if len(keepKeys) == 0 {
		return host + path
	}
	slices.Sort(keepKeys)
	parts := make([]string, 0, len(keepKeys))
	for _, k := range keepKeys {
		vals := slices.Clone(q[k])
		slices.Sort(vals)
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(strings.Join(vals, ",")))
	}
	return host + path + "?" + strings.Join(parts, "&")
}

// isNoisyQueryParam returns true for tracking, analytics, cache-buster, or
// session-token query parameters that do not change a page's semantic content.
func isNoisyQueryParam(lk string) bool {
	if strings.HasPrefix(lk, "utm_") || strings.HasPrefix(lk, "fb_") || strings.HasPrefix(lk, "hsa_") {
		return true
	}
	switch lk {
	case "fbclid", "gclid", "gbraid", "wbraid", "msclkid", "yclid", "igshid",
		"mc_cid", "mc_eid", "ref", "ref_src", "ref_url", "srsltid", "si",
		"_ga", "_gl", "_hsenc", "_hsmi", "ved", "ei", "oq", "gs_lcrp",
		"sourceid", "usg", "sa", "sid", "seq", "cb", "cachebust", "nonce",
		"ts", "timestamp", "hl", "ie", "oe", "client", "channel":
		return true
	}
	return false
}
