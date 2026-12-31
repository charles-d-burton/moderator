package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type ListType string

const (
	ListWhitelist ListType = "whitelist"
	ListBlacklist ListType = "blacklist"
	ListBypass    ListType = "bypass"
)

type MatchType string

const (
	MatchDomain    MatchType = "domain"
	MatchURLPrefix MatchType = "url_prefix"
)

type Rule struct {
	ID        int64     `json:"id"`
	ListType  ListType  `json:"list_type"`
	Pattern   string    `json:"pattern"`
	MatchType MatchType `json:"match_type"`
	Notes     string    `json:"notes"`
	AddedBy   string    `json:"added_by"`
	CreatedAt time.Time `json:"created_at"`
}

type Verdict struct {
	URLKey     string    `json:"url_key"`
	Domain     string    `json:"domain"`
	Action     string    `json:"action"` // "allow" or "block"
	Source     string    `json:"source"` // "ai" or "teacher_override"
	Category   string    `json:"category"`
	Confidence float64   `json:"confidence"`
	Reason     string    `json:"reason"`
	Scope      string    `json:"scope"` // "page" or "domain"
	ExpiresAt  time.Time `json:"expires_at"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type AuditEntry struct {
	ID         int64     `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	ClientIP   string    `json:"client_ip"`
	Method     string    `json:"method"`
	Domain     string    `json:"domain"`
	URL        string    `json:"url"`
	Action     string    `json:"action"` // "allow" or "block"
	Source     string    `json:"source"` // blacklist, whitelist, cache, ai, teacher_override, dns_blacklist, bypass
	Category   string    `json:"category"`
	Reason     string    `json:"reason"`
	Confidence float64   `json:"confidence"`
	LatencyMs  int64     `json:"latency_ms"`
}

type ReviewRequest struct {
	ID             int64      `json:"id"`
	URL            string     `json:"url"`
	Domain         string     `json:"domain"`
	StudentNote    string     `json:"student_note"`
	ClientIP       string     `json:"client_ip"`
	OriginalReason string     `json:"original_reason"`
	Status         string     `json:"status"` // pending, approved_url, approved_domain, rejected
	ReviewedBy     string     `json:"reviewed_by"`
	CreatedAt      time.Time  `json:"created_at"`
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty"`
}

type FeedStatus struct {
	Name       string     `json:"name"`
	URL        string     `json:"url"`
	Format     string     `json:"format"`
	Enabled    bool       `json:"enabled"`
	EntryCount int64      `json:"entry_count"`
	LastSync   *time.Time `json:"last_sync,omitempty"`
	LastError  string     `json:"last_error"`
}

type Stats struct {
	TotalRequests    int64 `json:"total_requests"`
	AllowedTotal     int64 `json:"allowed_total"`
	BlockedTotal     int64 `json:"blocked_total"`
	BlockedBlacklist int64 `json:"blocked_blacklist"`
	AllowedWhitelist int64 `json:"allowed_whitelist"`
	AIAllowed        int64 `json:"ai_allowed"`
	AIBlocked        int64 `json:"ai_blocked"`
	CacheHits        int64 `json:"cache_hits"`
	PendingReviews   int64 `json:"pending_reviews"`
	WhitelistRules   int64 `json:"whitelist_rules"`
	BlacklistRules   int64 `json:"blacklist_rules"`
	BypassRules      int64 `json:"bypass_rules"`
	CachedVerdicts   int64 `json:"cached_verdicts"`
}

type Store struct {
	db *sql.DB
}

// Open initializes a SQLite-backed store at dbPath (or ":memory:").
func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}
	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if dbPath == ":memory:" {
		db.SetMaxOpenConns(1)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		list_type TEXT NOT NULL,
		pattern TEXT NOT NULL,
		match_type TEXT NOT NULL DEFAULT 'domain',
		notes TEXT NOT NULL DEFAULT '',
		added_by TEXT NOT NULL DEFAULT 'system',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(list_type, pattern, match_type)
	);

	CREATE TABLE IF NOT EXISTS verdicts (
		url_key TEXT PRIMARY KEY,
		domain TEXT NOT NULL,
		action TEXT NOT NULL,
		source TEXT NOT NULL,
		category TEXT NOT NULL DEFAULT '',
		confidence REAL NOT NULL DEFAULT 0,
		reason TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT 'page',
		expires_at DATETIME NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_verdicts_domain ON verdicts(domain);
	CREATE INDEX IF NOT EXISTS idx_verdicts_expires ON verdicts(expires_at);

	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		client_ip TEXT NOT NULL DEFAULT '',
		method TEXT NOT NULL DEFAULT '',
		domain TEXT NOT NULL,
		url TEXT NOT NULL,
		action TEXT NOT NULL,
		source TEXT NOT NULL,
		category TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		confidence REAL NOT NULL DEFAULT 0,
		latency_ms INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
	CREATE INDEX IF NOT EXISTS idx_audit_domain ON audit_logs(domain);
	CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);

	CREATE TABLE IF NOT EXISTS review_requests (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		url TEXT NOT NULL,
		domain TEXT NOT NULL,
		student_note TEXT NOT NULL DEFAULT '',
		client_ip TEXT NOT NULL DEFAULT '',
		original_reason TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		reviewed_by TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		reviewed_at DATETIME
	);
	CREATE INDEX IF NOT EXISTS idx_reviews_status ON review_requests(status, created_at DESC);

	CREATE TABLE IF NOT EXISTS blocklist_feeds (
		name TEXT PRIMARY KEY,
		url TEXT NOT NULL,
		format TEXT NOT NULL DEFAULT 'domains',
		enabled INTEGER NOT NULL DEFAULT 1,
		entry_count INTEGER NOT NULL DEFAULT 0,
		last_sync DATETIME,
		last_error TEXT NOT NULL DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	`
	_, err := s.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	return nil
}

// AddRule inserts or ignores a rule (idempotent for seeding).
func (s *Store) AddRule(ctx context.Context, r Rule) (Rule, error) {
	r.Pattern = strings.TrimSpace(strings.ToLower(r.Pattern))
	if r.MatchType == "" {
		if strings.Contains(r.Pattern, "/") {
			r.MatchType = MatchURLPrefix
		} else {
			r.MatchType = MatchDomain
		}
	}
	if r.MatchType == MatchDomain {
		r.Pattern = strings.TrimPrefix(r.Pattern, "*.")
		r.Pattern = strings.Trim(r.Pattern, ".")
	}
	if r.Pattern == "" {
		return r, errors.New("pattern cannot be empty")
	}
	if r.AddedBy == "" {
		r.AddedBy = "teacher"
	}
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO rules (list_type, pattern, match_type, notes, added_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(list_type, pattern, match_type) DO UPDATE SET
			notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE rules.notes END
	`, string(r.ListType), r.Pattern, string(r.MatchType), r.Notes, r.AddedBy, now)
	if err != nil {
		return r, err
	}
	if id, err := res.LastInsertId(); err == nil && id > 0 {
		r.ID = id
	}
	r.CreatedAt = now
	return r, nil
}

func (s *Store) DeleteRule(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM rules WHERE id = ?`, id)
	return err
}

func (s *Store) ListRules(ctx context.Context, listType ListType) ([]Rule, error) {
	var rows *sql.Rows
	var err error
	if listType == "" {
		rows, err = s.db.QueryContext(ctx, `SELECT id, list_type, pattern, match_type, notes, added_by, created_at FROM rules ORDER BY created_at DESC, id DESC`)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT id, list_type, pattern, match_type, notes, added_by, created_at FROM rules WHERE list_type = ? ORDER BY created_at DESC, id DESC`, string(listType))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Rule
	for rows.Next() {
		var r Rule
		var lt, mt string
		if err := rows.Scan(&r.ID, &lt, &r.Pattern, &mt, &r.Notes, &r.AddedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.ListType = ListType(lt)
		r.MatchType = MatchType(mt)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetVerdict(ctx context.Context, urlKey string) (*Verdict, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT url_key, domain, action, source, category, confidence, reason, scope, expires_at, created_at, updated_at
		FROM verdicts
		WHERE url_key = ? AND expires_at > ?
	`, urlKey, time.Now().UTC())

	var v Verdict
	err := row.Scan(&v.URLKey, &v.Domain, &v.Action, &v.Source, &v.Category, &v.Confidence, &v.Reason, &v.Scope, &v.ExpiresAt, &v.CreatedAt, &v.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Store) SaveVerdict(ctx context.Context, v Verdict) error {
	now := time.Now().UTC()
	if v.CreatedAt.IsZero() {
		v.CreatedAt = now
	}
	v.UpdatedAt = now
	if v.Scope == "" {
		v.Scope = "page"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO verdicts (url_key, domain, action, source, category, confidence, reason, scope, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(url_key) DO UPDATE SET
			domain = excluded.domain,
			action = excluded.action,
			source = excluded.source,
			category = excluded.category,
			confidence = excluded.confidence,
			reason = excluded.reason,
			scope = excluded.scope,
			expires_at = excluded.expires_at,
			updated_at = excluded.updated_at
	`, v.URLKey, v.Domain, v.Action, v.Source, v.Category, v.Confidence, v.Reason, v.Scope, v.ExpiresAt.UTC(), v.CreatedAt.UTC(), v.UpdatedAt.UTC())
	return err
}

func (s *Store) ListVerdicts(ctx context.Context, limit int) ([]Verdict, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT url_key, domain, action, source, category, confidence, reason, scope, expires_at, created_at, updated_at
		FROM verdicts
		ORDER BY updated_at DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Verdict
	for rows.Next() {
		var v Verdict
		if err := rows.Scan(&v.URLKey, &v.Domain, &v.Action, &v.Source, &v.Category, &v.Confidence, &v.Reason, &v.Scope, &v.ExpiresAt, &v.CreatedAt, &v.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) DeleteVerdict(ctx context.Context, urlKey string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM verdicts WHERE url_key = ?`, urlKey)
	return err
}

func (s *Store) LogAudit(ctx context.Context, e AuditEntry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (timestamp, client_ip, method, domain, url, action, source, category, reason, confidence, latency_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, e.Timestamp.UTC(), e.ClientIP, e.Method, e.Domain, e.URL, e.Action, e.Source, e.Category, e.Reason, e.Confidence, e.LatencyMs)
	return err
}

func (s *Store) ListAuditLogs(ctx context.Context, filterAction, filterSource, query string, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var clauses []string
	var args []any
	if filterAction != "" {
		clauses = append(clauses, "action = ?")
		args = append(args, filterAction)
	}
	if filterSource != "" {
		clauses = append(clauses, "source = ?")
		args = append(args, filterSource)
	}
	if query != "" {
		clauses = append(clauses, "(domain LIKE ? OR url LIKE ? OR reason LIKE ? OR category LIKE ?)")
		q := "%" + query + "%"
		args = append(args, q, q, q, q)
	}
	qStr := `SELECT id, timestamp, client_ip, method, domain, url, action, source, category, reason, confidence, latency_ms FROM audit_logs`
	if len(clauses) > 0 {
		qStr += " WHERE " + strings.Join(clauses, " AND ")
	}
	qStr += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, qStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.ClientIP, &e.Method, &e.Domain, &e.URL, &e.Action, &e.Source, &e.Category, &e.Reason, &e.Confidence, &e.LatencyMs); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) CreateReviewRequest(ctx context.Context, r ReviewRequest) (ReviewRequest, error) {
	now := time.Now().UTC()
	r.Status = "pending"
	r.CreatedAt = now
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO review_requests (url, domain, student_note, client_ip, original_reason, status, created_at)
		VALUES (?, ?, ?, ?, ?, 'pending', ?)
	`, r.URL, r.Domain, r.StudentNote, r.ClientIP, r.OriginalReason, now)
	if err != nil {
		return r, err
	}
	r.ID, _ = res.LastInsertId()
	return r, nil
}

func (s *Store) ListReviewRequests(ctx context.Context, status string, limit int) ([]ReviewRequest, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if status != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, url, domain, student_note, client_ip, original_reason, status, reviewed_by, created_at, reviewed_at
			FROM review_requests WHERE status = ? ORDER BY created_at DESC LIMIT ?
		`, status, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, url, domain, student_note, client_ip, original_reason, status, reviewed_by, created_at, reviewed_at
			FROM review_requests ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ReviewRequest
	for rows.Next() {
		var r ReviewRequest
		var reviewedAt sql.NullTime
		if err := rows.Scan(&r.ID, &r.URL, &r.Domain, &r.StudentNote, &r.ClientIP, &r.OriginalReason, &r.Status, &r.ReviewedBy, &r.CreatedAt, &reviewedAt); err != nil {
			return nil, err
		}
		if reviewedAt.Valid {
			t := reviewedAt.Time
			r.ReviewedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetReviewRequest(ctx context.Context, id int64) (*ReviewRequest, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, url, domain, student_note, client_ip, original_reason, status, reviewed_by, created_at, reviewed_at
		FROM review_requests WHERE id = ?
	`, id)
	var r ReviewRequest
	var reviewedAt sql.NullTime
	err := row.Scan(&r.ID, &r.URL, &r.Domain, &r.StudentNote, &r.ClientIP, &r.OriginalReason, &r.Status, &r.ReviewedBy, &r.CreatedAt, &reviewedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if reviewedAt.Valid {
		t := reviewedAt.Time
		r.ReviewedAt = &t
	}
	return &r, nil
}

func (s *Store) ResolveReviewRequest(ctx context.Context, id int64, status, reviewedBy string) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		UPDATE review_requests SET status = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?
	`, status, reviewedBy, now, id)
	return err
}

func (s *Store) UpsertFeedStatus(ctx context.Context, f FeedStatus) error {
	enabled := 0
	if f.Enabled {
		enabled = 1
	}
	var lastSync any
	if f.LastSync != nil {
		lastSync = f.LastSync.UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO blocklist_feeds (name, url, format, enabled, entry_count, last_sync, last_error)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			url = excluded.url,
			format = excluded.format,
			enabled = excluded.enabled,
			entry_count = excluded.entry_count,
			last_sync = excluded.last_sync,
			last_error = excluded.last_error
	`, f.Name, f.URL, f.Format, enabled, f.EntryCount, lastSync, f.LastError)
	return err
}

func (s *Store) ListFeedStatuses(ctx context.Context) ([]FeedStatus, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, url, format, enabled, entry_count, last_sync, last_error FROM blocklist_feeds ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedStatus
	for rows.Next() {
		var f FeedStatus
		var enabled int
		var lastSync sql.NullTime
		if err := rows.Scan(&f.Name, &f.URL, &f.Format, &enabled, &f.EntryCount, &lastSync, &f.LastError); err != nil {
			return nil, err
		}
		f.Enabled = enabled != 0
		if lastSync.Valid {
			t := lastSync.Time
			f.LastSync = &t
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

func (s *Store) SetSetting(ctx context.Context, key, val string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, key, val)
	return err
}

func (s *Store) GetStats(ctx context.Context) (Stats, error) {
	var st Stats
	_ = s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN source IN ('blacklist', 'dns_blacklist') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN source = 'whitelist' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN source = 'ai' AND action = 'allow' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN source = 'ai' AND action = 'block' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN source = 'cache' THEN 1 ELSE 0 END), 0)
		FROM audit_logs
	`).Scan(
		&st.TotalRequests,
		&st.AllowedTotal,
		&st.BlockedTotal,
		&st.BlockedBlacklist,
		&st.AllowedWhitelist,
		&st.AIAllowed,
		&st.AIBlocked,
		&st.CacheHits,
	)

	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM review_requests WHERE status = 'pending'`).Scan(&st.PendingReviews)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rules WHERE list_type = 'whitelist'`).Scan(&st.WhitelistRules)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rules WHERE list_type = 'blacklist'`).Scan(&st.BlacklistRules)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rules WHERE list_type = 'bypass'`).Scan(&st.BypassRules)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM verdicts WHERE expires_at > ?`, time.Now().UTC()).Scan(&st.CachedVerdicts)
	return st, nil
}
