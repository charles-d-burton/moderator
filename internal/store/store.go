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

type Role string

const (
	RoleAdmin   Role = "admin"
	RoleTeacher Role = "teacher"
)

type User struct {
	ID           int64     `json:"id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	Role         Role      `json:"role"`
	AuthProvider string    `json:"auth_provider"` // local, google, entra, okta, oidc
	ExternalSub  string    `json:"external_sub,omitempty"`
	PasswordHash string    `json:"-"`
	Active       bool      `json:"active"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Session struct {
	Token     string    `json:"token"`
	UserID    int64     `json:"user_id"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

type OAuthToken struct {
	UserID       int64     `json:"user_id"`
	Provider     string    `json:"provider"`
	AccessToken  string    `json:"-"`
	RefreshToken string    `json:"-"`
	Scope        string    `json:"scope"`
	ExpiresAt    time.Time `json:"expires_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Classroom struct {
	ID           int64     `json:"id"`
	ExternalID   string    `json:"external_id,omitempty"` // Google Classroom course ID
	Source       string    `json:"source"`                // manual, google_classroom
	Name         string    `json:"name"`
	Section      string    `json:"section"`
	Description  string    `json:"description"`
	StudentCount int       `json:"student_count"`
	TeacherCount int       `json:"teacher_count"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Student struct {
	ID         int64     `json:"id"`
	Email      string    `json:"email"`
	FullName   string    `json:"full_name"`
	GradeLevel string    `json:"grade_level"`
	DeviceIP   string    `json:"device_ip"`
	GoogleID   string    `json:"google_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type DevicePeer struct {
	ID           int64     `json:"id"`
	StudentID    int64     `json:"student_id,omitempty"`
	StudentEmail string    `json:"student_email"`
	DeviceName   string    `json:"device_name"`
	PublicKey    string    `json:"public_key"`
	TunnelIP     string    `json:"tunnel_ip"`
	OS           string    `json:"os"`
	AgentVersion string    `json:"agent_version"`
	LastSeen     time.Time `json:"last_seen"`
	CreatedAt    time.Time `json:"created_at"`
}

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
	ID           int64     `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	ClientIP     string    `json:"client_ip"`
	StudentID    int64     `json:"student_id,omitempty"`
	StudentEmail string    `json:"student_email,omitempty"`
	Method       string    `json:"method"`
	Domain       string    `json:"domain"`
	URL          string    `json:"url"`
	Action       string    `json:"action"` // "allow" or "block"
	Source       string    `json:"source"` // blacklist, whitelist, cache, ai, teacher_override, dns_blacklist, bypass
	Category     string    `json:"category"`
	Reason       string    `json:"reason"`
	Confidence   float64   `json:"confidence"`
	LatencyMs    int64     `json:"latency_ms"`
}

type ReviewRequest struct {
	ID             int64      `json:"id"`
	URL            string     `json:"url"`
	Domain         string     `json:"domain"`
	StudentID      int64      `json:"student_id,omitempty"`
	StudentEmail   string     `json:"student_email,omitempty"`
	StudentNote    string     `json:"student_note"`
	ClientIP       string     `json:"client_ip"`
	OriginalReason string     `json:"original_reason"`
	Status         string     `json:"status"` // pending, approved_url, approved_domain, rejected
	ReviewedBy     string     `json:"reviewed_by"`
	CreatedAt      time.Time  `json:"created_at"`
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty"`
}

type FeedStatus struct {
	Name         string     `json:"name"`
	Category     string     `json:"category"`
	Description  string     `json:"description"`
	URL          string     `json:"url"`
	Format       string     `json:"format"`
	Enabled      bool       `json:"enabled"`
	EntryCount   int64      `json:"entry_count"`
	ETag         string     `json:"etag,omitempty"`
	LastModified string     `json:"last_modified,omitempty"`
	LastSync     *time.Time `json:"last_sync,omitempty"`
	LastError    string     `json:"last_error"`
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
	ClassroomCount   int64 `json:"classroom_count"`
	StudentCount     int64 `json:"student_count"`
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
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		email TEXT NOT NULL UNIQUE,
		name TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT 'teacher',
		auth_provider TEXT NOT NULL DEFAULT 'local',
		external_sub TEXT NOT NULL DEFAULT '',
		password_hash TEXT NOT NULL DEFAULT '',
		active INTEGER NOT NULL DEFAULT 1,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS sessions (
		token TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at DATETIME NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

	CREATE TABLE IF NOT EXISTS oauth_tokens (
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		provider TEXT NOT NULL,
		access_token TEXT NOT NULL,
		refresh_token TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT '',
		expires_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (user_id, provider)
	);

	CREATE TABLE IF NOT EXISTS classrooms (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		external_id TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT 'manual',
		name TEXT NOT NULL,
		section TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_classrooms_source_ext ON classrooms(source, external_id) WHERE external_id != '';

	CREATE TABLE IF NOT EXISTS students (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		email TEXT NOT NULL UNIQUE,
		full_name TEXT NOT NULL DEFAULT '',
		grade_level TEXT NOT NULL DEFAULT '',
		device_ip TEXT NOT NULL DEFAULT '',
		google_id TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_students_ip ON students(device_ip);

	CREATE TABLE IF NOT EXISTS classroom_teachers (
		classroom_id INTEGER NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		PRIMARY KEY (classroom_id, user_id)
	);

	CREATE TABLE IF NOT EXISTS classroom_students (
		classroom_id INTEGER NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
		student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
		PRIMARY KEY (classroom_id, student_id)
	);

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
		student_id INTEGER NOT NULL DEFAULT 0,
		student_email TEXT NOT NULL DEFAULT '',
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
	CREATE INDEX IF NOT EXISTS idx_audit_student ON audit_logs(student_id);

	CREATE TABLE IF NOT EXISTS review_requests (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		url TEXT NOT NULL,
		domain TEXT NOT NULL,
		student_id INTEGER NOT NULL DEFAULT 0,
		student_email TEXT NOT NULL DEFAULT '',
		student_note TEXT NOT NULL DEFAULT '',
		client_ip TEXT NOT NULL DEFAULT '',
		original_reason TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		reviewed_by TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		reviewed_at DATETIME
	);
	CREATE INDEX IF NOT EXISTS idx_reviews_status ON review_requests(status, created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_reviews_student ON review_requests(student_id);

	CREATE TABLE IF NOT EXISTS blocklist_feeds (
		name TEXT PRIMARY KEY,
		category TEXT NOT NULL DEFAULT 'custom',
		description TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL,
		format TEXT NOT NULL DEFAULT 'domains',
		enabled INTEGER NOT NULL DEFAULT 1,
		entry_count INTEGER NOT NULL DEFAULT 0,
		etag TEXT NOT NULL DEFAULT '',
		last_modified TEXT NOT NULL DEFAULT '',
		last_sync DATETIME,
		last_error TEXT NOT NULL DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS device_peers (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		student_id INTEGER NOT NULL DEFAULT 0,
		student_email TEXT NOT NULL DEFAULT '',
		device_name TEXT NOT NULL DEFAULT '',
		public_key TEXT NOT NULL UNIQUE,
		tunnel_ip TEXT NOT NULL UNIQUE,
		os TEXT NOT NULL DEFAULT '',
		agent_version TEXT NOT NULL DEFAULT '',
		last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_device_peers_student ON device_peers(student_id);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}

	// Safe additive column migrations for existing databases.
	alterStmts := []string{
		`ALTER TABLE audit_logs ADD COLUMN student_id INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE audit_logs ADD COLUMN student_email TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE review_requests ADD COLUMN student_id INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE review_requests ADD COLUMN student_email TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE blocklist_feeds ADD COLUMN category TEXT NOT NULL DEFAULT 'custom'`,
		`ALTER TABLE blocklist_feeds ADD COLUMN description TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE blocklist_feeds ADD COLUMN etag TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE blocklist_feeds ADD COLUMN last_modified TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alterStmts {
		_, _ = s.db.Exec(stmt) // ignore duplicate-column errors
	}
	return nil
}

// ---------------------------------------------------------------------------
// Users, Sessions, and OAuth Tokens
// ---------------------------------------------------------------------------

func (s *Store) UpsertUser(ctx context.Context, u User) (User, error) {
	u.Email = strings.TrimSpace(strings.ToLower(u.Email))
	if u.Email == "" {
		return u, errors.New("email is required")
	}
	if u.Role != RoleAdmin && u.Role != RoleTeacher {
		u.Role = RoleTeacher
	}
	if u.AuthProvider == "" {
		u.AuthProvider = "local"
	}
	now := time.Now().UTC()
	active := 0
	if u.Active {
		active = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO users (email, name, role, auth_provider, external_sub, password_hash, active, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(email) DO UPDATE SET
			name = CASE WHEN excluded.name != '' THEN excluded.name ELSE users.name END,
			role = excluded.role,
			auth_provider = excluded.auth_provider,
			external_sub = CASE WHEN excluded.external_sub != '' THEN excluded.external_sub ELSE users.external_sub END,
			password_hash = CASE WHEN excluded.password_hash != '' THEN excluded.password_hash ELSE users.password_hash END,
			active = excluded.active,
			updated_at = excluded.updated_at
	`, u.Email, u.Name, string(u.Role), u.AuthProvider, u.ExternalSub, u.PasswordHash, active, now, now)
	if err != nil {
		return u, err
	}
	found, err := s.GetUserByEmail(ctx, u.Email)
	if err != nil || found == nil {
		return u, err
	}
	return *found, nil
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	row := s.db.QueryRowContext(ctx, `
		SELECT id, email, name, role, auth_provider, external_sub, password_hash, active, created_at, updated_at
		FROM users WHERE email = ?
	`, email)
	return scanUser(row)
}

func (s *Store) GetUserByID(ctx context.Context, id int64) (*User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, email, name, role, auth_provider, external_sub, password_hash, active, created_at, updated_at
		FROM users WHERE id = ?
	`, id)
	return scanUser(row)
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, email, name, role, auth_provider, external_sub, password_hash, active, created_at, updated_at
		FROM users ORDER BY role ASC, email ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var role string
		var active int
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &role, &u.AuthProvider, &u.ExternalSub, &u.PasswordHash, &active, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.Role = Role(role)
		u.Active = active != 0
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	return err
}

func scanUser(row *sql.Row) (*User, error) {
	var u User
	var role string
	var active int
	err := row.Scan(&u.ID, &u.Email, &u.Name, &role, &u.AuthProvider, &u.ExternalSub, &u.PasswordHash, &active, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u.Role = Role(role)
	u.Active = active != 0
	return &u, nil
}

func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)
	`, sess.Token, sess.UserID, sess.ExpiresAt.UTC(), now)
	return err
}

func (s *Store) GetSessionWithUser(ctx context.Context, token string) (*Session, *User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT s.token, s.user_id, s.expires_at, s.created_at,
		       u.id, u.email, u.name, u.role, u.auth_provider, u.external_sub, u.password_hash, u.active, u.created_at, u.updated_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token = ? AND s.expires_at > ? AND u.active = 1
	`, token, time.Now().UTC())
	var sess Session
	var u User
	var role string
	var active int
	err := row.Scan(
		&sess.Token, &sess.UserID, &sess.ExpiresAt, &sess.CreatedAt,
		&u.ID, &u.Email, &u.Name, &role, &u.AuthProvider, &u.ExternalSub, &u.PasswordHash, &active, &u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	u.Role = Role(role)
	u.Active = active != 0
	return &sess, &u, nil
}

func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token = ?`, token)
	return err
}

func (s *Store) SaveOAuthToken(ctx context.Context, t OAuthToken) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oauth_tokens (user_id, provider, access_token, refresh_token, scope, expires_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id, provider) DO UPDATE SET
			access_token = excluded.access_token,
			refresh_token = CASE WHEN excluded.refresh_token != '' THEN excluded.refresh_token ELSE oauth_tokens.refresh_token END,
			scope = excluded.scope,
			expires_at = excluded.expires_at,
			updated_at = excluded.updated_at
	`, t.UserID, t.Provider, t.AccessToken, t.RefreshToken, t.Scope, t.ExpiresAt.UTC(), now)
	return err
}

func (s *Store) GetOAuthToken(ctx context.Context, userID int64, provider string) (*OAuthToken, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT user_id, provider, access_token, refresh_token, scope, expires_at, updated_at
		FROM oauth_tokens WHERE user_id = ? AND provider = ?
	`, userID, provider)
	var t OAuthToken
	err := row.Scan(&t.UserID, &t.Provider, &t.AccessToken, &t.RefreshToken, &t.Scope, &t.ExpiresAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ---------------------------------------------------------------------------
// Classrooms, Rosters, and Student Device Identity
// ---------------------------------------------------------------------------

func (s *Store) UpsertClassroom(ctx context.Context, c Classroom) (Classroom, error) {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return c, errors.New("classroom name is required")
	}
	if c.Source == "" {
		c.Source = "manual"
	}
	now := time.Now().UTC()
	if c.ExternalID != "" {
		var existingID int64
		err := s.db.QueryRowContext(ctx, `SELECT id FROM classrooms WHERE source = ? AND external_id = ?`, c.Source, c.ExternalID).Scan(&existingID)
		if err == nil && existingID > 0 {
			_, err = s.db.ExecContext(ctx, `
				UPDATE classrooms SET name = ?, section = ?, description = ?, updated_at = ? WHERE id = ?
			`, c.Name, c.Section, c.Description, now, existingID)
			c.ID = existingID
			c.UpdatedAt = now
			return c, err
		}
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO classrooms (external_id, source, name, section, description, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, c.ExternalID, c.Source, c.Name, c.Section, c.Description, now, now)
	if err != nil {
		return c, err
	}
	c.ID, _ = res.LastInsertId()
	c.CreatedAt = now
	c.UpdatedAt = now
	return c, nil
}

func (s *Store) AssignTeacherToClassroom(ctx context.Context, classroomID, userID int64) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO classroom_teachers (classroom_id, user_id) VALUES (?, ?)
	`, classroomID, userID)
	return err
}

func (s *Store) UpsertStudent(ctx context.Context, st Student) (Student, error) {
	st.Email = strings.TrimSpace(strings.ToLower(st.Email))
	if st.Email == "" {
		return st, errors.New("student email is required")
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO students (email, full_name, grade_level, device_ip, google_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(email) DO UPDATE SET
			full_name = CASE WHEN excluded.full_name != '' THEN excluded.full_name ELSE students.full_name END,
			grade_level = CASE WHEN excluded.grade_level != '' THEN excluded.grade_level ELSE students.grade_level END,
			device_ip = CASE WHEN excluded.device_ip != '' THEN excluded.device_ip ELSE students.device_ip END,
			google_id = CASE WHEN excluded.google_id != '' THEN excluded.google_id ELSE students.google_id END,
			updated_at = excluded.updated_at
	`, st.Email, st.FullName, st.GradeLevel, strings.TrimSpace(st.DeviceIP), st.GoogleID, now, now)
	if err != nil {
		return st, err
	}
	found, err := s.GetStudentByEmail(ctx, st.Email)
	if err != nil || found == nil {
		return st, err
	}
	return *found, nil
}

func (s *Store) GetStudentByEmail(ctx context.Context, email string) (*Student, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, email, full_name, grade_level, device_ip, google_id, created_at, updated_at
		FROM students WHERE email = ?
	`, strings.TrimSpace(strings.ToLower(email)))
	var st Student
	err := row.Scan(&st.ID, &st.Email, &st.FullName, &st.GradeLevel, &st.DeviceIP, &st.GoogleID, &st.CreatedAt, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *Store) EnrollStudent(ctx context.Context, classroomID, studentID int64) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO classroom_students (classroom_id, student_id) VALUES (?, ?)
	`, classroomID, studentID)
	return err
}

func (s *Store) ListClassroomsForUser(ctx context.Context, u User) ([]Classroom, error) {
	var rows *sql.Rows
	var err error
	if u.Role == RoleAdmin {
		rows, err = s.db.QueryContext(ctx, `
			SELECT c.id, c.external_id, c.source, c.name, c.section, c.description, c.created_at, c.updated_at,
			       (SELECT COUNT(*) FROM classroom_students cs WHERE cs.classroom_id = c.id),
			       (SELECT COUNT(*) FROM classroom_teachers ct WHERE ct.classroom_id = c.id)
			FROM classrooms c ORDER BY c.name ASC
		`)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT c.id, c.external_id, c.source, c.name, c.section, c.description, c.created_at, c.updated_at,
			       (SELECT COUNT(*) FROM classroom_students cs WHERE cs.classroom_id = c.id),
			       (SELECT COUNT(*) FROM classroom_teachers ct WHERE ct.classroom_id = c.id)
			FROM classrooms c
			JOIN classroom_teachers ct ON ct.classroom_id = c.id
			WHERE ct.user_id = ?
			ORDER BY c.name ASC
		`, u.ID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Classroom
	for rows.Next() {
		var c Classroom
		if err := rows.Scan(&c.ID, &c.ExternalID, &c.Source, &c.Name, &c.Section, &c.Description, &c.CreatedAt, &c.UpdatedAt, &c.StudentCount, &c.TeacherCount); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListStudentsForUser(ctx context.Context, u User, classroomID int64) ([]Student, error) {
	var rows *sql.Rows
	var err error
	switch {
	case classroomID > 0 && u.Role == RoleAdmin:
		rows, err = s.db.QueryContext(ctx, `
			SELECT s.id, s.email, s.full_name, s.grade_level, s.device_ip, s.google_id, s.created_at, s.updated_at
			FROM students s
			JOIN classroom_students cs ON cs.student_id = s.id
			WHERE cs.classroom_id = ? ORDER BY s.full_name ASC, s.email ASC
		`, classroomID)
	case classroomID > 0:
		rows, err = s.db.QueryContext(ctx, `
			SELECT s.id, s.email, s.full_name, s.grade_level, s.device_ip, s.google_id, s.created_at, s.updated_at
			FROM students s
			JOIN classroom_students cs ON cs.student_id = s.id
			JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
			WHERE cs.classroom_id = ? AND ct.user_id = ?
			ORDER BY s.full_name ASC, s.email ASC
		`, classroomID, u.ID)
	case u.Role == RoleAdmin:
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, email, full_name, grade_level, device_ip, google_id, created_at, updated_at
			FROM students ORDER BY full_name ASC, email ASC
		`)
	default:
		rows, err = s.db.QueryContext(ctx, `
			SELECT DISTINCT s.id, s.email, s.full_name, s.grade_level, s.device_ip, s.google_id, s.created_at, s.updated_at
			FROM students s
			JOIN classroom_students cs ON cs.student_id = s.id
			JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
			WHERE ct.user_id = ?
			ORDER BY s.full_name ASC, s.email ASC
		`, u.ID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Student
	for rows.Next() {
		var st Student
		if err := rows.Scan(&st.ID, &st.Email, &st.FullName, &st.GradeLevel, &st.DeviceIP, &st.GoogleID, &st.CreatedAt, &st.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *Store) ListAllStudents(ctx context.Context) ([]Student, error) {
	return s.ListStudentsForUser(ctx, User{Role: RoleAdmin}, 0)
}

func (s *Store) TeacherHasStudent(ctx context.Context, teacherUserID, studentID int64) (bool, error) {
	var cnt int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM classroom_students cs
		JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
		WHERE ct.user_id = ? AND cs.student_id = ?
	`, teacherUserID, studentID).Scan(&cnt)
	return cnt > 0, err
}

func (s *Store) TeacherOwnsClassroom(ctx context.Context, teacherUserID, classroomID int64) (bool, error) {
	var cnt int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM classroom_teachers WHERE user_id = ? AND classroom_id = ?
	`, teacherUserID, classroomID).Scan(&cnt)
	return cnt > 0, err
}

// ---------------------------------------------------------------------------
// Filtering Rules, Verdicts, Audit Logs, Review Requests, Feeds
// ---------------------------------------------------------------------------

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
		FROM verdicts ORDER BY updated_at DESC LIMIT ?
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

// ListActiveVerdicts loads unexpired verdicts up to limit to pre-warm the lock-free L1 cache on startup.
func (s *Store) ListActiveVerdicts(ctx context.Context, limit int) ([]Verdict, error) {
	if limit <= 0 || limit > 16384 {
		limit = 4096
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT url_key, domain, action, source, category, confidence, reason, scope, expires_at, created_at, updated_at
		FROM verdicts
		WHERE expires_at > ?
		ORDER BY updated_at DESC
		LIMIT ?
	`, time.Now().UTC(), limit)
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

// DomainVerdictCounts returns (allowedPageCount, blockedPageCount) among active
// page-level verdicts for domain, used to safely auto-promote consistently educational domains.
func (s *Store) DomainVerdictCounts(ctx context.Context, domain string) (allowed int, blocked int, err error) {
	err = s.db.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END), 0)
		FROM verdicts
		WHERE domain = ? AND scope = 'page' AND expires_at > ?
	`, strings.TrimSpace(strings.ToLower(domain)), time.Now().UTC()).Scan(&allowed, &blocked)
	return allowed, blocked, err
}

func (s *Store) LogAudit(ctx context.Context, e AuditEntry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (timestamp, client_ip, student_id, student_email, method, domain, url, action, source, category, reason, confidence, latency_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, e.Timestamp.UTC(), e.ClientIP, e.StudentID, e.StudentEmail, e.Method, e.Domain, e.URL, e.Action, e.Source, e.Category, e.Reason, e.Confidence, e.LatencyMs)
	return err
}

// ListAuditLogsScoped returns all audit logs for admins, or only logs belonging
// to students enrolled in the teacher's classrooms (optionally filtered by studentID).
func (s *Store) ListAuditLogsScoped(ctx context.Context, viewer User, filterAction, filterSource, query string, studentID int64, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var clauses []string
	var args []any

	if viewer.Role != RoleAdmin {
		clauses = append(clauses, `a.student_id IN (
			SELECT cs.student_id FROM classroom_students cs
			JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
			WHERE ct.user_id = ?
		)`)
		args = append(args, viewer.ID)
	}
	if studentID > 0 {
		clauses = append(clauses, "a.student_id = ?")
		args = append(args, studentID)
	}
	if filterAction != "" {
		clauses = append(clauses, "a.action = ?")
		args = append(args, filterAction)
	}
	if filterSource != "" {
		clauses = append(clauses, "a.source = ?")
		args = append(args, filterSource)
	}
	if query != "" {
		clauses = append(clauses, "(a.domain LIKE ? OR a.url LIKE ? OR a.reason LIKE ? OR a.category LIKE ? OR a.student_email LIKE ?)")
		q := "%" + query + "%"
		args = append(args, q, q, q, q, q)
	}

	qStr := `SELECT a.id, a.timestamp, a.client_ip, a.student_id, a.student_email, a.method, a.domain, a.url, a.action, a.source, a.category, a.reason, a.confidence, a.latency_ms FROM audit_logs a`
	if len(clauses) > 0 {
		qStr += " WHERE " + strings.Join(clauses, " AND ")
	}
	qStr += " ORDER BY a.id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, qStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.ClientIP, &e.StudentID, &e.StudentEmail, &e.Method, &e.Domain, &e.URL, &e.Action, &e.Source, &e.Category, &e.Reason, &e.Confidence, &e.LatencyMs); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListAuditLogs(ctx context.Context, filterAction, filterSource, query string, limit int) ([]AuditEntry, error) {
	return s.ListAuditLogsScoped(ctx, User{Role: RoleAdmin}, filterAction, filterSource, query, 0, limit)
}

func (s *Store) CreateReviewRequest(ctx context.Context, r ReviewRequest) (ReviewRequest, error) {
	now := time.Now().UTC()
	r.Status = "pending"
	r.CreatedAt = now
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO review_requests (url, domain, student_id, student_email, student_note, client_ip, original_reason, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
	`, r.URL, r.Domain, r.StudentID, r.StudentEmail, r.StudentNote, r.ClientIP, r.OriginalReason, now)
	if err != nil {
		return r, err
	}
	r.ID, _ = res.LastInsertId()
	return r, nil
}

func (s *Store) ListReviewRequestsScoped(ctx context.Context, viewer User, status string, limit int) ([]ReviewRequest, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var clauses []string
	var args []any
	if viewer.Role != RoleAdmin {
		clauses = append(clauses, `student_id IN (
			SELECT cs.student_id FROM classroom_students cs
			JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
			WHERE ct.user_id = ?
		)`)
		args = append(args, viewer.ID)
	}
	if status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, status)
	}
	qStr := `SELECT id, url, domain, student_id, student_email, student_note, client_ip, original_reason, status, reviewed_by, created_at, reviewed_at FROM review_requests`
	if len(clauses) > 0 {
		qStr += " WHERE " + strings.Join(clauses, " AND ")
	}
	qStr += " ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, qStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ReviewRequest
	for rows.Next() {
		var r ReviewRequest
		var reviewedAt sql.NullTime
		if err := rows.Scan(&r.ID, &r.URL, &r.Domain, &r.StudentID, &r.StudentEmail, &r.StudentNote, &r.ClientIP, &r.OriginalReason, &r.Status, &r.ReviewedBy, &r.CreatedAt, &reviewedAt); err != nil {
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

func (s *Store) ListReviewRequests(ctx context.Context, status string, limit int) ([]ReviewRequest, error) {
	return s.ListReviewRequestsScoped(ctx, User{Role: RoleAdmin}, status, limit)
}

func (s *Store) GetReviewRequest(ctx context.Context, id int64) (*ReviewRequest, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, url, domain, student_id, student_email, student_note, client_ip, original_reason, status, reviewed_by, created_at, reviewed_at
		FROM review_requests WHERE id = ?
	`, id)
	var r ReviewRequest
	var reviewedAt sql.NullTime
	err := row.Scan(&r.ID, &r.URL, &r.Domain, &r.StudentID, &r.StudentEmail, &r.StudentNote, &r.ClientIP, &r.OriginalReason, &r.Status, &r.ReviewedBy, &r.CreatedAt, &reviewedAt)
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
	if f.Category == "" {
		f.Category = "custom"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO blocklist_feeds (name, category, description, url, format, enabled, entry_count, etag, last_modified, last_sync, last_error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			category = CASE WHEN excluded.category != '' THEN excluded.category ELSE blocklist_feeds.category END,
			description = CASE WHEN excluded.description != '' THEN excluded.description ELSE blocklist_feeds.description END,
			url = excluded.url,
			format = excluded.format,
			enabled = excluded.enabled,
			entry_count = excluded.entry_count,
			etag = CASE WHEN excluded.etag != '' THEN excluded.etag ELSE blocklist_feeds.etag END,
			last_modified = CASE WHEN excluded.last_modified != '' THEN excluded.last_modified ELSE blocklist_feeds.last_modified END,
			last_sync = COALESCE(excluded.last_sync, blocklist_feeds.last_sync),
			last_error = excluded.last_error
	`, f.Name, f.Category, f.Description, f.URL, f.Format, enabled, f.EntryCount, f.ETag, f.LastModified, lastSync, f.LastError)
	return err
}

// SeedFeed inserts a feed into the catalog or updates its catalog metadata/URL
// if it already exists, while preserving the administrator's enabled toggle.
func (s *Store) SeedFeed(ctx context.Context, f FeedStatus) error {
	enabled := 0
	if f.Enabled {
		enabled = 1
	}
	if f.Category == "" {
		f.Category = "custom"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO blocklist_feeds (name, category, description, url, format, enabled)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			category = excluded.category,
			description = excluded.description,
			format = excluded.format,
			etag = CASE WHEN blocklist_feeds.url != excluded.url THEN '' ELSE blocklist_feeds.etag END,
			last_modified = CASE WHEN blocklist_feeds.url != excluded.url THEN '' ELSE blocklist_feeds.last_modified END,
			last_error = CASE WHEN blocklist_feeds.url != excluded.url THEN '' ELSE blocklist_feeds.last_error END,
			url = excluded.url
	`, f.Name, f.Category, f.Description, f.URL, f.Format, enabled)
	return err
}

func (s *Store) SetFeedEnabled(ctx context.Context, name string, enabled bool) error {
	v := 0
	if enabled {
		v = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE blocklist_feeds SET enabled = ? WHERE name = ?`, v, name)
	return err
}

func (s *Store) SetCategoryEnabled(ctx context.Context, category string, enabled bool) error {
	v := 0
	if enabled {
		v = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE blocklist_feeds SET enabled = ? WHERE category = ?`, v, category)
	return err
}

func (s *Store) DeleteFeed(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blocklist_feeds WHERE name = ?`, name)
	return err
}

func (s *Store) ListFeedStatuses(ctx context.Context) ([]FeedStatus, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, category, description, url, format, enabled, entry_count, etag, last_modified, last_sync, last_error
		FROM blocklist_feeds ORDER BY category ASC, name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedStatus
	for rows.Next() {
		var f FeedStatus
		var enabled int
		var lastSync sql.NullTime
		if err := rows.Scan(&f.Name, &f.Category, &f.Description, &f.URL, &f.Format, &enabled, &f.EntryCount, &f.ETag, &f.LastModified, &lastSync, &f.LastError); err != nil {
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

// UpsertDevicePeer registers an endpoint agent's WireGuard public key and allocates
// a deterministic tunnel IP in 10.100.x.y if not already assigned.
func (s *Store) UpsertDevicePeer(ctx context.Context, p DevicePeer) (DevicePeer, error) {
	p.PublicKey = strings.TrimSpace(p.PublicKey)
	if p.PublicKey == "" {
		return p, errors.New("public_key is required")
	}
	now := time.Now().UTC()

	var existing DevicePeer
	err := s.db.QueryRowContext(ctx, `
		SELECT id, student_id, student_email, device_name, public_key, tunnel_ip, os, agent_version, last_seen, created_at
		FROM device_peers WHERE public_key = ?
	`, p.PublicKey).Scan(&existing.ID, &existing.StudentID, &existing.StudentEmail, &existing.DeviceName, &existing.PublicKey, &existing.TunnelIP, &existing.OS, &existing.AgentVersion, &existing.LastSeen, &existing.CreatedAt)
	if err == nil {
		_, err = s.db.ExecContext(ctx, `
			UPDATE device_peers SET student_id = ?, student_email = ?, device_name = ?, os = ?, agent_version = ?, last_seen = ?
			WHERE id = ?
		`, p.StudentID, p.StudentEmail, p.DeviceName, p.OS, p.AgentVersion, now, existing.ID)
		existing.StudentID = p.StudentID
		existing.StudentEmail = p.StudentEmail
		existing.DeviceName = p.DeviceName
		existing.OS = p.OS
		existing.AgentVersion = p.AgentVersion
		existing.LastSeen = now
		return existing, err
	}

	if p.TunnelIP == "" {
		var count int
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_peers`).Scan(&count)
		hostNum := count + 10
		octet3 := (hostNum / 250) % 250
		octet4 := (hostNum % 250) + 2
		p.TunnelIP = fmt.Sprintf("10.100.%d.%d", octet3, octet4)
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO device_peers (student_id, student_email, device_name, public_key, tunnel_ip, os, agent_version, last_seen, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, p.StudentID, p.StudentEmail, p.DeviceName, p.PublicKey, p.TunnelIP, p.OS, p.AgentVersion, now, now)
	if err != nil {
		return p, err
	}
	p.ID, _ = res.LastInsertId()
	p.LastSeen = now
	p.CreatedAt = now
	return p, nil
}

func (s *Store) TouchDevicePeer(ctx context.Context, publicKey, osName, agentVersion string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE device_peers SET last_seen = ?, os = CASE WHEN ? != '' THEN ? ELSE os END,
		agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END
		WHERE public_key = ?
	`, time.Now().UTC(), osName, osName, agentVersion, agentVersion, strings.TrimSpace(publicKey))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) ListDevicePeersScoped(ctx context.Context, viewer User) ([]DevicePeer, error) {
	var rows *sql.Rows
	var err error
	if viewer.Role == RoleAdmin {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, student_id, student_email, device_name, public_key, tunnel_ip, os, agent_version, last_seen, created_at
			FROM device_peers ORDER BY last_seen DESC
		`)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT d.id, d.student_id, d.student_email, d.device_name, d.public_key, d.tunnel_ip, d.os, d.agent_version, d.last_seen, d.created_at
			FROM device_peers d
			WHERE d.student_id IN (
				SELECT cs.student_id FROM classroom_students cs
				JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
				WHERE ct.user_id = ?
			)
			ORDER BY d.last_seen DESC
		`, viewer.ID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DevicePeer
	for rows.Next() {
		var p DevicePeer
		if err := rows.Scan(&p.ID, &p.StudentID, &p.StudentEmail, &p.DeviceName, &p.PublicKey, &p.TunnelIP, &p.OS, &p.AgentVersion, &p.LastSeen, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetStats(ctx context.Context) (Stats, error) {
	return s.GetStatsScoped(ctx, User{Role: RoleAdmin})
}

func (s *Store) GetStatsScoped(ctx context.Context, viewer User) (Stats, error) {
	var st Stats
	if viewer.Role == RoleAdmin {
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
		`).Scan(&st.TotalRequests, &st.AllowedTotal, &st.BlockedTotal, &st.BlockedBlacklist, &st.AllowedWhitelist, &st.AIAllowed, &st.AIBlocked, &st.CacheHits)
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM review_requests WHERE status = 'pending'`).Scan(&st.PendingReviews)
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM classrooms`).Scan(&st.ClassroomCount)
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM students`).Scan(&st.StudentCount)
	} else {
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
			WHERE student_id IN (
				SELECT cs.student_id FROM classroom_students cs
				JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
				WHERE ct.user_id = ?
			)
		`, viewer.ID).Scan(&st.TotalRequests, &st.AllowedTotal, &st.BlockedTotal, &st.BlockedBlacklist, &st.AllowedWhitelist, &st.AIAllowed, &st.AIBlocked, &st.CacheHits)
		_ = s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM review_requests
			WHERE status = 'pending' AND student_id IN (
				SELECT cs.student_id FROM classroom_students cs
				JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
				WHERE ct.user_id = ?
			)
		`, viewer.ID).Scan(&st.PendingReviews)
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM classroom_teachers WHERE user_id = ?`, viewer.ID).Scan(&st.ClassroomCount)
		_ = s.db.QueryRowContext(ctx, `
			SELECT COUNT(DISTINCT cs.student_id) FROM classroom_students cs
			JOIN classroom_teachers ct ON ct.classroom_id = cs.classroom_id
			WHERE ct.user_id = ?
		`, viewer.ID).Scan(&st.StudentCount)
	}

	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rules WHERE list_type = 'whitelist'`).Scan(&st.WhitelistRules)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rules WHERE list_type = 'blacklist'`).Scan(&st.BlacklistRules)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rules WHERE list_type = 'bypass'`).Scan(&st.BypassRules)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM verdicts WHERE expires_at > ?`, time.Now().UTC()).Scan(&st.CachedVerdicts)
	return st, nil
}
