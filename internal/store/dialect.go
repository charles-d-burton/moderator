package store

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Dialect identifies the SQL backend driving Store.
type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
	DialectMySQL    Dialect = "mysql"
)

// Config configures a Store backend (local SQLite by default, or shared
// PostgreSQL / CockroachDB / MySQL / MariaDB for multi-server clusters).
type Config struct {
	Driver              string // auto, sqlite, postgres, mysql
	DSN                 string // postgres://..., mysql://..., file path, or ":memory:"
	MaxOpenConns        int
	MaxIdleConns        int
	ConnMaxLifetimeSecs int
}

// DetectDialect resolves the SQL dialect and driver-ready DSN from driver + dsn.
// Supports:
//   - SQLite:     "" / path / ":memory:" / "sqlite://..."
//   - PostgreSQL: "postgres://..." / "postgresql://..." (also CockroachDB, Neon, Aurora PG, Cloud SQL)
//   - MySQL:      "mysql://..." / "mariadb://..." / "user:pass@tcp(host:3306)/db" (also MariaDB, TiDB, Aurora MySQL)
func DetectDialect(driver, dsn string) (Dialect, string, error) {
	drv := strings.ToLower(strings.TrimSpace(driver))
	raw := strings.TrimSpace(dsn)

	if drv == "" || drv == "auto" {
		lower := strings.ToLower(raw)
		switch {
		case strings.HasPrefix(lower, "postgres://"), strings.HasPrefix(lower, "postgresql://"):
			drv = "postgres"
		case strings.HasPrefix(lower, "mysql://"), strings.HasPrefix(lower, "mariadb://"):
			drv = "mysql"
		case strings.Contains(lower, "@tcp(") || strings.Contains(lower, "@unix("):
			drv = "mysql"
		default:
			drv = "sqlite"
		}
	}

	switch drv {
	case "sqlite", "sqlite3":
		path := strings.TrimPrefix(raw, "sqlite://")
		path = strings.TrimPrefix(path, "sqlite3://")
		if path == "" {
			path = ":memory:"
		}
		return DialectSQLite, path, nil

	case "postgres", "postgresql", "pgx", "cockroach", "cockroachdb":
		if raw == "" {
			return "", "", fmt.Errorf("postgres database requires a non-empty dsn (e.g. postgres://user:pass@host:5432/moderator?sslmode=require)")
		}
		return DialectPostgres, raw, nil

	case "mysql", "mariadb", "tidb":
		if raw == "" {
			return "", "", fmt.Errorf("mysql database requires a non-empty dsn (e.g. mysql://user:pass@host:3306/moderator)")
		}
		normalized, err := normalizeMySQLDSN(raw)
		if err != nil {
			return "", "", err
		}
		return DialectMySQL, normalized, nil

	default:
		return "", "", fmt.Errorf("unsupported database driver %q (supported: sqlite, postgres, mysql)", driver)
	}
}

// normalizeMySQLDSN converts standard mysql:// or mariadb:// URLs into go-sql-driver/mysql
// format and guarantees parseTime=true&loc=UTC so time.Time columns scan cleanly.
func normalizeMySQLDSN(raw string) (string, error) {
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "mysql://") || strings.HasPrefix(lower, "mariadb://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("parse mysql url: %w", err)
		}
		host := u.Host
		if host == "" {
			host = "127.0.0.1:3306"
		} else if !strings.Contains(host, ":") || (strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")) {
			host += ":3306"
		}
		dbName := strings.TrimPrefix(u.Path, "/")
		q := u.Query()
		if q.Get("parseTime") == "" {
			q.Set("parseTime", "true")
		}
		if q.Get("loc") == "" {
			q.Set("loc", "UTC")
		}
		var userInfo string
		if u.User != nil {
			userInfo = u.User.Username()
			if pw, hasPw := u.User.Password(); hasPw {
				userInfo += ":" + pw
			}
			userInfo += "@"
		}
		return fmt.Sprintf("%stcp(%s)/%s?%s", userInfo, host, dbName, q.Encode()), nil
	}

	// Already in go-sql-driver format: ensure parseTime=true&loc=UTC.
	if !strings.Contains(raw, "parseTime=") {
		sep := "?"
		if strings.Contains(raw, "?") {
			sep = "&"
		}
		raw += sep + "parseTime=true&loc=UTC"
	}
	return raw, nil
}

// RedactDSN hides credentials before logging a database connection string.
func RedactDSN(dsn string) string {
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		u.User = url.UserPassword(u.User.Username(), "***")
		return u.String()
	}
	if at := strings.IndexByte(dsn, '@'); at > 0 {
		if colon := strings.IndexByte(dsn[:at], ':'); colon > 0 {
			return dsn[:colon+1] + "***" + dsn[at:]
		}
	}
	return dsn
}

// rebindQuery converts '?' placeholders to '$1', '$2', ... for PostgreSQL while
// leaving '?' characters inside single-quoted SQL string literals untouched.
func rebindQuery(d Dialect, q string) string {
	if d != DialectPostgres {
		return q
	}
	var b strings.Builder
	b.Grow(len(q) + 16)
	idx := 1
	inSingle := false
	for i := 0; i < len(q); i++ {
		ch := q[i]
		if ch == '\'' {
			if inSingle && i+1 < len(q) && q[i+1] == '\'' {
				b.WriteString("''")
				i++
				continue
			}
			inSingle = !inSingle
			b.WriteByte(ch)
			continue
		}
		if ch == '?' && !inSingle {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func quoteIdent(d Dialect, ident string) string {
	if d == DialectMySQL {
		return "`" + ident + "`"
	}
	return `"` + ident + `"`
}

func schemaStatements(d Dialect) []string {
	switch d {
	case DialectPostgres:
		return postgresSchema
	case DialectMySQL:
		return mysqlSchema
	default:
		return sqliteSchema
	}
}

var sqliteSchema = []string{
	`CREATE TABLE IF NOT EXISTS users (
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
	)`,
	`CREATE TABLE IF NOT EXISTS sessions (
		token TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at DATETIME NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS oauth_tokens (
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		provider TEXT NOT NULL,
		access_token TEXT NOT NULL,
		refresh_token TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT '',
		expires_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (user_id, provider)
	)`,
	`CREATE TABLE IF NOT EXISTS classrooms (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		external_id TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT 'manual',
		name TEXT NOT NULL,
		section TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_classrooms_source_ext ON classrooms(source, external_id) WHERE external_id != ''`,
	`CREATE TABLE IF NOT EXISTS students (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		email TEXT NOT NULL UNIQUE,
		full_name TEXT NOT NULL DEFAULT '',
		grade_level TEXT NOT NULL DEFAULT '',
		device_ip TEXT NOT NULL DEFAULT '',
		google_id TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_students_ip ON students(device_ip)`,
	`CREATE TABLE IF NOT EXISTS classroom_teachers (
		classroom_id INTEGER NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		PRIMARY KEY (classroom_id, user_id)
	)`,
	`CREATE TABLE IF NOT EXISTS classroom_students (
		classroom_id INTEGER NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
		student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
		PRIMARY KEY (classroom_id, student_id)
	)`,
	`CREATE TABLE IF NOT EXISTS rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		list_type TEXT NOT NULL,
		pattern TEXT NOT NULL,
		match_type TEXT NOT NULL DEFAULT 'domain',
		notes TEXT NOT NULL DEFAULT '',
		added_by TEXT NOT NULL DEFAULT 'system',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(list_type, pattern, match_type)
	)`,
	`CREATE TABLE IF NOT EXISTS verdicts (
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
	)`,
	`CREATE INDEX IF NOT EXISTS idx_verdicts_domain ON verdicts(domain)`,
	`CREATE INDEX IF NOT EXISTS idx_verdicts_expires ON verdicts(expires_at)`,
	`CREATE TABLE IF NOT EXISTS audit_logs (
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
	)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_domain ON audit_logs(domain)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_student ON audit_logs(student_id)`,
	`CREATE TABLE IF NOT EXISTS review_requests (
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
	)`,
	`CREATE INDEX IF NOT EXISTS idx_reviews_status ON review_requests(status, created_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_reviews_student ON review_requests(student_id)`,
	`CREATE TABLE IF NOT EXISTS blocklist_feeds (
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
	)`,
	`CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS device_peers (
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
	)`,
	`CREATE INDEX IF NOT EXISTS idx_device_peers_student ON device_peers(student_id)`,
}

var postgresSchema = []string{
	`CREATE TABLE IF NOT EXISTS users (
		id BIGSERIAL PRIMARY KEY,
		email TEXT NOT NULL UNIQUE,
		name TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT 'teacher',
		auth_provider TEXT NOT NULL DEFAULT 'local',
		external_sub TEXT NOT NULL DEFAULT '',
		password_hash TEXT NOT NULL DEFAULT '',
		active INTEGER NOT NULL DEFAULT 1,
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS sessions (
		token TEXT PRIMARY KEY,
		user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS oauth_tokens (
		user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		provider TEXT NOT NULL,
		access_token TEXT NOT NULL,
		refresh_token TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT '',
		expires_at TIMESTAMPTZ NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (user_id, provider)
	)`,
	`CREATE TABLE IF NOT EXISTS classrooms (
		id BIGSERIAL PRIMARY KEY,
		external_id TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT 'manual',
		name TEXT NOT NULL,
		section TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_classrooms_source_ext ON classrooms(source, external_id) WHERE external_id != ''`,
	`CREATE TABLE IF NOT EXISTS students (
		id BIGSERIAL PRIMARY KEY,
		email TEXT NOT NULL UNIQUE,
		full_name TEXT NOT NULL DEFAULT '',
		grade_level TEXT NOT NULL DEFAULT '',
		device_ip TEXT NOT NULL DEFAULT '',
		google_id TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_students_ip ON students(device_ip)`,
	`CREATE TABLE IF NOT EXISTS classroom_teachers (
		classroom_id BIGINT NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
		user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		PRIMARY KEY (classroom_id, user_id)
	)`,
	`CREATE TABLE IF NOT EXISTS classroom_students (
		classroom_id BIGINT NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
		student_id BIGINT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
		PRIMARY KEY (classroom_id, student_id)
	)`,
	`CREATE TABLE IF NOT EXISTS rules (
		id BIGSERIAL PRIMARY KEY,
		list_type TEXT NOT NULL,
		pattern TEXT NOT NULL,
		match_type TEXT NOT NULL DEFAULT 'domain',
		notes TEXT NOT NULL DEFAULT '',
		added_by TEXT NOT NULL DEFAULT 'system',
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(list_type, pattern, match_type)
	)`,
	`CREATE TABLE IF NOT EXISTS verdicts (
		url_key TEXT PRIMARY KEY,
		domain TEXT NOT NULL,
		action TEXT NOT NULL,
		source TEXT NOT NULL,
		category TEXT NOT NULL DEFAULT '',
		confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
		reason TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT 'page',
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_verdicts_domain ON verdicts(domain)`,
	`CREATE INDEX IF NOT EXISTS idx_verdicts_expires ON verdicts(expires_at)`,
	`CREATE TABLE IF NOT EXISTS audit_logs (
		id BIGSERIAL PRIMARY KEY,
		timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		client_ip TEXT NOT NULL DEFAULT '',
		student_id BIGINT NOT NULL DEFAULT 0,
		student_email TEXT NOT NULL DEFAULT '',
		method TEXT NOT NULL DEFAULT '',
		domain TEXT NOT NULL,
		url TEXT NOT NULL,
		action TEXT NOT NULL,
		source TEXT NOT NULL,
		category TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
		latency_ms BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_domain ON audit_logs(domain)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_student ON audit_logs(student_id)`,
	`CREATE TABLE IF NOT EXISTS review_requests (
		id BIGSERIAL PRIMARY KEY,
		url TEXT NOT NULL,
		domain TEXT NOT NULL,
		student_id BIGINT NOT NULL DEFAULT 0,
		student_email TEXT NOT NULL DEFAULT '',
		student_note TEXT NOT NULL DEFAULT '',
		client_ip TEXT NOT NULL DEFAULT '',
		original_reason TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		reviewed_by TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		reviewed_at TIMESTAMPTZ
	)`,
	`CREATE INDEX IF NOT EXISTS idx_reviews_status ON review_requests(status, created_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_reviews_student ON review_requests(student_id)`,
	`CREATE TABLE IF NOT EXISTS blocklist_feeds (
		name TEXT PRIMARY KEY,
		category TEXT NOT NULL DEFAULT 'custom',
		description TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL,
		format TEXT NOT NULL DEFAULT 'domains',
		enabled INTEGER NOT NULL DEFAULT 1,
		entry_count BIGINT NOT NULL DEFAULT 0,
		etag TEXT NOT NULL DEFAULT '',
		last_modified TEXT NOT NULL DEFAULT '',
		last_sync TIMESTAMPTZ,
		last_error TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS settings (
		"key" TEXT PRIMARY KEY,
		value TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS device_peers (
		id BIGSERIAL PRIMARY KEY,
		student_id BIGINT NOT NULL DEFAULT 0,
		student_email TEXT NOT NULL DEFAULT '',
		device_name TEXT NOT NULL DEFAULT '',
		public_key TEXT NOT NULL UNIQUE,
		tunnel_ip TEXT NOT NULL UNIQUE,
		os TEXT NOT NULL DEFAULT '',
		agent_version TEXT NOT NULL DEFAULT '',
		last_seen TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_device_peers_student ON device_peers(student_id)`,
}

var mysqlSchema = []string{
	`CREATE TABLE IF NOT EXISTS users (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		email VARCHAR(255) NOT NULL UNIQUE,
		name VARCHAR(255) NOT NULL DEFAULT '',
		role VARCHAR(32) NOT NULL DEFAULT 'teacher',
		auth_provider VARCHAR(64) NOT NULL DEFAULT 'local',
		external_sub VARCHAR(255) NOT NULL DEFAULT '',
		password_hash VARCHAR(255) NOT NULL DEFAULT '',
		active INT NOT NULL DEFAULT 1,
		created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS sessions (
		token VARCHAR(255) PRIMARY KEY,
		user_id BIGINT NOT NULL,
		expires_at DATETIME(6) NOT NULL,
		created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		INDEX idx_sessions_expires (expires_at),
		CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS oauth_tokens (
		user_id BIGINT NOT NULL,
		provider VARCHAR(64) NOT NULL,
		access_token TEXT NOT NULL,
		refresh_token TEXT NOT NULL,
		scope TEXT NOT NULL,
		expires_at DATETIME(6) NOT NULL,
		updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		PRIMARY KEY (user_id, provider),
		CONSTRAINT fk_oauth_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS classrooms (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		external_id VARCHAR(255) NOT NULL DEFAULT '',
		source VARCHAR(64) NOT NULL DEFAULT 'manual',
		name VARCHAR(255) NOT NULL,
		section VARCHAR(255) NOT NULL DEFAULT '',
		description TEXT NOT NULL,
		created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		INDEX idx_classrooms_source_ext (source, external_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS students (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		email VARCHAR(255) NOT NULL UNIQUE,
		full_name VARCHAR(255) NOT NULL DEFAULT '',
		grade_level VARCHAR(64) NOT NULL DEFAULT '',
		device_ip VARCHAR(64) NOT NULL DEFAULT '',
		google_id VARCHAR(255) NOT NULL DEFAULT '',
		created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		INDEX idx_students_ip (device_ip)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS classroom_teachers (
		classroom_id BIGINT NOT NULL,
		user_id BIGINT NOT NULL,
		PRIMARY KEY (classroom_id, user_id),
		CONSTRAINT fk_ct_classroom FOREIGN KEY (classroom_id) REFERENCES classrooms(id) ON DELETE CASCADE,
		CONSTRAINT fk_ct_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS classroom_students (
		classroom_id BIGINT NOT NULL,
		student_id BIGINT NOT NULL,
		PRIMARY KEY (classroom_id, student_id),
		CONSTRAINT fk_cs_classroom FOREIGN KEY (classroom_id) REFERENCES classrooms(id) ON DELETE CASCADE,
		CONSTRAINT fk_cs_student FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS rules (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		list_type VARCHAR(32) NOT NULL,
		pattern VARCHAR(512) NOT NULL,
		match_type VARCHAR(32) NOT NULL DEFAULT 'domain',
		notes TEXT NOT NULL,
		added_by VARCHAR(255) NOT NULL DEFAULT 'system',
		created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		UNIQUE KEY uq_rules (list_type, pattern(255), match_type)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS verdicts (
		url_key VARCHAR(512) PRIMARY KEY,
		domain VARCHAR(255) NOT NULL,
		action VARCHAR(32) NOT NULL,
		source VARCHAR(64) NOT NULL,
		category VARCHAR(128) NOT NULL DEFAULT '',
		confidence DOUBLE NOT NULL DEFAULT 0,
		reason TEXT NOT NULL,
		scope VARCHAR(32) NOT NULL DEFAULT 'page',
		expires_at DATETIME(6) NOT NULL,
		created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		INDEX idx_verdicts_domain (domain),
		INDEX idx_verdicts_expires (expires_at)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS audit_logs (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		timestamp DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		client_ip VARCHAR(64) NOT NULL DEFAULT '',
		student_id BIGINT NOT NULL DEFAULT 0,
		student_email VARCHAR(255) NOT NULL DEFAULT '',
		method VARCHAR(32) NOT NULL DEFAULT '',
		domain VARCHAR(255) NOT NULL,
		url TEXT NOT NULL,
		action VARCHAR(32) NOT NULL,
		source VARCHAR(64) NOT NULL,
		category VARCHAR(128) NOT NULL DEFAULT '',
		reason TEXT NOT NULL,
		confidence DOUBLE NOT NULL DEFAULT 0,
		latency_ms BIGINT NOT NULL DEFAULT 0,
		INDEX idx_audit_timestamp (timestamp),
		INDEX idx_audit_domain (domain),
		INDEX idx_audit_action (action),
		INDEX idx_audit_student (student_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS review_requests (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		url TEXT NOT NULL,
		domain VARCHAR(255) NOT NULL,
		student_id BIGINT NOT NULL DEFAULT 0,
		student_email VARCHAR(255) NOT NULL DEFAULT '',
		student_note TEXT NOT NULL,
		client_ip VARCHAR(64) NOT NULL DEFAULT '',
		original_reason TEXT NOT NULL,
		status VARCHAR(32) NOT NULL DEFAULT 'pending',
		reviewed_by VARCHAR(255) NOT NULL DEFAULT '',
		created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		reviewed_at DATETIME(6) NULL,
		INDEX idx_reviews_status (status, created_at),
		INDEX idx_reviews_student (student_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS blocklist_feeds (
		name VARCHAR(191) PRIMARY KEY,
		category VARCHAR(64) NOT NULL DEFAULT 'custom',
		description TEXT NOT NULL,
		url TEXT NOT NULL,
		format VARCHAR(32) NOT NULL DEFAULT 'domains',
		enabled INT NOT NULL DEFAULT 1,
		entry_count BIGINT NOT NULL DEFAULT 0,
		etag VARCHAR(255) NOT NULL DEFAULT '',
		last_modified VARCHAR(255) NOT NULL DEFAULT '',
		last_sync DATETIME(6) NULL,
		last_error TEXT NOT NULL
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS settings (
		` + "`key`" + ` VARCHAR(191) PRIMARY KEY,
		value LONGTEXT NOT NULL
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE IF NOT EXISTS device_peers (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		student_id BIGINT NOT NULL DEFAULT 0,
		student_email VARCHAR(255) NOT NULL DEFAULT '',
		device_name VARCHAR(255) NOT NULL DEFAULT '',
		public_key VARCHAR(128) NOT NULL UNIQUE,
		tunnel_ip VARCHAR(64) NOT NULL UNIQUE,
		os VARCHAR(64) NOT NULL DEFAULT '',
		agent_version VARCHAR(64) NOT NULL DEFAULT '',
		last_seen DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
		INDEX idx_device_peers_student (student_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
}
