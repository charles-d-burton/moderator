package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDetectDialectAndDSNNormalization(t *testing.T) {
	cases := []struct {
		driver      string
		dsn         string
		wantDialect Dialect
		wantContain string
	}{
		{"", "", DialectSQLite, ":memory:"},
		{"auto", "./data/moderator.db", DialectSQLite, "./data/moderator.db"},
		{"auto", "sqlite:///var/lib/moderator.db", DialectSQLite, "/var/lib/moderator.db"},
		{"auto", "postgres://mod:secret@db.school.edu:5432/moderator?sslmode=require", DialectPostgres, "postgres://"},
		{"auto", "postgresql://mod:secret@db.school.edu/moderator", DialectPostgres, "postgresql://"},
		{"cockroachdb", "postgres://root@roach:26257/moderator", DialectPostgres, "roach:26257"},
		{"auto", "mysql://mod:secret@db.school.edu:3306/moderator?tls=true", DialectMySQL, "mod:secret@tcp(db.school.edu:3306)/moderator?"},
		{"auto", "mariadb://mod:secret@db.school.edu/moderator", DialectMySQL, "tcp(db.school.edu:3306)/moderator?"},
		{"mysql", "mod:secret@tcp(10.0.0.5:3306)/moderator", DialectMySQL, "parseTime=true&loc=UTC"},
	}

	for _, tc := range cases {
		d, dsn, err := DetectDialect(tc.driver, tc.dsn)
		if err != nil {
			t.Fatalf("DetectDialect(%q, %q) error: %v", tc.driver, tc.dsn, err)
		}
		if d != tc.wantDialect {
			t.Errorf("DetectDialect(%q, %q) dialect = %q, want %q", tc.driver, tc.dsn, d, tc.wantDialect)
		}
		if !strings.Contains(dsn, tc.wantContain) {
			t.Errorf("DetectDialect(%q, %q) dsn = %q, want substring %q", tc.driver, tc.dsn, dsn, tc.wantContain)
		}
		if d == DialectMySQL && !strings.Contains(dsn, "parseTime=true") {
			t.Errorf("expected MySQL DSN %q to include parseTime=true", dsn)
		}
	}
}

func TestRebindQueryPostgres(t *testing.T) {
	q := `SELECT * FROM verdicts WHERE url_key = ? AND reason != 'why?' AND expires_at > ?`
	got := rebindQuery(DialectPostgres, q)
	want := `SELECT * FROM verdicts WHERE url_key = $1 AND reason != 'why?' AND expires_at > $2`
	if got != want {
		t.Fatalf("rebindQuery mismatch:\n got: %s\nwant: %s", got, want)
	}
	if rebindQuery(DialectSQLite, q) != q || rebindQuery(DialectMySQL, q) != q {
		t.Fatalf("non-postgres dialects should leave '?' placeholders untouched")
	}
}

func TestSchemaStatementsAllDialects(t *testing.T) {
	for _, d := range []Dialect{DialectSQLite, DialectPostgres, DialectMySQL} {
		stmts := schemaStatements(d)
		if len(stmts) < 12 {
			t.Errorf("dialect %s: expected >= 12 schema statements, got %d", d, len(stmts))
		}
	}
}

func TestStoreFullRoundTripSQLiteAndOptionalExternalDBs(t *testing.T) {
	runStoreSuite(t, Config{Driver: "sqlite", DSN: ":memory:"})

	if pg := os.Getenv("TEST_POSTGRES_DSN"); pg != "" {
		t.Run("postgres", func(t *testing.T) {
			runStoreSuite(t, Config{Driver: "postgres", DSN: pg})
		})
	}
	if my := os.Getenv("TEST_MYSQL_DSN"); my != "" {
		t.Run("mysql", func(t *testing.T) {
			runStoreSuite(t, Config{Driver: "mysql", DSN: my})
		})
	}
}

func runStoreSuite(t *testing.T, cfg Config) {
	t.Helper()
	st, err := OpenWithConfig(cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig(%s): %v", cfg.Driver, err)
	}
	defer st.Close()

	ctx := context.Background()

	// Users & Sessions
	u, err := st.UpsertUser(ctx, User{
		Email:        "admin@school.test",
		Name:         "Admin",
		Role:         RoleAdmin,
		AuthProvider: "local",
		Active:       true,
	})
	if err != nil || u.ID == 0 {
		t.Fatalf("UpsertUser: %+v err=%v", u, err)
	}
	if err := st.CreateSession(ctx, Session{
		Token:     "tok-test-123",
		UserID:    u.ID,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, foundU, err := st.GetSessionWithUser(ctx, "tok-test-123"); err != nil || foundU == nil || foundU.Email != u.Email {
		t.Fatalf("GetSessionWithUser: %+v err=%v", foundU, err)
	}

	// Classrooms & Students
	room, err := st.UpsertClassroom(ctx, Classroom{Name: "Biology 101", Section: "P1", Source: "manual"})
	if err != nil || room.ID == 0 {
		t.Fatalf("UpsertClassroom: %+v err=%v", room, err)
	}
	if err := st.AssignTeacherToClassroom(ctx, room.ID, u.ID); err != nil {
		t.Fatalf("AssignTeacherToClassroom: %v", err)
	}
	stu, err := st.UpsertStudent(ctx, Student{Email: "student@school.test", FullName: "Alex", DeviceIP: "10.100.0.12"})
	if err != nil || stu.ID == 0 {
		t.Fatalf("UpsertStudent: %+v err=%v", stu, err)
	}
	if err := st.EnrollStudent(ctx, room.ID, stu.ID); err != nil {
		t.Fatalf("EnrollStudent: %v", err)
	}

	// Rules, Verdicts, Settings, DevicePeers, Audit, Reviews
	rule, err := st.AddRule(ctx, Rule{ListType: ListWhitelist, Pattern: "nasa.gov", Notes: "science"})
	if err != nil || rule.ID == 0 {
		t.Fatalf("AddRule: %+v err=%v", rule, err)
	}
	if err := st.SaveVerdict(ctx, Verdict{
		URLKey:     "go.dev/doc",
		Domain:     "go.dev",
		Action:     "allow",
		Source:     "ai",
		Category:   "code",
		Confidence: 0.95,
		Reason:     "Official Go docs",
		Scope:      "page",
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveVerdict: %v", err)
	}
	if v, err := st.GetVerdict(ctx, "go.dev/doc"); err != nil || v == nil || v.Action != "allow" {
		t.Fatalf("GetVerdict: %+v err=%v", v, err)
	}
	if err := st.SetSetting(ctx, "ca_cert_pem", "TEST-PEM"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	if val, err := st.GetSetting(ctx, "ca_cert_pem"); err != nil || val != "TEST-PEM" {
		t.Fatalf("GetSetting = %q err=%v", val, err)
	}
	peer, err := st.UpsertDevicePeer(ctx, DevicePeer{
		StudentID:    stu.ID,
		StudentEmail: stu.Email,
		DeviceName:   "alex-laptop",
		PublicKey:    "pubkey-1",
	})
	if err != nil || peer.ID == 0 || peer.TunnelIP == "" {
		t.Fatalf("UpsertDevicePeer: %+v err=%v", peer, err)
	}
	rev, err := st.CreateReviewRequest(ctx, ReviewRequest{
		URL:          "https://example.org/lab",
		Domain:       "example.org",
		StudentID:    stu.ID,
		StudentEmail: stu.Email,
	})
	if err != nil || rev.ID == 0 {
		t.Fatalf("CreateReviewRequest: %+v err=%v", rev, err)
	}
	if err := st.LogAudit(ctx, AuditEntry{
		ClientIP:     "10.100.0.12",
		StudentID:    stu.ID,
		StudentEmail: stu.Email,
		Method:       "GET",
		Domain:       "go.dev",
		URL:          "https://go.dev/doc",
		Action:       "allow",
		Source:       "ai",
	}); err != nil {
		t.Fatalf("LogAudit: %v", err)
	}
	logs, err := st.ListAuditLogsScoped(ctx, u, "allow", "ai", "GO.DEV", stu.ID, 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("ListAuditLogsScoped: got %d err=%v", len(logs), err)
	}
	stats, err := st.GetStatsScoped(ctx, u)
	if err != nil || stats.TotalRequests < 1 {
		t.Fatalf("GetStatsScoped: %+v err=%v", stats, err)
	}
}
