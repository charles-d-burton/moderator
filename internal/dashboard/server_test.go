package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charles-d-burton/moderator/internal/ai"
	"github.com/charles-d-burton/moderator/internal/auth"
	"github.com/charles-d-burton/moderator/internal/blocklist"
	"github.com/charles-d-burton/moderator/internal/ca"
	"github.com/charles-d-burton/moderator/internal/classroom"
	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/ebpfctrl"
	"github.com/charles-d-burton/moderator/internal/policy"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestRoleBasedAccessControlAdminVsTeacher(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	authCfg := config.AuthConfig{
		Enabled:         true,
		LocalEnabled:    true,
		SessionTTLHours: 24,
		BootstrapAdmin: config.BootstrapAdmin{
			Email:    "admin@school.edu",
			Name:     "District Admin",
			Password: "AdminPassword123!",
		},
	}
	authMgr := auth.NewManager(authCfg, config.ClassroomConfig{}, st, nil)
	if err := authMgr.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	// Create two teachers + two classrooms + two students.
	tHash, _ := auth.HashPassword("TeacherPass123!")
	teacherA, _ := st.UpsertUser(ctx, store.User{Email: "teachera@school.edu", Name: "Teacher A", Role: store.RoleTeacher, PasswordHash: tHash, Active: true})
	teacherB, _ := st.UpsertUser(ctx, store.User{Email: "teacherb@school.edu", Name: "Teacher B", Role: store.RoleTeacher, PasswordHash: tHash, Active: true})

	roomA, _ := st.UpsertClassroom(ctx, store.Classroom{Name: "Biology 101", Source: "manual"})
	roomB, _ := st.UpsertClassroom(ctx, store.Classroom{Name: "World History", Source: "manual"})
	_ = st.AssignTeacherToClassroom(ctx, roomA.ID, teacherA.ID)
	_ = st.AssignTeacherToClassroom(ctx, roomB.ID, teacherB.ID)

	stuA, _ := st.UpsertStudent(ctx, store.Student{Email: "alice@school.edu", FullName: "Alice", DeviceIP: "10.0.0.10"})
	stuB, _ := st.UpsertStudent(ctx, store.Student{Email: "bob@school.edu", FullName: "Bob", DeviceIP: "10.0.0.20"})
	_ = st.EnrollStudent(ctx, roomA.ID, stuA.ID)
	_ = st.EnrollStudent(ctx, roomB.ID, stuB.ID)

	// Log browsing activity for Alice and Bob.
	_ = st.LogAudit(ctx, store.AuditEntry{ClientIP: "10.0.0.10", StudentID: stuA.ID, StudentEmail: stuA.Email, Domain: "bio.org", URL: "https://bio.org/cells", Action: "allow", Source: "ai"})
	_ = st.LogAudit(ctx, store.AuditEntry{ClientIP: "10.0.0.20", StudentID: stuB.ID, StudentEmail: stuB.Email, Domain: "history.org", URL: "https://history.org/rome", Action: "allow", Source: "ai"})

	authCA, _ := ca.LoadOrCreate(config.CAConfig{})
	lists := blocklist.NewManager(config.BlocklistConfig{}, st, nil)
	_ = lists.SeedCatalog(ctx)
	aiCfg := config.AIConfig{Provider: "heuristic", GradeLevel: "K-12"}
	ins, _ := ai.NewConfigurableInspector(aiCfg)
	eng := policy.NewEngine(config.Default().Policy, aiCfg, st, lists, ins, nil)
	ebpfCtrl := ebpfctrl.New(config.EBPFConfig{}, nil)
	defer ebpfCtrl.Close()
	classSvc := classroom.NewService(config.ClassroomConfig{}, st, nil)
	_ = classSvc.ReloadRegistry(ctx)

	dash := NewServer(config.DashboardConfig{Enabled: true}, st, lists, eng, ins, authCA, ebpfCtrl, nil, authMgr, classSvc, nil)
	ts := httptest.NewServer(dash.Handler())
	defer ts.Close()

	// Unauthenticated API call MUST return 401.
	unauthResp, _ := http.Get(ts.URL + "/api/overview")
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/overview, got %d", unauthResp.StatusCode)
	}
	_ = unauthResp.Body.Close()

	// Login as Teacher A.
	teacherClient := loginClient(t, ts.URL, "teachera@school.edu", "TeacherPass123!")

	// Teacher A sees ONLY Alice's audit log (NOT Bob's!).
	auditResp, _ := teacherClient.Get(ts.URL + "/api/audit")
	var teacherAudit []store.AuditEntry
	_ = json.NewDecoder(auditResp.Body).Decode(&teacherAudit)
	_ = auditResp.Body.Close()
	if len(teacherAudit) != 1 || teacherAudit[0].StudentEmail != "alice@school.edu" {
		t.Fatalf("expected Teacher A to see only Alice's activity, got %+v", teacherAudit)
	}

	// Teacher A is forbidden from Admin-only endpoints (/api/feeds, /api/users).
	feedsResp, _ := teacherClient.Get(ts.URL + "/api/feeds")
	if feedsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for teacher accessing /api/feeds, got %d", feedsResp.StatusCode)
	}
	_ = feedsResp.Body.Close()

	// Login as Admin -> sees BOTH Alice and Bob globally, and CAN access /api/feeds!
	adminClient := loginClient(t, ts.URL, "admin@school.edu", "AdminPassword123!")
	adminAuditResp, _ := adminClient.Get(ts.URL + "/api/audit")
	var adminAudit []store.AuditEntry
	_ = json.NewDecoder(adminAuditResp.Body).Decode(&adminAudit)
	_ = adminAuditResp.Body.Close()
	if len(adminAudit) != 2 {
		t.Fatalf("expected Admin to see all 2 audit entries globally, got %d", len(adminAudit))
	}

	adminFeedsResp, _ := adminClient.Get(ts.URL + "/api/feeds")
	if adminFeedsResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for admin accessing /api/feeds, got %d", adminFeedsResp.StatusCode)
	}
	_ = adminFeedsResp.Body.Close()

	// Student review request for Alice -> Teacher A approves URL -> immediately allowed!
	revBody := `{"url":"https://mixed.org/biology/lab1","domain":"mixed.org","student_email":"alice@school.edu","student_note":"AP Bio lab"}`
	rResp, _ := http.Post(ts.URL+"/api/reviews", "application/json", strings.NewReader(revBody))
	if rResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for student review request, got %d", rResp.StatusCode)
	}
	_ = rResp.Body.Close()

	resResp, _ := teacherClient.Post(ts.URL+"/api/reviews/1/resolve", "application/json", bytes.NewBufferString(`{"decision":"approved_url"}`))
	if resResp.StatusCode != http.StatusOK {
		t.Fatalf("expected Teacher A to resolve Alice's review request, got %d", resResp.StatusCode)
	}
	_ = resResp.Body.Close()

	p1 := eng.PreCheck(ctx, "mixed.org", "https://mixed.org/biology/lab1")
	if p1.Action != policy.ActionAllow || p1.Source != "teacher_override" {
		t.Fatalf("expected approved URL allowed via teacher_override, got %+v", p1)
	}

	// Verify standalone endpoint agent enrollment & heartbeat REST contract!
	dash.SetAgentGatewayConfig(config.AgentGatewayConfig{
		EnrollToken:      "mdm-secret-token",
		GatewayPublicKey: "gw-pub-key-b64",
		GatewayEndpoint:  "gw.school.edu:51820",
		GatewayTunnelIP:  "10.100.0.1",
	})
	enrollBody := `{"enroll_token":"mdm-secret-token","student_email":"alice@school.edu","device_name":"alice-laptop","public_key":"student-wg-pubkey-1","os":"linux","agent_version":"1.0.0"}`
	eResp, err := http.Post(ts.URL+"/api/agents/enroll", "application/json", strings.NewReader(enrollBody))
	if err != nil || eResp.StatusCode != http.StatusOK {
		t.Fatalf("agent enroll failed: err=%v status=%v", err, eResp)
	}
	var eOut map[string]string
	_ = json.NewDecoder(eResp.Body).Decode(&eOut)
	_ = eResp.Body.Close()
	if !strings.HasPrefix(eOut["tunnel_ip"], "10.100.") || eOut["gateway_public_key"] != "gw-pub-key-b64" || eOut["ca_cert_pem"] == "" {
		t.Fatalf("unexpected agent enroll response: %+v", eOut)
	}

	hbResp, err := http.Post(ts.URL+"/api/agents/heartbeat", "application/json", strings.NewReader(`{"public_key":"student-wg-pubkey-1","os":"linux"}`))
	if err != nil || hbResp.StatusCode != http.StatusOK {
		t.Fatalf("agent heartbeat failed: err=%v status=%v", err, hbResp)
	}
	_ = hbResp.Body.Close()

	// Admin can download pre-configured Linux & Windows student installer bundles; Teacher gets 403!
	pkgAdmin, err := adminClient.Get(ts.URL + "/api/agents/package?student_email=alice@school.edu&os=windows")
	if err != nil || pkgAdmin.StatusCode != http.StatusOK || pkgAdmin.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("admin windows package download failed: err=%v status=%v ct=%q", err, pkgAdmin.StatusCode, pkgAdmin.Header.Get("Content-Type"))
	}
	_ = pkgAdmin.Body.Close()

	pkgTeacher, _ := teacherClient.Get(ts.URL + "/api/agents/package?student_email=alice@school.edu&os=linux")
	if pkgTeacher.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for teacher downloading student installer package, got %d", pkgTeacher.StatusCode)
	}
	_ = pkgTeacher.Body.Close()
}

func loginClient(t *testing.T, baseURL, email, password string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	payload, _ := json.Marshal(map[string]string{"email": email, "password": password})
	resp, err := client.Post(baseURL+"/api/auth/login", "application/json", bytes.NewReader(payload))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login(%s) failed: err=%v status=%v", email, err, resp)
	}
	_ = resp.Body.Close()
	return client
}
