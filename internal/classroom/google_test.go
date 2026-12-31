package classroom

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestGoogleClassroomSyncAndDeviceResolution(t *testing.T) {
	mockGC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-google-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/courses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"courses": []map[string]any{
					{"id": "course-bio-101", "name": "AP Biology", "section": "Period 2"},
				},
			})
		case "/v1/courses/course-bio-101/teachers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"teachers": []map[string]any{
					{
						"userId": "g-teacher-1",
						"profile": map[string]any{
							"emailAddress": "ms.frizzle@school.edu",
							"name":         map[string]string{"fullName": "Ms. Frizzle"},
						},
					},
				},
			})
		case "/v1/courses/course-bio-101/students":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"students": []map[string]any{
					{
						"userId": "g-stu-1",
						"profile": map[string]any{
							"emailAddress": "arnold@school.edu",
							"name":         map[string]string{"fullName": "Arnold Perlstein"},
						},
					},
					{
						"userId": "g-stu-2",
						"profile": map[string]any{
							"emailAddress": "kisha@school.edu",
							"name":         map[string]string{"fullName": "Kisha Franklin"},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGC.Close()

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	teacher, err := st.UpsertUser(ctx, store.User{
		Email: "ms.frizzle@school.edu", Name: "Ms. Frizzle", Role: store.RoleTeacher, AuthProvider: "google", Active: true,
	})
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}

	svc := NewService(config.ClassroomConfig{
		GoogleEnabled: true,
		GoogleBaseURL: mockGC.URL,
	}, st, nil)

	sum, err := svc.SyncFromGoogle(ctx, teacher, "test-google-token")
	if err != nil {
		t.Fatalf("SyncFromGoogle: %v", err)
	}
	if sum.CoursesSynced != 1 || sum.StudentsSynced != 2 {
		t.Fatalf("unexpected sync summary: %+v", sum)
	}

	rooms, err := st.ListClassroomsForUser(ctx, teacher)
	if err != nil || len(rooms) != 1 || rooms[0].StudentCount != 2 {
		t.Fatalf("expected 1 classroom with 2 students for teacher, got %+v err=%v", rooms, err)
	}

	// Bind device IP and verify lock-free resolution on hot path.
	_, err = svc.BindDeviceIP(ctx, "arnold@school.edu", "Arnold Perlstein", "10", "10.20.30.40")
	if err != nil {
		t.Fatalf("BindDeviceIP: %v", err)
	}
	sid, semail := svc.ResolveStudent("10.20.30.40", nil)
	if sid == 0 || semail != "arnold@school.edu" {
		t.Fatalf("expected arnold@school.edu resolved from IP, got id=%d email=%q", sid, semail)
	}
}
