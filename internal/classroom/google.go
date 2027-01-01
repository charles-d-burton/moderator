package classroom

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

type StudentIdentity struct {
	ID    int64
	Email string
	Name  string
}

type SyncSummary struct {
	CoursesSynced  int `json:"courses_synced"`
	StudentsSynced int `json:"students_synced"`
	TeachersLinked int `json:"teachers_linked"`
}

// Service manages school classrooms, Google Classroom roster synchronization,
// and a lock-free IP/email -> StudentIdentity registry (sync.Map HashTrieMap)
// used on the proxy hot path to attribute student traffic.
type Service struct {
	cfg        config.ClassroomConfig
	store      *store.Store
	httpClient *http.Client
	logger     *slog.Logger
	byIP       sync.Map // device_ip -> StudentIdentity
	byEmail    sync.Map // lower(email) -> StudentIdentity
}

func NewService(cfg config.ClassroomConfig, st *store.Store, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.GoogleBaseURL == "" {
		cfg.GoogleBaseURL = "https://classroom.googleapis.com"
	}
	return &Service{
		cfg:        cfg,
		store:      st,
		httpClient: &http.Client{Timeout: 20 * time.Second},
		logger:     logger,
	}
}

// ReloadRegistry populates the lock-free IP & email student lookup maps from SQLite.
func (s *Service) ReloadRegistry(ctx context.Context) error {
	students, err := s.store.ListAllStudents(ctx)
	if err != nil {
		return err
	}
	s.byIP.Clear()
	s.byEmail.Clear()
	for _, st := range students {
		id := StudentIdentity{ID: st.ID, Email: st.Email, Name: st.FullName}
		s.byEmail.Store(strings.ToLower(st.Email), id)
		s.storeDeviceIPs(st.DeviceIP, id)
	}
	return nil
}

// BindDeviceIP binds a student email to their active client IP (e.g. from DHCP/MDM/Chromebook agent).
func (s *Service) BindDeviceIP(ctx context.Context, email, fullName, gradeLevel, ip string) (store.Student, error) {
	st, err := s.store.UpsertStudent(ctx, store.Student{
		Email:      email,
		FullName:   fullName,
		GradeLevel: gradeLevel,
		DeviceIP:   strings.TrimSpace(ip),
	})
	if err != nil {
		return st, err
	}
	id := StudentIdentity{ID: st.ID, Email: st.Email, Name: st.FullName}
	s.byEmail.Store(strings.ToLower(st.Email), id)
	s.storeDeviceIPs(st.DeviceIP, id)
	return st, nil
}

// BindAliasIP associates an additional IP (such as a student's dual-stack IPv6 tunnel IP)
// with an already-bound student identity in the lock-free lookup map.
func (s *Service) BindAliasIP(ip string, id StudentIdentity) {
	if norm := normalizeIPKey(ip); norm != "" {
		s.byIP.Store(norm, id)
	}
}

func (s *Service) storeDeviceIPs(rawIP string, id StudentIdentity) {
	norm := normalizeIPKey(rawIP)
	if norm == "" {
		return
	}
	s.byIP.Store(norm, id)
	// Also map deterministic WireGuard dual-stack IPv6 peer address (10.100.x.y -> fd00:100::x:y).
	if v6 := DerivedTunnelIPv6(norm); v6 != "" {
		s.byIP.Store(v6, id)
	}
}

// DerivedTunnelIPv6 maps an allocated 10.100.x.y student tunnel IPv4 address to
// its deterministic ULA IPv6 counterpart fd00:100::x:y.
func DerivedTunnelIPv6(ipv4 string) string {
	ip := net.ParseIP(strings.TrimSpace(ipv4)).To4()
	if ip == nil || ip[0] != 10 || ip[1] != 100 {
		return ""
	}
	return fmt.Sprintf("fd00:100::%d:%d", ip[2], ip[3])
}

func normalizeIPKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return raw
}

// ResolveStudent resolves a student from X-Moderator-Student header or lock-free device IP map.
func (s *Service) ResolveStudent(clientIP string, r *http.Request) (int64, string) {
	if r != nil {
		if hdr := strings.TrimSpace(strings.ToLower(r.Header.Get("X-Moderator-Student"))); hdr != "" {
			if raw, ok := s.byEmail.Load(hdr); ok {
				id := raw.(StudentIdentity)
				return id.ID, id.Email
			}
			return 0, hdr
		}
	}
	if ip := normalizeIPKey(clientIP); ip != "" {
		if raw, ok := s.byIP.Load(ip); ok {
			id := raw.(StudentIdentity)
			return id.ID, id.Email
		}
	}
	return 0, ""
}

// SyncFromGoogle fetches active courses, teachers, and student rosters from
// Google Classroom API v1 using an OAuth2 access token (either saved from Google SSO
// or explicitly provided by an admin).
func (s *Service) SyncFromGoogle(ctx context.Context, actor store.User, explicitToken string) (SyncSummary, error) {
	var sum SyncSummary
	if !s.cfg.GoogleEnabled {
		return sum, errors.New("Google Classroom integration is disabled in config")
	}

	token := strings.TrimSpace(explicitToken)
	if token == "" {
		saved, err := s.store.GetOAuthToken(ctx, actor.ID, "google")
		if err != nil {
			return sum, err
		}
		if saved == nil || saved.AccessToken == "" {
			return sum, errors.New("no Google OAuth token found for this account; sign in with Google Workspace or provide an access token")
		}
		token = saved.AccessToken
	}

	courses, err := s.listGoogleCourses(ctx, token, actor.Role == store.RoleTeacher)
	if err != nil {
		return sum, err
	}

	for _, gc := range courses {
		room, err := s.store.UpsertClassroom(ctx, store.Classroom{
			ExternalID:  gc.ID,
			Source:      "google_classroom",
			Name:        gc.Name,
			Section:     gc.Section,
			Description: gc.DescriptionHeading,
		})
		if err != nil {
			return sum, err
		}
		sum.CoursesSynced++

		if actor.ID > 0 && actor.Role == store.RoleTeacher {
			_ = s.store.AssignTeacherToClassroom(ctx, room.ID, actor.ID)
			sum.TeachersLinked++
		}

		// Sync course teachers (link existing or create teacher users).
		if teachers, terr := s.listGoogleTeachers(ctx, token, gc.ID); terr == nil {
			for _, gt := range teachers {
				email := strings.ToLower(strings.TrimSpace(gt.Profile.EmailAddress))
				if email == "" {
					continue
				}
				u, uerr := s.store.GetUserByEmail(ctx, email)
				if uerr == nil && u == nil {
					created, cerr := s.store.UpsertUser(ctx, store.User{
						Email:        email,
						Name:         gt.Profile.Name.FullName,
						Role:         store.RoleTeacher,
						AuthProvider: "google",
						ExternalSub:  gt.UserID,
						Active:       true,
					})
					if cerr == nil {
						u = &created
					}
				}
				if u != nil {
					_ = s.store.AssignTeacherToClassroom(ctx, room.ID, u.ID)
					sum.TeachersLinked++
				}
			}
		}

		// Sync enrolled students.
		students, serr := s.listGoogleStudents(ctx, token, gc.ID)
		if serr != nil {
			s.logger.Warn("failed listing Google Classroom students", "course", gc.Name, "err", serr)
			continue
		}
		for _, gs := range students {
			email := strings.ToLower(strings.TrimSpace(gs.Profile.EmailAddress))
			if email == "" {
				continue
			}
			st, uerr := s.store.UpsertStudent(ctx, store.Student{
				Email:    email,
				FullName: gs.Profile.Name.FullName,
				GoogleID: gs.UserID,
			})
			if uerr != nil {
				continue
			}
			_ = s.store.EnrollStudent(ctx, room.ID, st.ID)
			sum.StudentsSynced++
		}
	}

	_ = s.ReloadRegistry(ctx)
	s.logger.Info("synced Google Classroom rosters",
		"courses", sum.CoursesSynced,
		"students", sum.StudentsSynced,
		"teachers_linked", sum.TeachersLinked,
	)
	return sum, nil
}

type googleCourse struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Section            string `json:"section"`
	DescriptionHeading string `json:"descriptionHeading"`
}

type googleRosterMember struct {
	UserID  string `json:"userId"`
	Profile struct {
		EmailAddress string `json:"emailAddress"`
		Name         struct {
			FullName string `json:"fullName"`
		} `json:"name"`
	} `json:"profile"`
}

func (s *Service) listGoogleCourses(ctx context.Context, token string, teacherOnly bool) ([]googleCourse, error) {
	base := strings.TrimRight(s.cfg.GoogleBaseURL, "/")
	var all []googleCourse
	pageToken := ""
	for {
		u := base + "/v1/courses?courseStates=ACTIVE&pageSize=100"
		if teacherOnly {
			u += "&teacherId=me"
		}
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		var page struct {
			Courses       []googleCourse `json:"courses"`
			NextPageToken string         `json:"nextPageToken"`
		}
		if err := s.googleGetJSON(ctx, u, token, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Courses...)
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return all, nil
}

func (s *Service) listGoogleStudents(ctx context.Context, token, courseID string) ([]googleRosterMember, error) {
	return s.listGoogleRoster(ctx, token, courseID, "students")
}

func (s *Service) listGoogleTeachers(ctx context.Context, token, courseID string) ([]googleRosterMember, error) {
	return s.listGoogleRoster(ctx, token, courseID, "teachers")
}

func (s *Service) listGoogleRoster(ctx context.Context, token, courseID, kind string) ([]googleRosterMember, error) {
	base := strings.TrimRight(s.cfg.GoogleBaseURL, "/")
	var all []googleRosterMember
	pageToken := ""
	for {
		u := fmt.Sprintf("%s/v1/courses/%s/%s?pageSize=100", base, url.PathEscape(courseID), kind)
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		var raw map[string]json.RawMessage
		if err := s.googleGetJSON(ctx, u, token, &raw); err != nil {
			return nil, err
		}
		if data, ok := raw[kind]; ok {
			var members []googleRosterMember
			if err := json.Unmarshal(data, &members); err == nil {
				all = append(all, members...)
			}
		}
		var next string
		if nt, ok := raw["nextPageToken"]; ok {
			_ = json.Unmarshal(nt, &next)
		}
		if next == "" {
			break
		}
		pageToken = next
	}
	return all, nil
}

func (s *Service) googleGetJSON(ctx context.Context, endpoint, token string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("Google Classroom API HTTP %d: %s", resp.StatusCode, string(body))
	}
	return json.Unmarshal(body, dst)
}
