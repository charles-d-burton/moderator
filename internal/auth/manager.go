package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

const SessionCookieName = "moderator_session"

type ctxKey struct{}

type cachedSession struct {
	user      store.User
	expiresAt time.Time
}

const maxCachedSessions = 4096

// Manager coordinates local password auth, OIDC SSO (Google, Entra, Okta, etc.),
// HttpOnly session management (lock-free HashTrieMap L1 + DB L2), and RBAC.
type Manager struct {
	cfg          config.AuthConfig
	store        *store.Store
	oidc         *OIDCClient
	logger       *slog.Logger
	sessions     sync.Map // token -> *cachedSession
	sessionCount atomic.Int64
}

func NewManager(cfg config.AuthConfig, classroomCfg config.ClassroomConfig, st *store.Store, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		cfg:    cfg,
		store:  st,
		oidc:   NewOIDCClient(cfg, classroomCfg),
		logger: logger,
	}
}

func (m *Manager) Config() config.AuthConfig {
	return m.cfg
}

func (m *Manager) OIDC() *OIDCClient {
	return m.oidc
}

// Bootstrap seeds the initial local administrator account if configured and no admin exists yet.
func (m *Manager) Bootstrap(ctx context.Context) error {
	if !m.cfg.LocalEnabled || m.cfg.BootstrapAdmin.Email == "" || m.cfg.BootstrapAdmin.Password == "" {
		return nil
	}
	existing, err := m.store.GetUserByEmail(ctx, m.cfg.BootstrapAdmin.Email)
	if err != nil {
		return err
	}
	if existing != nil {
		return nil
	}
	hash, err := HashPassword(m.cfg.BootstrapAdmin.Password)
	if err != nil {
		return fmt.Errorf("hash bootstrap admin password: %w", err)
	}
	_, err = m.store.UpsertUser(ctx, store.User{
		Email:        m.cfg.BootstrapAdmin.Email,
		Name:         m.cfg.BootstrapAdmin.Name,
		Role:         store.RoleAdmin,
		AuthProvider: "local",
		PasswordHash: hash,
		Active:       true,
	})
	if err == nil {
		m.logger.Info("bootstrapped local administrator account", "email", m.cfg.BootstrapAdmin.Email)
	}
	return err
}

// AuthenticateLocal verifies email + password against the local user database.
func (m *Manager) AuthenticateLocal(ctx context.Context, email, password string) (*store.User, error) {
	if !m.cfg.LocalEnabled {
		return nil, errors.New("local authentication is disabled")
	}
	u, err := m.store.GetUserByEmail(ctx, email)
	if err != nil || u == nil || !u.Active || u.PasswordHash == "" {
		return nil, errors.New("invalid email or password")
	}
	if !VerifyPassword(password, u.PasswordHash) {
		return nil, errors.New("invalid email or password")
	}
	return u, nil
}

// LoginFromOIDC upserts an SSO user, persists their OAuth token (for Google Classroom), and returns the user.
func (m *Manager) LoginFromOIDC(ctx context.Context, res *OIDCResult) (*store.User, error) {
	u, err := m.store.UpsertUser(ctx, store.User{
		Email:        res.Email,
		Name:         res.Name,
		Role:         res.Role,
		AuthProvider: res.ProviderType,
		ExternalSub:  res.Subject,
		Active:       true,
	})
	if err != nil {
		return nil, err
	}
	if res.AccessToken != "" {
		_ = m.store.SaveOAuthToken(ctx, store.OAuthToken{
			UserID:       u.ID,
			Provider:     res.ProviderType,
			AccessToken:  res.AccessToken,
			RefreshToken: res.RefreshToken,
			Scope:        res.Scope,
			ExpiresAt:    res.TokenExpiry,
		})
	}
	return &u, nil
}

// CreateSession issues a new HttpOnly session cookie and caches it in L1/L2.
func (m *Manager) CreateSession(ctx context.Context, w http.ResponseWriter, u store.User) (string, error) {
	tok, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	ttlHours := m.cfg.SessionTTLHours
	if ttlHours <= 0 {
		ttlHours = 24
	}
	exp := time.Now().UTC().Add(time.Duration(ttlHours) * time.Hour)
	if err := m.store.CreateSession(ctx, store.Session{
		Token:     tok,
		UserID:    u.ID,
		ExpiresAt: exp,
	}); err != nil {
		return "", err
	}
	m.putSession(tok, u, exp)
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    tok,
		Path:     "/",
		Expires:  exp,
		HttpOnly: true,
		Secure:   m.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	return tok, nil
}

// ClearSession logs out the current session cookie.
func (m *Manager) ClearSession(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		if _, loaded := m.sessions.LoadAndDelete(c.Value); loaded {
			m.sessionCount.Add(-1)
		}
		_ = m.store.DeleteSession(ctx, c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   m.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// CurrentUser resolves the authenticated user from cookie (or returns synthetic local admin when auth is disabled).
func (m *Manager) CurrentUser(r *http.Request) *store.User {
	if !m.cfg.Enabled {
		return &store.User{
			ID:           0,
			Email:        "admin@local",
			Name:         "Local Admin (Auth Disabled)",
			Role:         store.RoleAdmin,
			AuthProvider: "none",
			Active:       true,
		}
	}
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	tok := c.Value
	now := time.Now().UTC()
	if raw, ok := m.sessions.Load(tok); ok {
		cs := raw.(*cachedSession)
		if now.Before(cs.expiresAt) {
			u := cs.user
			return &u
		}
		if _, loaded := m.sessions.LoadAndDelete(tok); loaded {
			m.sessionCount.Add(-1)
		}
	}
	sess, u, err := m.store.GetSessionWithUser(r.Context(), tok)
	if err != nil || sess == nil || u == nil {
		return nil
	}
	m.putSession(tok, *u, sess.ExpiresAt)
	return u
}

func (m *Manager) putSession(tok string, u store.User, exp time.Time) {
	if m.sessionCount.Load() >= maxCachedSessions {
		now := time.Now().UTC()
		m.sessions.Range(func(k, v any) bool {
			if !now.Before(v.(*cachedSession).expiresAt) {
				if _, loaded := m.sessions.LoadAndDelete(k); loaded {
					m.sessionCount.Add(-1)
				}
			}
			return true
		})
		if m.sessionCount.Load() >= maxCachedSessions {
			m.sessions.Clear()
			m.sessionCount.Store(0)
		}
	}
	if _, existed := m.sessions.Swap(tok, &cachedSession{user: u, expiresAt: exp}); !existed {
		m.sessionCount.Add(1)
	}
}

// InvalidateUserSessions evicts cached sessions for a user (e.g. after role change or deactivation).
func (m *Manager) InvalidateUserSessions(userID int64) {
	m.sessions.Range(func(k, v any) bool {
		if v.(*cachedSession).user.ID == userID {
			if _, loaded := m.sessions.LoadAndDelete(k); loaded {
				m.sessionCount.Add(-1)
			}
		}
		return true
	})
}

// RequireAuth middleware ensures a valid teacher or admin session.
func (m *Manager) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := m.CurrentUser(r)
		if u == nil {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"authentication required"}`))
				return
			}
			http.Redirect(w, r, "/login.html", http.StatusFound)
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, *u)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireAdmin middleware ensures the authenticated user holds the global admin role.
func (m *Manager) RequireAdmin(next http.Handler) http.Handler {
	return m.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok || u.Role != store.RoleAdmin {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"administrator role required"}`))
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func UserFromContext(ctx context.Context) (store.User, bool) {
	u, ok := ctx.Value(ctxKey{}).(store.User)
	return u, ok
}
