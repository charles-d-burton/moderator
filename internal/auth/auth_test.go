package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

func TestPBKDF2PasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("S3cur3-School-Pass!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword("S3cur3-School-Pass!", hash) {
		t.Fatalf("expected valid password to verify")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatalf("expected wrong password to fail verification")
	}
}

func TestOIDCAuthorizationCodePKCEAndJWKSVerification(t *testing.T) {
	// Generate RSA signing key for mock Okta/Entra/Google IdP.
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	const kid = "test-key-1"
	const clientID = "moderator-client-id"

	var expectedNonce string
	var expectedChallenge string

	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idp.URL,
				"authorization_endpoint": idp.URL + "/authorize",
				"token_endpoint":         idp.URL + "/token",
				"jwks_uri":               idp.URL + "/jwks",
			})
		case "/jwks":
			pub := &privKey.PublicKey
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA",
					"kid": kid,
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
				}},
			})
		case "/token":
			_ = r.ParseForm()
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if gotChallenge != expectedChallenge {
				http.Error(w, "PKCE challenge mismatch", http.StatusBadRequest)
				return
			}
			idToken := signTestRS256JWT(t, privKey, kid, map[string]any{
				"iss":    idp.URL,
				"sub":    "okta-user-123",
				"aud":    clientID,
				"exp":    time.Now().UTC().Add(time.Hour).Unix(),
				"nonce":  expectedNonce,
				"email":  "principal@school.edu",
				"name":   "Principal Skinner",
				"groups": []string{"IT-Admins", "Faculty"},
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-access-token",
				"id_token":     idToken,
				"expires_in":   3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	client := NewOIDCClient(config.AuthConfig{
		PublicBaseURL: "https://moderator.school.edu",
		OIDCProviders: []config.OIDCProvider{{
			ID:           "okta",
			Name:         "Okta",
			Type:         "okta",
			Enabled:      true,
			IssuerURL:    idp.URL,
			ClientID:     clientID,
			ClientSecret: "super-secret",
			RoleClaim:    "groups",
			AdminGroups:  []string{"IT-Admins"},
			DefaultRole:  "teacher",
		}},
	}, config.ClassroomConfig{})

	authURL, err := client.BeginAuth(context.Background(), "okta", "/dashboard")
	if err != nil {
		t.Fatalf("BeginAuth: %v", err)
	}
	u, _ := url.Parse(authURL)
	state := u.Query().Get("state")
	expectedNonce = u.Query().Get("nonce")
	expectedChallenge = u.Query().Get("code_challenge")
	if u.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("expected PKCE S256")
	}

	res, returnTo, err := client.CompleteAuth(context.Background(), "okta", "auth-code-xyz", state)
	if err != nil {
		t.Fatalf("CompleteAuth: %v", err)
	}
	if res.Email != "principal@school.edu" || res.Role != store.RoleAdmin {
		t.Fatalf("unexpected OIDC result: %+v", res)
	}
	if returnTo != "/dashboard" {
		t.Errorf("unexpected returnTo: %q", returnTo)
	}
}

func signTestRS256JWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("rsa sign: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}
