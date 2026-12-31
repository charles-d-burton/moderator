package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/charles-d-burton/moderator/internal/config"
	"github.com/charles-d-burton/moderator/internal/store"
)

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	fetchedAt             time.Time
}

type jwksCacheEntry struct {
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
}

type authChallenge struct {
	ProviderID   string
	CodeVerifier string
	Nonce        string
	ReturnTo     string
	ExpiresAt    time.Time
}

type OIDCResult struct {
	Email        string
	Name         string
	Subject      string
	Role         store.Role
	ProviderID   string
	ProviderType string
	AccessToken  string
	RefreshToken string
	Scope        string
	TokenExpiry  time.Time
}

// OIDCClient implements standard OpenID Connect Authorization Code + PKCE (S256)
// + JWKS RS256/ES256 ID Token verification for Google, Microsoft Entra ID, Okta,
// and any standard OIDC provider using lock-free sync.Map caches (zero mutexes).
type OIDCClient struct {
	publicBaseURL  string
	googleClassOn  bool
	providers      map[string]config.OIDCProvider
	httpClient     *http.Client
	discoveryCache sync.Map // issuer -> *oidcDiscovery
	jwksCache      sync.Map // jwksURI -> *jwksCacheEntry
	challenges     sync.Map // state -> *authChallenge
}

func NewOIDCClient(cfg config.AuthConfig, classroomCfg config.ClassroomConfig) *OIDCClient {
	provs := make(map[string]config.OIDCProvider)
	for _, p := range cfg.OIDCProviders {
		if !p.Enabled || p.ID == "" {
			continue
		}
		p = normalizeProvider(p, classroomCfg.GoogleEnabled)
		provs[p.ID] = p
	}
	return &OIDCClient{
		publicBaseURL: strings.TrimRight(cfg.PublicBaseURL, "/"),
		googleClassOn: classroomCfg.GoogleEnabled,
		providers:     provs,
		httpClient:    &http.Client{Timeout: 12 * time.Second},
	}
}

func normalizeProvider(p config.OIDCProvider, googleClassroom bool) config.OIDCProvider {
	p.Type = strings.ToLower(strings.TrimSpace(p.Type))
	if p.Type == "" {
		p.Type = "oidc"
	}
	if p.Name == "" {
		switch p.Type {
		case "google":
			p.Name = "Google Workspace"
		case "entra":
			p.Name = "Microsoft Entra ID"
		case "okta":
			p.Name = "Okta"
		default:
			p.Name = strings.ToUpper(p.ID)
		}
	}
	if p.IssuerURL == "" {
		switch p.Type {
		case "google":
			p.IssuerURL = "https://accounts.google.com"
		case "entra":
			tenant := p.TenantID
			if tenant == "" {
				tenant = "common"
			}
			p.IssuerURL = fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenant)
		}
	}
	if len(p.Scopes) == 0 {
		p.Scopes = []string{"openid", "profile", "email"}
		if p.Type == "google" && googleClassroom {
			p.Scopes = append(p.Scopes,
				"https://www.googleapis.com/auth/classroom.courses.readonly",
				"https://www.googleapis.com/auth/classroom.rosters.readonly",
				"https://www.googleapis.com/auth/classroom.profile.emails",
			)
		}
	}
	if p.RoleClaim == "" {
		if p.Type == "entra" {
			p.RoleClaim = "roles"
		} else {
			p.RoleClaim = "groups"
		}
	}
	if p.DefaultRole == "" {
		p.DefaultRole = string(store.RoleTeacher)
	}
	return p
}

// PublicProviderInfo is safe to expose on the login page.
type PublicProviderInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

func (c *OIDCClient) EnabledProviders() []PublicProviderInfo {
	out := make([]PublicProviderInfo, 0, len(c.providers))
	for _, p := range c.providers {
		out = append(out, PublicProviderInfo{ID: p.ID, Name: p.Name, Type: p.Type})
	}
	slices.SortFunc(out, func(a, b PublicProviderInfo) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (c *OIDCClient) redirectURI(providerID string) string {
	return fmt.Sprintf("%s/auth/oidc/%s/callback", c.publicBaseURL, url.PathEscape(providerID))
}

// BeginAuth constructs the OIDC authorization redirect URL with PKCE S256 + state + nonce.
func (c *OIDCClient) BeginAuth(ctx context.Context, providerID, returnTo string) (string, error) {
	p, ok := c.providers[providerID]
	if !ok {
		return "", fmt.Errorf("unknown or disabled OIDC provider %q", providerID)
	}
	disc, err := c.discover(ctx, p.IssuerURL)
	if err != nil {
		return "", err
	}

	state, err := RandomToken(24)
	if err != nil {
		return "", err
	}
	nonce, err := RandomToken(24)
	if err != nil {
		return "", err
	}
	verifier, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	c.challenges.Store(state, &authChallenge{
		ProviderID:   providerID,
		CodeVerifier: verifier,
		Nonce:        nonce,
		ReturnTo:     returnTo,
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
	})

	u, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", c.redirectURI(providerID))
	q.Set("scope", strings.Join(p.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if p.Type == "google" && c.googleClassOn {
		q.Set("access_type", "offline")
		q.Set("prompt", "consent")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CompleteAuth handles the OIDC callback, exchanges the code with PKCE, verifies
// the ID token signature & claims via JWKS, and maps groups/roles to Moderator RBAC.
func (c *OIDCClient) CompleteAuth(ctx context.Context, providerID, code, state string) (*OIDCResult, string, error) {
	p, ok := c.providers[providerID]
	if !ok {
		return nil, "", fmt.Errorf("unknown OIDC provider %q", providerID)
	}
	rawCh, loaded := c.challenges.LoadAndDelete(state)
	if !loaded {
		return nil, "", errors.New("invalid or expired OIDC state")
	}
	ch := rawCh.(*authChallenge)
	if ch.ProviderID != providerID || time.Now().UTC().After(ch.ExpiresAt) {
		return nil, "", errors.New("OIDC state mismatch or expired")
	}

	disc, err := c.discover(ctx, p.IssuerURL)
	if err != nil {
		return nil, "", err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.redirectURI(providerID))
	form.Set("client_id", p.ClientID)
	form.Set("code_verifier", ch.CodeVerifier)
	if p.ClientSecret != "" {
		form.Set("client_secret", p.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("token exchange failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("token endpoint HTTP %d: %s", resp.StatusCode, string(body))
	}

	var tok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		Scope        string `json:"scope"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, "", fmt.Errorf("decode token response: %w", err)
	}
	if tok.IDToken == "" {
		return nil, "", errors.New("OIDC provider did not return an id_token")
	}

	claims, err := c.verifyIDToken(ctx, disc, p, tok.IDToken, ch.Nonce)
	if err != nil {
		return nil, "", fmt.Errorf("verify id_token: %w", err)
	}

	// Merge userinfo claims if email or name missing from id_token.
	if stringClaim(claims, "email") == "" && disc.UserinfoEndpoint != "" && tok.AccessToken != "" {
		if ui, uerr := c.fetchUserinfo(ctx, disc.UserinfoEndpoint, tok.AccessToken); uerr == nil {
			for k, v := range ui {
				if _, exists := claims[k]; !exists {
					claims[k] = v
				}
			}
		}
	}

	email := strings.ToLower(strings.TrimSpace(stringClaim(claims, "email")))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(stringClaim(claims, "preferred_username")))
	}
	if email == "" {
		return nil, "", errors.New("OIDC claims missing email / preferred_username")
	}
	name := stringClaim(claims, "name")
	if name == "" {
		name = email
	}
	sub := stringClaim(claims, "sub")

	role, allowed := mapOIDCRole(p, email, claims)
	if !allowed {
		return nil, "", fmt.Errorf("user %s is not in an authorized admin or teacher group", email)
	}

	exp := time.Now().UTC().Add(time.Hour)
	if tok.ExpiresIn > 0 {
		exp = time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second)
	}

	return &OIDCResult{
		Email:        email,
		Name:         name,
		Subject:      sub,
		Role:         role,
		ProviderID:   p.ID,
		ProviderType: p.Type,
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		Scope:        tok.Scope,
		TokenExpiry:  exp,
	}, ch.ReturnTo, nil
}

func mapOIDCRole(p config.OIDCProvider, email string, claims map[string]any) (store.Role, bool) {
	for _, ae := range p.AdminEmails {
		if strings.EqualFold(strings.TrimSpace(ae), email) {
			return store.RoleAdmin, true
		}
	}
	groups := stringSliceClaim(claims, p.RoleClaim)
	// Also check fallback claim ("groups" / "roles") if RoleClaim returned empty.
	if len(groups) == 0 {
		if p.RoleClaim != "groups" {
			groups = stringSliceClaim(claims, "groups")
		}
		if len(groups) == 0 && p.RoleClaim != "roles" {
			groups = stringSliceClaim(claims, "roles")
		}
	}

	for _, g := range groups {
		for _, ag := range p.AdminGroups {
			if strings.EqualFold(g, ag) {
				return store.RoleAdmin, true
			}
		}
	}
	for _, g := range groups {
		for _, tg := range p.TeacherGroups {
			if strings.EqualFold(g, tg) {
				return store.RoleTeacher, true
			}
		}
	}
	switch strings.ToLower(p.DefaultRole) {
	case "admin":
		return store.RoleAdmin, true
	case "teacher":
		return store.RoleTeacher, true
	default:
		return "", false
	}
}

func (c *OIDCClient) discover(ctx context.Context, issuer string) (*oidcDiscovery, error) {
	issuer = strings.TrimRight(issuer, "/")
	if v, ok := c.discoveryCache.Load(issuer); ok {
		d := v.(*oidcDiscovery)
		if time.Since(d.fetchedAt) < time.Hour {
			return d, nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery %s: %w", issuer, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery HTTP %d from %s", resp.StatusCode, issuer)
	}
	var d oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&d); err != nil {
		return nil, err
	}
	d.fetchedAt = time.Now().UTC()
	c.discoveryCache.Store(issuer, &d)
	return &d, nil
}

func (c *OIDCClient) fetchUserinfo(ctx context.Context, endpoint, accessToken string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo HTTP %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func (c *OIDCClient) verifyIDToken(ctx context.Context, disc *oidcDiscovery, p config.OIDCProvider, jwtStr, expectedNonce string) (map[string]any, error) {
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}

	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, err
	}

	pubKey, err := c.lookupJWKSKey(ctx, disc.JWKSURI, hdr.Kid)
	if err != nil {
		return nil, err
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSignature(hdr.Alg, pubKey, signingInput, sigBytes); err != nil {
		return nil, err
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, err
	}

	// Validate standard OIDC claims: iss, aud, exp, nonce.
	iss := strings.TrimRight(stringClaim(claims, "iss"), "/")
	wantIss := strings.TrimRight(disc.Issuer, "/")
	if wantIss != "" && iss != wantIss {
		return nil, fmt.Errorf("issuer mismatch: got %q want %q", iss, wantIss)
	}
	if !audienceMatches(claims["aud"], p.ClientID) {
		return nil, errors.New("audience mismatch")
	}
	if expF, ok := claims["exp"].(float64); !ok || time.Now().UTC().Unix() > int64(expF)+30 {
		return nil, errors.New("id_token expired")
	}
	if expectedNonce != "" {
		if gotNonce := stringClaim(claims, "nonce"); gotNonce != expectedNonce {
			return nil, errors.New("nonce mismatch")
		}
	}
	return claims, nil
}

func (c *OIDCClient) lookupJWKSKey(ctx context.Context, jwksURI, kid string) (crypto.PublicKey, error) {
	if jwksURI == "" {
		return nil, errors.New("discovery document missing jwks_uri")
	}
	if v, ok := c.jwksCache.Load(jwksURI); ok {
		ent := v.(*jwksCacheEntry)
		if time.Since(ent.fetchedAt) < 15*time.Minute {
			if k, found := pickKey(ent.keys, kid); found {
				return k, nil
			}
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1024*1024)).Decode(&doc); err != nil {
		return nil, err
	}

	keys := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil {
				eVal := int(new(big.Int).SetBytes(eb).Int64())
				keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eVal}
			}
		case "EC":
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 == nil && err2 == nil && k.Crv == "P-256" {
				keys[k.Kid] = &ecdsa.PublicKey{
					Curve: elliptic.P256(),
					X:     new(big.Int).SetBytes(xb),
					Y:     new(big.Int).SetBytes(yb),
				}
			}
		}
	}
	c.jwksCache.Store(jwksURI, &jwksCacheEntry{keys: keys, fetchedAt: time.Now().UTC()})
	if k, found := pickKey(keys, kid); found {
		return k, nil
	}
	return nil, fmt.Errorf("JWKS key %q not found", kid)
}

func pickKey(keys map[string]crypto.PublicKey, kid string) (crypto.PublicKey, bool) {
	if kid != "" {
		if k, ok := keys[kid]; ok {
			return k, true
		}
	}
	if len(keys) == 1 {
		for _, k := range keys {
			return k, true
		}
	}
	return nil, false
}

func verifyJWTSignature(alg string, pub crypto.PublicKey, input, sig []byte) error {
	digest := sha256.Sum256(input)
	switch alg {
	case "RS256":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("expected RSA public key for RS256")
		}
		return rsa.VerifyPKCS1v15(rk, crypto.SHA256, digest[:], sig)
	case "ES256":
		ek, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("expected ECDSA public key for ES256")
		}
		if len(sig) != 64 {
			return errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ek, digest[:], r, s) {
			return errors.New("invalid ES256 signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported JWT signing algorithm %q", alg)
	}
}

func audienceMatches(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

func stringClaim(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func stringSliceClaim(m map[string]any, key string) []string {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
