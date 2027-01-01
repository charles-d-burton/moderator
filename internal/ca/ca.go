package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charles-d-burton/moderator/internal/config"
)

type cachedCert struct {
	tlsCert   *tls.Certificate
	expiresAt time.Time
}

type certResult struct {
	cert *tls.Certificate
	err  error
}

type certRequest struct {
	cacheKey     string
	host         string
	upstreamLeaf *x509.Certificate
	respCh       chan certResult
}

type certMinted struct {
	cacheKey  string
	cert      *tls.Certificate
	expiresAt time.Time
	err       error
}

// Authority holds the School Root CA and mints/caches per-host leaf TLS certs
// mirroring far-end certificate SANs, organization, and validity windows.
// Fast-path hits read directly from Go's lock-free HashTrieMap-backed sync.Map;
// cache misses coalesce via a CSP channel coordinator (zero mutexes).
type Authority struct {
	rootCert  *x509.Certificate
	rootKey   *ecdsa.PrivateKey
	certPEM   []byte
	cache     sync.Map // cacheKey -> *cachedCert
	cacheSize atomic.Int64
	reqCh     chan certRequest
}

// LoadOrCreate loads an existing Root CA from disk, or generates and saves a new one.
func LoadOrCreate(cfg config.CAConfig) (*Authority, error) {
	if cfg.CertPath != "" && cfg.KeyPath != "" {
		if _, err := os.Stat(cfg.CertPath); err == nil {
			if _, kerr := os.Stat(cfg.KeyPath); kerr == nil {
				return loadFromDisk(cfg.CertPath, cfg.KeyPath)
			}
		}
	}

	auth, keyPEM, err := generateRoot(cfg)
	if err != nil {
		return nil, err
	}

	if cfg.CertPath != "" && cfg.KeyPath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.CertPath), 0o755); err != nil {
			return nil, fmt.Errorf("create CA dir: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(cfg.KeyPath), 0o755); err != nil {
			return nil, fmt.Errorf("create CA key dir: %w", err)
		}
		if err := os.WriteFile(cfg.CertPath, auth.certPEM, 0o644); err != nil {
			return nil, fmt.Errorf("write CA cert: %w", err)
		}
		if err := os.WriteFile(cfg.KeyPath, keyPEM, 0o600); err != nil {
			return nil, fmt.Errorf("write CA key: %w", err)
		}
	}

	return auth, nil
}

// LoadFromPEM constructs an Authority from in-memory PEM-encoded certificate and private key
// (used when sharing a single School Root CA across multiple servers via Postgres/MySQL).
func LoadFromPEM(certPEM, keyPEM []byte) (*Authority, error) {
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil {
		return nil, fmt.Errorf("failed decoding CA cert PEM")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, fmt.Errorf("failed decoding CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		anyKey, pkErr := x509.ParsePKCS8PrivateKey(kBlock.Bytes)
		if pkErr != nil {
			return nil, fmt.Errorf("parse CA key: %w", err)
		}
		ecKey, ok := anyKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("CA private key is not ECDSA")
		}
		key = ecKey
	}
	return newAuthority(cert, key, certPEM), nil
}

// KeyPEM returns the PEM-encoded ECDSA private key for persisting in a shared district database.
func (a *Authority) KeyPEM() ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(a.rootKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func newAuthority(cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM []byte) *Authority {
	a := &Authority{
		rootCert: cert,
		rootKey:  key,
		certPEM:  certPEM,
		reqCh:    make(chan certRequest, 64),
	}
	go a.runMintCoordinator()
	return a
}

func (a *Authority) runMintCoordinator() {
	inFlight := make(map[string][]chan certResult)
	doneCh := make(chan certMinted, 32)

	for {
		select {
		case req := <-a.reqCh:
			if v, ok := a.cache.Load(req.cacheKey); ok {
				c := v.(*cachedCert)
				if time.Now().UTC().Before(c.expiresAt.Add(-30 * time.Minute)) {
					req.respCh <- certResult{cert: c.tlsCert}
					continue
				}
			}
			waiters, pending := inFlight[req.cacheKey]
			inFlight[req.cacheKey] = append(waiters, req.respCh)
			if !pending {
				key := req.cacheKey
				host := req.host
				leaf := req.upstreamLeaf
				go func() {
					cert, exp, err := a.mintLeaf(host, leaf)
					doneCh <- certMinted{cacheKey: key, cert: cert, expiresAt: exp, err: err}
				}()
			}

		case minted := <-doneCh:
			if minted.err == nil {
				if a.cacheSize.Load() > 4096 {
					a.cache.Clear()
					a.cacheSize.Store(0)
				}
				if _, existed := a.cache.Swap(minted.cacheKey, &cachedCert{
					tlsCert:   minted.cert,
					expiresAt: minted.expiresAt,
				}); !existed {
					a.cacheSize.Add(1)
				}
			}
			for _, ch := range inFlight[minted.cacheKey] {
				ch <- certResult{cert: minted.cert, err: minted.err}
			}
			delete(inFlight, minted.cacheKey)
		}
	}
}

func loadFromDisk(certPath, keyPath string) (*Authority, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("invalid CA cert PEM in %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}

	kblock, _ := pem.Decode(keyPEM)
	if kblock == nil {
		return nil, fmt.Errorf("invalid CA key PEM in %s", keyPath)
	}
	key, err := x509.ParseECPrivateKey(kblock.Bytes)
	if err != nil {
		parsed, err2 := x509.ParsePKCS8PrivateKey(kblock.Bytes)
		if err2 != nil {
			return nil, fmt.Errorf("parse CA private key: %w", err)
		}
		ecKey, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("CA private key is not ECDSA")
		}
		key = ecKey
	}

	return newAuthority(cert, key, certPEM), nil
}

func generateRoot(cfg config.CAConfig) (*Authority, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski := subjectKeyID(&key.PublicKey)

	org := cfg.Organization
	if org == "" {
		org = "School District Web Moderator"
	}
	cn := cfg.CommonName
	if cn == "" {
		cn = "Moderator School Inspection Root CA"
	}
	validDays := cfg.ValidDays
	if validDays <= 0 {
		validDays = 3650
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{org},
			CommonName:   cn,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          ski,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA cert: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return newAuthority(parsed, key, certPEM), keyPEM, nil
}

func (a *Authority) CertPEM() []byte {
	out := make([]byte, len(a.certPEM))
	copy(out, a.certPEM)
	return out
}

func (a *Authority) RootCert() *x509.Certificate {
	return a.rootCert
}

// CertForHost returns a cached or freshly minted leaf TLS certificate for host.
func (a *Authority) CertForHost(host string) (*tls.Certificate, error) {
	return a.CertForHostFromUpstream(host, nil)
}

// CertForHostFromUpstream mirrors the verified far-end server certificate's SANs,
// organization, and validity window onto a leaf cert signed by the School Root CA.
func (a *Authority) CertForHostFromUpstream(host string, upstreamLeaf *x509.Certificate) (*tls.Certificate, error) {
	host = cleanHost(host)
	cacheKey := host
	if upstreamLeaf != nil && len(upstreamLeaf.Raw) > 0 {
		sum := sha256.Sum256(upstreamLeaf.Raw)
		cacheKey = host + ":" + hex.EncodeToString(sum[:8])
	}

	if v, ok := a.cache.Load(cacheKey); ok {
		c := v.(*cachedCert)
		if time.Now().UTC().Before(c.expiresAt.Add(-30 * time.Minute)) {
			return c.tlsCert, nil
		}
	}

	respCh := make(chan certResult, 1)
	a.reqCh <- certRequest{
		cacheKey:     cacheKey,
		host:         host,
		upstreamLeaf: upstreamLeaf,
		respCh:       respCh,
	}
	res := <-respCh
	return res.cert, res.err
}

func (a *Authority) mintLeaf(host string, upstreamLeaf *x509.Certificate) (*tls.Certificate, time.Time, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}

	now := time.Now().UTC()
	notBefore := now.Add(-10 * time.Minute)
	// Stay comfortably under Apple/Chrome 398-day max leaf lifetime.
	notAfter := now.Add(30 * 24 * time.Hour)

	org := []string{"School District Web Moderator"}
	if len(a.rootCert.Subject.Organization) > 0 {
		org = a.rootCert.Subject.Organization
	}

	var dnsNames []string
	var ipAddrs []net.IP
	cn := host

	if upstreamLeaf != nil {
		if len(upstreamLeaf.Subject.Organization) > 0 {
			org = upstreamLeaf.Subject.Organization
		}
		if upstreamLeaf.Subject.CommonName != "" {
			cn = upstreamLeaf.Subject.CommonName
		}
		// Clamp validity so we NEVER exceed the far-end cert's real lifetime.
		if upstreamLeaf.NotBefore.After(notBefore) && upstreamLeaf.NotBefore.Before(now.Add(5*time.Minute)) {
			notBefore = upstreamLeaf.NotBefore
		}
		if upstreamLeaf.NotAfter.Before(notAfter) && upstreamLeaf.NotAfter.After(now) {
			notAfter = upstreamLeaf.NotAfter
		}
		dnsNames = slices.Clone(upstreamLeaf.DNSNames)
		ipAddrs = slices.Clone(upstreamLeaf.IPAddresses)
	}

	if ip := net.ParseIP(host); ip != nil {
		if !containsIP(ipAddrs, ip) {
			ipAddrs = append(ipAddrs, ip)
		}
	} else {
		if !slices.Contains(dnsNames, host) {
			dnsNames = append(dnsNames, host)
		}
	}

	aki := a.rootCert.SubjectKeyId
	if len(aki) == 0 {
		aki = subjectKeyID(a.rootCert.PublicKey)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: org,
			CommonName:   cn,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		// RFC 5280 / TLS 1.3: ECDSA leaf certs MUST use DigitalSignature (not KeyEncipherment).
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          subjectKeyID(&leafKey.PublicKey),
		AuthorityKeyId:        aki,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.rootCert, &leafKey.PublicKey, a.rootKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{der, a.rootCert.Raw},
		PrivateKey:  leafKey,
	}, notAfter, nil
}

// TLSConfigForUpstream returns a TLS 1.2/1.3 server config presenting a leaf cert
// mirrored from the verified upstream certificate, cleanly negotiating HTTP/1.1 inside TLS 1.3.
func (a *Authority) TLSConfigForUpstream(fallbackHost string, upstreamLeaf *x509.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true, // Prevent TLS 1.3 0-RTT early-data handshake failures on reconnect
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			h := hello.ServerName
			if h == "" {
				h = fallbackHost
			}
			return a.CertForHostFromUpstream(h, upstreamLeaf)
		},
	}
}

// TLSConfig returns a tls.Config that mints leaf certificates on-the-fly for any SNI.
func (a *Authority) TLSConfig(fallbackHost string) *tls.Config {
	return a.TLSConfigForUpstream(fallbackHost, nil)
}

func cleanHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "localhost"
	}
	return host
}

func containsIP(list []net.IP, target net.IP) bool {
	for _, ip := range list {
		if ip.Equal(target) {
			return true
		}
	}
	return false
}

func subjectKeyID(pub any) []byte {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	sum := sha1.Sum(spki)
	return sum[:]
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
