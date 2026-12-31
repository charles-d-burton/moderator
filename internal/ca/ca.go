package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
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
	host   string
	respCh chan certResult
}

type certMinted struct {
	host      string
	cert      *tls.Certificate
	expiresAt time.Time
	err       error
}

// Authority holds the School Root CA and mints/caches per-host leaf TLS certs.
// Fast-path hits read directly from Go's lock-free HashTrieMap-backed sync.Map
// with zero channel hops; cache misses coalesce via a CSP actor goroutine.
type Authority struct {
	rootCert  *x509.Certificate
	rootKey   *ecdsa.PrivateKey
	certPEM   []byte
	cache     sync.Map // host (string) -> *cachedCert (lock-free HashTrieMap in Go 1.24+)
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

// runMintCoordinator coalesces concurrent leaf-cert minting for the same host via channels.
func (a *Authority) runMintCoordinator() {
	inFlight := make(map[string][]chan certResult)
	doneCh := make(chan certMinted, 32)

	for {
		select {
		case req := <-a.reqCh:
			if v, ok := a.cache.Load(req.host); ok {
				c := v.(*cachedCert)
				if time.Now().UTC().Before(c.expiresAt.Add(-1 * time.Hour)) {
					req.respCh <- certResult{cert: c.tlsCert}
					continue
				}
			}
			waiters, pending := inFlight[req.host]
			inFlight[req.host] = append(waiters, req.respCh)
			if !pending {
				host := req.host
				go func() {
					cert, exp, err := a.mintLeaf(host)
					doneCh <- certMinted{host: host, cert: cert, expiresAt: exp, err: err}
				}()
			}

		case minted := <-doneCh:
			if minted.err == nil {
				if a.cacheSize.Load() > 4096 {
					a.cache.Clear()
					a.cacheSize.Store(0)
				}
				if _, existed := a.cache.Swap(minted.host, &cachedCert{
					tlsCert:   minted.cert,
					expiresAt: minted.expiresAt,
				}); !existed {
					a.cacheSize.Add(1)
				}
			}
			for _, ch := range inFlight[minted.host] {
				ch <- certResult{cert: minted.cert, err: minted.err}
			}
			delete(inFlight, minted.host)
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

// CertPEM returns the PEM-encoded Root CA certificate for client installation.
func (a *Authority) CertPEM() []byte {
	out := make([]byte, len(a.certPEM))
	copy(out, a.certPEM)
	return out
}

// RootCert returns the parsed x509 Root CA certificate.
func (a *Authority) RootCert() *x509.Certificate {
	return a.rootCert
}

// CertForHost returns a cached or freshly minted leaf TLS certificate for host.
// Cache hits are completely lock-free via sync.Map (HashTrieMap).
func (a *Authority) CertForHost(host string) (*tls.Certificate, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		host = "localhost"
	}

	// Lock-free HashTrieMap fast path.
	if v, ok := a.cache.Load(host); ok {
		c := v.(*cachedCert)
		if time.Now().UTC().Before(c.expiresAt.Add(-1 * time.Hour)) {
			return c.tlsCert, nil
		}
	}

	respCh := make(chan certResult, 1)
	a.reqCh <- certRequest{host: host, respCh: respCh}
	res := <-respCh
	return res.cert, res.err
}

func (a *Authority) mintLeaf(host string) (*tls.Certificate, time.Time, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	now := time.Now().UTC()
	expires := now.Add(7 * 24 * time.Hour)

	org := "School District Web Moderator"
	if len(a.rootCert.Subject.Organization) > 0 {
		org = a.rootCert.Subject.Organization[0]
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{org},
			CommonName:   host,
		},
		NotBefore:             now.Add(-10 * time.Minute),
		NotAfter:              expires,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.rootCert, &leafKey.PublicKey, a.rootKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{der, a.rootCert.Raw},
		PrivateKey:  leafKey,
	}, expires, nil
}

// TLSConfig returns a tls.Config that mints leaf certificates on-the-fly for any SNI.
func (a *Authority) TLSConfig(fallbackHost string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			h := hello.ServerName
			if h == "" {
				h = fallbackHost
			}
			return a.CertForHost(h)
		},
	}
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
