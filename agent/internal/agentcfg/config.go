package agentcfg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config configures the standalone Moderator endpoint agent daemon.
// It shares zero code with the Moderator server.
type Config struct {
	DataDir          string `yaml:"data_dir"`
	StatusSocketPath string `yaml:"status_socket_path"` // Unix socket (Linux/macOS) for unprivileged tray app
	StatusHTTPAddr   string `yaml:"status_http_addr"`   // Loopback fallback (Windows / dev), e.g. "127.0.0.1:41900"
	PortalURL        string `yaml:"portal_url"`         // Central Moderator server URL (e.g. https://moderator.school.edu)
	EnrollToken      string `yaml:"enroll_token,omitempty"` // Pre-baked MDM token for automatic zero-touch first-boot enrollment
	AutoInstallCA    bool   `yaml:"auto_install_ca"`    // Automatically install School Root CA into OS trust store on enrollment
	StudentEmail     string `yaml:"student_email"`
	StudentName      string `yaml:"student_name,omitempty"`
	DeviceName       string `yaml:"device_name"`

	Tunnel TunnelConfig `yaml:"tunnel"`
}

type TunnelConfig struct {
	InterfaceName    string `yaml:"interface_name"`           // Linux: mod0, macOS: utun, Windows: Moderator
	PrivateKeyBase64 string `yaml:"private_key_base64"`       // Auto-generated & saved if empty
	PublicKeyBase64  string `yaml:"public_key_base64"`        // Derived from private key
	AddressCIDR      string `yaml:"address_cidr"`             // Assigned fixed IPv4 student tunnel IP, e.g. 10.100.0.42/32
	AddressCIDR6     string `yaml:"address_cidr6,omitempty"`  // Assigned fixed IPv6 ULA student tunnel IP, e.g. fd00:100::0:42/128
	DNSServer        string `yaml:"dns_server"`               // Gateway IPv4 DNS inside tunnel, e.g. 10.100.0.1
	DNSServer6       string `yaml:"dns_server6,omitempty"`    // Gateway IPv6 DNS inside tunnel, e.g. fd00:100::1
	MTU              int    `yaml:"mtu"`                      // Default 1420
	GatewayPublicKey string `yaml:"gateway_public_key"`       // Base64 WireGuard public key of Moderator Linux gateway
	GatewayEndpoint  string `yaml:"gateway_endpoint"`         // host:port (e.g. gateway.school.edu:51820 or [2001:db8::1]:51820)
	KeepaliveSecs    int    `yaml:"keepalive_secs"`           // Default 25s (keeps NAT traversal alive at home)
	ManageRoutes     bool   `yaml:"manage_routes"`            // Automatically configure dual-stack split-default routes + gateway bypass
}

func Default() *Config {
	dataDir := "/var/lib/moderator-agent"
	sockPath := "/run/moderator-agent/status.sock"
	iface := "mod0"
	switch runtime.GOOS {
	case "darwin":
		dataDir = "/Library/Application Support/ModeratorAgent"
		sockPath = "/var/run/moderator-agent.sock"
		iface = "utun"
	case "windows":
		dataDir = `C:\ProgramData\ModeratorAgent`
		sockPath = ""
		iface = "Moderator"
	}
	hostname, _ := os.Hostname()
	return &Config{
		DataDir:          dataDir,
		StatusSocketPath: sockPath,
		StatusHTTPAddr:   "127.0.0.1:41900",
		AutoInstallCA:    true,
		DeviceName:       hostname,
		Tunnel: TunnelConfig{
			InterfaceName: iface,
			MTU:           1420,
			KeepaliveSecs: 25,
			ManageRoutes:  true,
		},
	}
}

func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read agent config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse agent config %q: %w", path, err)
		}
	}
	if err := cfg.EnsureKeys(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// EnsureKeys generates a Curve25519 WireGuard keypair using Go stdlib crypto/ecdh if absent.
func (c *Config) EnsureKeys() error {
	if strings.TrimSpace(c.Tunnel.PrivateKeyBase64) == "" {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("generate X25519 key: %w", err)
		}
		c.Tunnel.PrivateKeyBase64 = base64.StdEncoding.EncodeToString(key.Bytes())
		c.Tunnel.PublicKeyBase64 = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
		return nil
	}
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.Tunnel.PrivateKeyBase64))
	if err != nil {
		return fmt.Errorf("decode private_key_base64: %w", err)
	}
	key, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return fmt.Errorf("invalid X25519 private key: %w", err)
	}
	c.Tunnel.PublicKeyBase64 = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	return nil
}

// Base64KeyToHex converts a standard WireGuard base64 key into the hex encoding
// required by wireguard-go's UAPI IpcSet format.
func Base64KeyToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", fmt.Errorf("decode base64 key: %w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte Curve25519 key, got %d bytes", len(raw))
	}
	return hex.EncodeToString(raw), nil
}
