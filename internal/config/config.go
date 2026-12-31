package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds the full runtime configuration for Moderator.
type Config struct {
	DataDir   string          `yaml:"data_dir"`
	EBPF      EBPFConfig      `yaml:"ebpf"`
	DNS       DNSConfig       `yaml:"dns"`
	Proxy     ProxyConfig     `yaml:"proxy"`
	CA        CAConfig        `yaml:"ca"`
	Blocklist BlocklistConfig `yaml:"blocklist"`
	Policy    PolicyConfig    `yaml:"policy"`
	AI        AIConfig        `yaml:"ai"`
	Dashboard DashboardConfig `yaml:"dashboard"`
}

type EBPFConfig struct {
	Enabled        bool   `yaml:"enabled"`
	Interface      string `yaml:"interface"`       // LAN-facing interface on Linux gateway (e.g. eth1)
	AttachXDP      bool   `yaml:"attach_xdp"`      // Attach XDP fast-drop filter
	AttachTC       bool   `yaml:"attach_tc"`       // Attach TC transparent proxy redirect & bypass filter
	ProxyMark      uint32 `yaml:"proxy_mark"`      // fwmark used by policy routing for TPROXY (default 0x1)
	RequireAttach  bool   `yaml:"require_attach"`  // Fail startup if eBPF cannot attach (false = graceful fallback)
	BlockIPOnDNS   bool   `yaml:"block_ip_on_dns"` // Push IPs resolved for blacklisted domains into blocked_ips map
	BypassTTLSecs  int    `yaml:"bypass_ttl_secs"` // TTL for whitelisted bypass IP entries
}

type DNSConfig struct {
	Enabled    bool     `yaml:"enabled"`
	ListenAddr string   `yaml:"listen_addr"` // e.g. ":5353" or ":53"
	Upstreams  []string `yaml:"upstreams"`   // e.g. ["1.1.1.1:53", "8.8.8.8:53"]
	SinkholeIP string   `yaml:"sinkhole_ip"` // Empty => NXDOMAIN, or e.g. "0.0.0.0"
}

type ProxyConfig struct {
	ExplicitAddr          string `yaml:"explicit_addr"`           // HTTP/HTTPS CONNECT proxy listen address (e.g. ":8080")
	TransparentHTTPAddr   string `yaml:"transparent_http_addr"`   // Linux TPROXY HTTP listen address (e.g. ":18080", empty to disable)
	TransparentHTTPSAddr  string `yaml:"transparent_https_addr"`  // Linux TPROXY HTTPS listen address (e.g. ":18443", empty to disable)
	MaxInspectBodyBytes   int64  `yaml:"max_inspect_body_bytes"`  // Max response bytes buffered for AI inspection (default 512KB)
	UpstreamTimeoutSecs   int    `yaml:"upstream_timeout_secs"`   // Timeout for upstream origin requests
	AllowSubresFromParent bool   `yaml:"allow_subres_from_parent"` // Allow non-blacklisted subresources (CSS/JS/img) when Referer page is allowed
	BlockPageReviewURL    string `yaml:"block_page_review_url"`   // Base URL of dashboard for review submissions
}

type CAConfig struct {
	CertPath     string `yaml:"cert_path"`
	KeyPath      string `yaml:"key_path"`
	Organization string `yaml:"organization"`
	CommonName   string `yaml:"common_name"`
	ValidDays    int    `yaml:"valid_days"`
}

type BlocklistConfig struct {
	SyncInterval string          `yaml:"sync_interval"` // Go duration, e.g. "6h"
	CacheDir     string          `yaml:"cache_dir"`
	Feeds        []BlocklistFeed `yaml:"feeds"`
}

type BlocklistFeed struct {
	Name    string `yaml:"name"`
	URL     string `yaml:"url"`
	Format  string `yaml:"format"` // auto, domains, hosts, wildcard, abp
	Enabled bool   `yaml:"enabled"`
}

type PolicyConfig struct {
	DefaultCacheTTL        string   `yaml:"default_cache_ttl"`        // e.g. "24h"
	BlockedCacheTTL        string   `yaml:"blocked_cache_ttl"`        // e.g. "6h"
	FailClosed             bool     `yaml:"fail_closed"`              // If AI inspection fails, block (true) or allow (false)
	MinConfidenceToAllow   float64  `yaml:"min_confidence_to_allow"`  // Minimum AI confidence [0..1] to allow a page
	InitialWhitelist       []string `yaml:"initial_whitelist"`        // Seeded into DB on first run
	InitialBlacklist       []string `yaml:"initial_blacklist"`        // Seeded into DB on first run
	InitialBypassDomains   []string `yaml:"initial_bypass_domains"`   // Domains that bypass MITM TLS (e.g., OCSP, school SSO/MDM)
}

type AIConfig struct {
	Provider       string            `yaml:"provider"`        // openai, ollama, anthropic, gemini, heuristic
	Model          string            `yaml:"model"`           // e.g. gpt-4o-mini, llama3.2, claude-3-5-haiku-latest, gemini-2.5-flash
	Endpoint       string            `yaml:"endpoint"`        // Custom base URL (OpenAI-compatible / Ollama / vLLM)
	APIKey         string            `yaml:"api_key"`         // Literal key or overridden by env var
	APIKeyEnv      string            `yaml:"api_key_env"`     // Env var name holding API key (e.g. OPENAI_API_KEY)
	TimeoutSecs    int               `yaml:"timeout_secs"`    // Per-inspection timeout
	MaxContentChars int              `yaml:"max_content_chars"` // Max extracted page text sent to the AI
	GradeLevel     string            `yaml:"grade_level"`     // e.g. "K-12", "Middle School (6-8)", "High School (9-12)"
	AllowedTopics  []string          `yaml:"allowed_topics"`
	BlockedTopics  []string          `yaml:"blocked_topics"`
	CustomPrompt   string            `yaml:"custom_prompt"`
	ExtraHeaders   map[string]string `yaml:"extra_headers"`
}

type DashboardConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"` // e.g. ":9090"
	Username   string `yaml:"username"`    // Optional basic auth username
	Password   string `yaml:"password"`    // Optional basic auth password (or MODERATOR_ADMIN_PASSWORD env)
}

// Default returns a ready-to-run configuration with sensible defaults for schools.
func Default() *Config {
	return &Config{
		DataDir: "./data",
		EBPF: EBPFConfig{
			Enabled:       false,
			Interface:     "eth0",
			AttachXDP:     true,
			AttachTC:      true,
			ProxyMark:     1,
			RequireAttach: false,
			BlockIPOnDNS:  false,
			BypassTTLSecs: 300,
		},
		DNS: DNSConfig{
			Enabled:    true,
			ListenAddr: ":5353",
			Upstreams:  []string{"1.1.1.1:53", "9.9.9.9:53"},
			SinkholeIP: "",
		},
		Proxy: ProxyConfig{
			ExplicitAddr:          ":8080",
			TransparentHTTPAddr:   "",
			TransparentHTTPSAddr:  "",
			MaxInspectBodyBytes:   512 * 1024,
			UpstreamTimeoutSecs:   20,
			AllowSubresFromParent: true,
			BlockPageReviewURL:    "http://localhost:9090",
		},
		CA: CAConfig{
			CertPath:     "./data/ca/moderator-ca.crt",
			KeyPath:      "./data/ca/moderator-ca.key",
			Organization: "School District Web Moderator",
			CommonName:   "Moderator School Inspection Root CA",
			ValidDays:    3650,
		},
		Blocklist: BlocklistConfig{
			SyncInterval: "6h",
			CacheDir:     "./data/blocklists",
			Feeds: []BlocklistFeed{
				{
					Name:    "hagezi-pro",
					URL:     "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt",
					Format:  "domains",
					Enabled: true,
				},
				{
					Name:    "hagezi-tif",
					URL:     "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt",
					Format:  "domains",
					Enabled: true,
				},
			},
		},
		Policy: PolicyConfig{
			DefaultCacheTTL:      "24h",
			BlockedCacheTTL:      "6h",
			FailClosed:           true,
			MinConfidenceToAllow: 0.65,
			InitialWhitelist: []string{
				"wikipedia.org",
				"wikimedia.org",
				"khanacademy.org",
				"britannica.com",
				"scholar.google.com",
				"arxiv.org",
				"ncbi.nlm.nih.gov",
				"nasa.gov",
				"loc.gov",
				"pbslearningmedia.org",
			},
			InitialBlacklist: []string{},
			InitialBypassDomains: []string{
				"ocsp.digicert.com",
				"ocsp.pki.goog",
				"crl.microsoft.com",
			},
		},
		AI: AIConfig{
			Provider:        "heuristic",
			Model:           "gpt-4o-mini",
			Endpoint:        "",
			APIKeyEnv:       "MODERATOR_AI_API_KEY",
			TimeoutSecs:     15,
			MaxContentChars: 6000,
			GradeLevel:      "K-12",
			AllowedTopics: []string{
				"news and journalism",
				"academic and scholarly articles",
				"educational tutorials and reference material",
				"non-malicious source code, documentation, and technical Q&A",
				"educational videos, lectures, and documentaries",
				"government, museum, library, and scientific data",
			},
			BlockedTopics: []string{
				"adult/explicit sexual content",
				"malware, phishing, hacking tools, and proxy/VPN bypass sites",
				"gambling, illegal drugs, weapons sales, and self-harm",
				"hate speech, graphic violence, and harassment",
				"purely recreational gaming, social media feeds, and non-educational distractions",
			},
		},
		Dashboard: DashboardConfig{
			Enabled:    true,
			ListenAddr: ":9090",
			Username:   "teacher",
			Password:   "",
		},
	}
}

// Load reads YAML configuration from path and merges onto defaults.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		applyEnv(cfg)
		return cfg, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	applyEnv(cfg)
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if cfg.AI.APIKey == "" && cfg.AI.APIKeyEnv != "" {
		if v := os.Getenv(cfg.AI.APIKeyEnv); v != "" {
			cfg.AI.APIKey = v
		}
	}
	if cfg.AI.APIKey == "" {
		for _, k := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"} {
			if v := os.Getenv(k); v != "" {
				if (k == "OPENAI_API_KEY" && cfg.AI.Provider == "openai") ||
					(k == "ANTHROPIC_API_KEY" && cfg.AI.Provider == "anthropic") ||
					(k == "GEMINI_API_KEY" && cfg.AI.Provider == "gemini") {
					cfg.AI.APIKey = v
					break
				}
			}
		}
	}
	if v := os.Getenv("MODERATOR_ADMIN_PASSWORD"); v != "" {
		cfg.Dashboard.Password = v
	}
}

func (c *PolicyConfig) DefaultCacheDuration() time.Duration {
	d, err := time.ParseDuration(c.DefaultCacheTTL)
	if err != nil || d <= 0 {
		return 24 * time.Hour
	}
	return d
}

func (c *PolicyConfig) BlockedCacheDuration() time.Duration {
	d, err := time.ParseDuration(c.BlockedCacheTTL)
	if err != nil || d <= 0 {
		return 6 * time.Hour
	}
	return d
}

func (c *BlocklistConfig) SyncDuration() time.Duration {
	d, err := time.ParseDuration(c.SyncInterval)
	if err != nil || d <= 0 {
		return 6 * time.Hour
	}
	return d
}
