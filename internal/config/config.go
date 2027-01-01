package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds the full runtime configuration for Moderator.
// Almost every field is optional: Config.Resolve() automatically detects
// paths, LAN URL, DNS upstreams, gateway NIC, and AI provider at startup.
type Config struct {
	DataDir   string             `yaml:"data_dir"`
	PublicURL string             `yaml:"public_url"` // Optional external URL for SSO callbacks & block-page review links (auto-detected if omitted)
	Database  DatabaseConfig     `yaml:"database"`   // Optional shared DB (postgres / mysql) for multi-server HA; defaults to local SQLite
	EBPF      EBPFConfig         `yaml:"ebpf"`
	DNS       DNSConfig          `yaml:"dns"`
	Proxy     ProxyConfig        `yaml:"proxy"`
	CA        CAConfig           `yaml:"ca"`
	Blocklist BlocklistConfig    `yaml:"blocklist"`
	Policy    PolicyConfig       `yaml:"policy"`
	AI        AIConfig           `yaml:"ai"`
	Auth      AuthConfig         `yaml:"auth"`
	Classroom ClassroomConfig    `yaml:"classroom"`
	Agents    AgentGatewayConfig `yaml:"agents"`
	Dashboard DashboardConfig    `yaml:"dashboard"`
}

// DatabaseConfig configures the backing database. Omit for zero-config single-node
// SQLite, or set dsn (or MODERATOR_DATABASE_URL) to a PostgreSQL / CockroachDB /
// MySQL / MariaDB URL to run multiple Moderator servers simultaneously.
type DatabaseConfig struct {
	Driver              string `yaml:"driver"`                 // Optional: auto, sqlite, postgres, mysql
	DSN                 string `yaml:"dsn"`                    // postgres://..., mysql://..., or empty for local SQLite
	MaxOpenConns        int    `yaml:"max_open_conns"`         // Connection pool cap for Postgres/MySQL (default 25)
	MaxIdleConns        int    `yaml:"max_idle_conns"`         // Idle pool size for Postgres/MySQL (default 10)
	ConnMaxLifetimeSecs int    `yaml:"conn_max_lifetime_secs"` // Connection max lifetime in seconds (default 300)
	ClusterSyncSecs     int    `yaml:"cluster_sync_secs"`      // Cross-node rule/student/peer refresh interval on shared DB (default 15s)
}

// AgentGatewayConfig configures optional endpoint agent enrollment (Option A:
// standalone WireGuard/TUN student agents tunneling into this Linux eBPF gateway).
type AgentGatewayConfig struct {
	EnrollToken       string `yaml:"enroll_token"`         // MDM enrollment secret (or MODERATOR_ENROLL_TOKEN env)
	GatewayPublicKey  string `yaml:"gateway_public_key"`   // WireGuard public key of wg0 on this gateway
	GatewayEndpoint   string `yaml:"gateway_endpoint"`     // Public host:port of wg0, e.g. gateway.school.edu:51820
	GatewayTunnelIP   string `yaml:"gateway_tunnel_ip"`    // Default 10.100.0.1 (IPv4 tunnel DNS & gateway IP)
	GatewayTunnelIPv6 string `yaml:"gateway_tunnel_ipv6"`  // Default fd00:100::1 (IPv6 ULA tunnel DNS & gateway IP)
	WGInterface       string `yaml:"wg_interface"`         // Default "wg0" (auto-runs `wg set` when available)
}

// PortRule controls a specific TCP/UDP destination port in the eBPF kernel fast-path.
type PortRule struct {
	Proto  string `yaml:"proto" json:"proto"`   // "tcp", "udp", or "any"
	Port   uint16 `yaml:"port" json:"port"`     // 1..65535
	Action string `yaml:"action" json:"action"` // "allow" or "block"
	Notes  string `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// TrafficPolicy defines kernel-enforced controls for every traffic class routed
// through the Moderator gateway (HTTP, HTTPS, QUIC, External DNS/DoT, and all other ports).
type TrafficPolicy struct {
	HTTPMode           string     `yaml:"http_mode" json:"http_mode"`                       // inspect | allow | block
	HTTPSMode          string     `yaml:"https_mode" json:"https_mode"`                     // inspect | allow
	QUICMode           string     `yaml:"quic_mode" json:"quic_mode"`                       // inspect | block | passthrough
	BlockExternalDNS   bool       `yaml:"block_external_dns" json:"block_external_dns"`     // Block non-gateway UDP/TCP 53 & TCP 853 (DoT)
	DefaultOtherAction string     `yaml:"default_other_action" json:"default_other_action"` // allow | block (all other non-web ports)
	PortRules          []PortRule `yaml:"port_rules" json:"port_rules"`                     // Explicit per-port allow/block overrides
}

type EBPFConfig struct {
	Enabled       bool          `yaml:"enabled"`
	Interface     string        `yaml:"interface"`       // LAN-facing interface on Linux gateway (e.g. eth1, wg0)
	AttachXDP     bool          `yaml:"attach_xdp"`      // Attach XDP fast-drop filter
	AttachTC      bool          `yaml:"attach_tc"`       // Attach TC transparent proxy redirect & bypass filter
	ProxyMark     uint32        `yaml:"proxy_mark"`      // fwmark used by policy routing for TPROXY (default 0x1)
	QUICMode      string        `yaml:"quic_mode"`       // inspect (native HTTP/3 MITM), block (TCP TLS 1.3 fallback), passthrough
	BlockQUIC     bool          `yaml:"block_quic"`      // Legacy alias (ignored when quic_mode is set)
	Traffic       TrafficPolicy `yaml:"traffic"`         // Controls for HTTP, HTTPS, QUIC, DNS bypass, and non-web ports
	RequireAttach bool          `yaml:"require_attach"`  // Fail startup if eBPF cannot attach (false = graceful fallback)
	BlockIPOnDNS  bool          `yaml:"block_ip_on_dns"` // Push IPs resolved for blacklisted domains into blocked_ips map
	BypassTTLSecs int           `yaml:"bypass_ttl_secs"` // TTL for whitelisted bypass IP entries
}

type DNSConfig struct {
	Enabled    bool     `yaml:"enabled"`
	ListenAddr string   `yaml:"listen_addr"` // e.g. ":5353" or ":53"
	Upstreams  []string `yaml:"upstreams"`   // e.g. ["1.1.1.1:53", "8.8.8.8:53"]
	SinkholeIP string   `yaml:"sinkhole_ip"` // Empty => NXDOMAIN, or e.g. "0.0.0.0"
}

type ProxyConfig struct {
	ExplicitAddr          string `yaml:"explicit_addr"`            // HTTP/HTTPS CONNECT proxy listen address (e.g. ":8080")
	TransparentHTTPAddr   string `yaml:"transparent_http_addr"`    // Linux TPROXY HTTP listen address (e.g. ":18080", empty to disable)
	TransparentHTTPSAddr  string `yaml:"transparent_https_addr"`   // Linux TPROXY TCP HTTPS listen address (e.g. ":18443", empty to disable)
	TransparentQUICAddr   string `yaml:"transparent_quic_addr"`    // Linux TPROXY UDP QUIC/HTTP3 listen address (e.g. ":18443", empty to disable)
	MaxInspectBodyBytes   int64  `yaml:"max_inspect_body_bytes"`   // Max response bytes buffered for AI inspection (default 512KB)
	UpstreamTimeoutSecs   int    `yaml:"upstream_timeout_secs"`    // Timeout for upstream origin requests
	AllowSubresFromParent bool   `yaml:"allow_subres_from_parent"` // Allow non-blacklisted subresources (CSS/JS/img) when Referer page is allowed
	BlockPageReviewURL    string `yaml:"block_page_review_url"`    // Base URL of dashboard for review submissions
	StrictUpstreamTLS          bool   `yaml:"strict_upstream_tls"`          // Verify far-end TLS certs strictly before minting leaf certs (default true)
	StripAltSvc                bool   `yaml:"strip_alt_svc"`                // Strip Alt-Svc headers so browsers stay on inspected TLS 1.3 TCP
	InspectInterstitialEnabled bool   `yaml:"inspect_interstitial_enabled"` // Show student an auto-refreshing "Inspecting page..." indicator while AI runs
	InspectInterstitialDelayMs int    `yaml:"inspect_interstitial_delay_ms"` // Grace wait before showing interstitial (default 350ms)
}

type CAConfig struct {
	CertPath     string `yaml:"cert_path"`
	KeyPath      string `yaml:"key_path"`
	Organization string `yaml:"organization"`
	CommonName   string `yaml:"common_name"`
	ValidDays    int    `yaml:"valid_days"`
}

type BlocklistConfig struct {
	AutoUpdate   bool            `yaml:"auto_update"`   // Automatically check & refresh enabled blocklists
	SyncInterval string          `yaml:"sync_interval"` // Go duration, e.g. "6h"
	CacheDir     string          `yaml:"cache_dir"`
	Feeds        []BlocklistFeed `yaml:"feeds"` // Optional extra/override feeds merged with built-in HaGeZi catalog
}

type BlocklistFeed struct {
	Name        string `yaml:"name"`
	Category    string `yaml:"category"` // security, ads_trackers, adult, gambling, social, piracy, scams, custom
	Description string `yaml:"description"`
	URL         string `yaml:"url"`
	Format      string `yaml:"format"` // auto, domains, hosts, wildcard, abp
	Enabled     bool   `yaml:"enabled"`
}

type PolicyConfig struct {
	DefaultCacheTTL        string   `yaml:"default_cache_ttl"`        // Page-level allowed verdict memory (default "168h" / 7 days)
	DomainCacheTTL         string   `yaml:"domain_cache_ttl"`         // Domain-level remembered verdict TTL (default "336h" / 14 days)
	BlockedCacheTTL        string   `yaml:"blocked_cache_ttl"`        // Blocked verdict cache TTL (default "6h")
	FailClosed             bool     `yaml:"fail_closed"`              // If AI inspection fails, block (true) or allow (false)
	MinConfidenceToAllow   float64  `yaml:"min_confidence_to_allow"`  // Minimum AI confidence [0..1] to allow a page
	DomainPromoteThreshold int      `yaml:"domain_promote_threshold"` // Auto-remember a non-mixed domain after N allowed pages with 0 blocks (default 3, 0 disables)
	MixedContentDomains    []string `yaml:"mixed_content_domains"`    // Platforms that ALWAYS stay page-level (never auto-promoted to whole-domain)
	InitialWhitelist       []string `yaml:"initial_whitelist"`        // Seeded into DB on first run
	InitialBlacklist       []string `yaml:"initial_blacklist"`        // Seeded into DB on first run
	InitialBypassDomains   []string `yaml:"initial_bypass_domains"`   // Domains that bypass MITM TLS (e.g., OCSP, school SSO/MDM)
}

type AIConfig struct {
	Provider          string            `yaml:"provider" json:"provider"`                       // openai, ollama, anthropic, gemini, heuristic
	Model             string            `yaml:"model" json:"model"`                             // e.g. gpt-4o-mini, llama3.2, claude-3-5-haiku-latest, gemini-3.5-flash-lite
	Endpoint          string            `yaml:"endpoint" json:"endpoint"`                       // Custom base URL (OpenAI-compatible / Ollama / vLLM)
	APIKey            string            `yaml:"api_key" json:"api_key,omitempty"`               // Literal key or overridden by env var
	APIKeyEnv         string            `yaml:"api_key_env" json:"api_key_env,omitempty"`       // Env var name holding API key (e.g. OPENAI_API_KEY)
	TimeoutSecs       int               `yaml:"timeout_secs" json:"timeout_secs"`               // Per-inspection timeout
	MaxContentChars   int               `yaml:"max_content_chars" json:"max_content_chars"`     // Max extracted page text sent to the AI (default 2400)
	MaxOutputTokens   int               `yaml:"max_output_tokens" json:"max_output_tokens"`     // Hard output token cap per decision JSON (default 180)
	LocalPreFilter    *bool             `yaml:"local_pre_filter" json:"local_pre_filter"`       // Fast local triage for obvious .edu/.gov & explicit unsafe pages before calling LLM (default true)
	MaxCallsPerMinute int               `yaml:"max_calls_per_minute" json:"max_calls_per_minute"` // Rate cap per minute before falling back to local heuristic (default 60, 0=unlimited)
	DailyTokenBudget  int64             `yaml:"daily_token_budget" json:"daily_token_budget"`   // Max total LLM tokens/day before falling back to local heuristic (0=unlimited)
	GradeLevel        string            `yaml:"grade_level" json:"grade_level"`                 // e.g. "K-12", "Middle School (6-8)", "High School (9-12)"
	AllowedTopics     []string          `yaml:"allowed_topics" json:"allowed_topics,omitempty"`
	BlockedTopics     []string          `yaml:"blocked_topics" json:"blocked_topics,omitempty"`
	CustomPrompt      string            `yaml:"custom_prompt" json:"custom_prompt"`
	ExtraHeaders      map[string]string `yaml:"extra_headers" json:"extra_headers,omitempty"`
}

// LocalPreFilterEnabled reports whether the fast local pre-filter is active (defaults to true).
func (c AIConfig) LocalPreFilterEnabled() bool {
	if c.LocalPreFilter == nil {
		return true
	}
	return *c.LocalPreFilter
}

func boolPtr(v bool) *bool { return &v }

// AuthConfig configures local password authentication and OIDC/OAuth2 SSO providers
// (Google Workspace, Microsoft Entra ID, Okta, or any standard OIDC provider).
type AuthConfig struct {
	Enabled         bool           `yaml:"enabled"`          // Require login for the teacher/admin portal
	PublicBaseURL   string         `yaml:"public_base_url"`  // e.g. "http://localhost:9090" or "https://moderator.school.edu"
	CookieSecure    bool           `yaml:"cookie_secure"`    // Set Secure flag on session cookies (enable behind HTTPS)
	SessionTTLHours int            `yaml:"session_ttl_hours"`
	LocalEnabled    bool           `yaml:"local_enabled"`
	BootstrapAdmin  BootstrapAdmin `yaml:"bootstrap_admin"`
	OIDCProviders   []OIDCProvider `yaml:"oidc_providers"`
}

type BootstrapAdmin struct {
	Email    string `yaml:"email"`
	Name     string `yaml:"name"`
	Password string `yaml:"password"` // Overridden by MODERATOR_ADMIN_PASSWORD if set
}

type OIDCProvider struct {
	ID              string   `yaml:"id"`               // Unique slug: google, entra, okta, clever, etc.
	Name            string   `yaml:"name"`             // Display label: "Sign in with Okta"
	Type            string   `yaml:"type"`             // google, entra, okta, oidc
	Enabled         bool     `yaml:"enabled"`
	IssuerURL       string   `yaml:"issuer_url"`       // e.g. https://accounts.google.com, https://login.microsoftonline.com/<tenant>/v2.0, https://<org>.okta.com/oauth2/default
	TenantID        string   `yaml:"tenant_id"`        // Optional helper for Entra ID
	ClientID        string   `yaml:"client_id"`
	ClientSecret    string   `yaml:"client_secret"`
	ClientSecretEnv string   `yaml:"client_secret_env"` // Env var holding client secret
	Scopes          []string `yaml:"scopes"`
	RoleClaim       string   `yaml:"role_claim"`    // Claim containing groups/roles (default: "groups" or "roles")
	AdminGroups     []string `yaml:"admin_groups"`  // Group/role values granted admin role
	TeacherGroups   []string `yaml:"teacher_groups"`// Group/role values granted teacher role
	AdminEmails     []string `yaml:"admin_emails"`  // Specific emails always granted admin role
	DefaultRole     string   `yaml:"default_role"`  // Fallback role if authenticated (teacher or "")
}

type ClassroomConfig struct {
	GoogleEnabled        bool   `yaml:"google_enabled"`
	GoogleBaseURL        string `yaml:"google_base_url"` // Defaults to https://classroom.googleapis.com
	AutoSyncIntervalMins int    `yaml:"auto_sync_interval_mins"`
}

type DashboardConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"` // e.g. ":9090"
	Username   string `yaml:"username"`    // Legacy basic auth fallback (unused when auth.enabled is true)
	Password   string `yaml:"password"`
}

// Default returns a ready-to-run configuration with sensible defaults for schools.
func Default() *Config {
	return &Config{
		DataDir: "./data",
		Database: DatabaseConfig{
			Driver:              "auto",
			MaxOpenConns:        25,
			MaxIdleConns:        10,
			ConnMaxLifetimeSecs: 300,
			ClusterSyncSecs:     15,
		},
		EBPF: EBPFConfig{
			Enabled:   false,
			Interface: "auto",
			AttachXDP: true,
			AttachTC:  true,
			ProxyMark: 1,
			QUICMode:  "inspect",
			BlockQUIC: false,
			Traffic: TrafficPolicy{
				HTTPMode:           "inspect",
				HTTPSMode:          "inspect",
				QUICMode:           "inspect",
				BlockExternalDNS:   true,
				DefaultOtherAction: "allow",
			},
			RequireAttach: false,
			BlockIPOnDNS:  false,
			BypassTTLSecs: 300,
		},
		DNS: DNSConfig{
			Enabled:    true,
			ListenAddr: ":5353",
			Upstreams:  nil, // Auto-resolved from /etc/resolv.conf (fallback 1.1.1.1:53, 9.9.9.9:53)
			SinkholeIP: "",
		},
		Proxy: ProxyConfig{
			ExplicitAddr:               ":8080",
			TransparentHTTPAddr:        "",
			TransparentHTTPSAddr:       "",
			MaxInspectBodyBytes:        512 * 1024,
			UpstreamTimeoutSecs:        20,
			AllowSubresFromParent:      true,
			BlockPageReviewURL:         "", // Auto-resolved from PublicURL / LAN IP
			StrictUpstreamTLS:          true,
			StripAltSvc:                true,
			InspectInterstitialEnabled: true,
			InspectInterstitialDelayMs: 350,
		},
		CA: CAConfig{
			CertPath:     "", // Auto-derived as <data_dir>/ca/moderator-ca.crt
			KeyPath:      "", // Auto-derived as <data_dir>/ca/moderator-ca.key
			Organization: "School District Web Moderator",
			CommonName:   "Moderator School Inspection Root CA",
			ValidDays:    3650,
		},
		Blocklist: BlocklistConfig{
			AutoUpdate:   true,
			SyncInterval: "6h",
			CacheDir:     "", // Auto-derived as <data_dir>/blocklists
			Feeds:        nil,
		},
		Policy: PolicyConfig{
			DefaultCacheTTL:        "7d",
			DomainCacheTTL:         "14d",
			BlockedCacheTTL:        "6h",
			FailClosed:             true,
			MinConfidenceToAllow:   0.65,
			DomainPromoteThreshold: 2,
			MixedContentDomains: []string{
				"youtube.com",
				"youtu.be",
				"reddit.com",
				"vimeo.com",
				"dailymotion.com",
				"twitch.tv",
				"kick.com",
				"rumble.com",
				"odysee.com",
				"bilibili.com",
				"bitchute.com",
				"peertube.tv",
				"streamable.com",
				"nebula.tv",
				"ted.com",
				"tiktok.com",
				"instagram.com",
				"x.com",
				"twitter.com",
				"facebook.com",
				"fb.watch",
				"medium.com",
				"substack.com",
				"quora.com",
				"pinterest.com",
				"tumblr.com",
				"discord.com",
				"soundcloud.com",
				"bandcamp.com",
				"newgrounds.com",
				"sites.google.com",
				"blogspot.com",
				"wordpress.com",
				"github.io",
			},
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
				// Standard OS / browser captive-portal connectivity checks
				"204.pop-os.org",
				"connectivity-check.ubuntu.com",
				"nmcheck.gnome.org",
				"detectportal.firefox.com",
				"firefox-portal-detection.com",
				"connectivitycheck.gstatic.com",
				"captive.apple.com",
				"msftconnecttest.com",
				"msftncsi.com",
			},
			InitialBlacklist: []string{},
			InitialBypassDomains: []string{
				"ocsp.digicert.com",
				"ocsp.pki.goog",
				"crl.microsoft.com",
				"login.microsoftonline.com",
				"trouter.teams.microsoft.com",
				"config.teams.microsoft.com",
				"api.flightproxy.teams.microsoft.com",
				"teams.cloud.microsoft",
				"outlook.cloud.microsoft",
				"ecs.nel.measure.office.net",
				"play.googleapis.com",
			},
		},
		AI: AIConfig{
			Provider:          "auto", // Auto-detects API key env vars -> local Ollama -> offline heuristic
			Model:             "",     // Auto-selected per provider
			Endpoint:          "",
			APIKeyEnv:         "MODERATOR_AI_API_KEY",
			TimeoutSecs:       15,
			MaxContentChars:   2400,
			MaxOutputTokens:   180,
			LocalPreFilter:    boolPtr(true),
			MaxCallsPerMinute: 60,
			DailyTokenBudget:  0,
			GradeLevel:        "K-12",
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
		Auth: AuthConfig{
			Enabled:         true,
			PublicBaseURL:   "", // Auto-resolved from PublicURL / LAN IP
			CookieSecure:    false,
			SessionTTLHours: 24,
			LocalEnabled:    true,
			BootstrapAdmin: BootstrapAdmin{
				Email:    "admin@school.local",
				Name:     "District Administrator",
				Password: "moderator-change-me",
			},
		},
		Classroom: ClassroomConfig{
			GoogleEnabled:        true,
			GoogleBaseURL:        "https://classroom.googleapis.com",
			AutoSyncIntervalMins: 60,
		},
		Agents: AgentGatewayConfig{
			GatewayTunnelIP: "10.100.0.1",
			WGInterface:     "wg0",
		},
		Dashboard: DashboardConfig{
			Enabled:    true,
			ListenAddr: ":9090",
		},
	}
}

// Load reads YAML configuration from path, merges onto defaults, and
// auto-resolves all host/environment-detectable settings.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	cfg.Resolve()
	return cfg, nil
}

// ParseDurationExtended parses Go duration strings extended with day ("d", "day", "days")
// and week ("w", "wk", "week", "weeks") units, e.g. "7d", "30d", "1.5d", "2w", "1w2d12h", "6h".
func ParseDurationExtended(raw string) (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	// Fast path: standard Go duration (h, m, s, ms, us, ns) with no d/w units.
	if !strings.ContainsAny(s, "dw") {
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, err
		}
		if d <= 0 {
			return 0, fmt.Errorf("duration must be positive: %q", raw)
		}
		return d, nil
	}

	var total time.Duration
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		numStart := i
		dots := 0
		for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
			if s[i] == '.' {
				dots++
				if dots > 1 {
					return 0, fmt.Errorf("invalid duration number in %q", raw)
				}
			}
			i++
		}
		if i == numStart {
			return 0, fmt.Errorf("expected number in duration %q", raw)
		}
		val, err := strconv.ParseFloat(s[numStart:i], 64)
		if err != nil || val < 0 {
			return 0, fmt.Errorf("invalid duration value in %q", raw)
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		unitStart := i
		for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
			i++
		}
		unit := s[unitStart:i]
		switch unit {
		case "w", "wk", "wks", "week", "weeks":
			total += time.Duration(val * float64(7*24*time.Hour))
		case "d", "day", "days":
			total += time.Duration(val * float64(24*time.Hour))
		case "h", "hr", "hrs", "hour", "hours":
			total += time.Duration(val * float64(time.Hour))
		case "m", "min", "mins", "minute", "minutes":
			total += time.Duration(val * float64(time.Minute))
		case "s", "sec", "secs", "second", "seconds":
			total += time.Duration(val * float64(time.Second))
		case "ms":
			total += time.Duration(val * float64(time.Millisecond))
		case "us", "µs":
			total += time.Duration(val * float64(time.Microsecond))
		case "ns":
			total += time.Duration(val * float64(time.Nanosecond))
		default:
			return 0, fmt.Errorf("unknown duration unit %q in %q (use w, d, h, m, s)", unit, raw)
		}
	}
	if total <= 0 {
		return 0, fmt.Errorf("duration must be positive: %q", raw)
	}
	return total, nil
}

func (c *PolicyConfig) DefaultCacheDuration() time.Duration {
	d, err := ParseDurationExtended(c.DefaultCacheTTL)
	if err != nil || d <= 0 {
		return 7 * 24 * time.Hour
	}
	return d
}

func (c *PolicyConfig) DomainCacheDuration() time.Duration {
	d, err := ParseDurationExtended(c.DomainCacheTTL)
	if err != nil || d <= 0 {
		return 14 * 24 * time.Hour
	}
	return d
}

func (c *PolicyConfig) BlockedCacheDuration() time.Duration {
	d, err := ParseDurationExtended(c.BlockedCacheTTL)
	if err != nil || d <= 0 {
		return 6 * time.Hour
	}
	return d
}

func (c *BlocklistConfig) SyncDuration() time.Duration {
	d, err := ParseDurationExtended(c.SyncInterval)
	if err != nil || d <= 0 {
		return 6 * time.Hour
	}
	return d
}
