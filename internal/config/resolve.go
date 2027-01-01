package config

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ResolveResult reports values that Moderator automatically resolved at startup.
type ResolveResult struct {
	PublicURL   string
	DNSUpstreams []string
	AIProvider  string
	AIModel     string
}

// Resolve fills in every omitted or "auto" configuration field by inspecting
// the host environment (LAN IP, /etc/resolv.conf, API key env vars, local Ollama).
func (c *Config) Resolve() ResolveResult {
	if strings.TrimSpace(c.DataDir) == "" {
		c.DataDir = "./data"
	}

	// 1. Derive CA and blocklist paths from DataDir unless explicitly overridden.
	if c.CA.CertPath == "" {
		c.CA.CertPath = filepath.Join(c.DataDir, "ca", "moderator-ca.crt")
	}
	if c.CA.KeyPath == "" {
		c.CA.KeyPath = filepath.Join(c.DataDir, "ca", "moderator-ca.key")
	}
	if c.Blocklist.CacheDir == "" {
		c.Blocklist.CacheDir = filepath.Join(c.DataDir, "blocklists")
	}

	// 2. Resolve PublicURL -> auth.public_base_url & proxy.block_page_review_url.
	pubURL := strings.TrimRight(strings.TrimSpace(c.PublicURL), "/")
	if pubURL == "" {
		pubURL = strings.TrimRight(strings.TrimSpace(c.Auth.PublicBaseURL), "/")
	}
	if pubURL == "" || strings.EqualFold(pubURL, "auto") {
		pubURL = detectPublicBaseURL(c.Dashboard.ListenAddr)
	}
	c.PublicURL = pubURL
	if c.Auth.PublicBaseURL == "" || strings.EqualFold(c.Auth.PublicBaseURL, "auto") {
		c.Auth.PublicBaseURL = pubURL
	}
	if c.Proxy.BlockPageReviewURL == "" || strings.EqualFold(c.Proxy.BlockPageReviewURL, "auto") {
		c.Proxy.BlockPageReviewURL = pubURL
	}
	if strings.HasPrefix(strings.ToLower(c.Auth.PublicBaseURL), "https://") {
		c.Auth.CookieSecure = true
	}

	// 3. Resolve eBPF gateway interface and traffic policy defaults.
	if strings.TrimSpace(c.EBPF.Interface) == "" {
		c.EBPF.Interface = "auto"
	}
	if strings.TrimSpace(c.EBPF.Traffic.QUICMode) != "" {
		c.EBPF.QUICMode = c.EBPF.Traffic.QUICMode
	}
	if strings.TrimSpace(c.EBPF.QUICMode) == "" {
		if c.EBPF.BlockQUIC {
			c.EBPF.QUICMode = "block"
		} else {
			c.EBPF.QUICMode = "inspect"
		}
	}
	c.EBPF.QUICMode = strings.ToLower(strings.TrimSpace(c.EBPF.QUICMode))
	c.EBPF.Traffic.QUICMode = c.EBPF.QUICMode
	if strings.TrimSpace(c.EBPF.Traffic.HTTPMode) == "" {
		c.EBPF.Traffic.HTTPMode = "inspect"
	}
	if strings.TrimSpace(c.EBPF.Traffic.HTTPSMode) == "" {
		c.EBPF.Traffic.HTTPSMode = "inspect"
	}
	if strings.TrimSpace(c.EBPF.Traffic.DefaultOtherAction) == "" {
		c.EBPF.Traffic.DefaultOtherAction = "allow"
	}
	if c.EBPF.QUICMode == "inspect" {
		// Allow browsers to upgrade to HTTP/3 when native QUIC inspection is active!
		c.Proxy.StripAltSvc = false
	}
	// If eBPF gateway mode is enabled and transparent proxy ports weren't set,
	// default them cleanly to match deploy/gateway-setup.sh.
	if c.EBPF.Enabled {
		if c.Proxy.TransparentHTTPAddr == "" {
			c.Proxy.TransparentHTTPAddr = ":18080"
		}
		if c.Proxy.TransparentHTTPSAddr == "" {
			c.Proxy.TransparentHTTPSAddr = ":18443"
		}
		if c.EBPF.QUICMode == "inspect" && c.Proxy.TransparentQUICAddr == "" {
			c.Proxy.TransparentQUICAddr = ":18443"
		}
		// In transparent gateway mode, default DNS blacklisted replies to a dedicated
		// non-local RFC 2544 sinkhole IP (198.18.0.1 / fd00:100:ffff::1) instead of NXDOMAIN
		// so student browsers hit TPROXY HTTP/HTTPS/QUIC and receive the full Moderator
		// Block Page with the exact HaGeZi/custom blacklist reason!
		if strings.TrimSpace(c.DNS.SinkholeIP) == "" {
			c.DNS.SinkholeIP = "198.18.0.1"
		}
	}

	// 4. Auto-detect upstream DNS servers from /etc/resolv.conf if not specified.
	if len(c.DNS.Upstreams) == 0 {
		c.DNS.Upstreams = detectDNSUpstreams("/etc/resolv.conf")
	}

	// 5. Auto-detect AI provider, model, and API key from env / local Ollama.
	c.resolveAI()

	// 6. Auto-resolve database DSN, admin password, enrollment token & OIDC client secrets from env vars.
	if c.Database.DSN == "" {
		if v := os.Getenv("MODERATOR_DATABASE_URL"); v != "" {
			c.Database.DSN = v
		} else if v := os.Getenv("DATABASE_URL"); v != "" {
			c.Database.DSN = v
		}
	}
	if c.Database.ClusterSyncSecs <= 0 {
		c.Database.ClusterSyncSecs = 15
	}
	if v := os.Getenv("MODERATOR_ADMIN_PASSWORD"); v != "" {
		c.Auth.BootstrapAdmin.Password = v
		c.Dashboard.Password = v
	}
	if c.Agents.EnrollToken == "" {
		if v := os.Getenv("MODERATOR_ENROLL_TOKEN"); v != "" {
			c.Agents.EnrollToken = v
		}
	}
	if c.Agents.GatewayTunnelIP == "" {
		c.Agents.GatewayTunnelIP = "10.100.0.1"
	}
	if c.Agents.GatewayTunnelIPv6 == "" {
		c.Agents.GatewayTunnelIPv6 = "fd00:100::1"
	}
	if c.Agents.WGInterface == "" {
		c.Agents.WGInterface = "wg0"
	}
	for i := range c.Auth.OIDCProviders {
		p := &c.Auth.OIDCProviders[i]
		if p.ClientSecret == "" && p.ClientSecretEnv != "" {
			p.ClientSecret = os.Getenv(p.ClientSecretEnv)
		}
		if p.ClientSecret == "" {
			p.ClientSecret = detectOIDCSecretEnv(p.ID, p.Type)
		}
		// Auto-enable an OIDC provider block when client_id is provided and enabled wasn't explicitly set false.
	}

	return ResolveResult{
		PublicURL:    c.PublicURL,
		DNSUpstreams: c.DNS.Upstreams,
		AIProvider:   c.AI.Provider,
		AIModel:      c.AI.Model,
	}
}

func (c *Config) resolveAI() {
	prov := strings.ToLower(strings.TrimSpace(c.AI.Provider))

	// Check explicit APIKeyEnv first.
	if c.AI.APIKey == "" && c.AI.APIKeyEnv != "" {
		c.AI.APIKey = os.Getenv(c.AI.APIKeyEnv)
	}

	if prov == "" || prov == "auto" {
		switch {
		case os.Getenv("OPENAI_API_KEY") != "":
			prov = "openai"
			if c.AI.APIKey == "" {
				c.AI.APIKey = os.Getenv("OPENAI_API_KEY")
			}
		case os.Getenv("ANTHROPIC_API_KEY") != "":
			prov = "anthropic"
			if c.AI.APIKey == "" {
				c.AI.APIKey = os.Getenv("ANTHROPIC_API_KEY")
			}
		case os.Getenv("GEMINI_API_KEY") != "":
			prov = "gemini"
			if c.AI.APIKey == "" {
				c.AI.APIKey = os.Getenv("GEMINI_API_KEY")
			}
		default:
			// Probe local Ollama server (fast 300ms timeout) for zero-config on-prem AI!
			endpoint := c.AI.Endpoint
			if endpoint == "" {
				endpoint = "http://127.0.0.1:11434"
			}
			if model := probeLocalOllama(endpoint); model != "" {
				prov = "ollama"
				c.AI.Endpoint = endpoint
				if c.AI.Model == "" {
					c.AI.Model = model
				}
			} else {
				prov = "heuristic"
			}
		}
		c.AI.Provider = prov
	} else {
		// Fill provider-specific standard API key env var when provider was chosen explicitly.
		if c.AI.APIKey == "" {
			switch prov {
			case "openai":
				c.AI.APIKey = os.Getenv("OPENAI_API_KEY")
			case "anthropic":
				c.AI.APIKey = os.Getenv("ANTHROPIC_API_KEY")
			case "gemini":
				c.AI.APIKey = os.Getenv("GEMINI_API_KEY")
			}
		}
	}

	// Pick sensible fast default model per provider when omitted.
	if strings.TrimSpace(c.AI.Model) == "" {
		switch prov {
		case "openai":
			c.AI.Model = "gpt-4o-mini"
		case "anthropic":
			c.AI.Model = "claude-3-5-haiku-latest"
		case "gemini":
			c.AI.Model = "gemini-3.5-flash-lite"
		case "ollama":
			c.AI.Model = "llama3.2"
		default:
			c.AI.Model = "offline"
		}
	}
}

func detectOIDCSecretEnv(id, typ string) string {
	candidates := []string{
		"MODERATOR_OIDC_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_")) + "_SECRET",
	}
	switch strings.ToLower(typ) {
	case "google":
		candidates = append(candidates, "GOOGLE_CLIENT_SECRET")
	case "entra":
		candidates = append(candidates, "ENTRA_CLIENT_SECRET", "AZURE_CLIENT_SECRET")
	case "okta":
		candidates = append(candidates, "OKTA_CLIENT_SECRET")
	}
	for _, k := range candidates {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func detectPublicBaseURL(listenAddr string) string {
	port := "9090"
	if listenAddr != "" {
		if _, p, err := net.SplitHostPort(listenAddr); err == nil && p != "" {
			port = p
		}
	}
	host := detectPrimaryLANIP()
	if host == "" {
		host = "localhost"
	}
	if port == "80" {
		return "http://" + host
	}
	if port == "443" {
		return "https://" + host
	}
	return fmt.Sprintf("http://%s:%s", host, port)
}

func detectPrimaryLANIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(ifc.Name, "docker") ||
			strings.HasPrefix(ifc.Name, "br-") ||
			strings.HasPrefix(ifc.Name, "veth") ||
			strings.HasPrefix(ifc.Name, "virbr") {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
					return v4.String()
				}
			}
		}
	}
	return ""
}

// detectDNSUpstreams reads non-loopback nameservers from /etc/resolv.conf,
// falling back to Cloudflare/Quad9 so Moderator never loops DNS queries back to itself.
func detectDNSUpstreams(resolvPath string) []string {
	var out []string
	if f, err := os.Open(resolvPath); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(line, "nameserver") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			ip := net.ParseIP(fields[1])
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			out = append(out, net.JoinHostPort(ip.String(), "53"))
			if len(out) >= 2 {
				break
			}
		}
	}
	if len(out) == 0 {
		return []string{"1.1.1.1:53", "9.9.9.9:53"}
	}
	return out
}

// probeLocalOllama checks if a local Ollama daemon is listening and returns its first model name.
func probeLocalOllama(endpoint string) string {
	client := &http.Client{Timeout: 300 * time.Millisecond}
	resp, err := client.Get(strings.TrimRight(endpoint, "/") + "/api/tags")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var doc struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil || len(doc.Models) == 0 {
		return ""
	}
	return doc.Models[0].Name
}
