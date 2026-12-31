package blocklist

import (
	"bufio"
	"io"
	"net"
	"strings"
)

// ParseFeed reads domains from Hagezi / standard DNS blocklists in any of:
//   - domains:  ads.example.com
//   - hosts:    0.0.0.0 ads.example.com / 127.0.0.1 ads.example.com
//   - wildcard: *.ads.example.com
//   - abp:      ||ads.example.com^
//   - auto:     detects per line
func ParseFeed(r io.Reader, format string) ([]string, error) {
	scanner := bufio.NewScanner(r)
	// Allow long lines in some blocklists.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var domains []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// Skip comments and ABP metadata/exception rules.
		if strings.HasPrefix(line, "#") ||
			strings.HasPrefix(line, "!") ||
			strings.HasPrefix(line, ";") ||
			strings.HasPrefix(line, "[") ||
			strings.HasPrefix(line, "@@") {
			continue
		}
		// Strip inline comments.
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}

		domain := extractDomainFromLine(line, format)
		if isValidBlocklistDomain(domain) {
			domains = append(domains, domain)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return domains, nil
}

func extractDomainFromLine(line, format string) string {
	// Adblock Plus syntax: ||example.com^ or ||example.com^$important
	if strings.HasPrefix(line, "||") {
		rest := strings.TrimPrefix(line, "||")
		if idx := strings.IndexAny(rest, "^/$*"); idx >= 0 {
			rest = rest[:idx]
		}
		return NormalizeDomain(rest)
	}

	// Wildcard syntax: *.example.com
	if strings.HasPrefix(line, "*.") {
		return NormalizeDomain(strings.TrimPrefix(line, "*."))
	}

	// Hosts format or whitespace-separated fields: "0.0.0.0 example.com"
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	if format == "hosts" || (len(fields) >= 2 && net.ParseIP(fields[0]) != nil) {
		if len(fields) >= 2 {
			return NormalizeDomain(fields[1])
		}
		return ""
	}
	return NormalizeDomain(fields[0])
}

func isValidBlocklistDomain(d string) bool {
	if d == "" || !strings.ContainsRune(d, '.') {
		return false
	}
	switch d {
	case "localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback":
		return false
	}
	if net.ParseIP(d) != nil {
		return false
	}
	// Reject invalid characters that aren't valid DNS hostnames.
	for i := 0; i < len(d); i++ {
		c := d[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return false
	}
	return true
}
