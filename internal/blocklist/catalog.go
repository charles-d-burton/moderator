package blocklist

import "github.com/charles-d-burton/moderator/internal/store"

// DefaultHageziCatalog returns the curated, selectable HaGeZi DNS blocklist catalog
// grouped by category/type (https://github.com/hagezi/dns-blocklists).
func DefaultHageziCatalog() []store.FeedStatus {
	const base = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
	return []store.FeedStatus{
		// Security & Bypass Prevention
		{
			Name:        "hagezi-tif",
			Category:    "security",
			Description: "Threat Intelligence Feeds — malware, phishing, cryptojacking, C2, and malicious domains",
			URL:         base + "tif-onlydomains.txt",
			Format:      "domains",
			Enabled:     true,
		},
		{
			Name:        "hagezi-doh-vpn-proxy-bypass",
			Category:    "security",
			Description: "Blocks encrypted DNS (DoH), VPNs, Tor, and web proxies students use to bypass school filters",
			URL:         base + "doh-vpn-proxy-bypass-onlydomains.txt",
			Format:      "domains",
			Enabled:     true,
		},
		{
			Name:        "hagezi-dyndns",
			Category:    "security",
			Description: "Dynamic DNS providers frequently abused for filter evasion and malicious hosting",
			URL:         base + "dyndns-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},
		{
			Name:        "hagezi-hoster",
			Category:    "security",
			Description: "Badware hosters known for hosting malware and phishing kits",
			URL:         base + "hoster-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},

		// Ads, Trackers & Telemetry
		{
			Name:        "hagezi-pro",
			Category:    "ads_trackers",
			Description: "HaGeZi Multi PRO — balanced ad, tracker, telemetry, and metrics blocking (recommended)",
			URL:         base + "pro-onlydomains.txt",
			Format:      "domains",
			Enabled:     true,
		},
		{
			Name:        "hagezi-light",
			Category:    "ads_trackers",
			Description: "HaGeZi Multi Light — minimal ad & tracker protection with lowest false positives",
			URL:         base + "light-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},
		{
			Name:        "hagezi-normal",
			Category:    "ads_trackers",
			Description: "HaGeZi Multi Normal — standard ad & tracker blocking",
			URL:         base + "multi-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},
		{
			Name:        "hagezi-pro-plus",
			Category:    "ads_trackers",
			Description: "HaGeZi Multi PRO++ — aggressive ad, tracker, and telemetry blocking",
			URL:         base + "pro.plus-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},
		{
			Name:        "hagezi-ultimate",
			Category:    "ads_trackers",
			Description: "HaGeZi Multi Ultimate — strictest ad & tracker blocking",
			URL:         base + "ultimate-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},

		// Adult / NSFW
		{
			Name:        "hagezi-nsfw",
			Category:    "adult",
			Description: "Adult, pornography, and sexually explicit domains (recommended for K-12 schools)",
			URL:         base + "nsfw-onlydomains.txt",
			Format:      "domains",
			Enabled:     true,
		},

		// Gambling
		{
			Name:        "hagezi-gambling",
			Category:    "gambling",
			Description: "Online casinos, sports betting, and gambling platforms",
			URL:         base + "gambling-onlydomains.txt",
			Format:      "domains",
			Enabled:     true,
		},

		// Social Media
		{
			Name:        "hagezi-social",
			Category:    "social",
			Description: "Social media networks (enable to block social networks globally instead of AI-inspecting pages)",
			URL:         base + "social-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},

		// Piracy & Scams
		{
			Name:        "hagezi-anti-piracy",
			Category:    "piracy",
			Description: "Piracy, warez, and illegal streaming sites",
			URL:         base + "anti.piracy-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},
		{
			Name:        "hagezi-fake",
			Category:    "scams",
			Description: "Fake shops, scams, clickbait, and fraudulent websites",
			URL:         base + "fake-onlydomains.txt",
			Format:      "domains",
			Enabled:     false,
		},
	}
}
