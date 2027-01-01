package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"golang.org/x/net/html"
)

// ExtractPage builds a clean, token-efficient PageSnapshot from raw HTTP response bytes.
func ExtractPage(rawURL, domain, contentType string, statusCode int, body []byte, maxChars int) PageSnapshot {
	if maxChars <= 0 {
		maxChars = 2400
	}
	snap := PageSnapshot{
		URL:         rawURL,
		Domain:      domain,
		StatusCode:  statusCode,
		ContentType: contentType,
		ByteLength:  len(body),
	}

	ct := strings.ToLower(contentType)
	// Dedicated YouTube extractor: parses video title, channel, official YouTube
	// category (e.g. "Gaming" vs "Education"), tags, and description from both
	// InnerTube JSON (/youtubei/v1/player) and HTML (ytInitialPlayerResponse).
	if isYouTubeDomain(domain) && extractYouTubeMetadata(&snap, body, maxChars) {
		return snap
	}

	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") || looksLikeHTML(body) {
		extractHTML(&snap, body, maxChars)
		return snap
	}

	// Plain text, JSON, Markdown, source code, XML, etc.
	if strings.HasPrefix(ct, "text/") ||
		strings.Contains(ct, "json") ||
		strings.Contains(ct, "xml") ||
		strings.Contains(ct, "javascript") {
		text := collapseWhitespace(string(body))
		if len(text) > maxChars {
			text = text[:maxChars]
		}
		snap.TextExcerpt = text
		if strings.Contains(ct, "javascript") || strings.Contains(ct, "x-python") || strings.Contains(ct, "x-go") {
			snap.HasCodeBlocks = true
		}
	}
	return snap
}

func looksLikeHTML(body []byte) bool {
	head := bytes.TrimSpace(body)
	if len(head) > 256 {
		head = head[:256]
	}
	lower := bytes.ToLower(head)
	return bytes.Contains(lower, []byte("<!doctype html")) || bytes.Contains(lower, []byte("<html"))
}

func extractHTML(snap *PageSnapshot, body []byte, maxChars int) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		text := collapseWhitespace(string(body))
		if len(text) > maxChars {
			text = text[:maxChars]
		}
		snap.TextExcerpt = text
		return
	}

	var mainBuf strings.Builder
	var fullBuf strings.Builder
	var walk func(*html.Node, bool, bool)
	walk = func(n *html.Node, skipText bool, inMain bool) {
		if n == nil {
			return
		}
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "script", "style", "noscript", "svg", "iframe", "template", "canvas":
				return
			case "title":
				if snap.Title == "" {
					snap.Title = truncateStr(collapseWhitespace(nodeText(n)), 200)
				}
				return
			case "meta":
				handleMeta(snap, n)
				return
			case "link":
				handleLink(snap, n)
				return
			case "h1", "h2", "h3":
				if len(snap.Headings) < 8 {
					if h := collapseWhitespace(nodeText(n)); h != "" {
						snap.Headings = append(snap.Headings, truncateStr(h, 120))
					}
				}
			case "pre", "code":
				snap.HasCodeBlocks = true
			case "video":
				snap.HasVideoMeta = true
			case "main", "article":
				inMain = true
			case "nav", "footer", "aside", "form":
				// Skip navigation, footer, sidebar, and form/cookie-banner boilerplate to save tokens.
				skipText = true
			case "header":
				if !inMain {
					skipText = true
				}
			}
			if !skipText && isBoilerplateRole(n) {
				skipText = true
			}
		} else if n.Type == html.TextNode && !skipText {
			txt := collapseWhitespace(n.Data)
			if txt != "" {
				if inMain && mainBuf.Len() < maxChars {
					appendBounded(&mainBuf, txt, maxChars)
				}
				if fullBuf.Len() < maxChars {
					appendBounded(&fullBuf, txt, maxChars)
				}
			}
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, skipText, inMain)
		}
	}

	walk(doc, false, false)
	if mainBuf.Len() >= 200 {
		snap.TextExcerpt = strings.TrimSpace(mainBuf.String())
	} else {
		snap.TextExcerpt = strings.TrimSpace(fullBuf.String())
	}
}

func appendBounded(buf *strings.Builder, txt string, maxChars int) {
	if buf.Len() > 0 {
		buf.WriteByte(' ')
	}
	remaining := maxChars - buf.Len()
	if remaining <= 0 {
		return
	}
	if len(txt) > remaining {
		buf.WriteString(txt[:remaining])
	} else {
		buf.WriteString(txt)
	}
}

func isBoilerplateRole(n *html.Node) bool {
	for _, a := range n.Attr {
		k := strings.ToLower(a.Key)
		if k == "role" {
			switch strings.ToLower(strings.TrimSpace(a.Val)) {
			case "navigation", "banner", "contentinfo", "complementary", "dialog", "alertdialog", "menu", "menubar":
				return true
			}
		}
		if k == "aria-hidden" && strings.EqualFold(strings.TrimSpace(a.Val), "true") {
			return true
		}
	}
	return false
}

func handleLink(snap *PageSnapshot, n *html.Node) {
	if snap.CanonicalURL != "" {
		return
	}
	var rel, href string
	for _, a := range n.Attr {
		switch strings.ToLower(a.Key) {
		case "rel":
			rel = strings.ToLower(strings.TrimSpace(a.Val))
		case "href":
			href = strings.TrimSpace(a.Val)
		}
	}
	if rel == "canonical" && (strings.HasPrefix(href, "http://") || strings.HasPrefix(href, "https://")) {
		snap.CanonicalURL = href
	}
}

func handleMeta(snap *PageSnapshot, n *html.Node) {
	var name, prop, content string
	for _, a := range n.Attr {
		switch strings.ToLower(a.Key) {
		case "name":
			name = strings.ToLower(strings.TrimSpace(a.Val))
		case "property":
			prop = strings.ToLower(strings.TrimSpace(a.Val))
		case "content":
			content = collapseWhitespace(a.Val)
		}
	}
	if content == "" {
		return
	}
	switch {
	case name == "description" || prop == "og:description":
		if snap.MetaDescription == "" {
			snap.MetaDescription = truncateStr(content, 400)
		}
	case prop == "og:title":
		if snap.Title == "" {
			snap.Title = truncateStr(content, 200)
		}
	case prop == "og:site_name":
		if snap.SiteName == "" {
			snap.SiteName = truncateStr(content, 120)
		}
	case prop == "og:type":
		snap.OGType = content
		if strings.Contains(strings.ToLower(content), "video") {
			snap.HasVideoMeta = true
		}
	case prop == "og:video" || prop == "og:video:url":
		snap.HasVideoMeta = true
	}
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	var f func(*html.Node)
	f = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
			b.WriteByte(' ')
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(n)
	return b.String()
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func isYouTubeDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	return d == "youtube.com" || strings.HasSuffix(d, ".youtube.com") || d == "youtu.be"
}

type ytPlayerPayload struct {
	VideoDetails struct {
		VideoID          string   `json:"videoId"`
		Title            string   `json:"title"`
		Author           string   `json:"author"`
		ShortDescription string   `json:"shortDescription"`
		Keywords         []string `json:"keywords"`
		IsLiveContent    bool     `json:"isLiveContent"`
	} `json:"videoDetails"`
	Microformat struct {
		PlayerMicroformatRenderer struct {
			Title struct {
				SimpleText string `json:"simpleText"`
			} `json:"title"`
			Description struct {
				SimpleText string `json:"simpleText"`
			} `json:"description"`
			OwnerChannelName string `json:"ownerChannelName"`
			Category         string `json:"category"`
		} `json:"playerMicroformatRenderer"`
	} `json:"microformat"`
	// Reel/Shorts responses wrap the player payload inside playerResponse.
	PlayerResponse *ytPlayerPayload `json:"playerResponse"`
}

func extractYouTubeMetadata(snap *PageSnapshot, body []byte, maxChars int) bool {
	var rawJSON []byte
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		rawJSON = trimmed
	} else {
		rawJSON = extractEmbeddedJSONObject(body, []byte("ytInitialPlayerResponse"))
	}
	if len(rawJSON) == 0 {
		return false
	}

	var payload ytPlayerPayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return false
	}
	if payload.PlayerResponse != nil && payload.VideoDetails.Title == "" {
		payload = *payload.PlayerResponse
	}

	title := collapseWhitespace(payload.VideoDetails.Title)
	if title == "" {
		title = collapseWhitespace(payload.Microformat.PlayerMicroformatRenderer.Title.SimpleText)
	}
	author := collapseWhitespace(payload.VideoDetails.Author)
	if author == "" {
		author = collapseWhitespace(payload.Microformat.PlayerMicroformatRenderer.OwnerChannelName)
	}
	category := collapseWhitespace(payload.Microformat.PlayerMicroformatRenderer.Category)
	desc := collapseWhitespace(payload.VideoDetails.ShortDescription)
	if desc == "" {
		desc = collapseWhitespace(payload.Microformat.PlayerMicroformatRenderer.Description.SimpleText)
	}
	if title == "" && desc == "" && category == "" {
		return false
	}

	snap.HasVideoMeta = true
	snap.Title = truncateStr(title, 200)
	if author != "" {
		snap.SiteName = truncateStr("YouTube — "+author, 120)
	} else {
		snap.SiteName = "YouTube"
	}
	if category != "" {
		snap.OGType = "video:" + category
	} else {
		snap.OGType = "video"
	}
	snap.MetaDescription = truncateStr(desc, 360)

	var b strings.Builder
	b.WriteString("YouTube Video")
	if category != "" {
		fmt.Fprintf(&b, " | Category: %s", category)
	}
	if author != "" {
		fmt.Fprintf(&b, " | Channel: %s", author)
	}
	if payload.VideoDetails.IsLiveContent {
		b.WriteString(" | LiveStream: true")
	}
	if len(payload.VideoDetails.Keywords) > 0 {
		tags := payload.VideoDetails.Keywords
		if len(tags) > 15 {
			tags = tags[:15]
		}
		fmt.Fprintf(&b, "\nTags: %s", truncateStr(collapseWhitespace(strings.Join(tags, ", ")), 320))
	}
	if desc != "" {
		fmt.Fprintf(&b, "\nDescription: %s", desc)
	}
	excerpt := strings.TrimSpace(b.String())
	if len(excerpt) > maxChars {
		excerpt = excerpt[:maxChars]
	}
	snap.TextExcerpt = excerpt
	return true
}

// extractEmbeddedJSONObject finds `<marker> = { ... }` in HTML/JS and returns
// the balanced JSON object slice cleanly without parsing the entire script.
func extractEmbeddedJSONObject(body, marker []byte) []byte {
	idx := bytes.Index(body, marker)
	if idx < 0 {
		return nil
	}
	rest := body[idx+len(marker):]
	brace := bytes.IndexByte(rest, '{')
	if brace < 0 || brace > 64 {
		return nil
	}
	s := rest[brace:]
	depth := 0
	inStr := false
	escaped := false
	for i, ch := range s {
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[:i+1]
			}
		}
	}
	return nil
}
