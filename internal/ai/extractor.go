package ai

import (
	"bytes"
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
