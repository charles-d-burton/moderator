package ai

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

// ExtractPage builds a clean PageSnapshot from raw HTTP response bytes.
func ExtractPage(rawURL, domain, contentType string, statusCode int, body []byte, maxChars int) PageSnapshot {
	if maxChars <= 0 {
		maxChars = 6000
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

	var textBuf strings.Builder
	var walk func(*html.Node, bool)
	walk = func(n *html.Node, skipText bool) {
		if n == nil {
			return
		}
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "script", "style", "noscript", "svg", "iframe", "template":
				return
			case "title":
				if snap.Title == "" {
					snap.Title = collapseWhitespace(nodeText(n))
				}
				return
			case "meta":
				handleMeta(snap, n)
				return
			case "h1", "h2", "h3":
				if len(snap.Headings) < 12 {
					if h := collapseWhitespace(nodeText(n)); h != "" {
						snap.Headings = append(snap.Headings, truncateStr(h, 140))
					}
				}
			case "pre", "code":
				snap.HasCodeBlocks = true
			case "video":
				snap.HasVideoMeta = true
			case "nav", "footer":
				// Skip navigation/footer boilerplate text to preserve signal.
				skipText = true
			}
		} else if n.Type == html.TextNode && !skipText && textBuf.Len() < maxChars {
			txt := collapseWhitespace(n.Data)
			if txt != "" {
				if textBuf.Len() > 0 {
					textBuf.WriteByte(' ')
				}
				remaining := maxChars - textBuf.Len()
				if len(txt) > remaining {
					textBuf.WriteString(txt[:remaining])
				} else {
					textBuf.WriteString(txt)
				}
			}
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, skipText)
		}
	}

	walk(doc, false)
	snap.TextExcerpt = strings.TrimSpace(textBuf.String())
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
