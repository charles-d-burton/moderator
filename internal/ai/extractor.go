package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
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
	// 1. Dedicated YouTube extractor (InnerTube JSON + HTML ytInitialPlayerResponse).
	if isYouTubeDomain(domain) && extractYouTubeMetadata(&snap, body, maxChars) {
		return snap
	}

	// 2. HTML pages (also extracts JSON-LD VideoObject/Article, __NEXT_DATA__,
	//    TikTok __UNIVERSAL_DATA_FOR_REHYDRATION__ / SIGI_STATE, and OpenGraph video tags).
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") || looksLikeHTML(body) {
		extractHTML(&snap, body, maxChars)
		return snap
	}

	// 3. Generic structured JSON media/SPA extractor (Twitch GQL, Vimeo /config,
	//    Dailymotion /player/metadata, Kick, TikTok, Rumble, PeerTube, Reddit JSON, etc.).
	if strings.Contains(ct, "json") || looksLikeJSON(body) {
		if extractStructuredMediaJSON(&snap, body, maxChars) {
			return snap
		}
	}

	// 4. Plain text, Markdown, source code, XML, etc.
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

func looksLikeJSON(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) > 1 && (trimmed[0] == '{' || trimmed[0] == '[')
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
	var structuredMeta []string
	var walk func(*html.Node, bool, bool)
	walk = func(n *html.Node, skipText bool, inMain bool) {
		if n == nil {
			return
		}
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "script":
				// Extract structured metadata from JSON-LD (VideoObject/Article/Course)
				// and modern SPA hydration scripts (__NEXT_DATA__, TikTok, Vimeo player config)
				// before discarding regular executable JavaScript.
				if extra := extractStructuredScriptNode(snap, n, maxChars); extra != "" {
					structuredMeta = append(structuredMeta, extra)
				}
				return
			case "style", "noscript", "svg", "iframe", "template", "canvas":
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
	var bodyText string
	if mainBuf.Len() >= 200 {
		bodyText = strings.TrimSpace(mainBuf.String())
	} else {
		bodyText = strings.TrimSpace(fullBuf.String())
	}
	if len(structuredMeta) > 0 {
		prefix := strings.Join(structuredMeta, "\n")
		if bodyText != "" {
			bodyText = prefix + "\n" + bodyText
		} else {
			bodyText = prefix
		}
		if len(bodyText) > maxChars {
			bodyText = bodyText[:maxChars]
		}
	}
	snap.TextExcerpt = bodyText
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
	case prop == "og:video" || prop == "og:video:url" || prop == "og:video:secure_url" || name == "twitter:player":
		snap.HasVideoMeta = true
	case name == "twitter:title":
		if snap.Title == "" {
			snap.Title = truncateStr(content, 200)
		}
	case name == "twitter:description":
		if snap.MetaDescription == "" {
			snap.MetaDescription = truncateStr(content, 400)
		}
	case prop == "video:tag" || name == "keywords":
		if len(snap.Headings) < 8 {
			snap.Headings = append(snap.Headings, truncateStr("Tags: "+content, 120))
		}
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

// extractStructuredScriptNode inspects <script> elements for JSON-LD (VideoObject,
// Article, Course, etc.), Next.js __NEXT_DATA__, TikTok hydration JSON, or Vimeo
// player config objects so modern JS-rendered video players yield rich metadata.
func extractStructuredScriptNode(snap *PageSnapshot, n *html.Node, maxChars int) string {
	var scriptType, scriptID string
	for _, a := range n.Attr {
		switch strings.ToLower(a.Key) {
		case "type":
			scriptType = strings.ToLower(strings.TrimSpace(a.Val))
		case "id":
			scriptID = strings.TrimSpace(a.Val)
		}
	}
	raw := strings.TrimSpace(nodeText(n))
	if raw == "" {
		return ""
	}
	// JSON-LD structured data (Vimeo, Dailymotion, Rumble, TED, PBS, news, courses, etc.)
	if scriptType == "application/ld+json" {
		var tmp PageSnapshot
		if extractStructuredMediaJSON(&tmp, []byte(raw), min(maxChars, 1200)) {
			mergeStructuredSnapshot(snap, &tmp)
			return tmp.TextExcerpt
		}
		return ""
	}
	// Modern SPA hydration blobs (Next.js, Nuxt, TikTok, Kick, etc.)
	switch scriptID {
	case "__NEXT_DATA__", "__UNIVERSAL_DATA_FOR_REHYDRATION__", "SIGI_STATE", "__INITIAL_STATE__":
		var tmp PageSnapshot
		if extractStructuredMediaJSON(&tmp, []byte(raw), min(maxChars, 1200)) {
			mergeStructuredSnapshot(snap, &tmp)
			return tmp.TextExcerpt
		}
		return ""
	}
	// Vimeo embedded player script: window.playerConfig = {...}
	if strings.Contains(raw, "playerConfig") && len(raw) < 1024*1024 {
		if obj := extractEmbeddedJSONObject([]byte(raw), []byte("playerConfig")); len(obj) > 0 {
			var tmp PageSnapshot
			if extractStructuredMediaJSON(&tmp, obj, min(maxChars, 1200)) {
				tmp.HasVideoMeta = true
				mergeStructuredSnapshot(snap, &tmp)
				return tmp.TextExcerpt
			}
		}
	}
	return ""
}

func mergeStructuredSnapshot(dst, src *PageSnapshot) {
	if dst.Title == "" && src.Title != "" {
		dst.Title = src.Title
	}
	if dst.MetaDescription == "" && src.MetaDescription != "" {
		dst.MetaDescription = src.MetaDescription
	}
	if dst.SiteName == "" && src.SiteName != "" {
		dst.SiteName = src.SiteName
	}
	if dst.OGType == "" && src.OGType != "" {
		dst.OGType = src.OGType
	}
	if src.HasVideoMeta {
		dst.HasVideoMeta = true
	}
}

type mediaFields struct {
	titles       []string
	descriptions []string
	categories   []string
	authors      []string
	tags         []string
	types        []string
	isVideo      bool
	isMature     bool
	isLive       bool
}

func (m *mediaFields) addUnique(dst *[]string, val string, maxItems, maxLen int) {
	if len(*dst) >= maxItems {
		return
	}
	v := truncateStr(collapseWhitespace(val), maxLen)
	if len(v) < 2 {
		return
	}
	if !slices.Contains(*dst, v) {
		*dst = append(*dst, v)
	}
}

// extractStructuredMediaJSON walks arbitrary JSON responses from video players
// and SPAs (Twitch GQL, Vimeo /config, Dailymotion /player/metadata, Kick,
// TikTok, Rumble, PeerTube, JSON-LD VideoObject, etc.), stripping noisy
// streaming/tracking blobs while pulling high-signal title, category/game,
// channel/author, tags, maturity flags, and description.
func extractStructuredMediaJSON(snap *PageSnapshot, body []byte, maxChars int) bool {
	var parsed any
	if err := json.Unmarshal(bytes.TrimSpace(body), &parsed); err != nil {
		return false
	}

	var mf mediaFields
	nodesVisited := 0
	const maxNodes = 4000

	var walk func(v any, parentKey string, depth int)
	walk = func(v any, parentKey string, depth int) {
		if depth > 14 || nodesVisited >= maxNodes {
			return
		}
		nodesVisited++

		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				lk := strings.ToLower(k)
				if isNoisyJSONKey(lk) {
					continue
				}
				switch tv := val.(type) {
				case string:
					classifyJSONString(&mf, lk, parentKey, tv)
				case bool:
					classifyJSONBool(&mf, lk, tv)
				case []any:
					if lk == "tags" || lk == "keywords" || lk == "hashtags" || lk == "diversificationlabels" {
						for _, item := range tv {
							if s, ok := item.(string); ok {
								mf.addUnique(&mf.tags, s, 16, 48)
							} else if obj, ok := item.(map[string]any); ok {
								for _, fk := range []string{"name", "title", "tag", "label", "localizedName"} {
									if s, ok := obj[fk].(string); ok {
										mf.addUnique(&mf.tags, s, 16, 48)
										break
									}
								}
							}
						}
						continue
					}
					walk(val, lk, depth+1)
				case map[string]any:
					// Detect nested objects carrying category/game/author/video signals.
					if lk == "video" || lk == "videodetails" || lk == "stream" || lk == "livestream" || lk == "clip" || lk == "reel" {
						mf.isVideo = true
					}
					if lk == "game" || lk == "category" {
						for _, fk := range []string{"displayName", "name", "title"} {
							if s, ok := tv[fk].(string); ok {
								mf.addUnique(&mf.categories, s, 6, 80)
								break
							}
						}
					}
					if lk == "owner" || lk == "author" || lk == "channel" || lk == "broadcaster" || lk == "creator" || lk == "user" {
						for _, fk := range []string{"displayName", "name", "screenname", "username", "nickname", "login", "slug"} {
							if s, ok := tv[fk].(string); ok {
								mf.addUnique(&mf.authors, s, 4, 80)
								break
							}
						}
					}
					walk(val, lk, depth+1)
				}
			}
		case []any:
			limit := min(len(x), 40)
			for i := 0; i < limit; i++ {
				walk(x[i], parentKey, depth+1)
			}
		}
	}

	walk(parsed, "", 0)

	if len(mf.titles) == 0 && len(mf.descriptions) == 0 && len(mf.categories) == 0 && len(mf.tags) == 0 {
		return false
	}

	if mf.isVideo {
		snap.HasVideoMeta = true
	}
	if len(mf.titles) > 0 && snap.Title == "" {
		snap.Title = truncateStr(mf.titles[0], 200)
	}
	if len(mf.descriptions) > 0 && snap.MetaDescription == "" {
		snap.MetaDescription = truncateStr(mf.descriptions[0], 360)
	}
	if len(mf.authors) > 0 && snap.SiteName == "" {
		snap.SiteName = truncateStr(mf.authors[0], 120)
	}
	if len(mf.categories) > 0 && snap.OGType == "" {
		if mf.isVideo {
			snap.OGType = "video:" + mf.categories[0]
		} else {
			snap.OGType = mf.categories[0]
		}
	} else if mf.isVideo && snap.OGType == "" {
		snap.OGType = "video"
	}

	var b strings.Builder
	if mf.isVideo {
		b.WriteString("Video Metadata")
	} else {
		b.WriteString("Structured Page Metadata")
	}
	if len(mf.categories) > 0 {
		fmt.Fprintf(&b, " | Category/Game: %s", strings.Join(mf.categories, ", "))
	}
	if len(mf.authors) > 0 {
		fmt.Fprintf(&b, " | Creator/Channel: %s", strings.Join(mf.authors, ", "))
	}
	if mf.isLive {
		b.WriteString(" | LiveStream: true")
	}
	if mf.isMature {
		b.WriteString(" | Mature/AdultFlag: true")
	}
	if len(mf.titles) > 0 {
		fmt.Fprintf(&b, "\nTitle: %s", strings.Join(mf.titles, " | "))
	}
	if len(mf.tags) > 0 {
		fmt.Fprintf(&b, "\nTags: %s", strings.Join(mf.tags, ", "))
	}
	if len(mf.descriptions) > 0 {
		fmt.Fprintf(&b, "\nDescription: %s", strings.Join(mf.descriptions, " "))
	}

	excerpt := strings.TrimSpace(b.String())
	if len(excerpt) > maxChars {
		excerpt = excerpt[:maxChars]
	}
	snap.TextExcerpt = excerpt
	return true
}

func isNoisyJSONKey(lk string) bool {
	switch lk {
	case "responsecontext", "streamingdata", "formats", "adaptiveformats", "thumbnails",
		"experiments", "trackingparams", "adplacements", "playerads", "adslots",
		"captions", "storyboards", "heartbeatparams", "attestation", "cookies",
		"extensions", "signatures", "playbackaccesstoken", "streamplaybackaccesstoken",
		"files", "progressive", "hls", "dash", "cdns", "qualities", "subtitles",
		"css", "scripts", "translations", "i18n", "locales", "buildid", "assetprefix":
		return true
	}
	return false
}

func classifyJSONString(mf *mediaFields, lk, parentKey, val string) {
	if val == "" || strings.HasPrefix(val, "http://") || strings.HasPrefix(val, "https://") {
		return
	}
	switch lk {
	case "@type":
		mf.addUnique(&mf.types, val, 4, 40)
		if strings.Contains(strings.ToLower(val), "video") || strings.Contains(strings.ToLower(val), "clip") {
			mf.isVideo = true
		}
	case "title", "session_title", "broadcasttitle", "headline", "videotitle", "cliptitle", "simpletext":
		if lk == "simpletext" && parentKey != "title" && parentKey != "description" {
			return
		}
		if lk == "simpletext" && parentKey == "description" {
			mf.addUnique(&mf.descriptions, val, 3, 500)
			return
		}
		mf.addUnique(&mf.titles, val, 4, 180)
	case "name", "displayname":
		switch parentKey {
		case "game", "category", "categories", "genre":
			mf.addUnique(&mf.categories, val, 6, 80)
		case "owner", "author", "channel", "broadcaster", "creator", "user":
			mf.addUnique(&mf.authors, val, 4, 80)
		case "video", "clip", "stream", "livestream", "":
			mf.addUnique(&mf.titles, val, 4, 180)
		}
	case "description", "shortdescription", "desc", "summary", "selftext", "caption", "articlebody":
		mf.addUnique(&mf.descriptions, val, 3, 600)
	case "category", "categoryname", "genre", "gamename", "game_name", "topic", "subreddit":
		mf.addUnique(&mf.categories, val, 6, 80)
	case "author", "ownerchannelname", "screenname", "username", "nickname", "channelname", "creator":
		mf.addUnique(&mf.authors, val, 4, 80)
	case "keywords", "tags":
		mf.addUnique(&mf.tags, val, 16, 120)
	case "contentrating":
		lv := strings.ToLower(val)
		if strings.Contains(lv, "mature") || strings.Contains(lv, "18+") || strings.Contains(lv, "nc-17") || strings.Contains(lv, "adult") {
			mf.isMature = true
		}
	}
}

func classifyJSONBool(mf *mediaFields, lk string, val bool) {
	if !val {
		return
	}
	switch lk {
	case "isadult", "is_adult", "ismature", "is_mature", "isnsfw", "is_nsfw", "over_18", "explicit", "agerestricted", "is_explicit":
		mf.isMature = true
	case "islive", "is_live", "islivecontent", "is_live_content":
		mf.isLive = true
		mf.isVideo = true
	}
}
