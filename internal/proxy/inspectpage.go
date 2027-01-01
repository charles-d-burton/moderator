package proxy

import (
	"bytes"
	"html/template"
)

var inspectPageTmpl = template.Must(template.New("inspect").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="2">
<title>Checking Page — Moderator</title>
<style>
  /* Material Design 3 — Terracotta Copper & Deep Juniper */
  :root {
    color-scheme: light dark;
    --md-primary: #9A4522;
    --md-primary-container: #FFDBCE;
    --md-on-primary-container: #380D00;
    --md-secondary: #2F6652;
    --md-surface: #FBF8F3;
    --md-card: #FFFFFF;
    --md-container: #F5F1EA;
    --md-on-surface: #1E1B18;
    --md-on-variant: #52443D;
    --md-outline-variant: #D6C3B9;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --md-primary: #FFB599;
      --md-primary-container: #7C2E0C;
      --md-on-primary-container: #FFDBCE;
      --md-secondary: #97D3BA;
      --md-surface: #161311;
      --md-card: #1F1B18;
      --md-container: #24201C;
      --md-on-surface: #EAE1DA;
      --md-on-variant: #D6C3B9;
      --md-outline-variant: #52443D;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: "Roboto", "Google Sans", system-ui, -apple-system, "Segoe UI", sans-serif;
    background: var(--md-surface);
    color: var(--md-on-surface);
    min-height: 100vh;
    display: flex; align-items: center; justify-content: center; padding: 1.5rem;
  }
  .card {
    max-width: 540px; width: 100%;
    background: var(--md-card);
    border: 1px solid var(--md-outline-variant);
    border-radius: 28px;
    padding: 2.3rem 2rem;
    text-align: center;
    box-shadow: 0 12px 36px rgba(0, 0, 0, 0.12);
  }
  .spinner {
    width: 52px; height: 52px; margin: 0 auto 1.3rem;
    border: 4px solid var(--md-primary-container);
    border-top-color: var(--md-primary);
    border-right-color: var(--md-secondary);
    border-radius: 50%;
    animation: spin 0.9s cubic-bezier(0.4, 0, 0.2, 1) infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .badge {
    display: inline-flex; align-items: center;
    padding: 0.28rem 0.85rem; border-radius: 9999px;
    background: var(--md-primary-container); color: var(--md-on-primary-container);
    font-size: 0.76rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em;
  }
  h1 { margin: 1rem 0 0.5rem; font-size: 1.45rem; font-weight: 600; letter-spacing: -0.015em; }
  p { color: var(--md-on-variant); line-height: 1.55; margin: 0.4rem 0; font-size: 0.94rem; }
  .urlbox {
    margin-top: 1.25rem; padding: 0.85rem 1rem;
    background: var(--md-container);
    border-radius: 16px;
    font-family: "Roboto Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.82rem; color: var(--md-on-surface); overflow-wrap: anywhere;
  }
  .hint { margin-top: 1.05rem; font-size: 0.8rem; color: var(--md-on-variant); }
</style>
</head>
<body>
  <div class="card">
    <div class="spinner" aria-hidden="true"></div>
    <span class="badge">Moderator AI Review</span>
    <h1>Checking this page for class safety&hellip;</h1>
    <p>This site hasn&rsquo;t been reviewed yet. Moderator&rsquo;s AI assistant is inspecting the page right now and will remember the result so it loads instantly next time.</p>
    <div class="urlbox">{{.URL}}</div>
    <div class="hint">This page will automatically open as soon as the check completes.</div>
  </div>
  <script>
    setTimeout(function() { window.location.reload(); }, 1500);
  </script>
</body>
</html>`))

// RenderInspectingPage renders a calm, auto-refreshing interstitial shown to students
// while Moderator's AI agent inspects an uncategorized page for the first time.
func RenderInspectingPage(rawURL, domain string) []byte {
	var buf bytes.Buffer
	_ = inspectPageTmpl.Execute(&buf, struct {
		URL    string
		Domain string
	}{
		URL:    rawURL,
		Domain: domain,
	})
	return buf.Bytes()
}
