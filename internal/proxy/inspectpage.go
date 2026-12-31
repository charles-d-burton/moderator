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
  :root { color-scheme: dark; }
  body {
    margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: radial-gradient(circle at top, #13223a 0%, #0b1120 65%);
    color: #e2e8f0; min-height: 100vh;
    display: flex; align-items: center; justify-content: center; padding: 1.5rem;
  }
  .card {
    max-width: 540px; width: 100%; background: #111827;
    border: 1px solid #1e293b; border-radius: 16px; padding: 2.2rem;
    text-align: center; box-shadow: 0 24px 60px rgba(0,0,0,0.55);
  }
  .spinner {
    width: 54px; height: 54px; margin: 0 auto 1.25rem;
    border: 4px solid rgba(6,182,212,0.18);
    border-top-color: #06b6d4;
    border-right-color: #10b981;
    border-radius: 50%;
    animation: spin 0.9s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .badge {
    display: inline-block; padding: 0.22rem 0.72rem; border-radius: 999px;
    background: rgba(6,182,212,0.15); color: #67e8f9; border: 1px solid rgba(6,182,212,0.35);
    font-size: 0.76rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em;
  }
  h1 { margin: 0.9rem 0 0.5rem; font-size: 1.38rem; color: #f8fafc; }
  p { color: #94a3b8; line-height: 1.55; margin: 0.4rem 0; font-size: 0.94rem; }
  .urlbox {
    margin-top: 1.2rem; padding: 0.75rem 0.95rem; background: #0f172a;
    border: 1px solid #1e293b; border-radius: 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.8rem; color: #cbd5e1; word-break: break-all;
  }
  .hint { margin-top: 1rem; font-size: 0.8rem; color: #64748b; }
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
