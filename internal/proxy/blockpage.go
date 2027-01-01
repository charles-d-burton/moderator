package proxy

import (
	"bytes"
	"html/template"
	"strings"

	"github.com/charles-d-burton/moderator/internal/policy"
)

var blockPageTmpl = template.Must(template.New("block").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access Restricted — Moderator</title>
<style>
  /* Material Design 3 — Terracotta Copper & Deep Juniper */
  :root {
    color-scheme: light dark;
    --md-primary: #9A4522;
    --md-on-primary: #FFFFFF;
    --md-secondary: #2F6652;
    --md-error-container: #FFDAD6;
    --md-on-error-container: #410002;
    --md-surface: #FBF8F3;
    --md-card: #FFFFFF;
    --md-container: #F5F1EA;
    --md-on-surface: #1E1B18;
    --md-on-variant: #52443D;
    --md-outline: #84746C;
    --md-outline-variant: #D6C3B9;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --md-primary: #FFB599;
      --md-on-primary: #5B1B00;
      --md-secondary: #97D3BA;
      --md-error-container: #93000A;
      --md-on-error-container: #FFDAD6;
      --md-surface: #161311;
      --md-card: #1F1B18;
      --md-container: #24201C;
      --md-on-surface: #EAE1DA;
      --md-on-variant: #D6C3B9;
      --md-outline: #9F8E84;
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
    max-width: 600px; width: 100%;
    background: var(--md-card);
    border: 1px solid var(--md-outline-variant);
    border-radius: 28px;
    padding: 2.2rem 2rem;
    box-shadow: 0 12px 36px rgba(0, 0, 0, 0.12);
  }
  .badge {
    display: inline-flex; align-items: center;
    padding: 0.28rem 0.85rem; border-radius: 9999px;
    background: var(--md-error-container); color: var(--md-on-error-container);
    font-size: 0.78rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em;
  }
  h1 { margin: 1rem 0 0.5rem; font-size: 1.55rem; font-weight: 600; letter-spacing: -0.015em; }
  p { color: var(--md-on-variant); line-height: 1.55; margin-top: 0; }
  .meta {
    background: var(--md-container);
    border-radius: 16px;
    padding: 1.05rem 1.15rem; margin: 1.25rem 0; font-size: 0.9rem;
  }
  .meta div { margin: 0.4rem 0; overflow-wrap: anywhere; line-height: 1.45; }
  .meta strong { color: var(--md-on-surface); }
  form { margin-top: 1.3rem; display: flex; flex-direction: column; gap: 0.8rem; }
  label { font-size: 0.88rem; color: var(--md-on-variant); font-weight: 500; }
  textarea {
    background: var(--md-container); color: var(--md-on-surface);
    border: 1px solid var(--md-outline); border-radius: 12px;
    padding: 0.75rem 0.9rem; font-family: inherit; font-size: 0.92rem;
    resize: vertical; min-height: 76px;
  }
  textarea:focus { outline: none; border-color: var(--md-primary); }
  button {
    background: var(--md-primary); color: var(--md-on-primary);
    border: none; border-radius: 9999px; min-height: 44px; padding: 0.75rem 1.4rem;
    font-weight: 600; font-size: 0.95rem; cursor: pointer; align-self: flex-start;
  }
  button:hover { filter: brightness(1.06); }
  #status { font-size: 0.9rem; margin-top: 0.35rem; color: var(--md-secondary); font-weight: 500; }
</style>
</head>
<body>
  <div class="card">
    <span class="badge">Moderator &bull; {{.Source}}</span>
    <h1>This page is currently restricted</h1>
    <p>Our school network filter evaluated this page and determined it is not currently permitted for student access.</p>
    <div class="meta">
      <div><strong>URL:</strong> {{.URL}}</div>
      <div><strong>Category:</strong> {{.Category}}</div>
      <div><strong>Reason:</strong> {{.Reason}}</div>
    </div>
    {{if .ReviewEndpoint}}
    <form id="reviewForm">
      <label for="note">Need this page for class or research? Send a quick review request to your teacher:</label>
      <textarea id="note" name="student_note" placeholder="Example: This article is for my 10th grade biology paper on cell mitosis."></textarea>
      <button type="submit">Request Teacher Review</button>
      <div id="status"></div>
    </form>
    <script>
      document.getElementById("reviewForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const st = document.getElementById("status");
        st.textContent = "Submitting request...";
        try {
          const res = await fetch("{{.ReviewEndpoint}}/api/reviews", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
              url: "{{.URL}}",
              domain: "{{.Domain}}",
              original_reason: "{{.Reason}}",
              student_note: document.getElementById("note").value
            })
          });
          if (res.ok) {
            st.textContent = "Request sent! A teacher can approve this page from the Moderator dashboard.";
          } else {
            st.textContent = "Could not submit request (HTTP " + res.status + ").";
          }
        } catch (err) {
          st.textContent = "Could not reach Moderator dashboard: " + err.message;
        }
      });
    </script>
    {{end}}
  </div>
</body>
</html>`))

func RenderBlockPage(rawURL, domain string, res policy.Result, reviewBaseURL string) []byte {
	data := struct {
		URL            string
		Domain         string
		Source         string
		Category       string
		Reason         string
		ReviewEndpoint string
	}{
		URL:            rawURL,
		Domain:         domain,
		Source:         res.Source,
		Category:       res.Category,
		Reason:         res.Reason,
		ReviewEndpoint: strings.TrimRight(reviewBaseURL, "/"),
	}
	var buf bytes.Buffer
	_ = blockPageTmpl.Execute(&buf, data)
	return buf.Bytes()
}
