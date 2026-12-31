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
  :root { color-scheme: dark; }
  body {
    margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: #0b1120; color: #e2e8f0; min-height: 100vh;
    display: flex; align-items: center; justify-content: center; padding: 1.5rem;
  }
  .card {
    max-width: 600px; width: 100%; background: #111827;
    border: 1px solid #1e293b; border-radius: 16px; padding: 2rem;
    box-shadow: 0 20px 50px rgba(0,0,0,0.5);
  }
  .badge {
    display: inline-block; padding: 0.25rem 0.75rem; border-radius: 999px;
    background: rgba(239,68,68,0.15); color: #fca5a5; border: 1px solid rgba(239,68,68,0.35);
    font-size: 0.8rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em;
  }
  h1 { margin: 0.9rem 0 0.5rem; font-size: 1.5rem; color: #f8fafc; }
  p { color: #94a3b8; line-height: 1.5; }
  .meta {
    background: #0f172a; border: 1px solid #1e293b; border-radius: 10px;
    padding: 1rem; margin: 1.25rem 0; font-size: 0.9rem;
  }
  .meta div { margin: 0.35rem 0; word-break: break-all; }
  .meta strong { color: #cbd5e1; }
  form { margin-top: 1.25rem; display: flex; flex-direction: column; gap: 0.75rem; }
  textarea {
    background: #0f172a; color: #f8fafc; border: 1px solid #334155;
    border-radius: 8px; padding: 0.75rem; font-family: inherit; font-size: 0.9rem;
    resize: vertical; min-height: 70px;
  }
  button {
    background: linear-gradient(135deg, #06b6d4, #10b981); color: #042f2e;
    border: none; border-radius: 8px; padding: 0.75rem 1.25rem;
    font-weight: 700; font-size: 0.95rem; cursor: pointer;
  }
  button:hover { filter: brightness(1.08); }
  #status { font-size: 0.9rem; margin-top: 0.5rem; color: #34d399; }
</style>
</head>
<body>
  <div class="card">
    <span class="badge">Moderator • {{.Source}}</span>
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
