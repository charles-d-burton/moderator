const qs = new URLSearchParams(window.location.search);
const targetURL = qs.get("url") || "";
const domain = qs.get("domain") || "";
const category = qs.get("category") || "policy";
const source = qs.get("source") || "ai";
const reason = qs.get("reason") || "Blocked by Moderator school content policy.";
const serverUrl = (qs.get("server") || "").replace(/\/+$/, "");
const studentEmail = qs.get("student") || "";

document.getElementById("catBadge").textContent = category;
document.getElementById("sourceLine").textContent = `Filtered by Moderator (${source})${studentEmail ? " · " + studentEmail : ""}`;
document.getElementById("reasonText").textContent = reason;
document.getElementById("urlBox").textContent = targetURL || domain;

document.getElementById("backBtn").addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
});

document.getElementById("submitBtn").addEventListener("click", async () => {
  const st = document.getElementById("status");
  if (!serverUrl) {
    st.textContent = "Moderator server URL is not configured.";
    return;
  }
  const note = document.getElementById("noteInput").value.trim();
  st.textContent = "Sending to your teacher…";
  try {
    const res = await fetch(`${serverUrl}/api/reviews`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: targetURL,
        domain,
        student_email: studentEmail,
        student_note: note || "Requested review from Chromebook",
        original_reason: reason
      })
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    st.textContent = "Review request submitted! Your teacher has been notified.";
    document.getElementById("submitBtn").disabled = true;
  } catch (err) {
    st.textContent = `Could not submit request: ${err.message}`;
  }
});
