async function loadState() {
  const res = await chrome.runtime.sendMessage({ type: "GET_POPUP_STATE" });
  if (!res) return;

  const pill = document.getElementById("statusPill");
  if (res.status && res.status.ok) {
    pill.textContent = "Protected";
    pill.className = "pill ok";
  } else {
    pill.textContent = res.config.serverUrl ? "Offline" : "Setup";
    pill.className = "pill err";
  }

  document.getElementById("modeVal").textContent = res.config.isManaged ? "Managed (Admin Policy)" : "Local Config";
  document.getElementById("studentVal").textContent = res.studentEmail || "(not signed in)";
  document.getElementById("aiVal").textContent = (res.status && res.status.data && res.status.data.ai_inspector) || res.stats.activeInspector || "—";
  document.getElementById("cacheVal").textContent = `${res.stats.cacheSize} entries (${res.stats.localCacheHits} hits)`;

  document.getElementById("serverInput").value = res.config.serverUrl || "";
  document.getElementById("tokenInput").value = res.config.hasToken ? "__KEEP__" : "";
  document.getElementById("emailInput").value = res.config.fallbackStudentEmail || "";
  document.getElementById("failClosed").checked = Boolean(res.config.failClosed);

  if (res.config.isManaged) {
    ["serverInput", "tokenInput", "emailInput", "failClosed", "saveBtn"].forEach((id) => {
      document.getElementById(id).disabled = true;
    });
    document.getElementById("msg").textContent = "Configured by your school district via Google Admin Console.";
  } else if (res.status && !res.status.ok && res.status.error) {
    document.getElementById("msg").textContent = res.status.error;
  }
}

document.getElementById("saveBtn").addEventListener("click", async () => {
  const msg = document.getElementById("msg");
  msg.textContent = "Saving & testing connection…";
  const res = await chrome.runtime.sendMessage({
    type: "SAVE_LOCAL_CONFIG",
    server_url: document.getElementById("serverInput").value,
    enroll_token: document.getElementById("tokenInput").value,
    fallback_student_email: document.getElementById("emailInput").value,
    fail_closed: document.getElementById("failClosed").checked
  });
  if (res && res.ok) {
    msg.textContent = res.status && res.status.ok
      ? `Connected! Active AI: ${res.status.data.ai_inspector}`
      : `Saved (server check: ${res.status ? res.status.error : "offline"})`;
    loadState();
  } else {
    msg.textContent = (res && res.error) || "Failed to save";
  }
});

document.getElementById("clearCacheBtn").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "CLEAR_LOCAL_CACHE" });
  document.getElementById("msg").textContent = "Cleared local browser verdict cache.";
  loadState();
});

loadState();
