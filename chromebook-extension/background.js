// Moderator for Chromebooks — Manifest V3 Background Service Worker
//
// Zero-backhaul, GoGuardian-style school web & video filter:
//   1. Reads Google Admin Console enterprise policy (`chrome.storage.managed`)
//      with local fallback (`chrome.storage.local`) for developer/manual setup.
//   2. Resolves signed-in Google Workspace student email via `chrome.identity`.
//   3. Maintains a bounded L1 verdict cache (max 2,000 entries) so allowed sites
//      and videos resolve in <1ms with 0 server calls and 0 LLM tokens.
//   4. Coordinates early navigation pre-checks (`webNavigation.onCommitted` +
//      `onHistoryStateUpdated`) and DOM/video Stage 4 evaluation with `content.js`.

const MAX_CACHE_ENTRIES = 2000;
const DEFAULT_BYPASS = [
  "accounts.google.com",
  "accounts.youtube.com",
  "clients1.google.com",
  "clients2.google.com",
  "chrome.google.com",
  "chromewebstore.google.com",
  "localhost",
  "127.0.0.1"
];

const NOISY_PARAMS = new Set([
  "fbclid", "gclid", "gbraid", "wbraid", "msclkid", "yclid", "igshid",
  "mc_cid", "mc_eid", "ref", "ref_src", "ref_url", "srsltid", "si",
  "_ga", "_gl", "_hsenc", "_hsmi", "ved", "ei", "oq", "gs_lcrp",
  "sourceid", "usg", "sa", "sid", "seq", "cb", "cachebust", "nonce",
  "ts", "timestamp", "hl", "ie", "oe", "client", "channel", "pp", "feature"
]);

const verdictCache = new Map(); // cacheKey -> { verdict, expiresAt }
const inFlight = new Map();     // key -> Promise<verdict>

let stats = {
  localCacheHits: 0,
  serverPreChecks: 0,
  aiEvaluations: 0,
  blockedCount: 0,
  lastServerOk: null,
  lastServerError: "",
  activeInspector: ""
};

let cachedStudentEmail = "";

// ---------------------------------------------------------------------------
// Config & Student Identity
// ---------------------------------------------------------------------------

async function getConfig() {
  let managed = {};
  try {
    managed = (await chrome.storage.managed.get(null)) || {};
  } catch {
    managed = {};
  }
  const local = (await chrome.storage.local.get([
    "server_url",
    "enroll_token",
    "fail_closed",
    "interstitial_delay_ms",
    "bypass_domains",
    "fallback_student_email"
  ])) || {};

  const isManaged = Boolean(managed && managed.server_url);
  const rawServer = (managed.server_url || local.server_url || "").trim().replace(/\/+$/, "");
  const token = (managed.enroll_token ?? local.enroll_token ?? "").trim();
  const failClosed = typeof managed.fail_closed === "boolean"
    ? managed.fail_closed
    : (typeof local.fail_closed === "boolean" ? local.fail_closed : false);
  const delayMs = Number(managed.interstitial_delay_ms ?? local.interstitial_delay_ms ?? 350);
  const bypassList = Array.isArray(managed.bypass_domains) && managed.bypass_domains.length
    ? managed.bypass_domains
    : (Array.isArray(local.bypass_domains) ? local.bypass_domains : []);

  return {
    isManaged,
    serverUrl: rawServer,
    enrollToken: token,
    failClosed,
    interstitialDelayMs: Number.isFinite(delayMs) && delayMs >= 0 ? delayMs : 350,
    bypassDomains: [...DEFAULT_BYPASS, ...bypassList.map(d => String(d).toLowerCase().trim()).filter(Boolean)],
    fallbackStudentEmail: (managed.fallback_student_email || local.fallback_student_email || "").trim().toLowerCase()
  };
}

async function resolveStudentEmail(cfg) {
  if (cachedStudentEmail) return cachedStudentEmail;
  try {
    const info = await chrome.identity.getProfileUserInfo({ accountStatus: "ANY" });
    if (info && info.email) {
      cachedStudentEmail = info.email.trim().toLowerCase();
      return cachedStudentEmail;
    }
  } catch {
    // Fallback below on unmanaged Chrome profiles.
  }
  return cfg.fallbackStudentEmail || "";
}

if (chrome.identity && chrome.identity.onSignInChanged) {
  chrome.identity.onSignInChanged.addListener(() => {
    cachedStudentEmail = "";
  });
}

// ---------------------------------------------------------------------------
// URL Normalization & Bounded L1 Cache
// ---------------------------------------------------------------------------

function normalizeDomain(host) {
  return String(host || "").toLowerCase().replace(/\.$/, "");
}

function canonicalizeVideoURL(rawURL) {
  try {
    const u = new URL(rawURL);
    const host = normalizeDomain(u.hostname);
    const path = u.pathname || "/";

    // YouTube: unify /watch?v=, /shorts/<id>, /embed/<id>, /live/<id>, youtu.be/<id>
    if (host === "youtube.com" || host.endsWith(".youtube.com") || host === "youtu.be") {
      let vid = "";
      if (path === "/watch") {
        vid = (u.searchParams.get("v") || "").trim();
      } else if (host === "youtu.be") {
        vid = path.replace(/^\/+/, "").split("/")[0];
      } else {
        for (const pfx of ["/shorts/", "/embed/", "/live/"]) {
          if (path.startsWith(pfx)) {
            vid = path.slice(pfx.length).split("/")[0];
            break;
          }
        }
      }
      if (/^[A-Za-z0-9_-]{6,24}$/.test(vid)) {
        return `https://www.youtube.com/watch?v=${vid}`;
      }
    }

    // Vimeo: unify player.vimeo.com/video/<id> & vimeo.com/<id>
    if (host === "vimeo.com" || host.endsWith(".vimeo.com")) {
      const m = path.match(/^\/(?:video\/)?(\d{4,20})(?:\/|$)/);
      if (m) return `https://vimeo.com/${m[1]}`;
    }

    // Dailymotion: unify /embed/video/<id> & /video/<id>
    if (host === "dailymotion.com" || host.endsWith(".dailymotion.com")) {
      const m = path.match(/^\/(?:embed\/)?video\/([A-Za-z0-9_-]{4,32})(?:\/|$)/);
      if (m) return `https://www.dailymotion.com/video/${m[1]}`;
    }

    return rawURL;
  } catch {
    return rawURL;
  }
}

function buildPageKey(rawURL) {
  try {
    const u = new URL(canonicalizeVideoURL(rawURL));
    const host = normalizeDomain(u.hostname);
    let p = u.pathname || "/";
    if (p.length > 1) p = p.replace(/\/+$/, "");

    const kept = [];
    for (const [k, v] of u.searchParams.entries()) {
      const lk = k.toLowerCase();
      if (lk.startsWith("utm_") || lk.startsWith("fb_") || lk.startsWith("hsa_") || NOISY_PARAMS.has(lk)) {
        continue;
      }
      kept.push([k, v]);
    }
    if (kept.length === 0) return `${host}${p}`;
    kept.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
    const qs = kept.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
    return `${host}${p}?${qs}`;
  } catch {
    return rawURL;
  }
}

function isBypassedURL(rawURL, cfg) {
  try {
    const u = new URL(rawURL);
    if (u.protocol !== "http:" && u.protocol !== "https:") return true;
    const host = normalizeDomain(u.hostname);
    // Always bypass Moderator's own server portal so students can submit review requests!
    if (cfg.serverUrl) {
      try {
        const su = new URL(cfg.serverUrl);
        if (normalizeDomain(su.hostname) === host) return true;
      } catch {
        // ignore invalid server url
      }
    }
    for (const b of cfg.bypassDomains) {
      if (host === b || host.endsWith("." + b)) return true;
    }
    return false;
  } catch {
    return true;
  }
}

function cacheLookup(rawURL) {
  const now = Date.now();
  const pageKey = buildPageKey(rawURL);
  const hitPage = verdictCache.get(pageKey);
  if (hitPage) {
    if (now < hitPage.expiresAt) {
      stats.localCacheHits++;
      return hitPage.verdict;
    }
    verdictCache.delete(pageKey);
  }
  try {
    const domain = normalizeDomain(new URL(rawURL).hostname);
    const domKey = `domain:${domain}`;
    const hitDom = verdictCache.get(domKey);
    if (hitDom) {
      if (now < hitDom.expiresAt) {
        stats.localCacheHits++;
        return hitDom.verdict;
      }
      verdictCache.delete(domKey);
    }
  } catch {
    // ignore
  }
  return null;
}

function cacheStore(rawURL, verdict) {
  if (!verdict || !verdict.ttl_seconds || verdict.ttl_seconds <= 0) return;
  if (verdict.action !== "allow" && verdict.action !== "block") return;
  if (verdictCache.size >= MAX_CACHE_ENTRIES) {
    verdictCache.clear();
  }
  const expiresAt = Date.now() + verdict.ttl_seconds * 1000;
  const pageKey = buildPageKey(rawURL);
  if (verdict.scope === "domain" && !verdict.is_mixed && verdict.domain) {
    verdictCache.set(`domain:${verdict.domain}`, { verdict, expiresAt });
  } else {
    verdictCache.set(pageKey, { verdict, expiresAt });
  }
}

// ---------------------------------------------------------------------------
// Server API Calls (Coalesced In-Flight to Prevent Duplicate LLM Calls)
// ---------------------------------------------------------------------------

async function apiPost(cfg, path, payload) {
  const headers = { "Content-Type": "application/json" };
  if (cfg.enrollToken) {
    headers["X-Moderator-Token"] = cfg.enrollToken;
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 18000);
  try {
    const res = await fetch(`${cfg.serverUrl}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      signal: ctrl.signal
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    stats.lastServerOk = Date.now();
    stats.lastServerError = "";
    return data;
  } catch (err) {
    stats.lastServerError = String(err && err.message ? err.message : err);
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function checkServerStatus() {
  const cfg = await getConfig();
  if (!cfg.serverUrl) {
    return { configured: false, ok: false, error: "Moderator server_url not configured" };
  }
  const headers = {};
  if (cfg.enrollToken) headers["X-Moderator-Token"] = cfg.enrollToken;
  try {
    const res = await fetch(`${cfg.serverUrl}/api/extension/status`, { headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    stats.lastServerOk = Date.now();
    stats.lastServerError = "";
    stats.activeInspector = data.ai_inspector || "";
    updateBadge(true);
    return { configured: true, ok: true, data };
  } catch (err) {
    stats.lastServerError = String(err && err.message ? err.message : err);
    updateBadge(false);
    return { configured: true, ok: false, error: stats.lastServerError };
  }
}

function updateBadge(ok) {
  try {
    chrome.action.setBadgeText({ text: ok ? "ON" : "!" });
    chrome.action.setBadgeBackgroundColor({ color: ok ? "#1F624E" : "#BA1A1A" });
  } catch {
    // ignore
  }
}

async function runPreCheck(rawURL) {
  const cfg = await getConfig();
  if (!cfg.serverUrl || isBypassedURL(rawURL, cfg)) {
    return { action: "allow", source: "bypass", reason: "Bypassed or unconfigured" };
  }
  const canonical = canonicalizeVideoURL(rawURL);
  const cached = cacheLookup(canonical);
  if (cached) return cached;

  const flightKey = `pre:${buildPageKey(canonical)}`;
  if (inFlight.has(flightKey)) {
    return inFlight.get(flightKey);
  }

  const p = (async () => {
    try {
      const studentEmail = await resolveStudentEmail(cfg);
      stats.serverPreChecks++;
      const res = await apiPost(cfg, "/api/extension/precheck", {
        url: canonical,
        student_email: studentEmail
      });
      if (res.action === "allow" || res.action === "block") {
        cacheStore(canonical, res);
      }
      if (res.action === "block") stats.blockedCount++;
      updateBadge(true);
      return res;
    } catch (err) {
      updateBadge(false);
      if (cfg.failClosed) {
        return {
          action: "block",
          source: "server_unreachable",
          category: "error",
          reason: `Moderator server unreachable (fail-closed): ${err.message}`
        };
      }
      return { action: "allow", source: "fail_open", reason: "Server unreachable (fail-open)" };
    } finally {
      inFlight.delete(flightKey);
    }
  })();

  inFlight.set(flightKey, p);
  return p;
}

async function runEvaluate(snapshot) {
  const cfg = await getConfig();
  const rawURL = snapshot.url || "";
  if (!cfg.serverUrl || isBypassedURL(rawURL, cfg)) {
    return { action: "allow", source: "bypass", reason: "Bypassed or unconfigured" };
  }
  const canonical = canonicalizeVideoURL(rawURL);
  const cached = cacheLookup(canonical);
  if (cached) return cached;

  const flightKey = `eval:${buildPageKey(canonical)}`;
  if (inFlight.has(flightKey)) {
    return inFlight.get(flightKey);
  }

  const p = (async () => {
    try {
      const studentEmail = await resolveStudentEmail(cfg);
      stats.aiEvaluations++;
      const payload = {
        ...snapshot,
        url: canonical,
        student_email: studentEmail
      };
      const res = await apiPost(cfg, "/api/extension/evaluate", payload);
      cacheStore(canonical, res);
      if (res.action === "block") stats.blockedCount++;
      updateBadge(true);
      return res;
    } catch (err) {
      updateBadge(false);
      if (cfg.failClosed) {
        return {
          action: "block",
          source: "server_unreachable",
          category: "error",
          reason: `Moderator server unreachable (fail-closed): ${err.message}`
        };
      }
      return { action: "allow", source: "fail_open", reason: "Server unreachable (fail-open)" };
    } finally {
      inFlight.delete(flightKey);
    }
  })();

  inFlight.set(flightKey, p);
  return p;
}

function buildBlockedPageURL(targetURL, verdict, serverUrl, studentEmail) {
  const params = new URLSearchParams({
    url: targetURL,
    domain: verdict.domain || (() => { try { return new URL(targetURL).hostname; } catch { return ""; } })(),
    category: verdict.category || "policy",
    source: verdict.source || "ai",
    reason: verdict.reason || "Blocked by Moderator school content policy.",
    server: serverUrl || "",
    student: studentEmail || ""
  });
  return chrome.runtime.getURL(`blocked.html?${params.toString()}`);
}

// ---------------------------------------------------------------------------
// Early Navigation Interception (Top-Level Pages & SPAs)
// ---------------------------------------------------------------------------

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!details.url || (!details.url.startsWith("http://") && !details.url.startsWith("https://"))) return;

  const cfg = await getConfig();
  if (!cfg.serverUrl || isBypassedURL(details.url, cfg)) return;

  const verdict = await runPreCheck(details.url);
  if (verdict.action === "block") {
    const email = await resolveStudentEmail(cfg);
    const blockedUrl = buildBlockedPageURL(details.url, verdict, cfg.serverUrl, email);
    chrome.tabs.update(details.tabId, { url: blockedUrl }).catch(() => {});
  }
});

// Notify content script on SPA history changes (YouTube/Twitch/Vimeo/TikTok/Reddit).
chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!details.url || (!details.url.startsWith("http://") && !details.url.startsWith("https://"))) return;
  chrome.tabs.sendMessage(details.tabId, { type: "SPA_NAVIGATED", url: details.url }).catch(() => {});
});

// ---------------------------------------------------------------------------
// Message Router (Content Script + Popup)
// ---------------------------------------------------------------------------

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    switch (msg && msg.type) {
      case "PRECHECK": {
        const cfg = await getConfig();
        const verdict = await runPreCheck(msg.url);
        const email = await resolveStudentEmail(cfg);
        sendResponse({
          verdict,
          interstitialDelayMs: cfg.interstitialDelayMs,
          serverUrl: cfg.serverUrl,
          studentEmail: email,
          blockedPageUrl: verdict.action === "block"
            ? buildBlockedPageURL(msg.url, verdict, cfg.serverUrl, email)
            : ""
        });
        break;
      }

      case "EVALUATE": {
        const cfg = await getConfig();
        const verdict = await runEvaluate(msg.snapshot || {});
        const email = await resolveStudentEmail(cfg);
        sendResponse({
          verdict,
          serverUrl: cfg.serverUrl,
          studentEmail: email,
          blockedPageUrl: verdict.action === "block"
            ? buildBlockedPageURL((msg.snapshot && msg.snapshot.url) || "", verdict, cfg.serverUrl, email)
            : ""
        });
        break;
      }

      case "GET_POPUP_STATE": {
        const cfg = await getConfig();
        const email = await resolveStudentEmail(cfg);
        const status = await checkServerStatus();
        sendResponse({
          config: {
            isManaged: cfg.isManaged,
            serverUrl: cfg.serverUrl,
            hasToken: Boolean(cfg.enrollToken),
            failClosed: cfg.failClosed,
            fallbackStudentEmail: cfg.fallbackStudentEmail
          },
          studentEmail: email,
          status,
          stats: { ...stats, cacheSize: verdictCache.size }
        });
        break;
      }

      case "SAVE_LOCAL_CONFIG": {
        const cfg = await getConfig();
        if (cfg.isManaged) {
          sendResponse({ ok: false, error: "Managed by school district policy (read-only)" });
          break;
        }
        const next = {
          server_url: String(msg.server_url || "").trim().replace(/\/+$/, ""),
          fail_closed: Boolean(msg.fail_closed),
          fallback_student_email: String(msg.fallback_student_email || "").trim().toLowerCase()
        };
        if (typeof msg.enroll_token === "string" && msg.enroll_token !== "__KEEP__") {
          next.enroll_token = msg.enroll_token.trim();
        }
        await chrome.storage.local.set(next);
        verdictCache.clear();
        const status = await checkServerStatus();
        sendResponse({ ok: true, status });
        break;
      }

      case "CLEAR_LOCAL_CACHE": {
        verdictCache.clear();
        sendResponse({ ok: true });
        break;
      }

      default:
        sendResponse({ ok: false, error: "unknown message type" });
    }
  })().catch((err) => {
    sendResponse({ ok: false, error: String(err && err.message ? err.message : err) });
  });
  return true; // keep channel open for async response
});

chrome.runtime.onInstalled.addListener(() => {
  checkServerStatus();
});
chrome.runtime.onStartup.addListener(() => {
  checkServerStatus();
});
