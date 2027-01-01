// Moderator for Chromebooks — Content Script (Page + Multi-Player SPA Video Guard)
//
// Runs at document_start on top-level tabs AND embedded video iframes:
//   1. Runs fast Stage 1-3 PreCheck via background.js.
//   2. If uncategorized (need_ai):
//      - Pauses/mutes <video>/<audio> elements while evaluating so unsafe videos
//        never play before Moderator approves them.
//      - Shows a Material Design 3 "Checking this page for class safety..."
//        overlay after the grace delay (350ms) so the student knows what's happening.
//      - Extracts clean <main>/<article> text + structured video metadata
//        (YouTube, Twitch, Vimeo, Dailymotion, TikTok, Kick, JSON-LD VideoObject,
//         __NEXT_DATA__, OpenGraph video tags) directly inside Chrome.
//   3. Watches SPA route changes (YouTube yt-navigate-finish, Twitch/TikTok/Reddit
//      history changes, URL polling) so clicking any new video inside an SPA
//      triggers immediate per-video inspection and covers blocked videos in-place.

(() => {
  if (window.__moderatorChromebookGuardLoaded) return;
  window.__moderatorChromebookGuardLoaded = true;

  const isTopFrame = window.top === window;
  const OVERLAY_ID = "__moderator_inspecting_overlay__";
  const BLOCK_OVERLAY_ID = "__moderator_inline_block__";

  let lastCheckedURL = "";
  let mediaGuardActive = false;
  let inspectTimer = null;
  let evalSeq = 0;

  // -------------------------------------------------------------------------
  // Media Pause Guard (Prevents Unapproved Videos From Playing During Check)
  // -------------------------------------------------------------------------

  function pauseAllMedia() {
    document.querySelectorAll("video, audio").forEach((el) => {
      try {
        if (!el.paused) el.pause();
        el.muted = true;
      } catch {
        // ignore cross-origin or detached media
      }
    });
  }

  document.addEventListener("play", (ev) => {
    if (!mediaGuardActive) return;
    const t = ev.target;
    if (t && (t.tagName === "VIDEO" || t.tagName === "AUDIO")) {
      try {
        t.pause();
        t.muted = true;
      } catch {
        // ignore
      }
    }
  }, true);

  function unmuteMediaAfterAllow() {
    mediaGuardActive = false;
    document.querySelectorAll("video, audio").forEach((el) => {
      try {
        el.muted = false;
      } catch {
        // ignore
      }
    });
  }

  // -------------------------------------------------------------------------
  // Material Design 3 Inspecting & Inline Block Overlays
  // -------------------------------------------------------------------------

  function removeInspectOverlay() {
    if (inspectTimer) {
      clearTimeout(inspectTimer);
      inspectTimer = null;
    }
    const existing = document.getElementById(OVERLAY_ID);
    if (existing) existing.remove();
  }

  function removeInlineBlockOverlay() {
    const existing = document.getElementById(BLOCK_OVERLAY_ID);
    if (existing) existing.remove();
  }

  function showInspectOverlay(domain) {
    if (document.getElementById(OVERLAY_ID) || !document.documentElement) return;
    const el = document.createElement("div");
    el.id = OVERLAY_ID;
    el.setAttribute("style", [
      "position:fixed", "inset:0", "z-index:2147483646",
      "background:rgba(255,248,245,0.94)", "backdrop-filter:blur(8px)",
      "display:flex", "align-items:center", "justify-content:center",
      "font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif",
      "color:#221A17"
    ].join(";"));
    el.innerHTML = `
      <div style="background:#FFFBF9;border:1px solid #D6C3BB;border-radius:28px;padding:2rem 2.25rem;max-width:460px;width:90%;text-align:center;box-shadow:0 8px 28px rgba(34,26,23,0.12)">
        <div style="width:44px;height:44px;border-radius:50%;border:4px solid #F4E7E1;border-top-color:#A8431E;margin:0 auto 1rem;animation:__modSpin .9s linear infinite"></div>
        <div style="display:inline-block;background:#C5E7DA;color:#11382C;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.03em;margin-bottom:10px">MODERATOR AI SAFETY CHECK</div>
        <h2 style="margin:0 0 8px;font-size:1.25rem;color:#221A17">Checking this page for class safety…</h2>
        <p style="margin:0;color:#52443E;font-size:0.92rem;line-height:1.5">Inspecting <strong style="color:#A8431E"></strong> for educational &amp; research value. Once approved, it is remembered automatically.</p>
      </div>
      <style>@keyframes __modSpin{to{transform:rotate(360deg)}}</style>
    `;
    const strong = el.querySelector("strong");
    if (strong) strong.textContent = domain;
    document.documentElement.appendChild(el);
  }

  function showInlineBlockOverlay(targetURL, verdict, serverUrl, studentEmail) {
    removeInspectOverlay();
    removeInlineBlockOverlay();
    mediaGuardActive = true;
    pauseAllMedia();

    const host = document.createElement("div");
    host.id = BLOCK_OVERLAY_ID;
    host.setAttribute("style", [
      "position:fixed", "inset:0", "z-index:2147483647",
      "background:rgba(255,248,245,0.97)", "backdrop-filter:blur(10px)",
      "display:flex", "align-items:center", "justify-content:center",
      "font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif",
      "padding:16px", "color:#221A17"
    ].join(";"));

    const card = document.createElement("div");
    card.setAttribute("style", [
      "background:#FFFBF9", "border:1px solid #D6C3BB", "border-radius:28px",
      "padding:2rem", "max-width:560px", "width:100%",
      "box-shadow:0 12px 32px rgba(34,26,23,0.14)"
    ].join(";"));

    card.innerHTML = `
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px">
        <span style="background:#FFDAD6;color:#410002;padding:5px 12px;border-radius:999px;font-size:12px;font-weight:700;text-transform:uppercase" id="__modCat"></span>
        <span style="font-size:12px;color:#52443E" id="__modSrc"></span>
      </div>
      <h2 style="margin:0 0 8px;font-size:1.35rem;color:#221A17">This video or page is blocked for class</h2>
      <p style="margin:0 0 12px;color:#52443E;font-size:0.95rem;line-height:1.5" id="__modReason"></p>
      <div style="background:#F4E7E1;border-radius:12px;padding:10px 12px;font-family:monospace;font-size:12px;word-break:break-all;color:#52443E;margin-bottom:16px" id="__modUrl"></div>
      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center">
        <button id="__modBackBtn" style="background:#A8431E;color:#fff;border:none;border-radius:999px;padding:10px 18px;font-weight:600;cursor:pointer">Go Back</button>
        <button id="__modRevBtn" style="background:#C5E7DA;color:#11382C;border:none;border-radius:999px;padding:10px 18px;font-weight:600;cursor:pointer">Request Teacher Review</button>
        <span id="__modRevMsg" style="font-size:13px;color:#1F624E;font-weight:500"></span>
      </div>
    `;
    card.querySelector("#__modCat").textContent = verdict.category || "Blocked";
    card.querySelector("#__modSrc").textContent = `Source: ${verdict.source || "ai"}`;
    card.querySelector("#__modReason").textContent = verdict.reason || "Blocked by school content policy.";
    card.querySelector("#__modUrl").textContent = targetURL;

    card.querySelector("#__modBackBtn").addEventListener("click", () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = "about:blank";
      }
    });

    card.querySelector("#__modRevBtn").addEventListener("click", async () => {
      const msgEl = card.querySelector("#__modRevMsg");
      if (!serverUrl) {
        msgEl.textContent = "Server URL unavailable.";
        return;
      }
      msgEl.textContent = "Submitting request…";
      try {
        const res = await fetch(`${serverUrl}/api/reviews`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            url: targetURL,
            domain: window.location.hostname,
            student_email: studentEmail || "",
            student_note: "Requested review from Chromebook extension",
            original_reason: verdict.reason || ""
          })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        msgEl.textContent = "Sent to your teacher for review!";
      } catch (err) {
        msgEl.style.color = "#BA1A1A";
        msgEl.textContent = `Failed: ${err.message}`;
      }
    });

    host.appendChild(card);
    document.documentElement.appendChild(host);
  }

  // -------------------------------------------------------------------------
  // Clean DOM + Multi-Platform Video Metadata Extraction
  // -------------------------------------------------------------------------

  function cleanText(s, maxLen) {
    const out = String(s || "").replace(/\s+/g, " ").trim();
    return maxLen && out.length > maxLen ? out.slice(0, maxLen) : out;
  }

  function metaContent(selector) {
    const el = document.querySelector(selector);
    return el ? cleanText(el.getAttribute("content"), 360) : "";
  }

  function extractVideoPlatformMetadata() {
    const host = window.location.hostname.toLowerCase();
    const parts = [];
    let title = "";
    let siteName = "";
    let ogType = "";
    let desc = "";
    let hasVideo = Boolean(document.querySelector("video"));

    // 1. YouTube live DOM (works reliably on SPA clicks!)
    if (host === "youtube.com" || host.endsWith(".youtube.com")) {
      const ytTitle =
        document.querySelector("h1.ytd-watch-metadata yt-formatted-string")?.textContent ||
        document.querySelector("ytd-reel-video-renderer[is-active] h2")?.textContent ||
        document.querySelector("meta[name='title']")?.getAttribute("content") ||
        document.title.replace(/\s*-\s*YouTube$/, "");
      const ytChannel =
        document.querySelector("ytd-watch-metadata ytd-channel-name a")?.textContent ||
        document.querySelector("#owner #channel-name a")?.textContent ||
        document.querySelector("link[itemprop='name']")?.getAttribute("content") || "";
      const ytCategory =
        document.querySelector("meta[itemprop='genre']")?.getAttribute("content") || "";
      const ytDesc =
        document.querySelector("ytd-text-inline-expander#description-inline-expander")?.textContent ||
        document.querySelector("#description-inner")?.textContent ||
        metaContent("meta[name='description']");

      if (ytTitle || ytChannel || ytCategory) {
        hasVideo = true;
        title = cleanText(ytTitle, 200);
        siteName = ytChannel ? `YouTube — ${cleanText(ytChannel, 90)}` : "YouTube";
        ogType = ytCategory ? `video:${cleanText(ytCategory, 50)}` : "video";
        desc = cleanText(ytDesc, 360);
        parts.push(`YouTube Video | Category: ${cleanText(ytCategory, 60) || "Unknown"} | Channel: ${cleanText(ytChannel, 80)}`);
        if (title) parts.push(`Title: ${title}`);
        if (desc) parts.push(`Description: ${desc}`);
      }
    }

    // 2. Twitch live DOM (stream title + game category + broadcaster)
    if (host === "twitch.tv" || host.endsWith(".twitch.tv")) {
      const twTitle =
        document.querySelector("[data-a-target='stream-title']")?.textContent ||
        document.querySelector("h2[data-a-target='stream-title']")?.textContent || "";
      const twGame =
        document.querySelector("[data-a-target='stream-game-link']")?.textContent || "";
      const twChannel =
        document.querySelector("h1.tw-title")?.textContent || window.location.pathname.split("/").filter(Boolean)[0] || "";
      if (twTitle || twGame) {
        hasVideo = true;
        title = cleanText(twTitle || document.title, 200);
        siteName = twChannel ? `Twitch — ${cleanText(twChannel, 80)}` : "Twitch";
        ogType = twGame ? `video:${cleanText(twGame, 60)}` : "video";
        parts.push(`Twitch Stream | Category/Game: ${cleanText(twGame, 80)} | Channel: ${cleanText(twChannel, 80)}`);
        if (title) parts.push(`Title: ${title}`);
      }
    }

    // 3. JSON-LD VideoObject / Article / Course (Vimeo, Dailymotion, Rumble, TED, PBS, news, etc.)
    document.querySelectorAll("script[type='application/ld+json']").forEach((sc) => {
      try {
        const raw = sc.textContent || "";
        if (!raw || raw.length > 200000) return;
        const parsed = JSON.parse(raw);
        const items = Array.isArray(parsed) ? parsed : (Array.isArray(parsed["@graph"]) ? parsed["@graph"] : [parsed]);
        for (const obj of items) {
          if (!obj || typeof obj !== "object") continue;
          const t = String(obj["@type"] || "");
          if (/video|clip|movie/i.test(t)) hasVideo = true;
          const name = cleanText(obj.name || obj.headline, 180);
          const genre = cleanText(Array.isArray(obj.genre) ? obj.genre.join(", ") : obj.genre, 80);
          const ldDesc = cleanText(obj.description, 320);
          const author = cleanText(typeof obj.author === "string" ? obj.author : obj.author?.name, 80);
          if (name && !title) title = name;
          if (genre && !ogType) ogType = hasVideo ? `video:${genre}` : genre;
          if (ldDesc && !desc) desc = ldDesc;
          if (name || genre || ldDesc) {
            parts.push(`Structured(${t || "Meta"}): ${[name, genre && `Category: ${genre}`, author && `Author: ${author}`, ldDesc].filter(Boolean).join(" | ")}`);
          }
        }
      } catch {
        // ignore malformed JSON-LD
      }
    });

    return { title, siteName, ogType, desc, hasVideo, structuredText: parts.join("\n") };
  }

  function extractSnapshot(maxChars = 2400) {
    const media = extractVideoPlatformMetadata();

    const canonical = document.querySelector("link[rel='canonical']")?.getAttribute("href") || "";
    const title = media.title || cleanText(document.title, 200) || metaContent("meta[property='og:title']");
    const metaDesc = media.desc || metaContent("meta[name='description']") || metaContent("meta[property='og:description']");
    const siteName = media.siteName || metaContent("meta[property='og:site_name']");
    const ogType = media.ogType || metaContent("meta[property='og:type']");
    const hasCodeBlocks = Boolean(document.querySelector("pre, code"));
    const hasVideoMeta = media.hasVideo || Boolean(
      document.querySelector("video, meta[property='og:video'], meta[property='og:video:url'], meta[name='twitter:player']")
    );

    const headings = [];
    document.querySelectorAll("h1, h2, h3").forEach((h) => {
      if (headings.length < 8) {
        const t = cleanText(h.textContent, 120);
        if (t && !headings.includes(t)) headings.push(t);
      }
    });

    // Prefer <main> / <article> to avoid nav/footer/cookie boilerplate and minimize tokens.
    let bodyText = "";
    const mainRoot = document.querySelector("main, article, [role='main']");
    if (mainRoot) {
      bodyText = cleanText(mainRoot.innerText || mainRoot.textContent, maxChars);
    }
    if (bodyText.length < 200 && document.body) {
      const clone = document.body.cloneNode(true);
      clone.querySelectorAll("script, style, nav, footer, aside, form, noscript, svg, [role='navigation'], [role='dialog'], [role='banner']").forEach((n) => n.remove());
      bodyText = cleanText(clone.innerText || clone.textContent, maxChars);
    }

    let combined = [media.structuredText, bodyText].filter(Boolean).join("\n");
    if (combined.length > maxChars) combined = combined.slice(0, maxChars);

    return {
      url: window.location.href,
      canonical_url: canonical,
      domain: window.location.hostname.toLowerCase(),
      title,
      meta_description: metaDesc,
      site_name: siteName,
      og_type: ogType,
      headings,
      text_excerpt: combined,
      has_code_blocks: hasCodeBlocks,
      has_video_meta: hasVideoMeta
    };
  }

  function waitForDOMReady() {
    if (document.readyState === "interactive" || document.readyState === "complete") {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      const done = () => resolve();
      document.addEventListener("DOMContentLoaded", done, { once: true });
      setTimeout(done, 1500);
    });
  }

  function isVideoWatchPage(urlStr) {
    try {
      const u = new URL(urlStr);
      const h = u.hostname.toLowerCase();
      const p = u.pathname.toLowerCase();
      if ((h.includes("youtube.com") || h === "youtu.be") && (p === "/watch" || p.startsWith("/shorts/") || p.startsWith("/embed/") || p.startsWith("/live/"))) return true;
      if (h.includes("vimeo.com") && /^\/(?:video\/)?\d+/.test(p)) return true;
      if (h.includes("dailymotion.com") && (p.includes("/video/"))) return true;
      if (h.includes("twitch.tv") && p.length > 1) return true;
      if (h.includes("tiktok.com") && p.includes("/video/")) return true;
      if (h.includes("kick.com") && p.length > 1) return true;
      if (h.includes("rumble.com") && p.length > 1) return true;
      return false;
    } catch {
      return false;
    }
  }

  // -------------------------------------------------------------------------
  // Main Evaluation Lifecycle
  // -------------------------------------------------------------------------

  async function inspectCurrentPage(force = false) {
    const curURL = window.location.href;
    if (!curURL.startsWith("http://") && !curURL.startsWith("https://")) return;
    if (!force && curURL === lastCheckedURL) return;
    lastCheckedURL = curURL;

    // For iframes, only inspect embedded video/media players (avoid burning tokens on ad/widget iframes).
    if (!isTopFrame && !isVideoWatchPage(curURL)) return;

    const mySeq = ++evalSeq;
    removeInlineBlockOverlay();

    let preResp;
    try {
      preResp = await chrome.runtime.sendMessage({ type: "PRECHECK", url: curURL });
    } catch {
      return;
    }
    if (mySeq !== evalSeq || !preResp || !preResp.verdict) return;

    const pre = preResp.verdict;
    if (pre.action === "allow") {
      removeInspectOverlay();
      unmuteMediaAfterAllow();
      return;
    }
    if (pre.action === "block") {
      if (isTopFrame && preResp.blockedPageUrl && !isVideoWatchPage(curURL)) {
        window.location.replace(preResp.blockedPageUrl);
      } else {
        showInlineBlockOverlay(curURL, pre, preResp.serverUrl, preResp.studentEmail);
      }
      return;
    }

    // Stage 4 required (action === "need_ai"):
    mediaGuardActive = true;
    pauseAllMedia();

    const delayMs = Number(preResp.interstitialDelayMs ?? 350);
    if (isTopFrame) {
      inspectTimer = setTimeout(() => {
        if (mySeq === evalSeq) showInspectOverlay(window.location.hostname);
      }, delayMs);
    }

    await waitForDOMReady();
    // On SPAs like YouTube/Twitch, give the client router a brief beat to populate video title/channel.
    if (isVideoWatchPage(curURL)) {
      await new Promise((r) => setTimeout(r, 450));
      pauseAllMedia();
    }
    if (mySeq !== evalSeq) return;

    const snapshot = extractSnapshot(2400);
    let evalResp;
    try {
      evalResp = await chrome.runtime.sendMessage({ type: "EVALUATE", snapshot });
    } catch {
      removeInspectOverlay();
      return;
    }
    if (mySeq !== evalSeq || !evalResp || !evalResp.verdict) return;

    removeInspectOverlay();
    const res = evalResp.verdict;
    if (res.action !== "allow") {
      if (isTopFrame && evalResp.blockedPageUrl && !isVideoWatchPage(curURL)) {
        window.location.replace(evalResp.blockedPageUrl);
      } else {
        showInlineBlockOverlay(curURL, res, evalResp.serverUrl, evalResp.studentEmail);
      }
      return;
    }

    unmuteMediaAfterAllow();
  }

  // Run on initial document load.
  inspectCurrentPage(true);

  // React to SPA navigations (YouTube, Twitch, TikTok, Reddit, Vimeo, etc.).
  window.addEventListener("yt-navigate-finish", () => inspectCurrentPage(true));
  window.addEventListener("popstate", () => inspectCurrentPage(false));
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === "SPA_NAVIGATED") {
      inspectCurrentPage(true);
    }
  });

  // Lightweight URL watcher catches pushState/replaceState SPAs that don't fire popstate.
  setInterval(() => {
    if (window.location.href !== lastCheckedURL) {
      inspectCurrentPage(false);
    }
  }, 800);
})();
