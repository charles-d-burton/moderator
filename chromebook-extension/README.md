# Moderator for Chromebooks (Manifest V3 Extension)

GoGuardian-style, zero-bandwidth-backhaul ChromeOS extension backed by your district's **Moderator** server.

## How it works
1. **Force-installed via Google Admin Console** (`ExtensionInstallForcelist`) — students cannot disable or remove it.
2. **Automatic student attribution** via `chrome.identity.getProfileUserInfo()` — works seamlessly on shared Chromebook carts across class periods.
3. **Zero video bandwidth backhaul**: Video streams (YouTube, Twitch, Vimeo, Dailymotion, TikTok, Kick, Rumble) flow directly from the video CDN to the Chromebook once approved, while Moderator inspects individual video metadata (title, channel, official category/game, tags, description) and halts/blocks non-educational videos in-place.
4. **4-Stage Pipeline + Local L1 Cache**:
   - In-extension L1 cache (up to 2,000 entries) resolves repeat visits in `<1ms` with **0 server calls and 0 LLM tokens**.
   - Uncached navigations run `POST /api/extension/precheck` (HaGeZi Blacklist → Whitelist → Server L1/L2 Cache).
   - Only uncategorized pages run `POST /api/extension/evaluate` using compact `<main>`/`<article>` + video metadata extracted directly inside Chrome.
   - Blocked pages/videos display a Material Design 3 block screen with a 1-click **Request Teacher Review** form pre-filled with the student's Google Workspace email.

---

## Packaging for Chrome Web Store / Google Admin Console

```bash
make package-chromebook
```

This creates `chromebook-extension/dist/moderator-chromebook-extension.zip` ready to upload as a **Private / Unlisted** extension in the Chrome Web Store Developer Dashboard (restricted to your school district's Google Workspace domain).

---

## Deploying via Google Admin Console (Chrome Enterprise)

1. **Force-install the extension**:
   - Open **Google Admin Console → Devices → Chrome → Apps & extensions → Users & browsers**.
   - Select your student Organizational Unit (OU).
   - Click **+** → **Add from Chrome Web Store** (or **Add Chrome app or extension by ID**) and set Installation Policy to **Force install + pin to browser toolbar**.
2. **Apply Managed Policy JSON**:
   - Click **Moderator for Chromebooks** in the list.
   - Under **Policy for extensions**, paste the contents of [google-admin-policy.json](../deploy/chromebook/google-admin-policy.json) with your `server_url` and `enroll_token` (matching `agents.enroll_token` in your server's `config.yaml`).
   - Click **Save**. The extension locks into **Managed (Admin Policy)** read-only mode on every student Chromebook automatically.
3. **Recommended Chromebook Hardening Policies** (*Devices → Chrome → Settings → Users & browsers*):
   - **Incognito mode**: `Disallow incognito mode`
   - **Guest mode**: `Disallow guest mode`
   - **Developer tools**: `Never allow use of built-in developer tools`
   - **Task Manager**: `Block users from ending processes with the Chrome task manager`

---

## Quick Local Testing (Chrome / Chromium / Chromebook Dev Mode)

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `chromebook-extension/` directory.
3. Click the **Moderator** toolbar icon, set **Moderator Server URL** (e.g. `http://mesick-server:9090`), optional **Enrollment Token**, and **Fallback Student Email**, then click **Save**.
4. Browse to an educational video and a gaming video on YouTube/Twitch/Vimeo — watch live verdicts and token usage appear in your Moderator portal!
