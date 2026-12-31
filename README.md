<p align="center">
  <img src="assets/logo.png" alt="Moderator Logo" width="160" />
</p>

<h1 align="center">Moderator</h1>

<p align="center">
  <strong>Go 1.27 + eBPF + Pluggable AI School Web Content Filter</strong><br/>
  TLS 1.3 MITM with far-end certificate verification, selectable auto-updating HaGeZi blocklists, Google Classroom &amp; SSO RBAC, and page-level AI inspection for student research.
</p>

---

## Key Capabilities

### 1. Strict 4-Stage Filtering Pipeline
1. **Selectable Blacklists First (Fast Drop)** — Built-in categorized [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (`security`, `ads_trackers`, `adult`, `gambling`, `social`, `piracy`, `scams`) toggleable live in the Admin Portal and automatically kept up to date via conditional `ETag`/`Last-Modified` HTTP polling. Enforced in **eBPF (XDP/TC)**, **DNS** (with CNAME-cloaking defense), and the **proxy SNI/HTTP layer**.
2. **School Whitelist (Fast Allow)** — Teacher/admin-approved domains and URL prefixes pass straight through without AI inspection. Pinned/MDM domains can be added to **TLS Bypass** so eBPF routes them directly around MITM.
3. **Persistent Multi-Level Verdict Memory & Token Savings** — Lock-free `HashTrieMap` L1 (pre-warmed from SQLite on startup) + persistent L2 cache remembers approved pages for 7 days and auto-promotes consistently educational non-mixed domains (`domain_promote_threshold: 3`, 14-day TTL) so subsequent articles cost **0 AI tokens**. Mixed platforms (`youtube.com`, `reddit.com`, `medium.com`, etc.) stay strictly per-page/video while still remembering each approved video/post across the entire school.
4. **Configurable AI Page Inspector & Student Progress Interstitial** — For uncategorized sites, Moderator extracts sanitized page structure (title, metadata, headings, code/video signals, clean text wrapped in prompt-injection delimiters) and asks your configured AI agent (`Ollama`, `OpenAI`/vLLM/Groq, `Anthropic`, `Gemini`, or offline `Heuristic`) whether **that specific page** is safe for student research. If an AI call takes longer than `350ms`, browsers automatically see a calm, auto-refreshing **"Checking this page for class safety..."** interstitial (coalesced via channels so refreshes never duplicate token spend).

### 2. Production-Grade TLS 1.3 MITM (Without Breaking Far-End Certs)
- **Strict Far-End Certificate Verification:** Before minting a School CA leaf cert, Moderator completes a verified TLS 1.2/1.3 handshake against the real origin using system roots (`strict_upstream_tls: true`). Expired, self-signed, or mismatched origin certs are **rejected rather than masked** behind the trusted School Root CA.
- **Certificate SAN & Validity Mirroring:** Minted ECDSA P-256 leaf certs mirror the verified far-end cert's `DNSNames`, `IPAddresses`, `Organization`, and clamped validity window, with RFC 5280 / TLS 1.3 X.509 v3 extensions (`SubjectKeyId`, `AuthorityKeyId`, `KeyUsageDigitalSignature`, `ExtKeyUsageServerAuth`).
- **True Streaming, Native QUIC / HTTP/3 MITM, & Modern Protocols:** Uses Go's `http.Server` over a single-connection listener for full HTTP/1.1 streaming (video range requests, chunked transfers, WebSockets), handles large post-quantum TLS 1.3 ClientHellos (`X25519MLKEM768`) in SNI peeking, and supports **native QUIC / HTTP/3 MITM** (`ebpf.quic_mode: inspect`) via `quic-go/http3` + Linux UDP `IP_TRANSPARENT`/`IP_RECVORIGDSTADDR`/`IP_PKTINFO` (or set `quic_mode: block` for lightweight TCP TLS 1.3 fallback).
- **Cert Pinning Visibility:** Detects client `bad_certificate` / `unknown_ca` alerts and surfaces them in the audit log as `tls_pinning` candidates for one-click TLS Bypass.

### 3. Authentication, RBAC & Google Classroom Integration
- **Local Auth + OIDC/OAuth2 SSO:** Supports local PBKDF2-SHA256 accounts alongside standard OpenID Connect (Discovery + PKCE `S256` + JWKS `RS256`/`ES256` verification) for **Google Workspace**, **Microsoft Entra ID**, **Okta**, and any generic OIDC provider (Keycloak, Clever, ClassLink, Auth0).
- **Administrator vs. Teacher Roles:**
  - **Administrators** get a global district view across all students and classrooms plus full control over blocklist categories, global rules, AI settings, and user management.
  - **Teachers** see only their assigned classrooms, their own students' browsing activity, and their own students' review requests.
- **Google Classroom Integration:** Automatically requests Classroom readonly scopes on Google sign-in and syncs active courses, teachers, and student rosters via the Google Classroom API v1, paired with a lock-free device-IP / `X-Moderator-Student` identity registry.

### 4. Go 1.27 Mutex-Free Concurrency
Moderator uses **zero `sync.Mutex` / `sync.RWMutex`** across the entire codebase, combining channel-driven CSP actors with Go 1.23–1.27 lock-free atomics:
- `unique.Handle[string]` DNS label interning in `internal/blocklist/trie.go` (zero slice allocations on `Match`)
- `sync.Map` (`internal/sync.HashTrieMap`) lock-free L1 caches for minted leaf TLS certs, URL verdicts, portal sessions, and student device IPs
- `atomic.Pointer[T]` immutable snapshots (`RuleSnapshot`, `inspectorState`, `bpfMapRefs`)
- `atomic.Uint32.Or()` / `.And()` eBPF state bitflags & `atomic.Uint64` live telemetry counters
- Channel CSP coordinators for concurrent AI singleflight coalescing, cert minting, feed cache ownership, and eBPF lifecycle

---

## Quick Start

### Zero-Config Local Run
Moderator auto-resolves storage paths, LAN portal URL, upstream DNS (`/etc/resolv.conf`), single-NIC vs. dual-NIC gateway interface, and AI provider (`OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` → local Ollama → offline heuristic):

```bash
make build
./bin/moderator
```

Or copy the minimal [config.example.yaml](config.example.yaml) to `config.yaml` to customize SSO (Google Workspace, Microsoft Entra ID, Okta), AI settings, or gateway mode:
```bash
cp config.example.yaml config.yaml
./bin/moderator --config config.yaml
```

Default bootstrap local admin login (override via `MODERATOR_ADMIN_PASSWORD` or `config.yaml`, or pass `--no-auth` for open local testing):
- Portal: `http://localhost:9090` (`admin@school.local` / `moderator-change-me`)
- Root CA Download: `http://localhost:9090/ca.crt`
- Explicit HTTP/HTTPS Proxy: `localhost:8080`
- DNS Filter: `localhost:5353`

### Linux Gateway Deployment (Transparent Proxy + eBPF Fast-Path)
1. Enable `ebpf.enabled: true`, `ebpf.interface: eth1`, `proxy.transparent_http_addr: ":18080"`, `proxy.transparent_https_addr: ":18443"`, and `dns.listen_addr: ":53"` in `config.yaml`.
2. Configure IP forwarding, TPROXY policy routing, and WAN NAT:
   ```bash
   sudo LAN_IFACE=eth1 WAN_IFACE=eth0 ./deploy/gateway-setup.sh
   sudo ./bin/moderator --config config.yaml --ebpf --iface eth1
   ```
3. Deploy `moderator-ca.crt` to Windows, macOS, Linux, or ChromeOS student machines via [deploy/client-certs.md](deploy/client-certs.md).

---

## Testing

```bash
make test
```

## License

Dual-licensed under MIT / GPL-2.0.
