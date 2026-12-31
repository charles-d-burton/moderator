<p align="center">
  <img src="assets/logo.png" alt="Moderator Logo" width="160" />
</p>

<h1 align="center">Moderator</h1>

<p align="center">
  <strong>Go 1.27 + eBPF + Pluggable AI School Web Content Filter</strong><br/>
  Fast kernel-level blocking, Hagezi DNS blocklists, teacher whitelists, and page-level AI inspection for student research.
</p>

---

## Why Moderator?

Teachers and school IT teams spend hours maintaining manual whitelists because students constantly need new news articles, academic journals, scholarly papers, coding tutorials, and educational videos for research.

**Moderator** solves this with a strict 4-stage decision pipeline:

1. **Blacklist First (Fast Drop)** — Integrates [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (domains, hosts, wildcard, and adblock formats) plus custom school blacklists. Enforced in **eBPF (XDP/TC)**, at the **DNS layer** (including CNAME-cloaking defense), and at the **proxy SNI/HTTP layer**. If matched → **drop immediately**.
2. **School Whitelist (Fast Allow)** — Teacher-approved domains and URL prefixes pass straight through without AI inspection. Pinned/MDM domains can be added to **TLS Bypass** so eBPF routes them directly around MITM.
3. **Verdict Cache & Teacher Overrides** — Lock-free in-memory L1 (`HashTrieMap`) + persistent SQLite L2 cache keyed at **URL/page granularity**, with instant one-click teacher overrides.
4. **Configurable AI Page Inspector** — For uncategorized sites, Moderator terminates TLS (using a school-trusted Root CA), extracts sanitized page structure (title, metadata, headings, code/video signals, clean text wrapped in prompt-injection delimiters), and asks your configured AI agent whether **that specific page** is safe and valuable for student research.

---

## Architecture

```
Student Devices (Windows / macOS / Linux / ChromeOS)
  • Default gateway → Linux Moderator appliance (or explicit HTTP/HTTPS proxy)
  • School Root CA installed via GPO / MDM / trust store
        │
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Linux Gateway (Go 1.27 + eBPF)                                          │
│                                                                         │
│  ┌──────────────────────────────┐   ┌────────────────────────────────┐  │
│  │ eBPF Fast-Path (XDP + TC)    │   │ DNS Filter (:53 / :5353)       │  │
│  │ • XDP drops blocked IPs      │◄──│ • Hagezi + custom blacklist    │  │
│  │ • TC bypasses pinned IPs     │   │ • CNAME cloaking protection    │  │
│  │ • TC marks HTTP/HTTPS flows  │   │ • Syncs bypass/block IPs→eBPF  │  │
│  │   for TPROXY delivery        │   └────────────────────────────────┘  │
│  │ • Ringbuf flow telemetry     │                                       │
│  └──────────────┬───────────────┘                                       │
│                 ▼                                                       │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │ Go TLS-Intercepting Proxy (Transparent TPROXY + Explicit CONNECT)│   │
│  │ • Dynamic ECDSA P-256 Root CA + lock-free leaf cert cache        │   │
│  │ • Stage 1: Blacklist → 403 Block Page                            │   │
│  │ • Stage 2: Whitelist → Stream untouched                          │   │
│  │ • Stage 3: Cached Verdict / Teacher Override                     │   │
│  │ • Stage 4: Page-level AI Inspection (coalesced via channels)     │   │
│  │ • Smart subresource allowance for already-approved parent pages  │   │
│  └──────────────┬───────────────────────────┬───────────────────────┘   │
│                 ▼                           ▼                           │
│  ┌────────────────────────────┐  ┌──────────────────────────────────┐   │
│  │ Pluggable AI Inspector     │  │ Teacher Web Dashboard (:9090)    │   │
│  │ • Ollama (local on-prem)   │  │ • Live stats & eBPF counters     │   │
│  │ • OpenAI / vLLM / Groq     │  │ • Student review request queue   │   │
│  │ • Anthropic Claude         │  │ • Searchable audit log + override│   │
│  │ • Google Gemini            │  │ • Whitelist/Blacklist/Bypass UI  │   │
│  │ • Heuristic (offline mode) │  │ • Live URL policy simulator      │   │
│  └────────────────────────────┘  └──────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Go 1.27 Concurrency & Lock-Free Design

Moderator avoids `sync.Mutex` / `sync.RWMutex` entirely, combining **channel-driven CSP actors** with modern **Go 1.23–1.27 lock-free atomics**:

- **`unique.Handle[string]` (Go 1.23+)** inside `internal/blocklist/trie.go`: Interns repeated DNS labels across 300k–500k Hagezi domains for pointer-equality lookups and low GC pressure, with zero slice allocations on `Match`.
- **`sync.Map` on `internal/sync.HashTrieMap` (Go 1.24+)** as a lock-free L1 read fast path for minted TLS leaf certificates (`internal/ca`) and cached URL verdicts (`internal/policy`).
- **`atomic.Pointer[T]`** for immutable hot-swapped snapshots (`RuleSnapshot`, `inspectorState`, `bpfMapRefs`), benefiting from Go 1.27's reduced GC scan overhead on long-lived read-only structures.
- **`atomic.Uint32.Or()` / `.And()` (Go 1.23+)** for lock-free eBPF attachment bitflags and **`atomic.Uint64`** for zero-contention live telemetry counters.
- **Channel CSP coordinators** for coalescing concurrent AI evaluations per URL (`internal/policy`), leaf cert minting (`internal/ca`), feed cache state (`internal/blocklist`), and eBPF lifecycle (`internal/ebpfctrl`), plus **`sync.WaitGroup.Go`** (Go 1.25+).

---

## Quick Start

### Prerequisites
- Go 1.27+
- Clang/LLVM + Linux BPF headers (`sudo apt install clang llvm libbpf-dev linux-headers-$(uname -r)`) to compile eBPF C programs

### Build & Run Locally (Explicit Proxy + Teacher Dashboard)
```bash
cp config.example.yaml config.yaml
make build
./bin/moderator --config config.yaml
```

Then:
- Open the **Teacher Dashboard** at `http://localhost:9090`
- Download the School Root CA at `http://localhost:9090/ca.crt`
- Point a browser or `curl` at the proxy on `http://localhost:8080`

### Using a Local On-Premise LLM (Ollama — FERPA/CIPA Friendly)
```yaml
ai:
  provider: ollama
  model: llama3.2
  endpoint: "http://127.0.0.1:11434"
  grade_level: "High School (9-12)"
```

### Using OpenAI / vLLM / Anthropic / Gemini
Set `ai.provider` to `openai`, `anthropic`, or `gemini`, set `ai.model`, and export `MODERATOR_AI_API_KEY` (or the provider's standard env var like `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`).

### Linux Gateway Deployment (Transparent Proxy + eBPF Fast-Path)
1. Configure `ebpf.enabled: true`, `ebpf.interface: eth1`, `proxy.transparent_http_addr: ":18080"`, `proxy.transparent_https_addr: ":18443"`, and `dns.listen_addr: ":53"` in `config.yaml`.
2. Run the Linux gateway setup script:
   ```bash
   sudo LAN_IFACE=eth1 WAN_IFACE=eth0 ./deploy/gateway-setup.sh
   sudo ./bin/moderator --config config.yaml --ebpf --iface eth1
   ```
3. Install `moderator-ca.crt` on Windows, macOS, Linux, or ChromeOS student machines using [deploy/client-certs.md](deploy/client-certs.md).

---

## Testing

```bash
make test
```

Includes unit and end-to-end integration tests covering:
- Compiled eBPF ELF validation via `cilium/ebpf`
- Hagezi blocklist parsing (domains, hosts, wildcard, ABP) and reversed-label trie matching
- Strict policy order (Blacklist → Whitelist → Cache/Override → AI) & channel singleflight coalescing
- End-to-end HTTPS MITM proxy inspection with page-level partial allowance (allowing an educational page while blocking a gaming page on the *same* HTTPS domain!)
- DNS filter blacklisting & CNAME-cloaking defense
- All AI provider adapters (OpenAI, Ollama, Anthropic, Gemini, Heuristic) + HTML extraction
- Teacher Dashboard REST API & student review request resolution

---

## License

Dual-licensed under MIT / GPL-2.0 (matching eBPF kernel program licensing).
