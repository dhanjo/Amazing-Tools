# Security Tools — Complete Tool Inventory

> Reference doc for the tool architecture of the Security Tools AI-pentester (Go).
> Extracted from `Security Tools/internal/tools/` + `internal/agent/`.
> Purpose: source-of-truth for porting the tool engine into `bugtoolharness` (Python / PydanticAI).

---

## TL;DR — the two layers

Security Tools does **not** expose 50 tools to the LLM. It exposes **27 LLM-facing tools** across **15 packages**. The real pentest power sits one layer down: `terminal_execute` is a hardened shell that drives **40+ external security binaries** (nmap, nuclei, sqlmap…). Plus an **862-skill** methodology catalog loaded on demand.

```
┌──────────────────────────────────────────────────────────┐
│ LAYER 1 — 27 LLM tools (typed, XML-called, in registry)  │
└───────────────────────────┬──────────────────────────────┘
                            │ terminal_execute (gateway)
┌───────────────────────────▼──────────────────────────────┐
│ command-rewrite hardening (rate-limit, timing cap,        │
│ scan-header inject, binary wrappers, circuit breaker)     │
└───────────────────────────┬──────────────────────────────┘
                            │
┌───────────────────────────▼──────────────────────────────┐
│ LAYER 2 — 40+ external binaries (nmap nuclei sqlmap ...)  │
└──────────────────────────────────────────────────────────┘

  ⟂ SIDE ASSET — skills/  (862 playbooks, 47 categories)
    loaded on demand via list_skills / search_skills / read_skill
```

---

## The engine (how tools are defined & run)

| Piece | File | Role |
|---|---|---|
| `Tool{Name, Description, []Parameter, Execute}` | `tools/registry.go` | tool contract |
| `Registry` (map + circuit breaker) | `tools/registry.go` | holds & runs tools |
| `CircuitBreaker` (5 fails → open 60s) | `tools/registry.go` | per-tool failure guard |
| `Execute()` | `tools/registry.go` | circuit → arg copy → `_raw`→required map → validate → run → record |
| `SchemaXML()` | `tools/registry.go` | builds `<tools>` block for system prompt |
| `MatchByParams` / `RequiresParams` | `tools/registry.go` | repair malformed XML tool-calls |
| `RunCommand()` | `tools/exec.go` | shell-out helper |
| Registration | each pkg `func Register(r *Registry)`, wired in `agent.go:262` | assembles registry |

Parameter legend below: `*` = **required**.

---

## LAYER 1 — The 27 LLM Tools

### Recon / Search

#### `web_search` — pkg `websearch`
Search the web (Google/Bing/Brave).
`query*, max_results`

#### `cve_search` — pkg `websearch`
CVE lookup via NIST NVD API.
`cve_id*`

#### `exploit_search` — pkg `websearch`
Exploit lookup via Exploit-DB.
`query*`

#### `code_search` — pkg `codesearch`
Whitebox source-code search over the target's cloned source (ripgrep-backed). Finds dangerous **sinks**, traces to reachable HTTP routes. Sink classes: `rce, cmdi, sqli, deserialization, ssrf, fileio, template, secrets, auth, redirect, crypto`. Only available when source is present.
`query, sinks, glob, path, max`

### Execution / Action

#### `terminal_execute` — pkg `terminal` ★ **the gateway**
Execute a shell command; returns stdout, stderr, exit code. Drives the entire external-binary arsenal (Layer 2). Commands are **rewritten** for safety: rate-limit injection, nmap timing caps, scan-header injection, binary wrappers.
`command*`

#### `http_request` — pkg `httpclient`
Structured HTTP request with session auth (preferred over `curl` for authed calls). Headers accept string/number/array values.
`url*, method, body, follow_redirects, timeout, max_bytes`

#### `python_action` — pkg `python`
Execute Python 3 in a subprocess sandbox.
`code*, timeout`

#### `send_request` — pkg `proxy`
Send HTTP through the Caido proxy (falls back to direct). Responses >10KB auto-saved to `/tmp/`.
`method*, url*, headers, body`

#### `list_requests` — pkg `proxy`
List HTTP requests captured by the Caido proxy.
`count, filter`

### Browser

#### `browser_action` — pkg `browser`
Headless Chromium control — login flows, JS-heavy apps, security testing. Actions: `launch, goto, snapshot` (semantic element tree `@e1…`), `click, type, submit`, screenshots, JS exec.
`command*, url, selector, text, code, direction, tab_id, proxy, name, domain, timeout, fields, session_name`

#### `page_agent` — pkg `pageagent`
In-page GUI sub-agent for granular control of complex widgets (menus, dropdowns, tabs, accordions, modals). Use over `browser_action` for menu discovery / element enumeration.
`command*, id, action, selector, text, timeout`

#### `agentmail` — pkg `agentmail`
Temp email inboxes to test **signup / login / password-reset / OTP** flows on the target. Explicitly **not** for sending phishing.
`action*, inbox_id, username, display_name, subject, message_id, timeout`

### Vulnerability Confirmation

#### `oob_callback` — pkg `oob`
Out-of-band (OAST) oracle to **confirm blind vulns** (blind SSRF/RCE/XSS, XXE, blind SQLi/CMDi). Captures DNS/HTTP/SMTP callbacks via interactsh (no server setup). Workflow: `action=generate` → get callback host → plant in payload → poll.
`action, token`

#### `report_vulnerability` — pkg `reporting`
Report a **VERIFIED, EXPLOITED** vuln with proof. Reports for severity ≥ medium **without exploitation proof are REJECTED** (exploit first, then report).
`title*, severity*, description*, exploitation_proof, verification_method, impact, target, endpoint, method, cve, cvss, cvss_vector, technical_analysis, poc_description, poc_script_code, remediation_steps, fix, cwe_id, owasp`

### File / Source

#### `str_replace_editor` — pkg `fileedit`
View/create/edit files. Commands: `view, create, str_replace, insert`.
`command*, path*, old_str, new_str, insert_line, view_range, file_text`

#### `list_files` — pkg `fileedit`
List files/dirs at a path.
`path*`

#### `search_files` — pkg `fileedit`
Ripgrep pattern search over files.
`pattern*, path, include`

### Memory / Knowledge

#### `add_note` — pkg `notes`
Persistent scratch memory (survives context pruning + whole scan). Track endpoints, params, tech stack, CSRF tokens, session cookies, exploit-chain state. Structured keys e.g. `csrf_token`, `sqli_confirmed`.
`key*, value*`

#### `read_notes` — pkg `notes`
Read all notes or one by key.
`key`

#### `list_skills` — pkg `skills`
List available skills by category (see the 862-skill catalog below).
`category`

#### `search_skills` — pkg `skills`
Keyword/concept search across the skill catalog (ranked). Faster than scanning `list_skills` across 800+ skills.
`query*, category, max`

#### `read_skill` — pkg `skills`
Load a structured methodology skill (testing steps, tool commands, verification). Sourced from the agentskills.io standard.
`name*, category`

### Sub-agent Orchestration — pkg `agentsgraph`

> Security Tools **already** supports agent fan-out (sync + async, max 3 concurrent).

#### `create_agent`
Spawn a sub-agent **synchronously** (blocks, returns results). For focused delegation ("scan this endpoint for SQLi").
`name*, task*, target`

#### `spawn_agent`
Spawn a sub-agent **asynchronously** → returns `agent_id` immediately. Max 3 concurrent.
`name*, task*, target`

#### `check_agent`
Poll status/partial results of an async sub-agent.
`agent_id*`

#### `wait_agent`
Block until a spawned sub-agent completes/fails.
`agent_id*, timeout`

### Control

#### `finish` — pkg `finish`
Signal task complete + summary.
`summary*`

---

## LAYER 2 — External Binary Arsenal

Driven via `terminal_execute`. Ranked by reference frequency across `internal/tools` + `internal/agent`:

### Core HTTP / probing
`curl` (250) · `httpx` (74) · `wget` (12) · `openssl` (6) · `httprobe` (5)

### Vulnerability scanning
`nuclei` (56) · `nikto` (8) · `wpscan` (9) · `joomscan` (5) · `trivy` (6) · `semgrep` (8)

### Injection / exploitation
`sqlmap` (47) · `dalfox` (16, XSS) · `commix` (1, cmd-injection) · `tplmap` (1, SSTI) · `xsstrike` (1)

### Port / network scanning
`nmap` (46) · `naabu` (17) · `masscan` (11)

### Content / dir discovery / fuzzing
`ffuf` (33) · `gobuster` (25) · `feroxbuster` (13) · `dirsearch` (13) · `wfuzz` (2)

### Subdomain / DNS enumeration
`subfinder` (25) · `dnsx` (23) · `findomain` (13) · `assetfinder` (12) · `puredns` (6) · `amass` (4) · `dig` (23) · `nslookup` (7) · `whois` (5)

### Crawling / URL discovery
`katana` (13) · `gospider` (13) · `hakrawler` (11) · `gau` (11) · `waybackurls` (8)

### Parameter discovery
`arjun` (15) · `paramspider` (11)

### API / GraphQL
`graphql` tooling (32)

### Fingerprinting
`whatweb` (9) · `wappalyzer` (2)

### Secrets scanning
`gitleaks` (9) · `trufflehog` (2)

### TLS
`testssl` (2) · `sslscan` (1)

### Cloud
`cloud_enum` (2) · `s3scanner` (1)

### Credential attacks
`hydra` (1)

### Utility
`jq` (21)

> Counts = source-mention frequency (proxy for centrality), **not** runtime usage. The agent decides which to run per-target.

---

## SIDE ASSET — Skills Catalog

**862 skills across 47 categories** in `tools/skills/data/`. Loaded on demand (not always in context) via `list_skills` / `search_skills` / `read_skill`. Each = a structured methodology playbook (agentskills.io standard).

Categories:

```
ai-security              api-security             application-security
binary-exploitation      blockchain-security      cloud-security
compliance-governance    container-security       coordination
cryptography             custom                   data-protection
deception-technology     devsecops                digital-forensics
endpoint-security        firmware-security        governance-risk-compliance
identity-access-management  incident-response     linux-hardening
macos-security           malware-analysis         mobile-security
network-security         network-services-pentesting  offensive-security
ot-ics-security          penetration-testing      phishing-defense
privacy-compliance       purple-team              ransomware-defense
reconnaissance           red-teaming              scan_modes
security-operations      soc-operations           social-engineering-defense
supply-chain-security    threat-detection         threat-hunting
threat-intelligence      vulnerability-management web-application-security
wireless-security        zero-trust-architecture
```

---

## Coupling note (for extraction)

`internal/tools` is not a clean copy — it depends on other Security Tools internals:

```
tools → config (11) · scanctx (10) · sandbox (3) · resources (3)
        proxy (2) · scanheaders (1) · ratelimit (1) · oob (1)
```

`scanctx` (session-scoped state) is the main entanglement. In a PydanticAI port this maps to **dependency injection (`deps`)**. The clean, self-contained core is `registry.go` + `exec.go`; everything valuable below (the command-rewrite hardening in `terminal.go`, ~2878 LOC) is worth porting but is coupled to `scanctx` / `scanheaders` / `ratelimit`.

---

## Package → tool map (quick index)

| Package | Tools |
|---|---|
| `terminal` | `terminal_execute` |
| `httpclient` | `http_request` |
| `python` | `python_action` |
| `proxy` | `send_request`, `list_requests` |
| `browser` | `browser_action` |
| `pageagent` | `page_agent` |
| `agentmail` | `agentmail` |
| `oob` | `oob_callback` |
| `reporting` | `report_vulnerability` |
| `codesearch` | `code_search` |
| `fileedit` | `str_replace_editor`, `list_files`, `search_files` |
| `notes` | `add_note`, `read_notes` |
| `websearch` | `web_search`, `cve_search`, `exploit_search` |
| `skills` | `list_skills`, `search_skills`, `read_skill` |
| `agentsgraph` | `create_agent`, `spawn_agent`, `check_agent`, `wait_agent` |
| `finish` | `finish` |
