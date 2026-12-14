<div align="center">
  <img src="assets/logo.svg" alt="XOXSS logo" width="240">
</div>

<h1 align="center">XOXSS</h1>

<div align="center">

**Advanced, persistent, context-aware XSS scanner for authorized security testing.**

[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](#requirements)
![Version](https://img.shields.io/badge/version-2.2.0-informational.svg)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](#license)
[![Security Policy](https://img.shields.io/badge/security-policy-blue.svg)](docs/SECURITY.md)
[![Contributing](https://img.shields.io/badge/contributions-welcome-brightgreen.svg)](docs/CONTRIBUTING.md)
[![SARIF](https://img.shields.io/badge/report-SARIF%20v2.1.0-purple.svg)](#reports-and-exit-codes)
[![Authorized testing only](https://img.shields.io/badge/use-authorized%20testing%20only-red.svg)](#security-and-legal)

</div>

<br/>

> [!WARNING]
> XOXSS sends attack payloads. Use it only against systems you own or have explicit
> written permission to test. You are responsible for the targets you scan and for the
> data your payloads, callbacks and reports collect.

XOXSS (`xoxss`) is a Python XSS scanner built around one rule: **evidence before
findings**. It probes over HTTP first, classifies the reflection context, and only then
asks a real browser to prove execution. The same engine also covers passive
reconnaissance, JavaScript intelligence, OpenAPI operations, blind XSS through
out-of-band callbacks, prototype pollution, and large URL-list triage. Targets and
parameters can be seeded from captured traffic or API specifications (HAR, raw
requests, OpenAPI/Swagger, Postman, WSDL), and scans can be driven programmatically
through an MCP server or a token-authenticated REST API.

It is designed for three kinds of work:

- **Manual testing and bug bounty** — crawl a target, find injection points, and get
  browser-confirmed evidence with reproducible payloads.
- **CI and regression checks** — run HTTP-only scans, emit SARIF, and fail a build when
  an actionable finding appears.
- **Large-surface triage** — sweep tens of thousands of URLs in stateless mass mode and
  stream JSONL for downstream processing.

The CLI is the stable interface. `python xoxss.py`, `python -m xoxss` and the installed
`xoxss` command all run the same implementation in `xoxss/scanner.py`.

## Contents

<p align="center">
  <a href="#features">Features</a> •
  <a href="#how-it-works">How it works</a> •
  <a href="#requirements">Requirements</a> •
  <a href="#installation">Installation</a> •
  <a href="#quick-start">Quick start</a> •
  <a href="#cli-reference">CLI reference</a> •
  <a href="#recipes">Recipes</a> •
  <a href="#reports-and-exit-codes">Reports &amp; exit codes</a> •
  <a href="#state-and-resume">State &amp; resume</a> •
  <a href="#configuration">Configuration</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#using-as-a-library">Using as a library</a> •
  <a href="#performance">Performance</a> •
  <a href="#troubleshooting">Troubleshooting</a> •
  <a href="#development">Development</a> •
  <a href="#contributing">Contributing</a> •
  <a href="#limitations">Limitations</a> •
  <a href="#security-and-legal">Security &amp; legal</a> •
  <a href="#acknowledgements">Acknowledgements</a> •
  <a href="#license">License</a>
</p>

## Features

**Detection**

- **Layered evidence pipeline (`--hybrid`):**
  - **CDP sink instrumentation (`core/cdp_hooks.py`):** Injects prototype hooks into
    Playwright and Selenium pages before page scripts run and records sink activity for
    `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `Function`,
    `location.href` and `setAttribute`. A sink observation is promoted to execution
    evidence only when the instrumented sink receives executable markup and the unique
    marker is observed; static sink taint remains a lead.
  - **Data-flow slicing (`analysis/dfg_slicer.py`):** Backward source-to-sink slicing
    across function boundaries, async callbacks and minified scopes. A tree-sitter CST
    backend resolves shadowed variables when `tree-sitter` and `tree-sitter-javascript`
    are installed; otherwise the regex analyzer is used.
  - **Framework internal-sink suppression (`analysis/framework_sinks.py`):** Classifies
    vendor framework runtime sinks (Vue, Alpine, React, Angular, jQuery) as wrappers
    unless untrusted data actually reaches them.
- Context-aware payloads for HTML, attributes (double/single/unquoted), `<script>`,
  `<style>`, comments, JSON, `javascript:` URLs and generic fallbacks.
- HTTP-first probing with browser confirmation: Playwright or Selenium Firefox drives
  only candidates that survive the probe stage. Scoped Chrome/Chromium/Edge runs are
  routed through Playwright, which intercepts every request, instead of failing closed.
- Execution markers instead of blocking dialogs. Payloads write a random token to
  `window.__xoxss_hits`; `alert`, `confirm` and `prompt` are intercepted and recorded.
- Runtime DOM instrumentation for `innerHTML`, `outerHTML`, `document.write`,
  `insertAdjacentHTML`, `eval`, `setInterval`/`setTimeout`, `postMessage`, and framework
  sinks (React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrust*`, Navigation API),
  distinguishing *confirmed execution* from *static sink taint*.
- **DOM attack-surface inventory + dynamic stages:** page scripts are statically
  inventoried for sources/sinks, postMessage listeners (flagged when they lack an
  origin check), clipboard handlers, read-but-never-assigned globals (DOM-clobbering
  candidates), `script.src` assignments and JSONP endpoints, plus sanitizer
  fingerprints (DOMPurify version/config, sanitize-html, js-xss). Leads are proven
  in a real browser: cross-origin `postMessage` dispatch with a spoofed origin,
  synthetic clipboard-paste dispatch, DOM-clobbering payloads through reflected
  points, and CSP-gadget hunting (allowlisted-origin JSONP reflection proven
  end-to-end). Mutation-XSS payload families (namespace confusion, integration
  points, rawtext breakouts, `<selectedcontent>` re-clone, depth flattening) cover
  sanitizer serialize/reparse differentials.
- **Advanced Detection Modules (`--ast-analysis` / `--no-ast-analysis`, `--framework-bypass`, `--spa-crawl`, `--csp-bypass`, `--graphql-xss`, `--enhanced-sinks`, `--storage-xss`, `--service-worker`):**
  - **AST-based JavaScript Taint Analysis (`analysis/ast_taint.py`):** Pattern-based AST analysis tracking data flow from sources (location.hash, localStorage, postMessage) to sinks (innerHTML, eval, setTimeout) in minified/obfuscated code.
  - **Framework-Specific Sink Exploitation (`analysis/framework_sinks.py`):** Detects React, Vue, Angular, jQuery, and other frameworks to generate framework-specific XSS bypass payloads (React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrustHtml`, jQuery `html`/`append`).
  - **SPA-Aware Crawling (`crawler/spa.py`):** Detects router types (History API, hash router, custom router) and frameworks (React, Vue, Angular, Next.js, Remix, Solid, Astro) to discover hash routes and API endpoints for SPAs.
  - **CSP Bypass Automation (`analysis/csp_bypass.py`):** Parses CSP headers, detects weaknesses, and tests 10+ bypass techniques (data URI, JSON gadgets, Angular CDN, nonce prediction, iframe sandbox, meta CSP differences).
  - **GraphQL XSS Testing (`analysis/graphql_xss.py`):** Detects GraphQL endpoints, performs schema introspection, and sends XSS payloads in read-only `query` operations (plus inline fragments and query-side subscription fields). `mutation` vectors can change server state, so they are never delivered automatically — replay them by hand from the evidence.
  - **Enhanced Sink Tracking (`analysis/enhanced_sinks.py`):** Tracks 20+ additional sinks including postMessage, Web Speech API, Web Audio API, WebGL, CSS expression, variable injection, Worker importScripts, iframe sandbox/srcdoc bypasses, SVG filters, SMIL animations, MathML contexts.
  - **Storage XSS Discovery (`analysis/storage_xss.py`):** Inspects localStorage, sessionStorage, IndexedDB, WebSQL, cookies, and Service Worker cache storage for persistent vs transient XSS vectors.
  - **Service Worker XSS Detection (`analysis/service_worker.py`):** Detects XSS in install/activate/fetch/message handlers, cache poisoning vectors, and importScripts XSS in Service Workers.
- **Interactsh Integration (`--interactsh`):** Automatic blind XSS callback generation with Interactsh OOB polling and correlation.
- **Playwright/CDP Support (`--browser playwright`):** Async Playwright browser automation with network interception, page evaluation, and faster boot times.
- Parenthesis-less JavaScript execution vectors, universal multi-context polyglots, and
  overlong 2-byte UTF-8 (`%C0%BC`, `%C0%BE`) mutation probes for bypassing modern WAFs.
- Reflected, stored, header and DOM XSS with an explicit confidence model instead of a
  binary "vulnerable" label.
- Runtime prototype pollution with marker proof, gadget fingerprinting and
  gadget-specific exploit URLs.
- Optional, bounded input-transformation probes for Unicode normalization,
  multi-pass decoding, byte-mask and multibyte behavior; observations can guide
  constraint-driven payload variants without being reported as XSS by themselves.
- Mutation XSS (mXSS) hints from sanitizer and version detection.
- Vulnerable-JavaScript-library detection from URLs and bundle contents.
- **Extended attack-surface analyzer modules** (`xoxss/analysis/`, also usable
  programmatically — see [Using as a library](#using-as-a-library)):
  - **Template injection** (`template_injection.py`) — framework detection and
    payload generation for 18 engines: Angular, Vue, Svelte, SolidJS, Lit,
    Alpine.js, HTMX, React, Ember, Backbone, Astro, Mavo, Handlebars, Mustache,
    EJS, Pug, Nunjucks and Twig.
  - **HTTP parameter pollution** (`hpp.py`) — duplicate parameters, case
    collisions, array/dot notation, encoding variants and ordering tricks for
    WAF bypass and parser-differential testing.
  - **Cookie-based XSS** (`cookie_xss.py`) — `document.cookie`, header and
    storage sinks with attribute-bypass analysis (SameSite, Secure, HttpOnly,
    Path, Domain).
  - **Web Components** (`web_components.py`) — custom-element hijacking,
    Shadow DOM injection, template reuse and lifecycle-hook sinks.
  - **WebAssembly** (`wasm_xss.py`) — module/instance/memory/table/function
    sinks feeding JavaScript, plus `.wasm` asset detection.
  - **Clipboard** (`clipboard_xss.py`) — Clipboard API, paste/copy/cut
    handlers and `execCommand` clipboard sinks.
  - **Blind/OOB transports** (`xoxss/oob/dns_blind.py`, `smtp_blind.py`,
    `websocket_oob.py`) — DNS exfiltration/rebinding, SMTP header and subject
    injection, and WebSocket message/frame/callback sink analysis.

**Discovery**

- Level-by-level concurrent crawler (`engine/crawler.py`) with depth and URL budgets; parses
  links, forms, iframes, `object`, meta-refresh, `robots.txt`, recursive sitemaps and
  JavaScript.
- Parameter schema clustering (`url_cluster_key`) to automatically eliminate repetitive
  query and pagination crawl traps (`/items?page=1..10000`).
- Single Page Application (SPA) client-side route discovery extracted dynamically from HTML
  scripts and JavaScript bundles.
- JavaScript intelligence: hidden endpoints, parameter names, GraphQL/WebSocket URLs,
  source maps and embedded `sourcesContent`, leaked credential patterns, and
  source-to-sink taint flows with sanitizer awareness. A scope-aware tree-sitter CST
  backend resolves shadowed variables and closures in minified bundles; the regex
  analyzer remains available via `XOXSS_AST_BACKEND=regex`.
- OpenAPI/Swagger discovery, including path parameters and JSON/form request bodies.
- **Structured input ingestion:** seed targets and parameter names offline from a HAR
  capture (`--har`), a raw HTTP request (`--request`), an OpenAPI/Swagger document
  (`--openapi-file`), a Postman collection (`--postman`), or a WSDL 1.1 service
  description (`--wsdl`, which also seeds the declared endpoints/operations and
  implies `--soap`). Ingested files are size-capped before parsing, and XML inputs
  reject DOCTYPE/ENTITY declarations.
- Passive subdomain enumeration (crt.sh, certspotter, HackerTarget, OTX, urlscan,
  RapidDNS) with DNS resolution and wildcard detection, and historic URL mining
  (Wayback, Common Crawl, urlscan, OTX); the passive collectors surface per-source
  HTTP failures instead of silently returning zero hosts/URLs.
- Parameter audit combining collector-style Wayback harvesting with bounded batches
  of unique reflection markers, dynamic controls and response-delta bisection across
  GET query strings, URL-encoded form bodies and JSON POST bodies.
- Multi-header reflection probing: one marker per candidate header in a single request,
  with an executable-payload follow-up only for headers that actually reflect.
- Internal path fuzzing with soft-404 detection, hidden-parameter mining, and parameter
  fuzzing on endpoints that expose no query string. The bundled 1,025-entry wordlist is
  merged with locally installed SecLists when detected (`XOXSS_SECLIST_DIR` /
  `XOXSS_WORDLIST_DIR`), and fuzzing can span the target host plus the top discovered
  subdomains (`--fuzz-hosts`).
- Optional orchestration of installed `subfinder`, `gau`, `waybackurls`, `katana`,
  `httpx`, `arjun`, `x8`, `dalfox`, `nuclei`, `kxss` and `wfuzz` binaries.

**Payloads and evasion**

- Ten context-specific built-in payload families, the bundled 440-vector
  [brokep/XSS-Payloads](https://github.com/brokep/XSS-Payloads) catalog (24 attack
  families plus the README examples, scheduled by reflection context), and the bundled
  6,900+ entry LazyXss payload pack. Remote corpora are opt-in via `--remote-payloads`.
- Eight tamper transforms (`doubleencode`, `hexencode`, `htmlentities`, `jscomment`,
  `jsonfuzz`, `spacetab`, `uppercase`, `urlencode`) and the `all` chain.
- Twenty composable encoders, including entity variants, JS escapes, `fromCharCode`,
  base64/eval, comment breaks, `%uXXXX`, UTF-16LE, full-width characters and null bytes.
- When `--remote-payloads` is supplied, remote lists download to temporary storage and
  are cleaned up automatically, with graceful fallback when offline. Local corpora load
  from files, JSON arrays or whole directories.
- **Payload safety:** bundled and downloaded payloads are sanitized before use.
  Exfiltration sinks are rewritten to the reserved `xoxss.invalid` host, and cookie reads
  are neutered only when a network sink is present. Nothing is sent to third-party
  collection domains by default.

**Access-control bypass (401/403)**

- gobypass403/nomore403-style request-shape probing: proxy/client-IP headers
  (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`, …), URL-rewrite
  headers (`X-Original-URL`, `X-Rewrite-URL`), host/scheme headers, method-override
  headers and 22 path-normalisation variants (`//`, `/./`, `%2e`, `..;/`, `;`, `%00`,
  encoded separators, case toggles, extension tricks).
- Verified, not guessed: a bypass must improve the status, diverge from the original
  body, carry real content markers and survive login/WAF/Cloudflare-challenge and
  soft-404 rejection. CDN block pages never become findings.
- A verified bypass is replayed through crawling, injection-point discovery and every
  payload request, so protected routes are still tested for XSS. Results are cached per
  URL, persisted for `--resume`, and exported to JSON/Markdown/HTML/SARIF reports.
- Strictly bounded (24 shapes per URL by default), GET-safe, and never sends
  state-changing methods unless `--bypass-aggressive` is set.

**Out-of-band confirmation**

- Blind XSS injections that phone home with a marker, page URL and cookies.
- Native interactsh client with RSA-OAEP/AES-CTR encryption and correlation IDs.
- Generic JSON/NDJSON poller (XSS Hunter, Burp bridges, custom collectors) and a local
  file tailer for `interactsh-client` output.
- Blind/OOB analysis modules for transports interactsh does not cover: DNS
  payload generation with five exfiltration methods and rebinding checks
  (`oob/dns_blind.py`), SMTP email-form and header-injection payloads
  (`oob/smtp_blind.py`), and WebSocket message/frame/callback/event sink
  analysis with OOB payload generation (`oob/websocket_oob.py`).
- Background polling raises a `Blind XSS (callback confirmed)` finding only when the
  out-of-band callback is observed with the marker — a probe that was merely sent is
  never a finding — plus a post-scan grace period for late callbacks.

**Operations and reporting**

- `--god` / `--yolo` full-automatic preset — see [Recipes](#recipes).
- Persistent checkpoints, resume, and cross-run finding deduplication.
- WAF fingerprinting (header/cookie/body signatures) and an active blocking probe.
- Retries with exponential backoff, `Retry-After` support, token-bucket rate limiting,
  optional adaptive (`--smart-rate`) limiting, proxy support and request concurrency.
- Console, JSON, Markdown, self-contained HTML, SARIF v2.1.0, compliance
  (OWASP/PCI DSS/HIPAA) and team-collaboration reports.
- Scan summary reports the real payload budget — payloads tested versus the
  total available pool — so coverage is never ambiguous.
- **Planner-authoritative scheduling:** a candidate scheduler (`scan/differential.py`)
  orders and admits every investigation — explainable priority ordering, duplicate
  suppression, per-endpoint/per-parameter investigation caps, anti-starvation rotation,
  and deferrals that survive resume (transient deferrals re-queue; cap deferrals keep
  their counters). `--no-planner` selects the legacy investigate-everything path for
  honest A/B comparisons; the planner trades only scheduling, never confidence.
- **Context-aware test plans:** the observed reflection context selects the smallest
  justified test set (char matrix, polyglot, dangling, DOM insertion, URL scheme,
  script execution…) and records *why* each stage ran. Inert reflections (JSON,
  comments, escaped output) get no payload corpus and no browser check. Plans are
  emitted in the JSON `planner.test_plans` block and summarised in HTML/Markdown reports.
- **Hard scan budgets:** global, per-host and per-point request caps, a confirmation
  reserve held back from discovery, browser-seconds leases charged by measured
  monotonic time (released on timeout/crash/cancel), OOB poll caps, and a scan-wide
  wall-clock deadline that bounds WAF detection, URL preparation and scanning alike.
  Interrupted runs record an explicit outcome (`completed`, `deadline_exceeded`,
  `budget_exhausted`, `cancelled`) and keep partial evidence for resume.
- **Baseline lifecycle:** differential baselines are keyed on hashed identity
  fingerprints (method/URL/parameter/auth/session/headers/content-type/body shape —
  never plaintext secrets), expire by age (`--baseline-max-age`), invalidate on
  identity change, and are auto-captured for GET only — state-changing requests are
  never replayed, so their comparisons stay inconclusive by design.
- **Stored-XSS surface tracing:** stored payloads are re-checked across render
  surfaces — the page that accepted them, discovered pages, and print/export
  variants (`?print=1`, `/print`) where payloads often render raw even when the
  main view escapes them — with cross-session and stability re-checks before
  browser confirmation.
- **File-upload testing:** file fields are probed with marker SVG/HTML uploads
  (multipart), following render candidates from the upload response and
  confirming execution in the browser when the file is served back inline.
- **Prototype-pollution gadgets:** static merge-sink/gadget inventory triggers
  the runtime pollution proof automatically (no `--proto-pollution` needed):
  a unique marker must appear on a fresh object before gadget exploitation
  (jQuery, DOMPurify allow-lists, Vue, Lodash, js-xss, …) is attempted.
- Optional browser screenshots for confirmed findings; preflight diagnostics with
  `--doctor` (which also reports which optional fast backends are installed).
- **Structured protocol probes:** GraphQL XSS vectors are delivered as read-only
  `query` operations only — `mutation` vectors are never sent automatically because
  they can change server state. SOAP endpoints are probed with WSDL-enumerated
  operations (correct endpoint, `SOAPAction`/SOAP 1.2 action and body element names
  for document/literal and RPC styles; `<endpoint>?wsdl` is auto-fetched in scope),
  falling back to a generic envelope probe when no WSDL is available. Declared WSDL
  endpoints outside the scan scope are skipped.
- **Optional fast backends (`xoxss[fast]`):** `orjson` (JSON), `lxml` (XXE-hardened
  XML), `selectolax` (crawler script/link harvesting) and `pydantic` (REST request
  validation) are capability-detected in `xoxss/compat.py`; every path falls back to
  the stdlib/BeautifulSoup implementation when the extra is absent. `httpx` is
  reported as an optional adapter backend only — it never replaces the
  budget/scope-enforcing `HttpEngine`.
- **Automation interfaces:** an MCP server over stdio (`xoxss mcp` / `--mcp`, tools
  `scan_url`, `inspect_filter_profile`, `get_findings`) and a loopback REST API
  (`xoxss server` / `--serve`) with mandatory bearer-token auth and bounded job
  execution (2 concurrent scans, 200 retained terminal jobs). See
  [Interfaces](#interfaces-mcp-server-rest-api-plugins).
- **Plugin hooks (`--plugin PATH`, repeatable):** plain Python modules defining any
  of `extra_payloads()`, `auth_headers()`, `refresh_auth()` or
  `analyze_finding(finding)`; broken plugins warn and are skipped, never aborting
  the scan.
- Streaming confirmed findings as JSONL from full scans (`--findings-jsonl PATH`),
  independent of mass-mode `--jsonl`.

## How it works

```mermaid
flowchart TD
    A["Seeds<br/>URLs and target lists"] --> B["Scope and normalization"]
    B --> C{"Passive recon enabled?"}
    C -->|yes| D["Subdomains<br/>Historic URLs<br/>OpenAPI<br/>External tools"]
    C -->|no| E["Crawl and endpoint discovery"]
    D --> E
    E --> F["Injection points<br/>Query, forms, JSON, headers"]
    F --> G["Token probe<br/>Context and surviving characters"]
    G --> H{"Executable reflection?"}
    H -->|no| I["Discard<br/>or low-confidence report (opt-in)"]
    H -->|yes| J["Context payloads<br/>Corpus, tamper, encoders"]
    J --> K{"Passes context, MIME<br/>and static dead-zone gate?"}
    K -->|no| L["HTTP evidence<br/>or discard"]
    K -->|yes, browser available| M["Browser confirmation<br/>Markers, sinks, dialogs"]
    K -->|yes, unavailable| L
    M --> N{"Execution observed?"}
    N -->|yes| O["Confirmed finding<br/>PoC generated (validation_pending)"]
    N -->|no| L
    O --> P["Deduplicate → candidate DB lifecycle<br/>Fresh-marker PoC re-execution<br/>Checkpoint + evidence bundle"]
    L --> Q["Unverified evidence<br/>separate channel (not findings)"]
    I --> R["Leads (opt-in)<br/>pending_validation in DB"]
    P --> S["Per-target report directory<br/>confirmed-only normal reports"]
    Q --> S
    R --> S
```

1. **Scope and discovery.** The target is normalized (`http://` is assumed for bare
   domains). Optional passive recon and external-tool seeds run before the same-origin
   crawl. Destructive paths (`logout`, `delete`, `unsubscribe`, …) and binary assets are
   skipped.
2. **Injection points.** Query parameters, GET/POST form fields, query-bearing links,
   OpenAPI parameters and fuzzed parameter names all become `InjectionPoint` objects
   with a method, parameter, page URL and optional JSON body. The candidate scheduler
   then orders them by explainable priority, suppresses duplicates, and admits,
   defers or rotates them under the configured investigation caps and scan budgets
   (`--no-planner` bypasses scheduling for A/B comparison); each admitted point gets a
   context-aware test plan before any payload is sent.
3. **Probe.** A unique token plus special characters is sent. The response is aligned
   with the sent payload to determine the context and whether `<`, `>`, quotes, `=` and
   parentheses survived. Optional `--mutation-probes` measures bounded normalization
   and decoding behavior; `--adaptive-payloads` adds variants from observed constraints.
4. **Payload selection.** Context-specific templates are rendered with a second unique
   marker; a controlled share of slots comes from the remote corpus, local corpora fill
   the rest.
5. **HTTP evidence.** If a payload is reflected unescaped in a browser-renderable
   document context, the finding is `high` confidence when browser verification is
   unavailable or was explicitly disabled. Reflections in a JSON/XML/binary document,
   comment, textarea or static dead zone remain `low` candidates because a browser
   cannot execute them.
6. **Browser confirmation.** Candidates must pass the context, MIME and static
   dead-zone gate before browser work. GET points are navigated; forms are filled and submitted.
   The scanner checks `window.__xoxss_hits`, intercepted dialogs and instrumented
   sinks. Execution upgrades the finding to `confirmed`.
7. **Persistence and reporting.** Findings are deduplicated by family, URL, parameter,
   method and optional subkey, then written to the checkpoint, an evidence bundle,
   and the candidate database (validation lifecycle + PoC records). Due candidates
   are revalidated with bounded attempts/backoff, and URL PoCs for confirmed findings
   are independently re-executed with a fresh marker before reports are written —
   all inside one per-target directory (`<state-dir>/target_report/<target>/`).
   Normal reports contain confirmed findings only; medium/high evidence and low
   leads are reported in separate labelled channels. A browser-confirmed runtime
   sink replaces the matching static taint-flow lead instead of appearing beside it.

Confidence model (drives `--fail-on`, `--fail-on-findings` and SARIF severity):

| Confidence | Meaning |
|---|---|
| `confirmed` | The marker executed or produced an observed dialog in a browser, or an out-of-band callback answered with the blind-XSS marker. |
| `high` | Payload reflected unescaped in an executable, browser-renderable document context (browser verification unavailable or disabled), or a payload persisted and re-rendered for stored XSS. |
| `medium` | Strong HTTP evidence without execution proof: stored payload persisted in an executable context, dangling-markup attribute capture, unproven CSP-gadget or served-upload evidence. |
| `low` | Reflected but not executable or not browser-executable markup (JSON/XML/binary, `text/plain`, comment, textarea), a reflection a browser loaded without executing, a static DOM candidate, a JS secret pattern hit, an un-verified external-tool claim, or a DOM sink that was reached without executing. Reflection leads require `--report-reflections`. |

**Strict reporting.** Normal reports (JSON `findings`, HTML/Markdown tables, SARIF,
console summary counts) contain **confirmed findings only**. Medium/high evidence is
reported in a separate, labelled `unverified_evidence` channel; pass
`--min-confidence low|medium|high` to include it in the main findings list as a
diagnostic opt-in. Candidates (findings and low leads) are tracked in a local SQLite
candidate database (`<state-dir>/target_report/<target>/temp/findings.db`) with a validation lifecycle
(`detected → pending_validation → validating → confirmed|inconclusive|rejected|expired`);
inspect it with `--list-findings [--finding-id <prefix>]`. PoCs are generated only for
confirmed findings and URL PoCs are independently re-executed with a fresh marker
before being marked `verified` (`poc_status` in reports); stored/blind/authenticated
findings carry reproduction instructions or sanitized request templates instead.

**Evidence policy.** A finding is only raised on real evidence: the payload
survived unescaped in an executable context, executed in a browser, was
persisted and re-rendered, or its out-of-band marker was answered. A blind
probe that was merely *sent* never produces a finding; polyglot payloads must
be executable, not just reflected; header injections must be executable; and
third-party tools (`dalfox`/`nuclei`/`kxss`/`wfuzz`) ship as `low` + `unverified` because
XOXSS did not confirm them itself. Confirmed findings carry a typed PoC
(`poc_type`/`poc_status`): a ready-to-open `poc_url` for GET injection points
(independently re-verified with a fresh marker before it is marked verified),
sanitized request templates for authenticated findings, or reproduction
instructions for stored/blind findings. PoCs embed only the injected
parameter — no cookies or session data.

## Requirements

| Component | Required | Notes |
|---|---|---|
| Python | **3.9+** | CI covers 3.9 through 3.14. |
| `aiohttp` | Yes | HTTP engine, concurrency, retries. |
| `aiodns` | Yes | Asynchronous DNS on supported event loops; threaded resolver fallback elsewhere. |
| `beautifulsoup4` | Yes | HTML parsing and form extraction. |
| `selenium` + `webdriver-manager` | For browser mode | Drivers resolve via Selenium Manager first, then webdriver-manager. |
| Firefox / Chrome / Edge | For Selenium mode | Use `--no-browser` for HTTP-only operation. |
| Playwright | Optional | `--browser playwright`; requires `playwright install chromium`. |
| `cryptography` | Optional | Native `--interactsh` decryption. |
| `curl_cffi` | Optional | `--http2` multiplexing and `--impersonate` TLS fingerprints (`pip install "xoxss[http2]"`). |
| `tree-sitter` + `tree-sitter-javascript` | Optional | Scope-aware CST taint backend (`pip install "xoxss[ast]"`); the regex analyzer remains the fallback. |
| `orjson`, `lxml`, `selectolax`, `pydantic` | Optional | Fast JSON/XML/HTML paths and REST request validation (`pip install "xoxss[fast]"`); each has a stdlib/BeautifulSoup fallback. |
| `uvloop` | Optional | Faster event loop on non-Windows platforms. |
| External binaries | Optional | `subfinder`, `gau`, `waybackurls`, `katana`, `httpx`, `arjun`, `x8`, `dalfox`, `nuclei`, `kxss`, `wfuzz`; missing tools contribute nothing. |

Linux, macOS and Windows are supported. On Windows, `uvloop` is skipped and Selenium
Manager resolves the browser driver. The scanner degrades to HTTP-only mode when no
browser is available.

## Installation

Release packages (source distributions and wheels) are built from version tags. See [CHANGELOG.md](CHANGELOG.md) for release notes and [docs/RELEASING.md](docs/RELEASING.md) for the release workflow.

The full documentation set lives in [`docs/`](docs/): the [architecture guide](docs/ARCHITECTURE.md) with component maps and flow diagrams, and the generated [API reference](docs/api.md).

### 1. Automated Setup (Recommended)

The repository includes an automated installer (`installer.py`) that **automatically creates an isolated Python virtual environment (`.venv`)** and configures root launchers so you don't need to manually create or activate environments:

```bash
git clone https://github.com/gl1tch0x1/xoxss.git
cd xoxss

# non-interactive: auto-creates .venv, installs core, Playwright (with Chromium), and all extras
python installer.py -y

# or interactive mode: prompts for each optional extra
python installer.py

# check prerequisites, virtualenv, and installed packages without making changes
python installer.py --check
```

Once installed, convenient root launchers are generated automatically:
- **Windows:** Run `.\xoxss.bat --help` or `.\xoxss.bat example.com --god`
- **Linux / macOS:** Run `./xoxss --help` or `./xoxss example.com --god`

Interactive scans start with a clean terminal and a fresh XOXSS banner. Help,
diagnostic, listing, and piped-output commands retain their existing output.

*(You can also activate the virtual environment manually via `.venv\Scripts\activate` on Windows or `source .venv/bin/activate` on Linux/macOS. Use `--no-venv` with `installer.py` if installing directly into a global container or system environment).*

### 2. Manual Installation

**Standalone binaries (no Python required)** — each GitHub release attaches
single-file executables for Windows, Linux and macOS:

```bash
# download the asset for your platform from the latest release, then:
xoxss-x86_64-pc-windows-msvc.exe https://target.tld
./xoxss-x86_64-unknown-linux-gnu https://target.tld
```

**From source / PyPI:**

```bash
# create and activate an isolated virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# install the package and console script (HTTP-only scans)
pip install .

# add browser verification (Selenium + webdriver-manager)
pip install ".[browser]"

# install with all optional extras (browser, interactsh, playwright, http2, ast, fast, mcp, dev)
pip install ".[browser,playwright,interactsh,http2,ast,fast,mcp,dev]"
playwright install chromium
```

### 3. Self-Healing Updates

The updater (`updater.py`) automatically synchronizes your clone with origin and refreshes the installed package inside your virtual environment:

```bash
# update clone: fast-forward branch, preserve local edits in temporary stash, and refresh packages
python updater.py

# update non-interactively with optional extras refreshed
python updater.py -y --extras interactsh,playwright,http2,ast,fast

# report whether an update is available without changing anything
python updater.py --check

# opt out of automatic local-change preservation
python updater.py --no-auto-stash
```

The updater detects multi-remote configurations, automatically tracks upstream branches (`origin/main`), and performs a 2-stage stash restoration to safely preserve uncommitted work without conflicts.

### Docker deployment

The bundled Docker image is intentionally HTTP-only: no browser, no external scanners,
non-root user — suitable for reflection checks in CI. It installs the core package
plus the `[mcp]` extra, so the MCP server (`xoxss mcp`) and the REST API
(`xoxss server`, loopback by default — publish a port explicitly to expose it) run
from the same image:

```bash
docker build -t xoxss .
docker run --rm -v xoxss-data:/data xoxss https://target.tld/?q=1 \
  --no-browser --no-state --no-remote-payloads --state-dir /data --report-dir /data/reports
```

### Environment Verification

Verify the installation (exits non-zero only when a required component is missing;
an optional browser stack that is absent is reported as a warning, not a failure):

```bash
xoxss --doctor
xoxss --doctor --no-browser     # HTTP-only deployment
```

`--doctor` also reports `DISPLAY`/`WAYLAND_DISPLAY`, whether a system
Chromium/Chrome binary was autodetected, and which optional fast backends are
installed (`orjson`, `lxml`, `selectolax`, `pydantic`, `httpx` — missing ones are
warnings, since every fast path has a stdlib fallback). XOXSS checks `XOXSS_CHROMIUM`,
`CHROME_BIN`, common Linux/macOS paths (`/usr/bin/chromium`,
`/usr/bin/google-chrome`, snap paths, …) and the Windows install
directories before asking Selenium Manager to download a driver. Headed mode
needs a display; on a bare Linux host either pass `--headless` or wrap the
command:

```bash
xvfb-run -a xoxss https://target.tld --show-browser --deep
```

Windows notes: `uvloop` is not installed there (standard asyncio is used); quote
cookies/headers in PowerShell (`--cookies "session=abc; theme=dark"`); Selenium Manager
normally downloads the correct driver, otherwise use `--binary` for the browser
executable.

## Quick start

```bash
# 0. One domain, autonomous pipeline: normalize, recon, crawl, map, probe,
#    exploit, verify, chain and report
xoxss example.com --auto

# 1. God mode: every capability, every budget at the ceiling
xoxss example.com --god          # alias: --yolo

# 2. Fast HTTP-only triage of a single URL
xoxss "https://target.tld/?q=1" --no-browser --report json,sarif

# 3. Harvest a domain and find reflecting parameters (collector + Gxss)
xoxss example.com --param-audit --param-output params.json

# 4. Crawl, confirm in a headless browser, save evidence
xoxss https://target.tld --crawl --deep \
  --browser playwright --headless --screenshot --report all

# 5. Triage a large URL list without a browser
xoxss -l urls.txt --mass --jsonl findings.jsonl --concurrency 32

# 6. SOAP service from its WSDL alone (seeds endpoints/operations; implies --soap)
xoxss --wsdl service.wsdl --no-browser

# 7. Seed targets/parameters from captured traffic, then scan
xoxss --har capture.har --no-browser
```

### Auto mode (`--auto`)

`--auto` is the single-input mode: give it a bare domain (or a URL) and it runs the full
phased pipeline without further flags.

```bash
xoxss example.com --auto
```

It normalizes the target, applies an autonomous preset once, then runs: recon → crawl →
surface mapping → creative probes (open redirect, host-header, cache poisoning, CRLF,
CORS, JSONP, GraphQL introspection, static DOM/postMessage, source maps, secrets) →
XSS exploit/verify → primitive chaining → coverage matrix and reports. Explicit flags and
`--no-*` opt-outs always win, so `--auto --no-browser` stays HTTP-only and
`--auto --max-urls 100` keeps the tighter budget.

Auto mode deliberately keeps scope narrow by default: subdomain enumeration,
`--allow-subdomains` and external tools stay opt-in. `--auto` cannot be combined with
`--mass` or `--param-audit`.

A confirmed finding is printed with its URL, parameter, method, payload, context and
evidence. JSON, Markdown, HTML and SARIF files are written to the per-target
directory `.xoxss/target_report/<target>/` by default, with a `-latest` copy for
each format.

Run `xoxss --help` for the authoritative generated reference.

## CLI reference

Use `--profile quick` for a short HTTP-only pass with local payloads, `--profile balanced`
for the normal defaults, or `--profile deep` to enable the deep crawl preset. Explicit
CLI flags take precedence over quick-profile defaults. Response bodies are capped at
5 MiB by default; tune `--max-response-bytes N` for applications that return unusually
large pages. Truncated bodies are reported in scan statistics and reports.

### Targets and discovery

| Option | Description |
|---|---|
| `TARGET ...` | One or more URLs or bare domains. Bare domains get `http://`. |
| `-l, --target-list PATH` | File with one target per line (# comments ignored). |

When no target or target list is supplied, XOXSS reads one URL per line from piped
standard input. For example: `httpx -silent -l hosts.txt | python -m xoxss --mass --jsonl findings.jsonl`.
| `--crawl` / `--deep` | Crawl before scanning / deep preset (depth ≥ 5, ≥ 1500 URLs, discovery, path probing, parameter fuzzing). |
| `--crawl-depth N` / `--max-urls N` | Crawl depth (default `3`) and scan budget (default `500`). |
| `--discover` / `--no-discover` / `--discover-paths` | Parse robots.txt, sitemaps and JavaScript (on by default; `--no-discover` disables) / probe 41 common endpoint paths. |
| `--cluster-limit N` | Maximum sampled URLs per URL cluster during crawling (default `5`). |
| `--endpoint-wordlist PATH` | Extra paths for `--discover-paths`. |
| `--js-files N` | Maximum JavaScript files parsed per scan (default `25`). |
| `--fuzz-params` / `--no-fuzz-params` / `--fuzz-param-limit N` | Append common parameter names to parameterless endpoints (default off, 10 names). |
| `--fuzz-hosts N` | Hosts to path-fuzz after subdomain enumeration: target, apex and top-ranked discovered subdomains (default `4`). |
| `--subdomains` / `--no-subdomains` / `--subdomain-brute N` | Passive subdomain enumeration / also resolve the first N brute-force candidates. |
| `--passive-urls` / `--no-passive-urls` | Mine Wayback, Common Crawl, urlscan and OTX for historic URLs. |
| `--openapi` / `--no-openapi` | Discover OpenAPI/Swagger documents and expand their operations. |
| `--har FILE` / `--request FILE` | Seed targets and parameter names from a HAR capture or a raw HTTP request. |
| `--openapi-file PATH` / `--postman PATH` | Seed targets and parameters from an OpenAPI/Swagger document or Postman collection (`--openapi` stays the discovery toggle). |
| `--wsdl FILE\|URL` | Parse a WSDL 1.1 document to seed service endpoints and operation/part names; implies `--soap`. |
| `--fuzz-paths` | Run the internal soft-404-aware path fuzzer. |
| `--fuzz-extensions EXT ...` | Extensions appended during path fuzzing (e.g. `--fuzz-extensions .php .bak`). |
| `--fuzz-recursive` | Recurse into directory-like hits, bounded by `--crawl-depth`; probes are de-duplicated. |
| `--mine-params` / `--no-mine-params` | Probe high-signal parameter names and keep ones that affect the response. |
| `--fuzz` / `--no-fuzz` | Post-crawl fuzzing phase seeded from crawl results: directory fuzzing plus hidden-parameter mining (default: on with `--crawl`). |
| `--fuzz-targets N` / `--fuzz-words N` | Directories fuzzed per crawl (default `8`) and wordlist entries tried per directory (default `100`). |
| `--fuzz-budget N` / `--fuzz-param-targets N` | Hard request cap for the phase (default `400`) and endpoints mined for hidden parameters (default `25`). |
| `--external-tools` / `--no-external-tools` | Use installed external recon/verification binaries. |
| `--allow-subdomains` / `--include REGEX` / `--exclude REGEX` | Scope control; subdomains stay out of scope unless explicitly allowed. |

### Injection and payloads

| Option | Description |
|---|---|
| `--max-payloads N` | Payloads per injection point (default `6`). |
| `--payload-catalog` / `--no-payload-catalog` | Bundled 440-vector repo catalog, context-scheduled (on by default). |
| `--payload-file PATH` / `--payload-dir DIR` | Custom corpus: single file, `os.pathsep`-separated list, JSON array / recursive directory. |
| `--lazy-payloads` / `--remote-payloads` | Bundled LazyXss pack (on) / temporary GitHub corpus download (off; opt in explicitly). Disable with the `--no-*` form. |
| `--payload-source URL` / `--payload-limit N` | Extra raw payload URL / maximum remote payloads kept (default `600`, hard cap `5000`). |
| `--payload-tmp-dir DIR` / `--keep-payloads` | Payload cache root / retain the temp directory after the scan. |
| `--tamper NAME` | `doubleencode`, `hexencode`, `htmlentities`, `jscomment`, `jsonfuzz`, `spacetab`, `uppercase`, `urlencode`, `all`. |
| `--encoder NAME` | Encoder-registry transform, repeatable (see `--list-encoders`). |
| `--scan-headers` / `--header-list H ...` | Test header reflection with a curated default set (`--exclude-header NAME` skips candidates). Session cookies are also probed through the `Cookie` header. |
| `--path-xss` / `--no-path-xss` | Test path segments (append, replace-last, replace-each) for breadcrumb/404/rewrite reflections. Enabled by `--deep` and `--god`. |
| `--fragment-xss` | Test URL fragments in a real browser; fragments never reach the server, so a finding requires observed execution. Enabled by `--god` when a browser is available. |
| `--char-matrix` | Probe which delimiters survive per point: `allowed`, `escaped`, `filtered`, `replaced`, `absent`. |
| `--param-wordlist PATH` / `--param-wordlist-limit N` | Test operator-supplied parameter names on each endpoint (default limit `50`). |
| `--dom` / `--stored` / `--stored-pages N` | DOM analysis (on) / persisted-payload hunting after POSTs (10 pages). |
| `--report-reflections` | Also report non-executable reflections and static DOM candidates. |
| `--check-libs` / `--no-check-libs` | JavaScript library vulnerability detection (on). |
| `--cookie-test-limit N` | Maximum cookies probed for cookie XSS (default `10`). |
| `--sxss-trigger-url URL` | Additional page(s) known to render stored input; checked first during stored tracing (repeatable). |
| `--stored-alt-session COOKIE_HEADER` | Cookie header for a second identity; stored hits are re-fetched with it to check whether the payload renders cross-session. |
| `--blind CALLBACK_URL` | Inject out-of-band blind-XSS probes into every injection point. |

### Analyzers

| Option | Description |
|---|---|
| `--jsonp` | Detect and test JSONP callback endpoints. |
| `--csp-analyze` | CSP bypass opportunities. |
| `--cors-analyze` | CORS misconfigurations. |
| `--mxss` | Mutation XSS heuristics from sanitizer/version detection. |
| `--proto-pollution` | Runtime prototype-pollution proof, gadget fingerprinting, gadget URLs. |
| `--polyglot` | Polyglot payloads for faster coverage. |
| `--per-char-probe` | Per-character probing for precise context detection. |
| `--dangling-markup` / `--no-dangling-markup` | Probe for dangling markup injection: an injected tag attribute that swallows following server markup, capturing CSRF tokens and PII (default: on). |
| `--header-injection` / `--no-header-injection` | Probe query parameters for CRLF injection / HTTP response splitting into `Location`, `Set-Cookie` and other headers (default: on). |
| `--header-injection-limit N` / `--header-injection-budget N` | Parameters probed per URL (default `12`) and the per-scan request budget (default `150`). |
| `--ai` / `--no-ai` / `--ai-only` | Opt-in LLM fallback for contexts the corpus misses. AI output is candidate-only: deterministic reflection with surviving delimiters (and browser execution when available) is still required. `--ai-only` skips the built-in corpus; `--no-ai` forces the fallback off (including under `--god`). |
| `--ai-key KEY` / `--ai-model ID` / `--ai-url URL` / `--ai-timeout S` | Credentials and endpoint override (default: OpenRouter, `deepseek/deepseek-chat`, 60s). The key also reads `XOXSS_AI_KEY`, `OPENROUTER_API_KEY`, `XSSR_AI_KEY` or `.env`. |
| `--smart-rate` | Adaptive rate limiting instead of a fixed token bucket. |
| `--dom-clobbering` | DOM clobbering analysis. |
| `--trusted-types` | Trusted Types CSP analysis. |
| `--graphql` | GraphQL endpoint detection and introspection exposure. |
| `--graphql-xss` | Deliver read-only GraphQL `query` vectors built from introspection; `mutation` vectors are never sent automatically. |
| `--soap` | Probe SOAP endpoints with WSDL-enumerated operations (or a generic envelope fallback). WSDL operations may change state; use an authorized target. |
| `--websocket` | WebSocket sink analysis (`onmessage`/`eval` flows). |
| `--ws-active` | Actively inject marker frames into WebSocket endpoints discovered in page JavaScript (requires `--websocket`). Frame reflections are reported conservatively; they still require handler verification. |
| `--enhanced-sinks` | Track additional sinks: `postMessage`, Web Speech, WebGL, SVG and worker paths. |
| `--storage-xss` | Storage-based XSS discovery (`localStorage`, `sessionStorage`, `indexedDB`). |
| `--service-worker` / `--no-service-worker` | Service Worker XSS detection and cache-poisoning analysis (default: on). |
| `--file-upload` | File upload form discovery. |
| `--postmessage` | `postMessage` handler analysis (origin validation). |
| `--extended-analysis` / `--no-extended-analysis` | Extended static surface analysis on the landing page (template injection, HPP, cookie XSS, WASM, web components, clipboard APIs; default: on). |

### Access-control bypass

| Option | Description |
|---|---|
| `--bypass-403` / `--no-bypass-403` | Probe 401/403 routes for a replayed request shape before scanning them (default: on). |
| `--bypass-attempts N` | Maximum request shapes per protected URL (default `24`, hard cap `64`). |
| `--bypass-techniques NAME ...` | Restrict the plan to categories (`header`, `path`, `method`) or exact technique names. |
| `--bypass-aggressive` | Also probe `POST`/`PUT`/`PATCH` while looking for a method-based bypass. |

A verified bypass is cached per URL and replayed for crawling, point discovery and every
payload (`method`, mutated path and headers). A response is accepted only when the status
improves, the body diverges from the original 401/403, it contains real content markers,
and it is not a login screen, WAF block, Cloudflare/interstitial challenge or soft-404.
The bypass itself is reported as `Access control bypass (401/403)`; if the replayed route
reflects a payload, the normal XSS finding is raised as well. `--resume` restores verified
bypasses from the checkpoint.

### Hybrid Detection Pipeline & Verification

| Option | Description |
|---|---|
| `--hybrid` | Enable layered verification: CDP sink instrumentation, data-flow slicing, framework sink suppression and browser execution evidence. |
| `--oracle-verify` | Accepted for compatibility. Findings still require the standard deterministic/browser evidence path; no separate oracle verdict is applied. |
| `--llm-provider PROVIDER` | Experimental LLM triage hook (`openai`, `gemini`, `anthropic`, `ollama`). Not part of the default reporting policy. |
| `--llm-api-key KEY` | API key for the experimental LLM triage hook (or env vars `OPENAI_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`). |
| `--llm-model MODEL` | Model identifier for the experimental LLM triage hook. |
| `--llm-endpoint URL` | Custom endpoint base URL for the experimental LLM triage hook (e.g. `http://localhost:11434` for Ollama). |

> The `--ai*` options send a bounded reflection snippet, the parameter name and the
> character matrix to the configured chat endpoint. Use them only when that data may
> leave your environment; AI output never bypasses the deterministic evidence policy.

### Out-of-band confirmation

| Option | Description |
|---|---|
| `--interactsh [SERVER]` | Register with an interactsh server (default `oast.pro`) and poll it. |
| `--interactsh-token TOKEN` | Auth token for a self-hosted interactsh server (or `XOXSS_INTERACTSH_TOKEN`). |
| `--oob-poll URL` | Poll a JSON/NDJSON collector endpoint for markers. |
| `--oob-file PATH` | Tail a local JSON-lines/text collector file (needs `--blind` or `--interactsh`). |
| `--oob-interval S` / `--oob-wait S` | Poll cadence / post-scan grace period for late callbacks. |

### Browser verification

| Option | Description |
|---|---|
| `--browser {firefox,chrome,chromium,edge,playwright}` | Backend (default `firefox`). |
| `--headless` | Force headless. When omitted, XOXSS runs headed on an interactive terminal and headless under CI, pipes or a missing display. |
| `--show-browser` | Force a visible (headed) window; ignored if `--headless` is also given. |
| `--browser-workers N` | Parallel engine instances (default `1`). |
| `--confirm {auto,browser,http}` | Strategy (default `auto` — uses the browser when available). |
| `--screenshot` / `--binary PATH` | Evidence screenshots / explicit browser executable. Browser-confirmed findings always save a screenshot, even without `--screenshot`. |
| `--no-browser` | HTTP-only mode; sets `--confirm http`. |
| `--user-agent STRING` | UA override for HTTP and browser sessions. |
| `--browser-discovery` / `--browser-discovery-pages N` | Visit a bounded sample of crawled pages in the browser and scan same-scope XHR/fetch/navigation URLs (default `10` pages, max `25`). |
| `--dom-source-probes` | Actively test storage, `window.name` and `postMessage` DOM XSS sources (adds up to four browser reloads per candidate page). |

### Network, authentication and output

| Option | Description |
|---|---|
| `--threads N` / `--concurrency N` | URL workers (default `10`) / parallel requests (default `16`). |
| `--per-host-concurrency N` | Maximum simultaneous HTTP requests per host (default `4`). |
| `--timeout S` / `--retries N` | Per-request timeout (default `20`) / retries (default `2`). |
| `--rate-limit N` | Global requests-per-second cap; `0` is unlimited. |
| `--proxy URL` / `--insecure` | HTTP(S) proxy / disable TLS verification (authorized targets only). |
| `--http2` | Multiplex requests over HTTP/2 through the optional `curl_cffi` transport; degrades to aiohttp HTTP/1.1 when unavailable. |
| `--impersonate PROFILE` | Emulate a browser TLS/JA3/JA4 fingerprint (for example `chrome124`, `firefox133`); implies the curl transport. |
| `--max-response-bytes N` | Maximum response body size analyzed (default `5242880`). |
| `--max-requests N` | Global HTTP request budget for the scan; `0` is unlimited. |
| `--max-requests-per-host N` / `--max-requests-per-point N` | Per-host / per-injection-point request caps; `0` is unlimited. |
| `--reserve-for-confirmation N` | Requests held back from discovery so confirmation checks always have budget; `0` is none. |
| `--max-browser-seconds S` / `--max-wall-seconds S` | Browser-verification lease budget / scan-wide monotonic wall-clock deadline; `0` is unlimited. On expiry the scan stops mid-request, records `deadline_exceeded`, and preserves partial evidence. |
| `--max-oob-polls N` | Maximum out-of-band poll requests; `0` is unlimited. |
| `--no-planner` | Disable planner-driven scheduling/deferral (legacy investigate-everything path; for A/B comparison against the same fixtures and budgets). |
| `--max-investigations-per-endpoint N` / `--max-investigations-per-parameter N` | Planner caps on candidates investigated per endpoint / parameter name; excess candidates are deferred (persisted, resumable), not dropped. `0` is unlimited. |
| `--max-consecutive-per-endpoint N` | Rotate away from an endpoint after N consecutive investigations while other endpoints still have queued work (anti-starvation); `0` disables rotation. |
| `--baseline-max-age SECONDS` | Invalidate a reused differential baseline older than this; `0` is no age limit. |
| `--cache-url URL` / `--cache-ttl S` / `--cache-size N` | Shared response cache via Redis (`redis://host:6379/0`) or process-local only; defaults from `$XOXSS_CACHE_URL`, 60s TTL, 512 entries. |
| `--profile-run` / `--profile-out FILE` | Profile a run with cProfile and write stats to `FILE` (default `xoxss-profile.prof`); prints the top functions. |
| `--headers "Name: Value"` / `--cookies "a=b; c=d"` | Extra headers and cookies for HTTP probes. `--cookies` also accepts a JSON, Playwright storage-state, Netscape `cookies.txt`, or `name=value` file path. |
| `--cookie-file PATH` | Explicit cookie file in any of the formats above. |
| `--auth-state PATH` | Playwright storage-state JSON for browser discovery/verification and scoped HTTP cookies. |
| `--mutation-probes` / `--mutation-probe-limit N` | Opt in to bounded Unicode, decoding, byte-mask and multibyte transformation probes. |
| `--adaptive-payloads` | Add bounded syntax variants using observed delimiter constraints. |
| `--log-file PATH` | Write the full human-readable text log to a file. `-o, --output` remains a deprecated alias. |
| `--report LIST` | `json`, `md`, `html`, `sarif`, `compliance`, `collab`, combinations, `all`, or `none` (default `all`; `all` emits all six formats). |
| `--report-dir DIR` / `--state-dir DIR` | Report root / checkpoint root (default `.xoxss`). |
| `--target-report` / `--no-target-report` / `--target-report-dir PATH` | Store every scan artifact in one per-target directory (default: on; root `<state-dir>/target_report`, overridable with `--target-report-dir`). `--no-target-report` restores the flat layout. |
| `--sarif` | Also write a SARIF report (shorthand for adding `sarif` to `--report`). |
| `--findings-jsonl PATH` | Append confirmed findings as JSONL to PATH at scan end (full scans; distinct from mass-mode `--jsonl`). |
| `--revalidate-limit N` | Maximum pending/inconclusive database candidates revalidated per scan (default `10`). |
| `--env PATH` / `--config PATH` | Custom `.env` file path (auto-discovers `.env`). |
| `--events-jsonl PATH` | Append versioned JSONL target, discovery, finding, and completion events for automation. |
| `--no-state` / `--no-resume` | Disable checkpoints / reset and start over. |
| `--verbose` / `--quiet` / `--no-color` | Debug output / findings-only / disable ANSI colours. |
| `--fail-on LEVEL` | Exit `2` when a finding meets the confidence floor: `any`, `low`, `medium`, `high`, `confirmed` (default: off). |
| `--fail-on-findings` | Shorthand for `--fail-on any`. |
| `--replay FINDING_ID` | Re-run one finding from a previous JSON report: one request plus one browser check. |
| `--replay-report PATH` | JSON report to load for `--replay` (default: newest `*.json` in `--report-dir`). |
| `--doctor` / `--list-payloads` / `--list-payload-catalog` / `--list-tampers` / `--list-encoders` / `--version` | Diagnostics and registry inspection. |

> [!NOTE]
> `--headers` and `--cookies` apply to HTTP requests. Use `--auth-state` to provide
> Playwright cookies to browser and HTTP sessions. Cross-origin redirects are stopped to keep credentials and scan traffic
> on the original origin; redirects are still checked against the configured scope.

### Mass mode

`--mass` is a stateless HTTP sweep: no crawl, browser, checkpoint, OOB or automatic
reports. Existing parameters are rewritten one at a time; URLs without a query string
get `--mass-params "q,search,..."` fallbacks, and each parameter gets
`--mass-payloads N` (default `4`) payloads plus local-corpus slots. Tamper and encoder
transforms apply per request. Only reflections that can execute as a document
(HTML/XHTML/SVG or a sniffed body with no `Content-Type`) are emitted, as
`Reflected XSS (HTTP evidence)` with `confidence: high`. JSON, XML, binary and
`text/plain` responses are treated as non-executable leads. `--jsonl PATH` appends
one finding object per line for streaming ingestion.

When no target argument or `--target-list` is provided, xoxss reads one URL per
line from piped standard input. Blank lines and lines beginning with `#` are ignored:

```bash
subfinder -d example.com -silent | httpx -silent | python -m xoxss --mass --jsonl findings.jsonl
```

### Interfaces: MCP server, REST API, plugins

XOXSS can run as a service for orchestrators and AI agents; both interfaces share
the same handlers (`xoxss/interfaces/handlers.py`) as the CLI scan path.

| Option | Description |
|---|---|
| `xoxss mcp` / `--mcp` | Run the MCP server over stdio (requires the `[mcp]` extra; works with mcp 1.x and 2.x SDKs). Tools: `scan_url`, `inspect_filter_profile`, `get_findings`. |
| `xoxss server` / `--serve` | Run the REST API server. |
| `--api-host HOST` | REST API bind host (default `127.0.0.1`, loopback only). |
| `--api-port N` | REST API bind port (default `8787`). |
| `--api-token TOKEN` | Bearer token required on every REST route except `GET /health` (or `XOXSS_API_TOKEN` env var). The server refuses to start without one. |
| `--plugin PATH` | Load a plugin module (repeatable): `extra_payloads()`, `auth_headers()`, `refresh_auth()`, `analyze_finding(finding)` hooks. Broken plugins warn and are skipped. |

```bash
# MCP over stdio (e.g. from an MCP client config)
xoxss mcp

# REST API (terminal 1)
xoxss server --api-token "$XOXSS_API_TOKEN"

# ... then (terminal 2)
curl -s -H "Authorization: Bearer $XOXSS_API_TOKEN" http://127.0.0.1:8787/health
curl -s -X POST http://127.0.0.1:8787/scan \
  -H "Authorization: Bearer $XOXSS_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"url": "https://target.tld/?q=1", "max_payloads": 4, "browser": false}'
curl -s -H "Authorization: Bearer $XOXSS_API_TOKEN" http://127.0.0.1:8787/jobs/<job_id>
curl -s -H "Authorization: Bearer $XOXSS_API_TOKEN" \
  'http://127.0.0.1:8787/findings?state_dir=.xoxss&limit=100'
```

REST contract: `POST /scan` accepts `{url, max_payloads?, browser?, timeout?}` — the
URL must be http(s) without userinfo credentials, `max_payloads` is 1–64 and
`timeout` 1–120 s; invalid bodies get `400`. At most 2 scans run concurrently
(further submissions get `429`), terminal jobs are retained for polling up to 200
entries, and request bodies are capped at 1 MB. `GET /findings` reads the local
candidate database under `state_dir` (must exist; `limit` 1–1000). The API is a
single-operator interface — run scans in-process, keep it on loopback unless the
deployment network is trusted.

### Parameter audit (collector + Gxss)

`--param-audit` is a standalone reconnaissance mode that harvests historic URLs the way
`collector` does, extracts unique parameter names, and probes bounded batches of
unique markers with dynamic controls and response-delta bisection. GET query strings,
URL-encoded form bodies and JSON POST bodies all use the same batched workflow: two
benign controls, one marker per field, then delta bisection. It does not crawl, launch a
browser, download payloads, or create a checkpoint.

| Option | Description |
|---|---|
| `--param-audit` | Run the harvest and reflection audit, then exit. |
| `--param-input PATH` | Read seed URLs from a file; skips Wayback harvesting when used alone. |
| `--param-source {wayback,passive,both,none}` | URL source (default `wayback`, or `none` with `--param-input`). |
| `--param-subs` / `--no-param-subs` / `--param-limit N` | Include subdomains in harvesting (on; `--no-param-subs` harvests the exact host only) / maximum URLs (default `5000`). |
| `--max-param-targets N` | Maximum in-scope endpoints sent to external hidden-parameter tools such as Arjun/x8 (default `100`). |
| `--param-max-checks N` | Maximum parameter names to probe (default `10000`). |
| `--param-marker STRING` | Alphanumeric marker prefix (default `XoxssReflect`). |
| `--param-batch-size N` | Unique markers per GET, form or JSON request (default `100`, maximum `100`). |
| `--param-data BODY` | POST form body or JSON object, e.g. `user=test&pass=test` or `{"user":"test"}`. |
| `--param-output PATH` / `--jsonl PATH` | JSON audit report / one candidate object per line. |

The audit JSON contains `mode`, `targets`, `source`, `stats`, `errors` and a
`candidates` array (each with `name`, `count`, `risk`, `urls`, `sample_url`, `reflected`,
`context`, `status`, `probe_url`, `evidence` and `executable`). A reflected parameter is
**evidence of reflection, not execution** — `executable` stays `false`; feed
`probe_url`s to `--mass` or the main scanner to test exploitability. `--fail-on-findings`
exits `2` when any parameter reflects.

When Arjun or x8 is installed, the main discovery flow can also add their hidden query
parameter names to the scanner's candidate set. GET, URL-encoded form and JSON POST
reflection probes all batch unique markers and compare against two benign controls.
Response-delta bisection is used when a batch changes the response without reflecting
any marker. Dynamic baselines are recorded so response drift does not become reflection
evidence by itself. Form bodies are grouped by full request URL so query parameters
that influence the endpoint are never mixed across requests.

## Recipes

### God mode (`--god` / `--yolo`)

```bash
xoxss example.com --god
```

Pass one flag, pick your target (URL, bare domain, or `-l targets.txt`) and walk away.
It is the supreme preset: every scanner, analyser, browser verifier and out-of-band
channel with every budget at its ceiling, and it retries degraded setups automatically:

- **Recon**: passive subdomains, 100 brute-force candidates, `--allow-subdomains`,
  Wayback/Common Crawl/urlscan/OTX URL mining, OpenAPI discovery, parameter mining.
- **Discovery**: crawl depth ≥ 8, ≥ 5000 URLs, 100 JS files, recursive path and
  parameter fuzzing (1500-request fuzz budget, 300 words, 24 targets, 40 mined params).
- **Protected routes**: 401/403 bypass on, up to 64 request shapes per URL,
  aggressive method probing.
- **Injection**: ≥ 24 payloads per point, LazyXss corpus, header injection (25 params/URL,
  1000 probes), dangling markup, stored-XSS hunting, reflection reporting, per-character
  probes, 150 parameter-wordlist names. Remote corpora stay opt-in; add
  `--remote-payloads` to include them.
- **Analyzers**: polyglots, JSONP, prototype pollution, mXSS, CSP + CSP-bypass automation,
  CORS, Trusted Types, DOM clobbering, DOM source probes, enhanced sinks, storage XSS,
  service workers, framework bypasses, `postMessage`, active WebSocket frames,
  file-upload and GraphQL/GraphQL-XSS detection, smart rate limiting.
- **Verification**: fastest browser available (Playwright → Chrome/Edge/Firefox), three
  headless workers, browser-driven route discovery, SPA route crawling, fragment XSS,
  screenshots; hybrid CDP sink instrumentation and data-flow slicing when available;
  HTTP-only without a browser.
- **Blind XSS**: public interactsh (`oast.pro`) unless you supplied `--blind`,
  `--interactsh`, `--oob-poll` or `--oob-file`; 60 s callback wait.
- **AI fallback**: enabled only when an API key is actually configured, so no key means
  no noise (`--god --no-ai` forces it off).
- **Evasion pass**: after the fixed corpus, the strongest reflected payload is mutated
  with the deterministic evasion engine (bounded, `--auto-evasion-limit` default 48)
  and retried — the same bounded second-chance pass `--auto` runs. Every variant still
  needs executable reflection (and browser execution when a browser is available).
- **Transport**: HTTP/2 via `curl_cffi` when installed, falling back to aiohttp.
- **External tools**: dalfox/nuclei/subfinder/gau/katana/arjun/x8/kxss/wfuzz when installed.

Networking is raised to 32 workers × 48 concurrent requests, 45 s timeout, 3 retries.
Explicit flags always win (`--god --max-urls 500` keeps the URL budget, `--god --no-dom`
stays HTTP-analysis only, `--god --confirm http` skips browser-only stages). Every
capability has a `--no-*` opt-out (`--no-external-tools`, `--no-subdomains`,
`--no-passive-urls`, `--no-openapi`, `--no-mine-params`, `--no-dangling-markup`,
`--no-header-injection`, `--no-service-worker`, `--no-ai`, …). Not
combinable with `--mass` or `--param-audit`. Safety switches god mode will not flip:
`--insecure` (TLS verification), `--allow-scheme-downgrade`, `--show-secrets` and
`--fail-on-findings` remain exactly as you set them. Authorized targets only — it is
deliberately loud.

### Authenticated scan

```bash
xoxss -l targets.txt \
  --headers "Authorization: Bearer $TOKEN" \
  --cookies "session=$SESSION" \
  --rate-limit 10 --threads 8 \
  --no-browser --report json,html
```

Credentials are visible in the local process list and shell history; prefer a wrapper
that reads secrets from a vault or environment. Browser verification does not inherit
these credentials.

### Blind XSS

```bash
# interactsh: registers, polls and decrypts automatically
xoxss https://target.tld --crawl --interactsh --oob-wait 60 --no-browser

# or a collector you control
xoxss https://target.tld --crawl \
  --blind https://collector.example/collect \
  --oob-poll https://collector.example/hits \
  --oob-file ./interactions.jsonl \
  --oob-wait 30
```

A callback produces a `Blind XSS (callback confirmed)` finding (only a callback —
never the mere act of sending a probe — creates it). The
poller accepts `data`, `hits`, `requests`, `results`, `interactions` or `events`
arrays, a single object, or one interaction per line. Use a self-hosted server with
`--interactsh https://...` when callbacks must stay inside your infrastructure.

### Full discovery

```bash
xoxss https://target.tld \
  --subdomains --subdomain-brute 200 --passive-urls --openapi \
  --fuzz-paths --mine-params --fuzz-params \
  --crawl --crawl-depth 4 --max-urls 1200 \
  --no-browser
```

Reconnaissance is opt-in. Subdomain enumeration widens scope to the registrable
domain; historic-URL collection keeps only in-scope hosts. `--include`/`--exclude`
constrain either result. Browser verification applies the configured scope to
navigations and browser network requests, including redirects and subresources.
Out-of-scope requests are blocked; pages that depend on third-party resources
may therefore behave differently during verification. The JSON report records
the number of browser requests blocked by the scope guard.

### Protected routes (401/403)

```bash
# defaults: header + path + safe-method probes, 24 shapes per URL
xoxss https://target.tld/admin --crawl --no-browser

# narrow the plan, or allow state-changing method probes
xoxss https://target.tld/admin --bypass-techniques header path --bypass-attempts 16
xoxss https://target.tld/admin --bypass-aggressive --rate-limit 5
```

The engine replays the winning request shape for crawling, point discovery and payload
delivery, so a route that returns 403 to a normal browser is still tested for XSS.
Only verified bypasses (status improvement, body divergence, content markers and no
login/WAF/challenge fingerprint) are reported. Keep `--bypass-aggressive` for
authorized engagements: it sends `POST`/`PUT`/`PATCH` probes.

### Runtime prototype pollution

```bash
xoxss https://target.tld --proto-pollution \
  --browser playwright --headless --report json,html
```

Probe URLs inject `__proto__`/`constructor[prototype]` spellings in query and fragment,
each with a unique marker. A finding requires the page's own parser or merge code to
pollute `Object.prototype` (verified in the browser). The page is fingerprinted for
jQuery, Vue, Lodash, DOMPurify, Angular, GTM and similar gadgets; gadget-specific
exploit URLs are navigated next and an alert carrying a second marker proves execution.
Unfired gadgets are recorded as low-confidence candidates. Expect six probe page
loads per scanned URL plus gadget attempts; with `--no-browser` only static hints are
logged.

### WAF evasion chain

```bash
xoxss https://target.tld \
  --tamper uppercase --encoder urlencode --encoder js_unicode \
  --max-payloads 12 --rate-limit 5 --no-browser
```

Tamper transforms run first, then the encoder chain. Inspect and enumerate with
`--list-tampers` / `--list-encoders`. Evasion is not guaranteed; reduce the rate and
review blocked requests before increasing payload volume.

### Local payload corpus

```text
payloads/
  xss.txt          # one payload per line, optional "context|payload" prefix
  custom.json      # ["<svg onload=...>", {"payload": "...", "context": "script"}]
```

```bash
xoxss https://target.tld --payload-dir ./payloads \
  --max-payloads 15 --no-remote-payloads --no-browser
```

Valid contexts: `html`, `attr_double`, `attr_single`, `attr_unquoted`, `script`,
`style`, `comment`, `json`, `url`, `generic`. Untagged lines are classified
automatically. The bundled LazyXss list (`xoxss/data/lazyxss.txt`) is enabled by
default and sampled alongside the curated corpus — disable with `--no-lazy-payloads`;
see `xoxss/data/LAZYXSS_NOTICE.md` for provenance.

### Seed from captured traffic / API specs

```bash
# targets + parameters from a HAR file or a raw request copied from Burp/curl
xoxss --har capture.har --no-browser
xoxss --request request.txt https://target.tld/

# targets + parameters from an OpenAPI document or Postman collection
xoxss --openapi-file openapi.json --no-browser
xoxss --postman collection.json --no-browser
```

Ingestion only seeds the scan — crawl, scope, budgets and evidence policy apply
exactly as with positional targets. Files are size-capped (100 MB) before parsing.

### SOAP service from its WSDL

```bash
# local WSDL: seeds service endpoints + operation/part names, implies --soap
xoxss --wsdl service.wsdl --no-browser

# running service: <endpoint>?wsdl is fetched in scope automatically
xoxss https://target.tld/service.asmx --soap --no-browser

# explicit remote WSDL (operator-supplied; declared endpoints stay scope-checked)
xoxss https://target.tld/service.asmx --wsdl https://target.tld/service.asmx?wsdl --no-browser
```

WSDL 1.1 operations are enumerated per declared binding (document/literal and RPC,
SOAP 1.1 and 1.2) and probed with a well-formed envelope carrying the payload in the
first declared input element. WSDL has no read/write marker, so declared operations
may change state — run this only where that is acceptable on an authorized target.

### CI with SARIF

```yaml
- name: XSS scan
  run: |
    xoxss "$TARGET" --no-browser --no-remote-payloads --no-state \
      --report sarif --report-dir artifacts --fail-on-findings

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: artifacts
```

SARIF results carry CWE identifiers, CVSS v3.1 scores and OWASP tags, so
code-scanning dashboards can filter and prioritize by severity out of the box.
`--report compliance` produces an audit mapping to OWASP Top 10 2021, PCI DSS
4.0 and HIPAA controls; `--report collab` produces a deduplicated triage bundle
with stable finding IDs for team issue trackers.

Only `confirmed` and `high` findings return `2`. There are no open-ended blind
findings waiting to be confirmed — a blind point either has a callback (confirmed)
or nothing at all. For air-gapped environments use
`--no-remote-payloads` and mount a local corpus.

## Reports and exit codes

Each requested format is written inside the target's directory
(`<state-dir>/target_report/<target-slug>/` by default; `--no-target-report`
restores the flat `<report-dir>/` layout):

```text
<target-dir>/xoxss-<host>-<sha1(target)[:6]>-<YYYYmmdd-HHMMSS>.<ext>
<target-dir>/xoxss-<host>-<sha1(target)[:6]>-latest.<ext>
```

| Format | Ext | Contents |
|---|---|---|
| JSON | `.json` | Full payload: stats, recon, OOB, analyzer results, **confirmed** `findings` (+ `findings_total`), separately-labelled `unverified_evidence` (medium/high, + `unverified_total`) and low-confidence `leads` (+ `leads_total`). Each finding includes `finding_id`, triage fields (`status`, `assigned_to`, `triaged_at`, `notes`), the redacted `request`, `response_status`/`response_excerpt`, `sink`/`dom_path`, `oob` callback detail, `poc_url`, a copy-paste `poc_curl`, and PoC state (`poc_type`, `poc_status`, `validated_at`). A top-level `planner` block records `enabled`, the scan `outcome`, scheduler stats (candidates, investigations, deferred reasons, duplicates) and the context-aware `test_plans` with their reasons. |
| Markdown | `.md` | Human-readable summary, tables with finding IDs, per-finding request/response evidence, sink, OOB callbacks and a `curl` PoC block, plus a Planner section (outcome, deferred reasons, duplicates suppressed). |
| HTML | `.html` | Self-contained dark-theme report with cards (including planner outcome and deferred candidates), tables, a PoC column, full request/response evidence and click-to-expand screenshot evidence. |
| SARIF | `.sarif` | SARIF v2.1.0 for code-scanning platforms. Results contain confirmed findings only by default (diagnostic `--min-confidence` opt-in aside). Rules derive from findings (`xoxss/reflected-xss`, …); `confirmed`/`high` → `error`, `medium` → `warning`, `low` → `note`. Rules and results carry CWE ids (`external/cwe/cwe-79` tags), secondary CWEs, a CVSS v3.1 vector/base score/severity, OWASP mapping and a stable dedupe fingerprint alongside `findingId`, `request`, `sink`, `pocUrl`, `pocCurl` and `oob` properties. |
| Compliance | `.compliance.json` | Audit-evidence mapping of every finding to OWASP Top 10 2021, PCI DSS 4.0 and HIPAA Security Rule controls, with per-control counts and CWE/CVSS per finding. |
| Collaboration | `.collab.json` | Deduplicated triage bundle: findings grouped by dedupe key with stable IDs, occurrence counts, best-confidence rollup, evidence excerpts and `status`/`assignedTo`/`notes` fields for team workflows. |

Screenshots go to the target directory's `screenshots/` (`<token>.png`, `dom-<token>.png`) and are
linked from findings. The HTML report renders each one as a thumbnail that opens in a
keyboard-accessible lightbox dialog (Escape or a backdrop click closes it). Only images
inside the scanner's screenshot directory are inlined; any other path stays as escaped
text so a report can never embed arbitrary local files. `--jsonl` is mass-mode output only: one finding object per line,
appended across runs.
Full scans can use `--events-jsonl` for live lifecycle and finding events, append
confirmed findings as JSONL with `--findings-jsonl PATH`, and add SARIF to any
`--report` selection with the `--sarif` shorthand. JSON reports
include verification availability and coverage notes for request failures and truncated
responses, so an empty finding list is easier to interpret.

The JSON report (abridged — the real document also includes per-bundle JS
intelligence, OpenAPI operations, OOB registrations and every analyzer list):

```json
{
  "tool": "XOX$$",
  "version": "2.2.0",
  "target": "https://target.tld/",
  "duration_seconds": 12.34,
  "waf": ["cloudflare"],
  "waf_blocking": false,
  "stats": {
    "requests": 480, "payloads": 120, "points": 40, "findings": 1,
    "urls_total": 12, "urls_done": 12, "browser_checks": 8,
    "endpoints": 37, "subdomains": 14, "passive_urls": 220
  },
  "recon": { "subdomains": [], "passive_urls": [], "js_intel": [] },
  "jsonp_findings": [], "csp_issues": [], "cors_issues": [],
  "proto_pollution_sources": [], "blind_markers": [],
  "findings": [
    {
      "finding_id": "1a2b3c4d5e6f7890",
      "kind": "Reflected XSS",
      "url": "https://target.tld/search?q=...",
      "parameter": "q",
      "method": "GET",
      "payload": "<script>...</script>",
      "evidence": "js-executed: <marker>",
      "confidence": "confirmed",
      "confidence_rationale": "Direct confirmation evidence was recorded for this finding.",
      "context": "html",
      "source": "query",
      "status": "open",
      "assigned_to": "",
      "triaged_at": "",
      "notes": "",
      "request": {
        "method": "GET",
        "url": "https://target.tld/search?q=...",
        "headers": {"Cookie": "[REDACTED]", "User-Agent": "..."},
        "body": "",
        "redacted": true
      },
      "response_status": 200,
      "response_excerpt": "...100 chars before<script>...100 chars after...",
      "sink": "",
      "dom_path": "",
      "oob": {},
      "poc_url": "https://target.tld/search?q=<script>...</script>",
      "poc_curl": "curl -sk 'https://target.tld/search?q=%3Cscript%3E...'",
      "poc_command": "",
      "poc_type": "url",
      "poc_status": "verified",
      "validated_at": "2026-12-11T06:19:09+00:00",
      "timestamp": "2026-11-03T10:00:00+00:00"
    }
  ]
}
```

Confirmed findings carry a typed reproduction (`poc_type`/`poc_status`):
`poc_url` is present on GET injection points as a one-click link and is
independently re-verified with a fresh marker before it is marked `verified`;
`poc_curl` is always populated as a copy-paste command for GET, POST, JSON,
header and cookie points. Stored/blind findings carry reproduction
instructions and authenticated findings a sanitized request template instead
of a URL PoC. Requests are redacted — cookies, `Authorization` and sensitive
form/JSON keys become `[REDACTED]` so a report can be shared, while the
injected parameter is preserved.

### Replaying a finding

```bash
# newest report under --report-dir / the target-report tree, match a finding id (prefix is enough)
xoxss --replay 1a2b3c4d --replay-report .xoxss/target_report/<target>/xoxss-target-latest.json

# or point at the report directory and add a fresh session
xoxss --replay 1a2b3c4d --cookies "session=abc"
```

`--replay` issues exactly one request rebuilt from the finding's stored
`request` (falling back to `poc_curl`), then performs one browser check when a
browser is available. It prints a JSON result (`reflected`, `executable`,
`browser_executed`, `reproduced`) and exits `0` when the finding reproduces.
Redacted credentials are never replayed literally; supply your own session with
`--headers`/`--cookies`.

| Exit code | Meaning |
|---|---|
| `0` | Completed; no finding met the `--fail-on` floor. |
| `1` | Fatal error, missing required dependency, invalid configuration, or `--doctor` failure. |
| `2` | A finding met the `--fail-on` / `--fail-on-findings` floor, or invalid CLI usage. |
| `130` | Interrupted with Ctrl+C; checkpoints are saved. |

## State and resume

```text
.xoxss/target_report/<target-slug>/
  state/<host>-<sha1(target)[:12]>.json    # checkpoint: scanned URLs, findings, WAF
  temp/findings.db                         # candidate lifecycle + PoC records (SQLite)
  evidence/<finding-id>/…                  # per-finding evidence bundles (redacted)
  screenshots/<token>.png                  # optional confirmed-finding evidence
  xoxss-<host>-<tag>-<stamp>.<ext>         # reports (timestamped + -latest copies)
```

With `--no-target-report`, the same artifacts use the legacy flat layout
(`<state-dir>/state/`, `<state-dir>/screenshots/`, `<report-dir>/…`).

The checkpoint is written atomically with `os.replace` after each URL and finding
(debounced — forced at findings, cancel and scan end). Re-running the same target
resumes at the first unscanned URL and deduplicates findings across runs. `--no-state`
disables writes; `--no-resume` resets.

> [!TIP]
> If you significantly change payloads, scope, authentication or crawl settings, run
> with `--no-resume` for a clean pass. Otherwise already-scanned URLs may be skipped.

Temporary remote payloads live in a unique directory under the system temp directory
(or `XOXSS_TMPDIR` / `--payload-tmp-dir`) and are removed in a `finally` block;
`--keep-payloads` retains them.

## Configuration

XOXSS automatically discovers and loads settings and sensitive API keys from a `.env`
file located in the current working directory, repository root, or user home
directory (`~/.xoxss/.env`). You can also specify an explicit path via `--env PATH`
(or `--config PATH`).

A template with all supported keys and documentation is bundled as [`.env.example`](.env.example):

```bash
cp .env.example .env
# Edit .env with your OpenAI, Gemini, Anthropic, or Recon API keys
```

### Environment Variables & Keys

| Variable | Scope | Description |
|---|---|---|
| `XOXSS_LLM_PROVIDER` | LLM Triage | Default provider: `openai`, `gemini`, `anthropic`, `ollama` (or empty for auto-detection). |
| `XOXSS_LLM_KEY` | LLM Triage | Universal LLM API key override (preempts provider-specific keys). |
| `OPENAI_API_KEY` | LLM Triage | API key for OpenAI (`gpt-4o`, `gpt-4o-mini`). |
| `GEMINI_API_KEY` | LLM Triage | API key for Google Gemini (`gemini-2.5-flash`). |
| `ANTHROPIC_API_KEY` | LLM Triage | API key for Anthropic Claude (`claude-3-5-sonnet-latest`). |
| `XOXSS_LLM_MODEL` | LLM Triage | Model identifier override (defaults automatically per provider). |
| `XOXSS_LLM_ENDPOINT` | LLM Triage | Custom base URL (e.g. `http://localhost:11434/v1/chat/completions` for Ollama). |
| `OPENROUTER_API_KEY` / `XOXSS_AI_KEY` | AI Fallback | API key for OpenRouter / DeepSeek payload fallback (`--ai`). |
| `XOXSS_AI_MODEL` / `XOXSS_AI_URL` | AI Fallback | Model ID (default: `deepseek/deepseek-chat`) and completions endpoint. |
| `URLSCAN_API_KEY` | Recon | urlscan.io API key for historic URL indexing & DOM search. |
| `OTX_API_KEY` | Recon | AlienVault OTX key for passive DNS and indicator extraction. |
| `SECURITYTRAILS_API_KEY` | Recon | SecurityTrails API key for passive subdomain enumeration. |
| `SHODAN_API_KEY` | Recon | Shodan API key for host and service intelligence. |
| `GITHUB_TOKEN` | Recon | GitHub token for searching code leaks and public endpoints. |
| `INTERACTSH_SERVER` / `XOXSS_INTERACTSH_TOKEN` | OOB / Blind | Custom interactsh domain (default `oast.pro`) and auth token (also `--interactsh-token`). |
| `XOXSS_API_TOKEN` | REST API | Bearer token for `xoxss server` (or `--api-token`); the API refuses to start without one. |
| `XOXSS_OOB_POLL` / `XOXSS_OOB_KEY` | OOB / Blind | Collector polling endpoint (XSS Hunter, Burp bridge) and auth header. |
| `XOXSS_CHROMIUM` / `CHROME_BIN` | Browser | Explicit path to Chrome or Chromium executable. |
| `XOXSS_AST_BACKEND` | Parser | AST parser backend: `auto` (tree-sitter CST with fallback) or `regex`. |
| `XOXSS_TMPDIR` | Cache | Root directory for temporary remote payload cache. |
| `XOXSS_SECLIST_DIR` / `XOXSS_WORDLIST_DIR` | Discovery | Explicit SecLists directory for path fuzzing (auto-detected in the usual locations when unset). |
| `HTTP_PROXY` / `HTTPS_PROXY` | Network | Proxy URLs applied when `--proxy` is not explicitly passed. |
| `NO_COLOR` | Console | Set to `1` to disable ANSI colors in terminal logs. |

Secret hygiene: prefer a secret manager or shell-expanded environment variables; CLI
arguments can appear in process listings and shell history. Reports may contain URLs,
payloads, callback-echoed cookies and leaked secrets from JavaScript — treat report
directories as sensitive. Blind payloads can exfiltrate cookies to your collector; only
use collectors you control.

## Architecture

The codebase is split into modular core, scan orchestration, analysis, recon,
detection, reporting and browser modules. `scanner.py` serves as the high-level scan
coordinator and target orchestrator.

```mermaid
flowchart LR
    CLI["app.py CLI<br/>profiles, presets, mode dispatch"] --> SCAN["scanner.py<br/>coordinator and target orchestrator"]
    SCAN --> CORE["core/ modules<br/>finding, finding_db, budget, scope, config, http, browser, state, evidence"]
    SCAN --> SCAN_MOD["scan/ mixins<br/>injection, payloads, probe, planner, poc, reporting"]
    SCAN --> DETECT["detection/ modules<br/>tamper, dom, context, waf, encoders"]
    SCAN --> ANALYSIS["analysis/ modules<br/>dfg_slicer, framework_sinks, context_mutator, llm_triage"]
    SCAN --> CRAWLER["engine/crawler.py<br/>BFS spider and sitemaps"]
    SCAN --> RECON["recon/ modules<br/>passive, JS, OpenAPI, access bypass"]
    SCAN --> OOB["oob/ modules<br/>interactsh and pollers"]
    SCAN --> REPORTS["reports/ modules<br/>JSON, HTML, Markdown, SARIF, compliance, collaboration"]
    SCAN --> EVENTS["console events and JSONL"]
    SCAN --> DB[("finding_db<br/>SQLite lifecycle + PoC records")]
    SCAN --> POC["scan/poc.py<br/>fresh-marker PoC validation"]
    POC --> BROWSER["browser pool<br/>oracle + check_token"]
    SCAN --> BROWSER
    SCAN --> BUDGET["budget ledger<br/>per-wire charges, leases, deadline"]
    BUDGET --> CORE
    SCAN --> VERIFIER["verifier/ package<br/>canary prober, placement, JS sink analysis"]
    SCAN --> INGEST["ingestion/<br/>HAR, raw request, OpenAPI, Postman, WSDL"]
    INGEST --> COMPAT["compat.py<br/>orjson/lxml/selectolax/pydantic capability gates"]
    SCAN --> INTERFACES["interfaces/<br/>MCP server, REST API, validation"]
    SCAN --> PLUGINS["plugins.py<br/>--plugin hooks"]
```

The parameter-audit batching path is shared by GET query parameters, URL-encoded form
bodies and JSON POST body properties. The batching path is:

```mermaid
flowchart TD
    C["Ranked parameter candidates"] --> B["Bounded batch<br/>GET, form or JSON<br/>unique marker per name"]
    B --> CTRL["Two benign control responses"]
    CTRL --> DYN{"Baseline dynamic?"}
    DYN --> RESP["Compare batch response<br/>against controls"]
    RESP --> HIT{"Unique marker reflected?"}
    HIT -->|yes| ATTR["Attribute reflection to exact parameter"]
    HIT -->|no| DELTA{"Stable response delta?"}
    DELTA -->|yes| SPLIT["Bisect candidate batch"]
    SPLIT --> B
    DELTA -->|no| MISS["Mark candidates unreflected"]
    DYN -.->|annotate evidence| ATTR
```

```text
xoxss.py                  compatibility entry point for `python xoxss.py`
xoxss/
  scanner.py              scan coordinator and target orchestrator (facade over scan/ mixins)
  app.py                  CLI application layer (profiles, mode dispatch, entry point, findings inspector)
  cli_parser.py           CLI parser construction
  compat.py               optional-backend capability detection (orjson/lxml/selectolax/pydantic/httpx) with stdlib fallbacks
  models.py               spec enums (AttackClass/EvidenceGrade/InjectionLocation) and FilterProfile
  transport.py            HttpEngine adapter with verified capability flags
  injector.py             structured injection: FUZZ markers, JSON paths, GraphQL bodies, SOAP envelopes, multipart
  plugins.py              --plugin hooks (extra_payloads/auth_headers/refresh_auth/analyze_finding)
  py.typed                PEP 561 marker for inline type information
  ingestion/
    har.py                HAR + raw-request parsing (size-capped, streaming)
    spec_import.py        OpenAPI/Swagger + Postman collection import
    wsdl.py               WSDL 1.1 SOAP operation enumeration (document/literal + RPC)
  interfaces/
    handlers.py           shared scan_url/inspect_filter_profile/get_findings (CLI, MCP, REST)
    mcp_server.py         MCP server over stdio (dual mcp 1.x/2.x SDK adapter)
    api_server.py         loopback REST API (mandatory bearer token, bounded jobs)
    validation.py         scan-request validation (pydantic when installed, manual fallback otherwise)
  verifier/
    prober.py             canary parameter prober over the char matrix
    ast_analyzer.py       raw-text placement classification + tree-sitter JS sink analysis (regex fallback)
  core/
    config.py             typed ScanConfig schema and presets
    finding.py            Finding model, confidence grading, dedupe identity, ScanStats
    finding_db.py         SQLite candidate DB: validation lifecycle + PoC records + history
    budget.py             per-wire request ledger, browser leases, wall-clock deadline
    evidence.py           evidence excerpts/curl, OOB context parsing, secret redaction
    evidence_store.py     per-finding evidence bundles with SHA-256 manifest
    diagnostics.py        per-run detector-failure ledger
    markers.py            deterministic marker registry
    state_machine.py      scan state machine underpinning resume
    compliance.py         CWE/CVSS v3.1 scoring and OWASP/PCI DSS/HIPAA mappings
    scope.py              Scope, URL normalization, out-of-scope/dead-zone filters
    cdp_hooks.py          CDP runtime taint tracking and prototype sink hooking
    execution_oracle.py   headless browser verification harness and PoC verification
    cache.py              in-process TTL cache + optional Redis shared cache
    protocols.py          structural protocols (HttpLike, BrowserLike, BrowserPoolLike)
    fingerprint.py        deterministic target fingerprinting
    http.py               shared asynchronous HTTP transport (aiohttp + optional curl_cffi HTTP/2)
    browser.py            Selenium and Playwright backends, BrowserPool lifecycle
    state.py              crash-safe checkpoint/resume state and URL lifecycle
  scan/
    injection.py          InjectionPoint model, URL discovery, form/param extraction, WAF detection
    payloads.py           payload generation, context templates, and parameter binding
    parameters.py         harvest + batched reflection probe and controls
    reflection.py         reflection context and browser prequalification gate
    differential.py       baselines, candidate prioritizer, CandidateScheduler (planner)
    test_plan.py          context-aware minimal test selection per point
    probe.py              per-point corpus/mutation/polyglot/header probe execution
    browser_verify.py     execution-oracle/browser confirmation path
    poc.py                PoC generation gating + fresh-marker validation + revalidation
    reporting.py          report writing, PoC construction, strict report views
    stored.py             stored-XSS submission/render tracing (incl. print/export views)
    discovery.py          injection-point discovery from pages/APIs
    header_probes.py      header/cookie/CRLF reflection probes
    dom_inventory.py      static JS surface inventory (sources, sinks, sanitizers, gadgets)
    dom_surface.py        dynamic DOM stages (postMessage, clipboard, clobbering, CSP gadgets, uploads, PP trigger)
    safety.py             provable payload sanitization (no external fetch targets)
    vectors.py            path/header payload rendering helpers
    fuzzer.py             path fuzzing (SecLists-aware wordlists), parameter mining
    fuzz_phase.py         post-crawl path/parameter fuzz phase
    recon_ops.py          subdomain/passive/OpenAPI/fuzz/external recon orchestration
    mass.py               mass-mode sweep engine + target gathering
  detection/
    tamper.py             tamper transforms (doubleencode, hexencode, htmlentities, etc.)
    context.py            context classification helpers
    dom.py                DOM source/sink analysis
    waf.py                WAF signatures and blocking heuristics
    encoders.py           composable encoder registry
    payload.py            blind payload construction
    matrix.py             surviving character probe matrix
  analysis/
    dfg_slicer.py         AST/CFG/DFG backward slicer and def-use chain tracking
    framework_sinks.py    vendor framework runtime sink suppression (Vue 3, Alpine, React, jQuery)
    context_mutator.py    context-aware DOM breakout mutation
    llm_triage.py         multi-provider LLM triage (OpenAI, Gemini, Anthropic, Ollama)
    ast_taint.py          JavaScript source-to-sink flow analysis (regex fallback)
    cst_taint.py          scope-aware tree-sitter CST taint backend
    proto_pollution.py    static hints, probes, gadgets, exploit URLs
    mutation_probe.py     bounded response transformation observations
    payload_grammar.py    constraint-driven payload variants
    graphql.py            GraphQL introspection, endpoint discovery, and injection analysis
    csp.py                Content Security Policy evaluation and bypass analysis
    jsonp.py cors.py mxss.py dom_clobbering.py trusted_types.py websocket.py file_upload.py postmessage.py
    template_injection.py hpp.py cookie_xss.py web_components.py wasm_xss.py clipboard_xss.py
    ai.py                 AI payload fallback (injected transport, cache, sanitized output)
    per_char.py           per-character reflection probing
    rate_limit.py         adaptive smart rate limiter
    websocket.py          WebSocket handler analysis + active frame probes
  engine/
    crawler.py            BFS spider, sitemap walker and endpoint recorder
  crawler/
    spa.py                Single Page Application client route discovery
  recon/
    subdomains.py         certificate/passive DNS sources
    passive.py            Wayback, Common Crawl, urlscan, OTX
    jsintel.py            bundle endpoints, secrets, source maps, taint
    openapi.py            Swagger/OpenAPI expansion
    access.py             401/403 request-shape bypass engine and verification
  oob/
    base.py               OOB manager, marker correlation, generic parsing, registration expiry
    interactsh.py         native RSA/AES interactsh client
    poller.py             HTTP and file pollers
    dns_blind.py          DNS exfiltration/rebinding blind-XSS analysis
    smtp_blind.py         SMTP/email header-injection blind-XSS analysis
    websocket_oob.py      WebSocket sink analysis and OOB payload generation
  auto/
    engine.py plan.py probes.py chains.py   autonomous mode: probes + primitive chaining
  tools/
    external.py           optional recon, parameter discovery and XSS tool adapters (bounded subprocesses)
  god_mode.py             --god/--yolo supreme preset expansion
  replay.py               single-finding replay (one request + one browser check)
  doctor.py               environment/capability diagnostics
  reports/
    common.py             shared report helpers (findings/leads/unverified iterators)
    html.py               standalone HTML report
    json.py               JSON report payload and writer
    markdown.py           Markdown report
    sarif.py              SARIF v2.1.0 export with CWE/CVSS/OWASP metadata
    compliance.py         OWASP Top 10 / PCI DSS / HIPAA control mapping
    collaboration.py      deduplicated triage bundle for team workflows
    summary.py            console summary (confirmed counts, unverified/leads sections)
  data/
    lazyxss.txt           bundled LazyXss payload pack
    path_wordlist.txt     bundled curated path-discovery wordlist (SecLists-style)
    LAZYXSS_NOTICE.md     payload provenance and licensing notice
  utils/
    console.py            Console output, log formatting, colors, audit hash-chain events
    helpers.py url.py urlpolicy.py ui.py
tests/
  conftest.py             repo-root path setup for the unit suite
  test_*.py               unit suites (helpers, encoders, context, reflection, findings,
                          WAF, payload catalog, planner, budgets, DOM stages, fuzzer)
  test_cli.py             CLI parsing surface
  test_app.py             CLI application layer (profiles, limits, validation, dispatch)
  test_http_engine.py     HTTP transport integration tests against a loopback server
  test_report_writers.py  JSON/Markdown/SARIF/HTML writers and escaping
  test_leads.py           unverified-evidence routing, strict reporting, inspector
  test_finding_db.py      candidate DB lifecycle, transitions, PoC records, persistence
  test_poc.py             PoC gating, fresh-marker validation, revalidation
  test_target_report.py   per-target report directory layout end-to-end
  test_phase4_interfaces.py MCP/REST interface + plugin integration (loopback)
  test_phase6_e2e.py      end-to-end loopback cases (GraphQL/SOAP/ingestion delivery)
  test_phase7_modernization_gaps.py compat backends, WSDL enumeration, REST validation/job bounds
benchmarks/
  cases.json              machine-readable benchmark corpus
  ground_truth.json       expected outcomes per case (validated by the runner)
  fixture_server.py       local loopback HTTP/HTTPS test server
  test_dom_guards.py      DOM false positive guards and framework sink regression tests
  test_hybrid_pipeline.py 5-layer hybrid pipeline verification suite
  run_benchmark.py        benchmark runner supporting quick (HTTP) and full browser modes
```

Design notes:

- Optional imports are guarded. A missing `cryptography`, Playwright, Selenium or recon
  dependency degrades the relevant feature instead of preventing startup — and, when
  you explicitly requested the affected capability (`--mxss`, `--ai`, `--hybrid`, …),
  the degradation is warned about instead of silently no-op'ing.
- Findings are deduplicated by family, URL, parameter, method and optional subkey —
  payload variants collapse onto one injection point; multiple findings per URL remain.
  Every accepted candidate (finding or lead) is recorded in the SQLite candidate DB
  with a validation lifecycle; stronger evidence upgrades the same row.
- Execution markers are quote-free where possible so the same marker survives HTML,
  attribute and JavaScript contexts.
- The browser suppresses dialogs by design so a scan cannot stall on `alert()`. This
  slightly changes page behaviour and is intentional.
- Normal output is strict: only browser/OOB-confirmed findings appear as findings;
  everything unconfirmed is labelled unverified evidence or a lead, never silently
  promoted. PoCs are generated only for confirmed findings and URL PoCs must pass
  fresh-marker re-execution before they are marked `verified`.
- All artifacts for one target live in one directory
  (`<state-dir>/target_report/<target>/`: reports, checkpoint, evidence, screenshots,
  finding DB), created up front; `--no-target-report` restores the flat layout.

## Using as a library

The CLI is the supported interface, but the scanner can be embedded for custom
pipelines using either typed `ScanConfig` or CLI argument namespaces:

```python
import asyncio
from xoxss.core.config import ScanConfig
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console

# Programmatic scanning with typed ScanConfig
config = ScanConfig(
    target="https://target.tld/?q=1",
    no_browser=True,
    no_state=True,
    remote_payloads=False,
    report="none",
    quiet=True,
)
scanner = XSSScanner(config.target, config, Console(quiet=True))
findings = asyncio.run(scanner.run())

for finding in findings:
    print(f"[{finding.confidence}] {finding.kind} -> {finding.poc_url}")
```

You can also parse existing CLI argument flags dynamically using `build_parser()`:

```python
from xoxss.scanner import XSSScanner, build_parser
from xoxss.utils.console import Console

args = build_parser().parse_args([
    "https://target.tld/?q=1",
    "--no-browser", "--no-state", "--no-remote-payloads",
    "--report", "none", "--quiet",
])
scanner = XSSScanner("https://target.tld/?q=1", args, Console(quiet=True))
findings = asyncio.run(scanner.run())
```

`scanner.run()` starts and closes the HTTP engine and browser pool, writes reports
unless `--report none` is set, and returns `Finding` objects. The internal API is not a
versioned library contract; pin the version you embed.

The extended analyzer modules are importable directly for custom pipelines —
each returns structured vulnerability objects with risk assessments:

```python
from xoxss.analysis.template_injection import TemplateInjectionDetector
from xoxss.analysis.hpp import HPPDetector
from xoxss.analysis.cookie_xss import CookieXSSDetector
from xoxss.oob.dns_blind import DNSBlindXSSDetector
from xoxss.core.compliance import cvss_for_finding, compliance_for_kind

detector = TemplateInjectionDetector()
frameworks = detector.detect_frameworks(html_content, js_content)
vulns = detector.scan_for_template_injection(html_content, url="https://t.example/")

# CWE/CVSS + framework controls for any finding-like object
print(cvss_for_finding({"kind": "Reflected XSS", "confidence": "high"}))
print(compliance_for_kind("Reflected XSS")["owasp"]["id"])  # A03:2021
```

## Performance

HTTP-first design: the expensive browser step runs only for candidates that survive the
probe.

| Knob | Default | Effect |
|---|---|---|
| `--threads` | `10` | Concurrent URL workers. |
| `--concurrency` | `16` | Concurrent HTTP requests. |
| `--browser-workers` | `1` | Parallel browser engines. |
| `--rate-limit` | `0` | Global requests per second. |
| `--max-payloads` | `6` | Payloads per injection point. |
| `--payload-limit` | `600` | Remote corpus size. |
| `--js-files` | `25` | JavaScript files parsed per scan. |
| `--max-urls` | `500` | Crawl/scan URL budget. |
| `--max-response-bytes` | `5242880` | Per-response body analysis budget. |

- **Triage first, confirm second.** Find candidates with `--no-browser` or `--mass`,
  then re-scan promising URLs with browser confirmation.
- **Keep rate limits realistic.** A WAF returning `403`/`429` makes the scan slower and
  noisier; lower `--rate-limit` and `--threads` before increasing payload volume.
- **Cap expensive discovery.** `--js-files`, `--max-urls` and `--payload-limit` bound
  the work; `--deep` deliberately raises the first two.
- **Use mass mode for volume.** It skips crawl, browser, checkpoint and report
  overhead and streams JSONL.

On loopback fixtures the full scan's wall time is dominated by discovery and browser
confirmation, while mass mode skips both — at volume, mass mode is the faster triage
path, and the full scan spends its time where the evidence is. Measure on your own
authorized targets (for example with `--profile-run`) before tuning budgets; absolute
numbers depend on target latency, WAF behavior and how much confirmation a scan earns.

Remote payload lists are cached for 24 hours in the system temp directory
(`xoxss-payload-cache`, at most 2 MB), so repeated short scans do not re-download
the same GitHub files. Set `XOXSS_NO_PAYLOAD_CACHE=1` to disable the cache or
`XOXSS_PAYLOAD_CACHE_DIR` to relocate it. The loader also caps the in-memory remote
corpus at 5,000 payloads.

### Coverage benchmark

`benchmarks/` contains a local-only fixture and a 41-case machine-readable corpus
covering reflected HTML/attribute/script/URL/SVG contexts, DOM sources (query, hash,
storage, `window.name`, `postMessage` — including a spoofed-origin rejection control),
clipboard paste, DOM clobbering, CSP JSONP gadgets, prototype pollution, API→DOM,
delayed and framework rendering, stored XSS (including print-view and blind-OOB
callback cases), file-upload SVG, authenticated routes, a self-linking
duplicate-discovery endpoint and a per-case-capped multi-parameter endpoint, plus
14 expected-clean cases (13 `negative`-class controls — HTML-escaped,
comment/textarea-inert, JSON-escaped JS string, safe `textContent` sink, sanitized
DOM including an origin-checked postMessage control,
volatile-timestamp/random-id/personalized template noise, static tokens — and the
benign `reflected-json` echo). Every case has a ground-truth entry in `benchmarks/ground_truth.json`
(expected outcome, vulnerable/not-vulnerable classification, rationale); the runner
validates the manifest against the corpus before running and refuses to start on a
mismatch. Most recent full Playwright run on this tree: **41/41 passed**
(TP=27, FP=0, FN=0, TN=14; precision/recall/specificity 1.0) with 2,532 HTTP
requests. Run it from a clean checkout:

```bash
python benchmarks/run_benchmark.py                       # Playwright + HTTP cases
python benchmarks/run_benchmark.py --quick               # HTTP-only cases
python benchmarks/run_benchmark.py --only dom-location-hash --browser playwright

# Planner A/B on identical fixtures/budgets (only scheduling differs)
python benchmarks/run_benchmark.py --no-planner
python benchmarks/run_benchmark.py --only capped-multi-param --max-investigations-per-endpoint 1

# Genuine historical baseline: the committed build at a git ref, extracted
# read-only via git archive (no checkout/reset of the working tree)
python benchmarks/run_benchmark.py --legacy-ref HEAD
```

The runner starts its own loopback fixture on a free port (or use `--base-url`),
invokes the real CLI per case, reads the JSON report, and passes only when the
strongest evidence grade matches the case expectation. Per case it also records
planner metrics (candidates investigated/deferred with reasons, duplicates,
requests per candidate). `--json-out PATH` writes the machine-readable result
table. Use `--browser none` for HTTP-only retrieval, and budget flags such as
`--max-requests-per-point` pass through to both planner modes unchanged.
Never point it at a system you are not authorized to test.

## Troubleshooting

Start with `xoxss --doctor`. Add `--verbose` for context classification, payload
decisions and browser errors; `--log-file scan.log` keeps a timestamped log; `--no-state`
avoids stale checkpoints while iterating.

| Symptom | Likely cause | Fix |
|---|---|---|
| `No browser available` | Selenium/browser/driver missing. | Install Selenium + a browser, or `--browser playwright` after `playwright install chromium`, or `--no-browser`. |
| Playwright launch failure | Binaries not installed. | `playwright install chromium`. |
| `--interactsh` does not confirm | `cryptography` missing, server unreachable, registration rejected. | `pip install ".[interactsh]"`, check egress/TLS, or fall back to `--blind` + `--oob-poll`/`--oob-file`. |
| No findings on a reflective page | Escaped output, WAF filtering, or candidate rejected early. | Try `--report-reflections`, raise `--max-payloads`, enable `--fuzz-params`/`--mine-params`, inspect `blocked` and debug output. |
| Many `403`/`429` | Rate limiting or WAF. | Lower `--rate-limit`/`--threads`, add `--retries`, try `--tamper`/`--encoder`. |
| TLS errors | Internal/self-signed certificate. | `--insecure` — authorized targets only. |
| `uvloop` warning on Windows | Optional dependency unavailable. | Ignore; standard asyncio is used. |
| Empty JSONL in mass mode | Reflected value escaped or written via `textContent`. | Confirm raw-HTML reflection; use the full scanner for DOM-only cases. |
| Prototype pollution silent | No browser, or the page does not parse the probe. | Run with a browser backend; probes need the page's own merge/parser to accept `__proto__`. |
| Docker cannot launch a browser | Image is HTTP-only by design. | `--no-browser`, or verify outside the container. |
| REST API returns `401` | Missing or wrong bearer token. | Start with `--api-token`/`XOXSS_API_TOKEN`; send `Authorization: Bearer <token>` (only `GET /health` is unauthenticated). |
| `xoxss mcp` fails to start | The `[mcp]` extra is not installed. | `pip install ".[mcp]"` (the Docker image already includes it). |

## Development

```bash
python -m venv .venv
source .venv/bin/activate           # Linux/macOS (Windows: .venv\Scripts\activate)
pip install -e ".[dev,interactsh]"
pip install -e ".[playwright]" && playwright install chromium   # optional

# Code quality & verification
python -m compileall -q xoxss xoxss.py benchmarks
ruff check xoxss benchmarks tests
pyright

# Run verification suites & benchmarks
python -m pytest -q                               # full unit/integration suite (loopback fixtures only)
python -m coverage run -m pytest -q && python -m coverage report   # gate: fail_under in pyproject.toml
python benchmarks/test_dom_guards.py        # DOM false positive guards & framework sink suppression
python benchmarks/test_hybrid_pipeline.py   # Hybrid pipeline (CDP, DFG, Mutator, Oracle, LLM)
python benchmarks/run_benchmark.py --quick  # HTTP-only benchmark cases (fast)
python benchmarks/run_benchmark.py          # Full suite with Playwright browser verification
python -m xoxss --list-findings             # inspect the candidate DB (lifecycle + PoC state)
```

Verification status of this tree (most recent local runs; CI re-checks on every push):
full suite **901 tests passing** against loopback fixtures only, coverage **71%**
against the `fail_under = 66` gate in `pyproject.toml`, ruff and pyright clean, and
the coverage benchmark at **41/41** (see [Coverage benchmark](#coverage-benchmark)).

Scan artifacts land in per-target directories
(`<state-dir>/target_report/<target-slug>/`: reports, `state/` checkpoint,
`temp/findings.db`, `evidence/`, `screenshots/`); pass `--no-target-report`
to restore the flat `<state-dir>/` + `<report-dir>/` layout in tests/tools.

The benchmark corpus in `benchmarks/` covers reflection scoring, context classification,
sanitizer bypasses, DOM source-to-sink taint tracking, and false-positive suppression
against local loopback fixtures. `pyrightconfig.json` configures the static type checker
for Python 3.9+ compatibility. CI runs the test suite with coverage plus Pyright and
Ruff on Python 3.9–3.14, the HTTP-only benchmark on every matrix job, and the full
browser benchmark in a dedicated job.

See [`benchmarks/README.md`](benchmarks/README.md) for details on benchmark cases.

## Contributing

We welcome community contributions, bug reports, false positive submissions, and feature proposals!
Please review our [`CONTRIBUTING.md`](docs/CONTRIBUTING.md) guide for details on development setup,
coding standards, and our pull request process.

- **Found a bug?** Open a [Bug Report](https://github.com/gl1tch0x1/xoxss/issues/new?template=bug_report.yml).
- **Encountered a false positive?** Submit a [False Positive Report](https://github.com/gl1tch0x1/xoxss/issues/new?template=false_positive.yml).
- **Proposing a feature or tamper?** Share your idea via [Feature Request](https://github.com/gl1tch0x1/xoxss/issues/new?template=feature_request.yml).
- **Submitting code?** Check the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md) before opening a PR.

Contributions: keep changes focused, explain security rationale, minimize false positives for benign
reflections, update docs for flag/report changes, and preserve authorized-testing safeguards — no
stealth-only features, no destructive defaults, no unconfirmed finding promoted without evidence.

## Limitations

- **Automated evidence is not a guarantee.** HTTP-only findings can be false positives;
  validate before reporting.
- **Header reflections** cannot be browser-verified without an intercepting proxy and
  are reported as `medium` by design.
- **Stored XSS is persistence evidence**: re-fetched pages are checked over HTTP, but
  the stored payload is not re-executed in a second browser session.
- **Browser verification does not inherit arbitrary CLI headers**. `--auth-state`
  loads Playwright storage-state cookies into HTTP and browser sessions.
- **Browser scope enforcement depends on interception support**. Playwright routes
  requests through its context; Selenium Firefox uses WebDriver BiDi network
  interception. Scoped Chrome/Chromium/Edge runs are routed through Playwright instead of
  Selenium because Chromium BiDi request continuation is unreliable. If Playwright is not
  installed, scoped Chrome/Chromium/Edge verification fails closed rather than continuing
  without the configured scope boundary. Out-of-scope resources are blocked, which can
  change pages that depend on third-party assets.
- **Prototype-pollution gadgets are finite**; known gadgets are fingerprinted, but
  arbitrary chains are not synthesized.
- **Advanced analyzers are heuristics** (mXSS, CSP, CORS, clobbering, Trusted Types,
  JSONP, GraphQL, WebSocket, upload, `postMessage`) — supporting signals, not
  exhaustive protocol implementations.
- **Extended analyzers** (template injection, HPP, cookie XSS, Web Components,
  WASM, clipboard, DNS/SMTP/WebSocket OOB) ship as importable modules under
  `xoxss/analysis/` and `xoxss/oob/`; their results are structured
  vulnerability objects rather than `Finding`s, so they are not yet merged
  into the default scan pipeline.
- **SOAP/WSDL probing is WSDL 1.1 only** and enumerates every declared operation:
  WSDL has no read/write marker, so probed operations may change server state. Use
  only on authorized targets where that is acceptable. GraphQL `mutation` vectors
  are likewise never delivered automatically.
- **Mass mode is triage, not confirmation**, and **no WAF evasion is guaranteed**.
- **No distributed scanning** (concurrency is per-process) and **no interception
  proxy**; use separate state/report dirs for scale, and `--proxy` with an external
  tool for traffic inspection.
- **XSS-focused**: adjacent checks (CORS, CSP, open redirects, secrets in JS) exist,
  but this is not a full DAST platform.

## Security and legal

- **Vulnerability Disclosure:** If you discover a security vulnerability in XOXSS itself, please report it privately according to our [Security Policy (SECURITY.md)](docs/SECURITY.md). Do not report security vulnerabilities in public issues.
- Use XOXSS only against systems you own or have explicit written permission to test.
- Respect scope files, rate limits and program rules. A scanner that ignores scope is a
  liability, not a tool.
- Blind payloads may send cookies and page URLs to a collector; use only collectors you
  control and treat captured data as sensitive.
- Reports can contain credentials discovered in JavaScript; restrict access to
  `.xoxss/` and exported report directories.
- `--insecure` disables TLS verification — never on untrusted networks.
- Remote payload downloads are opt-in (`--remote-payloads`) and contact GitHub only when
  enabled; leave them off in restricted or air-gapped environments. Downloaded payloads
  are sanitized to the reserved `xoxss.invalid` host and cookie reads are neutered when a
  network sink is present.
- The authors are not responsible for misuse or damage caused by this software.

## Acknowledgements

- [SecLists](https://github.com/danielmiessler/SecLists) and
  [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) for the
  public payload corpora the scanner can download.
- [LazyXss](https://github.com/iamunixtz/LazyXss) for the bundled payload list,
  [Gxss](https://github.com/KathanP19/Gxss) for the per-parameter reflection technique
  and [collector](https://github.com/thenurhabib/collector) for the Wayback
  parameter-harvest workflow. See `xoxss/data/LAZYXSS_NOTICE.md` for provenance.
- [interactsh](https://github.com/projectdiscovery/interactsh) for the out-of-band
  interaction protocol implemented by the native client.
- The maintainers of aiohttp, BeautifulSoup, Selenium and Playwright, and of the
  optional `[fast]` backends (orjson, lxml, selectolax, pydantic) and the MCP
  Python SDK (the `[mcp]` extra).

## License

MIT. See [LICENSE](LICENSE) for the full text.
