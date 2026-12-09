# 03 — Reconnaissance

Enumerating the reachable, in-scope input surface with the fewest requests and
the clearest record of what was *not* covered.

## 1. Objective

Reconnaissance does not find XSS. It produces a ranked, deduplicated inventory
of places where input can enter the application, each with enough metadata to
decide whether it deserves a request.

A good inventory answers, for every candidate:

- **Where** does the input enter (URL, path, body, header, cookie, file, message)?
- **Who** can set it (anonymous, user, admin, internal system)?
- **Where** is it rendered (page, admin panel, email, log, PDF, mobile webview)?
- **What** parses it (server template, client framework, markdown, sanitiser)?
- **Which role** must view it for impact?
- **How** was it discovered (crawl, history, JS, source attribute, fuzzing)?

## 2. Output model

```mermaid
flowchart LR
    A["Asset<br/>scheme + host + port"] --> B["Endpoint<br/>path + method"]
    B --> C["Surface<br/>HTML / JSON / JS / file / message"]
    C --> D["Input<br/>name + location + type"]
    D --> E["Render path<br/>sink + viewer role"]
    E --> F["Candidate<br/>priority + evidence level"]
```

Do not collapse these levels. A host is not an endpoint; an endpoint is not an
input; an input is not a finding.

## 3. Pipeline

```mermaid
flowchart TB
    P["Policy + scope<br/>hosts, roles, exclusions, rate limits"] --> A
    A["1. Asset discovery<br/>subdomains, ports, vhosts"] --> B
    B["2. Liveness + fingerprint<br/>status, title, tech, TLS, CDN"] --> C
    C["3. Crawl<br/>rendered + raw + forms + JS"] --> D
    D["4. History<br/>Wayback, Common Crawl, OTX, URLScan"] --> E
    E["5. JS intelligence<br/>endpoints, source maps, sinks, messages"] --> F
    F["6. Auth and role map<br/>login, invites, admin, API tokens"] --> G
    G["7. Normalise + dedupe<br/>strip tracking, collapse values"] --> H
    H["8. Rank + budget<br/>reachability × input count × privilege"] --> I["Candidate queue"]
    I --> J["04 — Parameter discovery"]
```

### Stage 0 — Frame the engagement

Record these before any request. They are part of the evidence pack.

| Field | Example | Why it matters |
| --- | --- | --- |
| Program / client | `ACME public program v2026-11` | Ties every action to an authorisation |
| Policy URL + retrieval date | `https://…/policy`, 2026-12-08 | Policies change; the date is evidence |
| In-scope hosts | `*.acme.test`, `api.acme.test` | Prevents accidental out-of-scope traffic |
| Explicit exclusions | `status.acme.test`, third-party SaaS | Exclusions are absolute |
| Allowed methods | GET, POST; no DELETE | Prevents destructive tests |
| Allowed techniques | No brute force, no OAST, no UA spoofing | Constrains the playbook |
| Rate limit | 5 req/s, 1 connection | Bound the scanner, not just the operator |
| Test accounts | `xss-a@…`, `xss-admin@…` | Enables privilege-difference testing |
| Data rules | No real user data; redact PII | Keeps evidence lawful and safe |
| Callback policy | Self-hosted OAST permitted | Determines blind testing options |

### Stage 1 — Asset discovery

Start from the program's asset list, not from a brute-force guess. Expand only
within the allowed scope.

```bash
# Passive subdomain enumeration (in-scope apex only)
subfinder -d example.test -all -silent -o subdomains.txt

# Liveness, status, title, technology, favicon, CDN/WAF signal
httpx -l subdomains.txt \
  -mc 200,204,301,302,307,401,403 \
  -title -tech-detect -favicon -cdn \
  -rate-limit 10 -threads 5 \
  -json -o live.jsonl
```

| Flag | Effect | Caution |
| --- | --- | --- |
| `subfinder -all` | Uses all configured sources | More sources = more noise and more third-party queries |
| `httpx -mc` | Match status codes | A `403` is a live surface, not a dead one |
| `-tech-detect` | Wappalyzer-style fingerprint | Fingerprints are hints, not proof |
| `-favicon` | Favicon hash | Useful for clustering identical apps |
| `-cdn` | CDN/WAF signal | Informs rate limiting and filter expectations |
| `-rate-limit` | Global requests/second | Set below the program limit |
| `-json` | JSONL output | Preserves fields for later stages |

Do not scan IP ranges or ports unless the program explicitly allows it. If port
discovery is allowed, `naabu` is the maintained option; otherwise skip it.

### Stage 2 — Crawl

Crawl both the rendered page and the raw source. Rendered crawling finds
client-side routes; raw crawling finds links and comments the DOM hides.

```bash
katana -list live.txt \
  -d 3 \
  -jc -jsl \
  -kf all \
  -aff -fx \
  -timeout 10 -retry 1 \
  -rl 10 -c 5 \
  -jsonl -o crawl.jsonl
```

| Flag | Effect | Why it is used here |
| --- | --- | --- |
| `-d 3` | Depth limit | Keeps the crawl bounded |
| `-jc` | Parse/crawl JavaScript files | Finds API paths and routes |
| `-jsl` | jsluice parsing | Extracts URLs from JS with less noise than regex alone; memory-intensive |
| `-kf all` | Crawl robots.txt, sitemap.xml, known files | Cheap source of hidden paths |
| `-aff` | Automatic form filling | Reaches post-submit pages; experimental |
| `-fx` | Extract forms, inputs, textareas, selects | Produces the input inventory directly |
| `-rl` / `-c` | Rate limit / concurrency | Protects the target and the tester's IP |

`-aff` submits forms. Only enable it where the program allows state-changing
requests, and never on forms that create, delete, pay, or message.

#### Known-file and metadata checks

| Path | What it can reveal | Handling |
| --- | --- | --- |
| `/robots.txt` | Disallowed paths, sitemaps, staging hints | Fetch once; do not treat as authorisation |
| `/sitemap.xml` | Canonical URL set | Good for breadth |
| `/.well-known/security.txt` | Contact and policy | Confirms programme ownership |
| `/.well-known/openid-configuration` | Auth endpoints, scopes | Maps login surfaces |
| `/swagger.json`, `/openapi.json`, `/api-docs` | API schema and parameters | High-value parameter source; see [04](04-parameter-discovery.md) |
| `/.git/HEAD`, `/.env` | Should not be reachable | If reachable, stop and report as a separate exposure; do not exfiltrate |

### Stage 3 — Historical URLs

Historical URLs surface parameters that the current crawl no longer links to.

```bash
gau example.test \
  --threads 5 \
  --blacklist png,jpg,jpeg,gif,svg,woff,woff2,ttf,eot,ico,mp4,webp \
  --o historical.txt
```

| Flag | Effect | Caution |
| --- | --- | --- |
| `--threads` | Worker count | Keep low; these are third-party providers |
| `--blacklist` | Skip static extensions | Reduces noise, not risk |
| `--providers` | Select Wayback/Common Crawl/OTX/URLScan | Provider coverage differs |
| `--subs` | Include subdomains | Only if in scope |
| `--fc` / `--mc` | Filter/match status codes | Filters historical metadata, not live behaviour |

`waybackurls` remains a lightweight alternative for Wayback only. Neither tool
proves the URL still exists; every historical URL must be re-checked live before
testing.

### Stage 4 — JavaScript intelligence

JavaScript is both a source of endpoints and a map of sinks.

```mermaid
flowchart LR
    JS["JS bundle / inline script"] --> EP["Endpoint extraction<br/>fetch, XHR, WebSocket, import()"]
    JS --> SM["Source map<br/>original source + names"]
    JS --> SK["Sink inventory<br/>innerHTML, eval, document.write"]
    JS --> MSG["postMessage handlers<br/>origin checks"]
    JS --> ST["Storage keys<br/>localStorage, sessionStorage"]
    EP --> Q["Candidate URLs"]
    SM --> Q
    SK --> R["DOM hypotheses"]
    MSG --> R
    ST --> R
```

Practical steps:

1. **Collect script URLs** from the crawl output and page source.
2. **Fetch same-origin scripts** and search for path-like strings, `fetch(`,
   `axios`, `XMLHttpRequest`, `WebSocket`, `import(`.
3. **Check for source maps** (`//# sourceMappingURL=`). If a `.map` file is
   publicly reachable and in scope, `sourcemapper` can reconstruct the original
   tree. Treat reconstructed code as confidential; do not publish it.
4. **Inventory sinks and sources** with an AST tool where possible. Regex
   searches generate candidates; they do not prove flow.
5. **Record framework and version** from bundle headers and global objects.
   Framework version determines which sink behaviours are plausible.

| Signal | Where to look | Inference |
| --- | --- | --- |
| `sourceMappingURL` | End of bundle | Source maps may be exposed |
| `postMessage` | Bundle source | Cross-window surface |
| `addEventListener('message'` | Bundle source | Handler exists; check `origin` |
| `innerHTML` / `insertAdjacentHTML` | Bundle source | HTML sink |
| `eval` / `new Function` | Bundle source | Code sink |
| `location.hash` / `location.search` | Bundle source | DOM source |
| `dangerouslySetInnerHTML` / `v-html` | Component source | Framework HTML sink |
| API base paths | Config objects, constants | Undocumented endpoints |
| Feature flags | Config objects | Hidden or role-gated features |

Do not run a JavaScript beautifier or deobfuscator on third-party code and
publish the result. Keep extracted endpoints and sink locations as internal
notes.

### Stage 5 — Authentication and role mapping

Most high-impact XSS requires a privileged viewer. Map the roles before hunting.

| Question | How to answer | Output |
| --- | --- | --- |
| How does login work? | Observe redirects, cookies, tokens | Auth mechanism |
| Can users invite others? | Invite flow, email links | Cross-user delivery path |
| Is there an admin panel? | Crawl as admin, look for `/admin`, `/internal` | Privileged render surface |
| Are there API tokens? | Account settings, docs | Alternative auth channel |
| Is there a support/staff view? | Ticket, feedback, chat features | Blind/stored surface |
| Are there tenant boundaries? | Two accounts in different tenants | Impact scope |
| Does session expire? | Idle and absolute timeout | Test window |

Create at least two accounts you control: one low-privilege and one
high-privilege (if the program provides a way to obtain one legitimately). Never
use another person's account or session.

### Stage 6 — Rendering differentials (restricted)

The same URL can return different content based on `User-Agent`, `Accept-
Language`, `Referer`, cookies, or IP. This is normal for responsive design,
localisation, and bot handling — and it is also how hidden surfaces stay hidden.

| Check | Method | Allowed when | Record as |
| --- | --- | --- | --- |
| Mobile vs desktop | Standard mobile UA | Always, if UA spoofing is not prohibited | Surface variant |
| Bot/crawler rendering | Search-engine UA | Only if policy allows UA manipulation | Recon hypothesis |
| Localisation | `Accept-Language` change | Always | Surface variant |
| Logged-out vs logged-in | Two sessions | Always | Role variant |
| CDN vs origin | Direct origin only if in scope | Rarely | Do not bypass CDN |

**Do not** use a crawler UA to bypass authentication, paywalls, rate limits, or
access controls. That is not reconnaissance; it is an access-control test that
requires explicit authorisation. If a differential reveals a page that should be
private, stop and report the exposure separately.

## 4. Normalisation and deduplication

Raw crawl output is dominated by duplicates and tracking noise.

| Step | Tool | Effect |
| --- | --- | --- |
| Strip fragments for server-bound URLs | `uro` or a small script | `#` never reaches the server |
| Remove tracking parameters | `uro` / allowlist | `utm_*`, `gclid`, `fbclid` |
| Collapse numeric/UUID path values | `katana -fsu` or custom | `/user/1` and `/user/2` are one endpoint |
| Deduplicate lines | `anew` / `sort -u` | Stable input to later stages |
| Group by endpoint signature | custom | One row per method + path + parameter set |

A useful endpoint signature:

```
METHOD scheme://host/path?{sorted-param-names}
```

Parameter *values* are excluded from the signature; parameter *names* are kept
because they determine the input surface.

## 5. Prioritisation

Rank candidates so the first requests go where the expected value is highest.
Score each factor 0–3 and sum.

| Factor | 0 | 1 | 2 | 3 |
| --- | --- | --- | --- | --- |
| Reachability | Dead / auth wall | Deep, multi-step | Two steps | Direct link |
| Input count | 0 | 1 | 2–4 | 5+ |
| Reflection evidence | None | Echo seen in HTML text | Echo in attribute/JS | Echo in executable-looking context |
| Viewer privilege | Anonymous | Self | Other user | Admin/internal |
| Parser complexity | Static HTML | Template | Rich text / markdown | Sanitiser + framework |
| Auth state | None | Optional | Required | Required + role |
| Change frequency | Static | Rare | Regular | User-generated |

Priority bands:

| Score | Band | Action |
| --- | --- | --- |
| 15–21 | P0 | Manual review this session |
| 10–14 | P1 | Marker probe after P0 |
| 5–9 | P2 | Batch probe if budget allows |
| 0–4 | P3 | Record only |

The score is a scheduling device, not a severity estimate. A P3 candidate can
still be critical if it reaches an admin viewer.

## 6. Request budget

Reconnaissance is the largest consumer of requests. Cap it explicitly.

| Stage | Default cap | Unit | Notes |
| --- | --- | --- | --- |
| Subdomain enumeration | 1 pass | per apex | Passive sources only |
| Liveness | 1 request/host | per host | `httpx` follows redirects only if configured |
| Crawl | 500 URLs | per host | Depth 3, no infinite calendars |
| Historical URLs | 2 000 | per host | Re-check live before testing |
| JS fetch | 50 files | per host | 512 KiB cap per file |
| Parameter markers | 3 requests/input | per input | Baseline + benign + marker |
| Payload probes | 10 requests/input | per input | Only for E2 candidates |
| Confirmation | 2 requests | per finding | Reproduce + control |

Record actual counts per stage. A run that hit a cap is **incomplete**, not
clean.

## 7. Scope and safety controls

| Control | Implementation |
| --- | --- |
| Host allowlist | Resolve every URL and compare the host to the scope list before sending |
| Exclusion list | Hard block before the request layer, not in the report layer |
| Redirect policy | Do not follow cross-host redirects automatically |
| Method allowlist | Block `DELETE`, `PUT`, `PATCH` on production unless explicitly allowed |
| Payload allowlist | No destructive file writes, no mass messages, no account deletion |
| Rate limit | Per-host token bucket, below policy limit |
| Kill switch | One flag stops all workers and closes the callback listener |
| Logging | Request log with timestamp, method, URL, status, and purpose |
| Data minimisation | Never store response bodies containing other users' data |

The scanner architecture in [09 — Low-noise automation](09-low-noise-automation.md)
implements these as enforceable stages rather than operator discipline.

## 8. Inventory schema

```json
{
  "asset": "https://app.example.test",
  "endpoint": {
    "method": "GET",
    "path": "/search",
    "signature": "GET https://app.example.test/search?{q,lang}"
  },
  "inputs": [
    {
      "name": "q",
      "location": "query",
      "type": "string",
      "discovered_by": "crawl",
      "render_surface": "html_text",
      "viewer_role": "anonymous",
      "priority": 14,
      "evidence": "E0",
      "notes": "reflected in <h1>Search results for …</h1>"
    }
  ],
  "tech": ["nginx", "react", "cloudflare"],
  "auth": "none",
  "request_cost": 3,
  "coverage": "complete"
}
```

Required fields: `asset`, `endpoint.method`, `endpoint.path`, `inputs[].name`,
`inputs[].location`, `inputs[].priority`, `inputs[].evidence`, `coverage`.
Everything else improves reproducibility.

## 9. Checklist

- [ ] Policy, scope, exclusions, rate limit, and permitted techniques recorded with dates.
- [ ] Asset list derived from the programme, not from guesses.
- [ ] Liveness checked once per host; `403`/`401` retained as live.
- [ ] Rendered and raw crawling both performed, within depth budget.
- [ ] robots.txt, sitemap.xml, security.txt, and API docs checked.
- [ ] Historical URLs collected and re-checked live.
- [ ] JS endpoints, source maps, sinks, and message handlers inventoried.
- [ ] Roles mapped; two controlled accounts available.
- [ ] Differential-rendering checks limited to those the policy allows.
- [ ] URLs normalised, deduplicated, and grouped by endpoint signature.
- [ ] Candidates scored and banded.
- [ ] Request counts recorded; caps and failures marked as coverage gaps.
- [ ] No out-of-scope host contacted; no real user data stored.

## 10. Citations

- `subfinder`: <https://github.com/projectdiscovery/subfinder>
- `httpx` flags: <https://github.com/projectdiscovery/httpx>
- `katana` flags and crawl modes: <https://github.com/projectdiscovery/katana>
- `gau` providers and flags: <https://github.com/lc/gau>
- `ffuf`: <https://github.com/ffuf/ffuf>
- `sourcemapper`: <https://github.com/denandz/sourcemapper>
- `uro`: <https://github.com/s0md3v/uro>
- `anew`: <https://github.com/tomnomnom/anew>
- `waybackurls`: <https://github.com/tomnomnom/waybackurls>
- OWASP WSTG, information gathering:
  <https://owasp.org/www-project-web-security-testing-guide/latest/>
- PortSwigger, mapping the application:
  <https://portswigger.net/burp/documentation/desktop/testing-workflow>
