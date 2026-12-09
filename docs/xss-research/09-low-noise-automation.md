# 09 — Low-Noise Automation

A scanner architecture that spends requests only where evidence justifies them,
records what it could not test, and never converts a reflection into a finding.

## 1. Principles

| Principle | Consequence in the design |
| --- | --- |
| Evidence before volume | Cheap markers gate expensive payloads |
| One variable per request | Baseline, marker, and probe are separate and attributed |
| Budget is a first-class input | Every stage has a cap and a cost ledger |
| Scope is enforced at the transport | No out-of-scope request can be constructed accidentally |
| Failure is data | A crashed detector produces a coverage gap, not silence |
| Deduplication is semantic | Same sink + same input + same context = one finding |
| Verification is a separate tier | Only an execution oracle promotes E2 to E3 |
| Output is reproducible | Every finding carries a request, a response excerpt, and a reason |

## 2. Architecture

The design maps onto the existing XOXSS modules. Names in the diagram are real
modules, not aspirational components.

```mermaid
flowchart TB
    subgraph Control
        CFG["core.config<br/>ScanConfig"]
        SCOPE["core.scope<br/>Scope.in_scope"]
        BUDGET["run budget<br/>per-stage caps"]
        DIAG["core.diagnostics<br/>failure ledger"]
    end
    subgraph Discovery
        CRAWL["engine.crawler / crawler.spa"]
        RECON["recon.*<br/>subdomains, passive, openapi, jsintel"]
        PARAM["scan.parameters<br/>ParameterHarvester"]
    end
    subgraph Analysis
        REFL["detection.reflection<br/>score_reflection"]
        MATRIX["detection.matrix<br/>probe pairs / char matrix"]
        CTX["detection.context<br/>ContextDetector"]
        STATIC["analysis.*<br/>taint, sinks, CSP, mXSS"]
    end
    subgraph Delivery
        HTTP["core.http<br/>HttpEngine + RateLimiter"]
        CACHE["core.cache<br/>memory / Redis"]
        SAFETY["scan.safety<br/>payload neutralisation"]
    end
    subgraph Verification
        ORACLE["core.execution_oracle<br/>ExecutionOracle"]
        BROWSER["core.browser<br/>BrowserEngine"]
        OOB["oob.interactsh<br/>InteractshClient"]
    end
    subgraph Output
        EVID["core.evidence<br/>redaction + excerpts"]
        DEDUP["core.compliance<br/>fingerprint"]
        REPORT["reports.*<br/>JSON / HTML / SARIF / Markdown"]
    end
    CFG --> SCOPE
    SCOPE --> HTTP
    CRAWL --> PARAM
    RECON --> PARAM
    PARAM --> REFL
    REFL --> MATRIX
    MATRIX --> CTX
    CTX --> STATIC
    STATIC --> SAFETY
    SAFETY --> HTTP
    HTTP --> CACHE
    HTTP --> ORACLE
    ORACLE --> BROWSER
    ORACLE --> OOB
    ORACLE --> EVID
    EVID --> DEDUP
    DEDUP --> REPORT
    DIAG --> REPORT
```

## 3. Stage gates

Each stage must earn the next one.

| Gate | Input | Cost | Output | Stop condition |
| --- | --- | --- | --- | --- |
| G0 Scope | Target list | 0 requests | Allowlisted origins | Any host not allowed |
| G1 Inventory | Seed URLs | Crawl budget | Endpoints + inputs | Budget exhausted |
| G2 Rank | Inputs | 0 requests | P0–P3 queue | No P0/P1 |
| G3 Baseline | Candidate | 2 requests | Stable response model | Non-deterministic after retries |
| G4 Marker | Candidate | 1 request | Reflection occurrences | No reflection |
| G5 Characterise | Reflection | 4–8 requests | Context + transformation model | Not executable |
| G6 Synthesise | E2 context | 1–10 requests | Context-matched proof | No surviving syntax |
| G7 Verify | Proof | 1 browser session | E3 verdict | No execution |
| G8 Attribute | E3 | 0–2 requests | Impact statement | Out of rules |
| G9 Report | Findings | 0 requests | Evidence pack | — |

The expensive stages (G6–G8) run only on a small fraction of inputs. If more than
about 20% of inputs reach G6, the ranking or the G4/G5 logic is too permissive.

## 4. Request budget

### 4.1 Cost model

```
cost(run) =
    crawl_requests
  + Σ candidates (baseline_requests + marker_requests + probe_requests)
  + Σ e2 (synthesis_requests + verification_requests)
  + oob_poll_requests
```

### 4.2 Example

| Stage | Count | Requests each | Total |
| --- | --- | --- | --- |
| Crawl | 500 URLs | 1 | 500 |
| Candidates | 2 000 inputs | 2 baseline | 4 000 |
| Markers | 2 000 inputs | 1 | 2 000 |
| Characterisation | 400 reflections | 6 | 2 400 |
| Synthesis | 80 E2 candidates | 4 | 320 |
| Verification | 20 E3 candidates | 2 | 40 |
| OOB polling | 1 session | 100 | 100 |
| **Total** | | | **9 360** |

A naive scanner that sends ten payloads to every input would spend 20 000
requests before verification. The gate model spends less than half and produces
better evidence.

### 4.3 Budget enforcement

| Budget | Default | Enforcement |
| --- | --- | --- |
| Global requests | Engagement-defined | Hard stop, report incomplete |
| Per-host requests | 2 000 | Token bucket, hard stop per host |
| Per-input requests | 20 | Counter on the candidate |
| Crawl depth | 3 | Crawler |
| Crawl URLs | 500/host | Crawler |
| Payloads per parameter | 10 | Synthesis loop |
| Browser sessions | 8 concurrent | Worker pool |
| OOB polls | 1 per 30 s | Poller |
| Wall clock | Engagement-defined | Cancellation |

When a budget is hit, the run status is `incomplete`, not `clean`. The report
lists untested candidates.

## 5. Candidate ranking

Reuse the scoring model from [03 — Reconnaissance](03-reconnaissance.md), then
add two runtime signals:

| Signal | Source | Weight |
| --- | --- | --- |
| Static priority | Inventory score | 0–21 |
| Prior reflection | Marker probe on a sibling endpoint | +3 |
| Dynamic surface | `katana -aff` produced a new state | +2 |
| Auth required | Session present | +1 if the programme provides a role |
| Recent change | `Last-Modified` / deploy hash | +1 |

Ranking is not severity. A P0 candidate may be low impact; a P2 candidate may
reach an admin viewer.

## 6. Marker and differential engine

### 6.1 Marker lifecycle

```mermaid
sequenceDiagram
    participant S as Scanner
    participant H as HttpEngine
    participant R as Reflection scorer
    participant C as Context detector
    S->>H: baseline (no input)
    S->>H: baseline repeat
    S->>R: compare stability
    S->>H: marker request
    R->>R: locate occurrences + offsets
    S->>H: delimiter probes (paired)
    C->>C: classify context + encoding
    C-->>S: E1 or E2
```

### 6.2 Marker rules

- Unique per input and per run.
- Alphanumeric only for the first probe.
- Fixed length; record the length to detect truncation.
- Never derived from user data.
- Stored in the run ledger with the request that carried it.

### 6.3 Differential rules

| Comparison | Stable signal | Noise to mask |
| --- | --- | --- |
| Baseline vs baseline | Body hash, length, reflection-free regions | CSRF, nonce, timestamp, ads |
| Baseline vs marker | New occurrence, length delta | Generic search echo |
| Marker vs probe | Encoding change, delimiter survival | Randomised markup |
| Host A vs host B | Same app, different deployment | CDN/edge differences |

The existing `detection.matrix` module already implements paired character
probes and a matrix delta; use it rather than ad-hoc string replacement.

### 6.4 Reflection scoring

`detection.reflection.score_reflection` returns `(efficiency, distortion)` as
percentages: how much of the payload survived and how much it changed. Use it to
rank reflections, not to declare execution. High efficiency with low distortion
means "this looks like a faithful reflection"; it does not mean "this executes".

## 7. Context and synthesis

### 7.1 Context detection

`detection.context.ContextDetector` classifies the reflection into a
`ContextType`, with confidence, depth, parent tag, parent attribute, escaping,
and encoding. It also has `inert_zone` and `strip_inert_regions` helpers to avoid
treating comments, `<textarea>`, and similar inert regions as executable.

Use the detected context to select a **grammar**, not a payload list:

| Context | Grammar requirement |
| --- | --- |
| HTML text | A script-capable element or event-handler element |
| Attribute | Close the quote, add an attribute, or close the tag |
| URL | A scheme the browser executes |
| JS string | Close the string or the script element |
| JS code | A syntactically valid expression |
| Comment | Close the comment |
| SVG/MathML | Namespace-appropriate element/attribute |

### 7.2 Payload safety

`scan.safety.sanitize_payload` neutralises resource-loading URLs, and
`has_external_callback` detects callbacks. Use them to prevent accidental
third-party requests and data exfiltration during automated runs.

Rules:

- No payload may read cookies, storage, or DOM content.
- No payload may POST data to a third party.
- External callbacks are allowed only through the configured OOB client and only
  with a unique nonce.
- Destructive actions are never part of a payload.

## 8. Verification tier

### 8.1 Execution oracle

`core.execution_oracle.ExecutionOracle` provides:

| Method | Use |
| --- | --- |
| `verify_url_payload` | Navigate to a URL carrying the proof and check execution |
| `verify_storage_payload` | Write to storage, reload, check the sink |
| `verify_postmessage_payload` | Send a message and check the target window |

Each returns an `OracleVerdict`. The verdict must include:

- `executed`: yes/no,
- `channel`: what was observed (DOM marker, console, network),
- `evidence`: the exact value,
- `sink_name` / `dom_path` / `script_url`: where it happened, when available,
- `block_reason`: why it did not execute, when it did not.

A verdict without a signal is a failure, not a pass.

### 8.2 Browser engine

`core.browser.BrowserEngine` provides navigation, telemetry collection, dialog
draining, evaluation, token checks, and form submission. It installs a scope
guard so the browser cannot be navigated out of scope by a redirect or a
payload.

Operational rules:

- One fresh context per verification where possible.
- Close dialogs automatically; do not rely on `alert()`.
- Capture console and page errors.
- Cap page load time.
- Never reuse a privileged session for a different target.

### 8.3 OOB

`oob.interactsh.InteractshClient` generates correlation IDs, registers with a
server, polls interactions, and decrypts them. For blind XSS:

- one nonce per stored value,
- poll at a bounded interval,
- correlate by nonce,
- record only the metadata needed for attribution,
- stop and close the client at the end of the run.

## 9. Scope and transport controls

| Control | Implementation |
| --- | --- |
| Host allowlist | `Scope.in_scope` before every request |
| Redirect allowlist | `HttpEngine._redirect_allowed` |
| Credential scoping | `HttpEngine._credentials_allowed` |
| Browser navigation guard | `BrowserEngine._install_scope_guard` |
| Method allowlist | Reject destructive methods unless configured |
| Per-host rate | `RateLimiter` token bucket |
| Global rate | Shared limiter across workers |
| Adaptive backoff | `enable_smart_rate` on 429/5xx |
| Cache | `core.cache` keyed by request identity; no cross-user reuse |
| Kill switch | Cancel the task group; close browser and OOB client |

### 9.1 Cache rules

| Rule | Reason |
| --- | --- |
| Key includes method, URL, body hash, and relevant headers | Prevents false cache hits |
| Authenticated responses are not shared across sessions | Prevents data leakage |
| TTL bounded (default short) | Avoids stale evidence |
| Redis value cap (1 MiB in the current implementation) | Bounds memory |
| Cache failure degrades to local only | A flaky cache cannot corrupt a scan |

## 10. Deduplication

Fingerprint a finding from:

```
hash(asset, method, path, parameter, location, context, sink, evidence_level)
```

`core.compliance.finding_dedupe_fingerprint` already provides a canonical
fingerprint. Merge duplicates by:

1. same endpoint + same parameter,
2. same context and sink,
3. same root cause (e.g., one template used by five routes),
4. same proof.

Keep one primary finding and list affected routes as evidence, rather than
inflating the count.

## 11. Failure ledger

Every detector call is wrapped so a failure cannot abort the run. The ledger
records:

| Field | Example |
| --- | --- |
| Detector | `context.analysis` |
| Target | `https://app.test/search` |
| Error class | `TimeoutError` |
| Trace (bounded) | last 4 KiB |
| Count | number of occurrences |

The run summary distinguishes:

- **clean** — all planned tests ran and found nothing,
- **findings** — at least one E3/E4,
- **incomplete** — budget hit, detector failed, session lost, or scope blocked,
- **error** — the run could not start or finish.

A report that says "clean" while a detector failed is a bug in the reporting
layer.

## 12. Configuration schema

```yaml
engagement:
  name: acme-2026-12
  policy_url: https://example.test/policy
  retrieved: 2026-12-08
  allow_hosts: ["*.acme.test"]
  deny_hosts: ["status.acme.test", "*.thirdparty.test"]
  allow_methods: [GET, POST]
  allow_oob: true
  allow_ua_variation: false

budget:
  global_requests: 10000
  per_host_requests: 2000
  per_input_requests: 20
  crawl_depth: 3
  crawl_urls_per_host: 500
  payloads_per_parameter: 10
  wall_clock_seconds: 3600

rate:
  global_per_second: 5
  per_host_per_second: 2
  burst: 5
  backoff_on_429: true
  backoff_on_5xx: true

discovery:
  crawl_rendered: true
  crawl_js: true
  historical: true
  openapi: true
  source_tokens: true
  dictionary: small

analysis:
  marker_length: 12
  character_probes: true
  context_confidence_floor: 0.6
  max_occurrences_per_input: 20

verification:
  browser: true
  oracle: true
  timeout_seconds: 15
  fresh_context_per_finding: true
  capture_console: true
  capture_network: true

oob:
  provider: interactsh
  server: self-hosted
  poll_seconds: 30
  retention_days: 7
  capture_cookies: false
  capture_dom: false

evidence:
  redact_headers: true
  redact_body_values: true
  excerpt_radius: 100
  store_request: true
  store_response_excerpt: true
  store_full_response: false

report:
  formats: [json, html, sarif, markdown]
  include_incomplete: true
  include_failures: true
```

## 13. Control flow

The code below is illustrative pseudocode. Constructor arguments are abbreviated
to those relevant to the control flow; consult each module's signature for the
full set.

```python
async def run(config):
    scope = Scope(
        config.target,
        allow_subdomains=config.allow_subdomains,
        include=config.include,
        exclude=config.exclude,
    )
    http = HttpEngine(console, stats, redirect_scope=scope)
    oracle = ExecutionOracle(browser_pool=pool)
    diag = Diagnostics()

    inventory = await discover(config, http, scope, diag)
    ranked = rank(inventory)

    findings, gaps = [], []
    for candidate in ranked:
        if budget.exhausted(candidate):
            gaps.append(candidate)
            continue
        baseline = await stable_baseline(http, candidate)
        if baseline is None:
            gaps.append(candidate)
            continue
        marker = await probe_marker(http, candidate, baseline)
        if not marker.reflected:
            continue
        context = analyze_context(marker, baseline)
        if not context.executable:
            continue
        proof = synthesize(context)
        verdict = await oracle.verify_url_payload(candidate.url, proof)
        if verdict.executed:
            findings.append(build_finding(candidate, context, verdict))
        else:
            diag.record("verification", candidate.url, verdict.block_reason)

    return report(dedupe(findings), gaps, diag)
```

The real implementation lives in `xoxss/scanner.py` and the modules above. This
pseudocode is the contract, not a replacement.

## 14. Metrics

| Metric | Definition | Target signal |
| --- | --- | --- |
| Requests per confirmed finding (RPF) | Total requests / E3 findings | Lower is better; compare runs |
| E2→E3 conversion | E3 / E2 | Measures verification quality |
| E1→E2 conversion | E2 / E1 | Measures context analysis quality |
| False-positive rate | Rejected / reported | Should approach zero after triage |
| Duplicate rate | Duplicates / findings | Low after semantic dedupe |
| Coverage | Inputs tested / inputs discovered | Must be reported |
| Failure rate | Failed detector calls / total calls | Should be visible, not hidden |
| Wall clock per 1k requests | Time / requests | Compare configurations |

Do not publish "success rate" claims without a defined corpus and ground truth.
A scanner's hit rate on a lab is not a universal measure.

## 15. Anti-patterns

| Anti-pattern | Why it is wrong | Replacement |
| --- | --- | --- |
| Sending a payload list to every parameter | Volume without evidence | Marker gate |
| Reporting every reflection | E1 is not XSS | Context + execution gates |
| Using `alert()` as the only oracle | Obtrusive, blocked, hard to automate | DOM marker or beacon |
| Treating an OAST callback as execution | Bots and fetchers produce callbacks | JS execution + attribution |
| Global rate limit only | One host can still be overloaded | Per-host limiter |
| Sharing authenticated cache | Cross-user data leakage | Session-scoped keys |
| Retrying through a WAF block | Noise and possible denial | Stop, record, reduce |
| Reporting "clean" after a crash | False assurance | Failure ledger + incomplete status |
| Deduplicating by URL only | Misses the same root cause across routes | Semantic fingerprint |

## 16. Checklist

- [ ] Scope and method allowlists enforced before every request.
- [ ] Per-stage budgets defined and counted.
- [ ] Candidate ranking includes runtime signals.
- [ ] Baseline captured twice; non-determinism detected.
- [ ] Marker unique per input; truncation detectable.
- [ ] Character probes paired; matrix delta used.
- [ ] Context detector confidence recorded; inert regions excluded.
- [ ] Payload synthesis grammar-based, not list-based.
- [ ] Payload safety checks applied; no data access.
- [ ] Execution oracle used for E3; verdict includes a signal.
- [ ] Browser scope guard active.
- [ ] OOB nonce per stored value; polling bounded.
- [ ] Cache keys session-safe; TTL bounded.
- [ ] Findings deduplicated semantically.
- [ ] Failures recorded; incomplete runs labelled.
- [ ] Metrics captured for the run.
- [ ] Kill switch tested.

## 17. Citations

- Project architecture:
  [Architecture](../ARCHITECTURE.md)
- PortSwigger, backslash-powered scanning (scanner blind spots and differential
  comparison):
  <https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes>
- Dalfox CLI reference (budgets, rate limits, discovery, blind OAST):
  <https://dalfox.hahwul.com/reference/cli/>
- `httpx` rate limiting and probing:
  <https://github.com/projectdiscovery/httpx>
- `katana` crawl controls:
  <https://github.com/projectdiscovery/katana>
- `ffuf` rate and auto-calibration:
  <https://github.com/ffuf/ffuf>
- Interactsh:
  <https://github.com/projectdiscovery/interactsh>
- OWASP WSTG:
  <https://owasp.org/www-project-web-security-testing-guide/latest/>
