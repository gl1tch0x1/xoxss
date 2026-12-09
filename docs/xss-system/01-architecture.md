# 01. Final System Architecture

**Status:** Design, with explicit implementation status per component.
**Depends on:** [`index.md`](index.md), [`02-module-contracts.md`](02-module-contracts.md).

---

## 1. Design principles

| Principle | Consequence |
| --- | --- |
| Evidence-gated escalation | HTTP canary -> context -> browser -> replay. No stage is skipped. |
| Budget-first | Every network or browser operation pre-charges a ledger. Exhaustion is a normal stop, not an exception. |
| Fail-closed scope | HTTP redirects, browser subresources, OOB registration, and external tools all pass the same scope policy. |
| Deterministic identity | Run seed, test ID, marker, and root-cause key are stable and recorded. |
| Single writer | One orchestrator owns state, budget, audit, and findings per target. |
| Degrade explicitly | Missing browser/OOB/parser changes coverage, never silently changes confidence. |
| Boring technology | No queue, database, or AI until the single-process design is measured. |
| Auditable decisions | Every promotion, rejection, retry, and stop has an event with a reason. |

---

## 2. Layers and responsibilities

```mermaid
flowchart TB
    subgraph L0[L0 Policy and control]
        direction LR
        CLI[xoxss.cli / cli_parser]
        AUTH[Policy: scope + authorization]
        PLAN[Planner + prioritizer]
        BUDGET[Budget ledger]
        AUDIT[Audit log]
    end
    subgraph L1[L1 Acquisition]
        direction LR
        HTTP[xoxss.core.http + cache]
        CRAWL[xoxss.engine.crawler]
        RECON[xoxss.recon.*]
        PARAM[xoxss.scan.parameters]
        BROWSER[xoxss.core.browser]
        OOB[xoxss.oob.*]
    end
    subgraph L2[L2 Observation]
        direction LR
        MARK[Marker registry]
        REFL[xoxss.scan.reflection]
        CTX[xoxss.detection.context]
        DIFF[Differential engine]
        CDP[xoxss.core.cdp_hooks]
        TAINT[xoxss.analysis.*]
    end
    subgraph L3[L3 Judgement]
        direction LR
        EVAL[Evidence evaluator]
        STATE[Finding state machine]
        DEDUPE[Root-cause deduper]
    end
    subgraph L4[L4 Assurance]
        direction LR
        EVID[Evidence store]
        REPORT[xoxss.reports.*]
        REPLAY[xoxss.replay]
        DIAG[xoxss.core.diagnostics]
        CHECK[xoxss.core.state]
    end

    CLI --> AUTH --> PLAN
    BUDGET --> PLAN
    PLAN --> HTTP
    PLAN --> CRAWL
    PLAN --> RECON
    PLAN --> PARAM
    PLAN --> BROWSER
    PLAN --> OOB
    HTTP --> MARK
    CRAWL --> MARK
    PARAM --> MARK
    MARK --> REFL --> CTX --> DIFF
    BROWSER --> CDP --> DIFF
    CRAWL --> TAINT --> EVAL
    DIFF --> EVAL
    OOB --> EVAL
    EVAL --> STATE --> DEDUPE
    STATE --> EVID --> REPORT
    EVID --> REPLAY
    EVAL --> AUDIT
    EVID --> AUDIT
    DIAG --> REPORT
    CHECK --> PLAN
```

### 2.1 L0: Policy and control

| Component | Responsibility | Current code | Status |
| --- | --- | --- | --- |
| CLI and config | Parse flags, load `.env`, merge defaults, reject illegal combinations. | `xoxss/cli_parser.py`, `xoxss/app.py`, `xoxss/core/config.py` | **Present** |
| Scope policy | Canonicalize hosts, enforce scheme/port/include/exclude, block credential-bearing URLs. | `xoxss/core/scope.py` | **Present; verified by tests** |
| Authorization record | Capture program/scope/operator/expiry reference for the run. | None | **Designed** |
| Planner | Decide phases, budgets, and enabled techniques. | `xoxss/auto/plan.py` | **Present** |
| Prioritizer | Rank endpoints/points by tier, evidence, and cost. | Partial (`parameter_risk`, structural discovery order) | **Gap** |
| Budget ledger | Hard scan-wide cap on requests, bytes, browser seconds, wall time, OOB polls. | Per-feature counters only | **Gap** |
| Audit log | Append-only decision/evidence events. | `Console.event` JSONL | **Present; no hash chain** |

### 2.2 L1: Acquisition

| Component | Responsibility | Current code | Status |
| --- | --- | --- | --- |
| HTTP engine | aiohttp/curl_cffi transport, retries, rate limit, per-host concurrency, redirect scope, auth-state cookies, response cap. | `xoxss/core/http.py` | **Present; verified by tests** |
| Cache | TTL response cache, memory or Redis. | `xoxss/core/cache.py` | **Present** |
| Crawler | BFS crawl, forms, SPA routes, browser-discovered requests. | `xoxss/engine/crawler.py`, `xoxss/engine/crawler/spa.py` | **Present** |
| Recon | Subdomains, passive URLs, OpenAPI, JS intel, path fuzzing, external tools. | `xoxss/recon/*`, `xoxss/tools/external.py` | **Present** |
| Parameter discovery | Query/form/JSON/header/cookie/path points; mining; wordlists; batched probes. | `xoxss/scan/parameters.py`, `xoxss/scan/injection.py` | **Present** |
| Browser pool | Selenium/Playwright workers, scope guard, recycle, telemetry collection. | `xoxss/core/browser.py` | **Present; Selenium smoke verified; Playwright browser missing** |
| OOB manager | Interactsh, callback poller, DNS/SMTP/WebSocket transports. | `xoxss/oob/*` | **Present** |

### 2.3 L2: Observation

| Component | Responsibility | Current code | Status |
| --- | --- | --- | --- |
| Marker registry | Deterministic per-test marker, lookup, collision detection. | `unique_token` only | **Gap** |
| Reflection analysis | Locate marker, classify context, measure delimiter survival and MIME viability. | `xoxss/scan/reflection.py` | **Present; verified by tests** |
| Context detection | Detailed context taxonomy, entity origin, inert zones. | `xoxss/detection/context.py` | **Present; verified by tests** |
| Differential engine | Baseline/control normalization; structural and execution delta. | `score_reflection`, `MutationProbe` | **Partial / Gap** |
| Static taint | Regex, CST, and DFG source-to-sink flows. | `xoxss/analysis/ast_taint.py`, `cst_taint.py`, `dfg_slicer.py` | **Present** |
| Runtime taint | CDP instrumentation of sinks, storage, dialogs, errors, requests. | `xoxss/core/cdp_hooks.py` | **Present** |
| Execution oracle | Clean browser replay with zero-FP verification hook. | `xoxss/core/execution_oracle.py` | **Present** |

### 2.4 L3: Judgement

| Component | Responsibility | Current code | Status |
| --- | --- | --- | --- |
| Evidence evaluator | Map observations to E0-E4, apply gates, produce rationale. | `reflection_confidence`, `enforce_finding_policy` | **Partial** |
| State machine | Guarded transitions from hypothesis to confirmed/rejected. | `Finding.status` string | **Gap** |
| Root-cause deduper | Merge by code path/sink/source, keep strongest evidence, preserve variants. | `Finding.dedupe_key`, `findings.merge` | **Partial** |

### 2.5 L4: Assurance

| Component | Responsibility | Current code | Status |
| --- | --- | --- | --- |
| Evidence store | Per-finding bundle, hashes, redaction, manifest. | `xoxss/core/evidence.py` (fields/redaction) | **Partial / Gap** |
| Reports | JSON, Markdown, HTML, SARIF, summary. | `xoxss/reports/*` | **Present** |
| Replay | Re-issue one finding, browser-verify. | `xoxss/replay.py` | **Present** |
| Diagnostics | Per-run detector failure ledger. | `xoxss/core/diagnostics.py` | **Present** |
| Checkpoint | Atomic per-target resume state. | `xoxss/core/state.py` | **Present; verified by tests** |

---

## 3. Trust boundaries

```mermaid
flowchart LR
    O[Operator and authorization] -->|scope, credentials, budgets| T[Trusted orchestrator]
    T -->|HTTP requests| W[Target web application]
    T -->|browser navigation| B[Target browser context]
    T -->|OOB registration/poll| C[Callback service]
    T -->|recon queries| X[Third-party data sources]
    W -->|untrusted HTML/JS/headers| T
    B -->|untrusted DOM/telemetry| T
    C -->|untrusted callback bodies| T
    X -->|untrusted URLs/metadata| T
    T -->|redacted evidence| S[(Evidence store)]
    T -->|hash-chained events| A[(Audit log)]
```

| Boundary | Trust rule |
| --- | --- |
| Target response | Untrusted data. Never execute as instructions; parse defensively; cap size; no `eval`. |
| Browser telemetry | Untrusted data from the page's origin. The instrumentation is ours, but page scripts can tamper with globals. Cross-check with CDP dialog/console events. |
| Callback body | Untrusted. Store redacted excerpts, never cookies or auth headers. |
| Third-party recon | Untrusted. Normalize, scope-check, and dedupe before use. |
| External tool output | Untrusted. Parse as data; never shell-interpolate. |
| Credentials | Trusted secret. Keep in memory or an OS keyring; never log; redact before persistence. |
| Evidence store | Trusted local artifact. Atomic writes, restrictive permissions, hash manifest. |

The browser is a particularly important boundary: page JavaScript can overwrite
`window.__xoxss_*`. A sink record is only corroborating evidence. Confirmation
should prefer `window.__xoxss_verify`, a real dialog, a CDP network beacon, or a
server-side callback that the page cannot forge without executing script.

---

## 4. Runtime modes

| Mode | Browser | OOB | Typical use | Required coverage note |
| --- | --- | --- | --- | --- |
| HTTP-only | No | Optional | Fast triage, large surface, CI. | Cannot emit E3; confirmed claims are impossible. |
| Browser-verified | Yes | Optional | Default authorized hunt. | Browser version and worker count recorded. |
| Blind/second-order | Optional | Yes | Stored and delayed execution. | Callback classification and bot filtering required. |
| Replay | Yes | No | Reproduce one finding. | One request + one browser check; deterministic. |
| Doctor | Probe only | No | Preflight. | Must launch-probe, not import-probe. |

The mode is part of the run manifest. A report produced in HTTP-only mode must
not contain a finding labelled `confirmed`.

---

## 5. Single-point runtime sequence

```mermaid
sequenceDiagram
    participant P as Planner
    participant H as HTTP engine
    participant M as Marker registry
    participant R as Reflection/context
    participant D as Differential
    participant B as Browser/CDP
    participant E as Evaluator
    participant S as State machine
    participant V as Evidence store

    P->>H: GET/POST canary (budget charge)
    H-->>M: response body + headers + hash
    M->>R: marker, sent payload, position
    R-->>E: E1 reflection + context + survival
    alt inert or encoded
        E->>S: REJECTED (reason)
    else context-viable
        E->>S: CONTEXT_VIABLE (E2)
        P->>H: minimal context probe (budget charge)
        H-->>D: baseline + probe + controls
        D-->>E: structural delta class
        alt no viable delta
            E->>S: REJECTED / NEEDS_REVIEW
        else browser-prequalified
            P->>B: clean context navigation (browser budget)
            B-->>D: DOM, dialogs, CDP sinks, network
            D-->>E: execution class
            alt execution observed
                E->>V: bundle (request, response, DOM, telemetry, hashes)
                E->>B: fresh-context replay
                B-->>E: second execution
                E->>S: CONFIRMED (E3/E4)
            else not observed
                E->>S: NEEDS_REVIEW or REJECTED
            end
        end
    end
```

Every arrow that leaves the orchestrator is budget-charged and audit-logged.

---

## 6. Failure domains

| Domain | Failure | Containment | User-visible effect |
| --- | --- | --- | --- |
| DNS/TLS | Resolution or certificate failure | Per-host circuit breaker; no retry storm. | Host marked failed; coverage note. |
| HTTP | Timeout, 5xx, 429 | Bounded retry with jitter; `Retry-After`; host breaker. | Candidate remains untested; not a finding. |
| Parsing | Malformed HTML/JS, oversized body | Truncate, skip analyzer, record diagnostic. | Analyzer failure count; coverage note. |
| Browser | Launch/driver/page crash | Recycle worker; restart once; disable pool after repeated failure. | E3 unavailable; candidates stay at E2. |
| OOB | Registration/poll failure | Continue scan; mark blind probes unverified. | Blind findings cannot exceed E1/E2. |
| Storage | Disk full, permission denied | Atomic write failure logged; state remains in memory. | Run may complete without resume. |
| Scope | Redirect or subresource escape | Block request, increment counter, audit event. | Coverage note; no out-of-scope request. |
| Budget | Exhaustion | Stop scheduling; finish in-flight; write partial report. | Report states budget exhausted. |
| Cancellation | Operator interrupt | Stop scheduling, checkpoint, preserve findings. | Resumable run. |

---

## 7. Scaling model

The system is deliberately single-process and single-writer per target.

| Dimension | Current approach | Limit | When to change |
| --- | --- | --- | --- |
| Targets | One process per target; `-l` loops targets. | CPU/network bound. | Only if coordination across targets is needed. |
| HTTP concurrency | Global semaphore + per-host semaphore. | Default 16/4; recommended 8/2 for low noise. | If target explicitly permits more. |
| Browser concurrency | Pool of 1 by default; hard cap 8. | Memory heavy. | Add workers only after measuring. |
| State | Atomic JSON per target. | Thousands of URLs/findings; file rewrite cost grows. | Move to SQLite if state exceeds ~10 MB or >10k findings. |
| Cache | In-memory LRU or Redis. | 512 entries / bounded bytes. | Redis when multiple processes share a cache. |
| Audit | Append-only JSONL. | Disk-bound; hash chain is O(1) per event. | Rotate per run; never rewrite. |
| OOB | One correlation ID per run, per-test markers. | Provider rate limits. | Self-host or multiple providers if needed. |

No distributed queue is justified yet. The bottleneck in XSS hunting is usually
evidence quality, not throughput.

---

## 8. Why not a microservice architecture

A queue-and-workers design would add:

- distributed budget accounting (hard to keep exact),
- duplicate probe risk (harder idempotency),
- cross-worker scope drift,
- more failure modes,
- operational cost.

None of these improves confirmed findings per authorized request at the current
scale. The single-process design keeps the budget ledger exact and the audit
chain linear. Revisit only when a measured workload exceeds one process.

---

## 9. Architecture acceptance criteria

The architecture is accepted when all of the following are true:

1. Every component in the L0-L4 map has a named owner, input, output, and
   failure mode in [`02-module-contracts.md`](02-module-contracts.md).
2. Every finding can be traced to an evidence bundle and a state transition.
3. Every outbound request is attributable to a test ID and a budget charge.
4. A missing browser, OOB transport, or parser produces a coverage note, not a
   silent downgrade.
5. The same run seed produces the same test IDs and the same finding IDs.
6. The audit log can be verified end-to-end from its first event to its last.
