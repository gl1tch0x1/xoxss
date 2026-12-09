# 05. Testing Pipeline

**Status:** Design. The current scanner already runs most stages; the target
pipeline makes the gates and stop conditions explicit.

---

## 1. Current order vs target order

The current `_scan_url_body` order is:

1. access-control bypass prepass (if enabled),
2. advanced prepass,
3. response splitting/header injection,
4. `discover_points(url)`,
5. `test_point(point)` for each point,
6. header testing,
7. DOM testing,
8. fragment testing,
9. optional page analyzers,
10. extended surface analysis.

This is a solid acquisition order, but it mixes discovery and exploitation and
has no explicit evidence gate between reflection and payload escalation.

The target order is:

```mermaid
flowchart LR
    A[P0 preflight] --> B[P1 inventory]
    B --> C[P2 prioritize]
    C --> D[P3 parameter map]
    D --> E[P4 canary]
    E --> F[P5 context]
    F --> G[P6 payload]
    G --> H[P7 browser]
    H --> I[P8 persistence/blind]
    I --> J[P9 confirm/replay]
    J --> K[P10 report/coverage]
```

Each phase is a gate. A point that fails a gate is parked with a reason; it does
not continue to the next phase.

---

## 2. Phase contract

| Phase | Goal | Inputs | Actions | Outputs | Exit criteria | Cost | Class |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P0 Preflight | Prove the run is authorized, scoped, and operational. | CLI/config, target, auth state. | Normalize target; compile scope; load auth; probe DNS/TLS; launch-probe browser; register OOB; write manifest. | `RunManifest`, `AuthorizationContext`, capabilities. | Scope valid; target reachable; mode known; budget set. | 1-3 requests | Passive/active |
| P1 Inventory | Find endpoints and surfaces. | Seeds, crawl limits, recon flags. | Crawl, parse HTML/JS, OpenAPI, historical URLs, forms, SPA routes. | `Endpoint` set with sources. | `max_urls` or crawl complete; failures recorded. | Budgeted | Passive + active GET |
| P2 Prioritize | Order work by expected value. | Endpoints, params, evidence. | Dedupe; canonicalize; tier; cost estimate. | Ordered queue. | Queue non-empty or explicit empty result. | 0 | Passive |
| P3 Parameter map | Enumerate injection points. | Endpoint, forms, JSON, JS keys, wordlists. | Passive extraction; bounded active discovery; batch reflection. | `InjectionPoint` set. | Per-endpoint cap reached or exhausted. | Budgeted | Passive + active |
| P4 Canary | Detect reflection cheaply. | Points. | One benign unique marker per point; baseline/control. | `ReflectionInfo` / no-reflection. | Marker found or two negative probes. | 1-3 requests/point | Active |
| P5 Context | Decide whether the reflection can execute. | Body, marker, payload, MIME. | Context classification; delimiter survival; inert-zone check; MIME check. | E1/E2 assessment. | Viable or rejected with reason. | 0 (reuse response) | Passive analysis |
| P6 Payload | Test only context-viable points. | Context, payload grammar, budget. | Select minimal context-specific probes; bounded mutations; negative control. | Observations. | Execution signal, no-delta stop, or payload cap. | Budgeted | Active |
| P7 Browser | Prove execution. | Prequalified candidates. | Clean context; instrumentation; navigate; collect dialogs/CDP/network/DOM. | E3 observation. | Execution or conclusive non-execution. | 1-2 navigations | Browser |
| P8 Persistence/blind | Test stored and delayed execution. | Stored-capable points, OOB. | Inject once; verify persistence; fresh viewer; poll callbacks. | `BlindProbe`, persistence observations. | Execution, expiry, or no viewer. | Budgeted | Active + browser |
| P9 Confirm | Make the finding reproducible. | E3 observations. | Fresh-context replay; bundle; hash. | `confirmed` or `needs_review`. | 2/2 execution + bundle. | 1 navigation + 1 request | Browser |
| P10 Report | Explain what was and was not tested. | Findings, coverage, diagnostics. | Dedupe; render; write; audit finalize. | Reports + coverage. | All artifacts written; audit chain verified. | 0 | Passive |

---

## 3. Detailed gates

### P0: Preflight

**Purpose:** make the run's assumptions explicit before any target traffic.

| Check | Pass condition | Failure behaviour |
| --- | --- | --- |
| Target normalization | `http(s)` URL with host; no credentials in URL. | Abort with `PolicyDenied`. |
| Scope compile | Host/port/include/exclude valid regex. | Abort. |
| Authorization record | Program/reference present if policy requires it. | Abort in strict mode; warn otherwise. |
| DNS/TLS | Resolves; TLS verifies unless `--insecure`. | Abort host or continue with explicit warning. |
| Auth state | File readable; storage state parses. | Disable auth; coverage note. |
| Browser capability | Launch, navigate `data:`, evaluate, collect. | Mark browser unavailable; E3 impossible. |
| OOB capability | Register and poll once. | Mark OOB unavailable; blind capped at E2. |
| Budget | All limits positive; confirmation reserve >= 1. | Abort. |
| State | State dir writable; checkpoint schema valid. | Continue without resume; warn. |

The browser probe must be a **launch probe**, not an import check. This is the
gap exposed by `--doctor` reporting Playwright OK while its browser binary was
missing.

### P1: Inventory

Sources, in descending value per request:

1. The supplied target and its forms.
2. Same-origin links from a bounded crawl.
3. JS-mined routes and fetch/XHR URLs.
4. OpenAPI/Swagger operations.
5. Historical URLs (Wayback/Common Crawl/OTX) when enabled.
6. Path fuzzing when enabled.
7. Subdomains when explicitly enabled.

**Exit:** every discovered URL is normalized, scope-checked, deduped, and stored
with a source. A URL that fails scope is recorded as `out_of_scope`, not silently
dropped.

### P2: Prioritize

Tiering is defined in [`07-request-optimization.md`](07-request-optimization.md).
The key rule: **a reflected, context-viable point outranks an unreflected point,
regardless of parameter name.**

### P3: Parameter map

Passive first:

- existing query parameters,
- form fields,
- JSON keys,
- JS string/template keys,
- OpenAPI request bodies,
- headers/cookies explicitly enabled,
- path segments explicitly enabled.

Active only when passive evidence is insufficient:

- bounded wordlist probes,
- parameter mining,
- batch reflection probes with controls and bisection.

**Exit:** point set is stable; each point has a source and a `param_source`
(`discovered` or `fuzzed`).

### P4: Canary

- Send one benign marker, not an executable payload.
- Capture two baselines for dynamic pages.
- Look for exact marker, then decoded marker.
- If absent, retry once with a different marker and cache-buster.
- If still absent, reject with `no_reflection`.

**Why benign:** an executable payload on every parameter is noisy, can trigger
WAFs, and can create stored side effects before the point is known to reflect.

### P5: Context

Use the response that already contains the marker. Do not send a second request
unless the response is unstable.

Checks:

1. Position of marker.
2. HTML/JS/CSS/JSON/URL context.
3. Inert zone (comment, textarea, template, CDATA, meta).
4. Raw vs encoded delimiter survival.
5. MIME type (`text/html`, `application/xhtml+xml`, `image/svg+xml`).
6. CSP/Trusted Types presence (recorded; not a rejection by itself).
7. Sanitizer behavior (if the marker survives but delimiters do not).

**Exit:** E2 or a rejection reason. No payloads have been sent yet.

### P6: Payload

Selection rules:

- Use the smallest context-specific probe that proves delimiter breakout.
- Prefer a marker-bearing payload that is harmless: dialog, `window.__xoxss_hits`,
  or a non-sensitive DOM marker.
- No generic payload spray. The corpus is filtered by context, browser, and
  observed character survival.
- Mutations are deterministic and bounded.
- A negative control runs alongside the probe when the response is dynamic.

**Stop:** execution observed, no-delta limit reached, WAF block, or budget.

### P7: Browser

Only prequalified candidates reach the browser.

- Lease a clean worker.
- Install instrumentation before navigation.
- Navigate to the PoC URL or submit the form.
- Wait for load + a bounded hydration window.
- Collect DOM, dialogs, CDP sinks, console errors, network requests.
- Classify execution vs sink-only vs no-signal.
- Release the worker; recycle if needed.

### P8: Persistence and blind

Separate queue and separate budget.

1. Inject a minimal unique payload once.
2. Verify the value persisted (same session, read-only).
3. Open the viewer page in a fresh context (different role/session if authorized).
4. Poll OOB.
5. Classify callback: DNS, image, script, fetch.
6. Expire probes that never return.

### P9: Confirm

- Re-run the exact PoC in a fresh context.
- Require the same execution signal.
- Capture screenshot/DOM/console/network.
- Write the bundle and manifest.
- Promote only on 2/2; otherwise `needs_review`.

### P10: Report

- Merge duplicates by root cause.
- Render JSON, Markdown, HTML, SARIF.
- Include coverage, limitations, budget, and audit hash.
- Verify the audit chain.
- Exit non-zero only per `--fail-on` policy, not merely because findings exist.

---

## 4. Passive, active, and browser classification

| Operation | Class | Why |
| --- | --- | --- |
| Parse cached HTML/JS/headers | Passive | No new target request. |
| Historical URL lookup | Passive (third-party) | No target request; still scope-filtered. |
| Static taint analysis | Passive | Local file analysis. |
| Crawl GET | Active safe | Target request; no state change intended. |
| Canary GET | Active safe | Target request; benign marker. |
| Context probe | Active safe | Minimal delimiter probe. |
| Payload probe | Active safe | Harmless proof payload; may be stored. |
| Form POST | Active state-changing | May create/modify data. Requires opt-in. |
| Stored/blind injection | Active state-changing | Writes data for a viewer. Requires explicit scope/permission. |
| File upload | Active state-changing | High risk; explicit opt-in only. |
| Browser navigation | Browser | Executes page JS; scope-guarded. |
| DOM/storage/postMessage test | Browser | Runtime verification. |
| OOB callback | Browser/active | Proves external execution; attribution required. |

Default policy:

- `GET`/`HEAD` allowed.
- `POST` allowed for search/login-like forms only if the operator enables it.
- `PUT`/`PATCH`/`DELETE` blocked unless `--allow-state-changing` (designed) and
  the program allows it.
- Destructive endpoints (`/logout`, `/delete`, `/admin`) excluded by default.

---

## 5. Orchestration pseudocode

```python
async def run_target(policy: RunPolicy) -> RunResult:
    manifest = start_manifest(policy)
    budget = BudgetLedger(policy.budget)
    audit = AuditLog(manifest.run_id)
    scope = Scope(...)
    browser = await probe_browser(policy)
    oob = await probe_oob(policy)

    endpoints = await inventory(policy, budget, audit, scope)
    queue = prioritize(endpoints, policy)

    for item in queue:
        if budget.exhausted or stop_requested():
            break
        if not scope.in_scope(item.url):
            audit.deny(item, "scope")
            continue
        points = await map_points(item, budget, audit)
        for point in points:
            decision = await evaluate_point(point, budget, audit, browser, oob)
            if decision.action == "stop":
                continue
            if decision.action == "escalate":
                await confirm(point, budget, audit, browser)
    return finish(manifest, audit, budget)
```

`evaluate_point` is the gate chain P4-P7. It returns a `Decision`, never a
finding directly. Only the confirmation gate can create a `confirmed` finding.

---

## 6. Concurrency model

| Resource | Default | Cap | Notes |
| --- | --- | --- | --- |
| URL workers | 10 (`--threads`) | Operator-set | Outer loop. |
| HTTP requests | 16 (`--concurrency`) | Operator-set | Global semaphore. |
| Per-host HTTP | 4 | Operator-set | Prevents host overwhelm. |
| Browser workers | 1 | 8 | Memory-heavy. |
| OOB polls | 1 loop | 1 per transport | Background. |
| Confirmation | Serialized per finding | 1 | Avoids replay races. |

Recommended low-noise profile:

- `--threads 4`
- `--concurrency 8`
- `--per-host-concurrency 2`
- `--rate-limit 5`
- `--browser-workers 1`
- `--max-payloads 8`
- `--max-urls 500`

The current default `--rate-limit 0` means unlimited. The design recommends a
finite default (5 rps) with an explicit `--unlimited` opt-in.

---

## 7. Resume semantics

| Phase | Resume action |
| --- | --- |
| P0 | Re-probe capabilities; reuse manifest if run ID matches. |
| P1 | Skip complete URLs; retry failed/interrupted. |
| P2 | Rebuild queue from stored endpoints/evidence. |
| P3 | Skip points with a terminal result. |
| P4 | Skip points with a reflection observation. |
| P5 | Recompute from cached response; no new request. |
| P6 | Skip points that reached execution or payload cap. |
| P7 | Re-open only `context_viable`/`execution_observed` with budget reserve. |
| P8 | Resume pending blind probes until expiry. |
| P9 | Replay only `execution_observed` without a bundle. |
| P10 | Regenerate reports from stored findings. |

Checkpoint after each terminal unit. The existing `StateStore` saves atomically
and debounces writes; keep that.

---

## 8. Coverage accounting

Every discovered endpoint must end in exactly one bucket:

| Bucket | Meaning |
| --- | --- |
| `scanned` | All enabled phases completed. |
| `scanned_partial` | Some phases skipped by budget or config. |
| `failed` | Transport/parse/browser failure. |
| `skipped_budget` | Budget exhausted before testing. |
| `skipped_policy` | Scope/exclusion/state-changing policy. |
| `skipped_duplicate` | Same root cause already tested. |

The report must state the bucket counts and the reasons. "No findings" is only
meaningful with coverage.

---

## 9. Pipeline acceptance criteria

1. No executable payload is sent before a reflection is observed.
2. No browser navigation occurs before E2.
3. No finding is `confirmed` without 2/2 execution and a bundle.
4. Every phase has a budget and a stop condition.
5. Every URL ends in a coverage bucket.
6. A missing capability changes coverage, not confidence.
7. Resume never re-tests a terminal point unless explicitly requested.
8. The same seed and target produce the same point order and test IDs.
