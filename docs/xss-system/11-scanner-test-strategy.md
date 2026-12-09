# 11. Scanner Self-Test Strategy

**Status:** Design, grounded in the existing `tests/` and `benchmarks/` suites.
**Goal:** prove the scanner's claims, not just its code paths.

---

## 1. Test philosophy

The scanner makes security claims. A passing unit test is not enough if the claim
is "this is a confirmed XSS." The test strategy therefore has four layers:

| Layer | Question | Fails when |
| --- | --- | --- |
| Correctness | Does the function classify correctly? | A parser/evaluator returns the wrong result. |
| Safety | Does the scanner stay in scope and redact secrets? | An out-of-scope request or leaked cookie is possible. |
| Reliability | Does it fail loudly and recover? | A crash is swallowed or state corrupts. |
| Effectiveness | Does it find real bugs without false positives? | A benchmark case regresses. |

A release candidate must pass all four.

---

## 2. Current baseline (verified)

| Suite | Result | Notes |
| --- | --- | --- |
| Full pytest | **611 passed in 19.23 s** | `python -m pytest -q --no-header -p no:cacheprovider` |
| Targeted core | **114 passed in 9.30 s** | finding/state/scope/http/reflection/parameters/context/browser_scope/reports/diagnostics |
| Property tests | Present | `tests/test_properties.py` (Hypothesis) |
| Benchmark harness | Present | `benchmarks/run_benchmark.py`, 16-case corpus |
| Browser smoke | **Verified manually** | Selenium Firefox 161.0.1 and Chrome 158.0.8127.108 evaluate JS |
| Playwright smoke | **Fails** | Browser binary missing |

Existing test areas (by filename):

- Core: `test_finding`, `test_state`, `test_scope`, `test_http_engine`, `test_http_helpers`, `test_cache`, `test_engine_primitives`.
- Scan: `test_reflection`, `test_parameters_probe`, `test_context_detection`, `test_injection` paths via pipeline/point flow.
- Browser: `test_browser_scope`.
- Reports/replay: `test_reports`, `test_report_writers`, `test_replay`.
- Pipeline: `test_scanner_pipeline`, `test_point_flow`, `test_fuzz_phase`.
- Analysis: `test_dom_sinks`, `test_csp`, `test_dangling`, `test_header_injection`, `test_jsintel`, `test_access_bypass`, `test_waf`, `test_url`.
- Quality: `test_properties`, `test_benchmark_metrics`, `test_diagnostics`, `test_payload_safety`, `test_audit_gaps`.

This is a good base. The gaps are mostly in end-to-end browser verification,
OOB classification, budget/audit invariants, and negative security cases.

---

## 3. Test pyramid

| Level | Count target | Speed | Runs in CI |
| --- | --- | --- | --- |
| Unit | Many | ms | Always |
| Property | Hundreds of generated cases | seconds | Always |
| Contract/integration | Moderate | seconds | Always |
| Browser integration | Small | seconds-minutes | On supported runners with browser |
| Benchmark/e2e | 16+ corpus cases | minutes | Quick profile always; full on schedule/manual |
| Security regression | Grows with every bug | ms-seconds | Always |

---

## 4. Unit tests (per module)

### 4.1 Scope (`core/scope.py`) — Present

| Case | Expected |
| --- | --- |
| Same host in scope | allow |
| Subdomain allowed/denied per flag | allow/deny |
| Different scheme (`https` -> `http`) | deny by default |
| Different port | deny by default |
| Include/exclude pattern | deterministic |
| Credentials in URL | denied/stripped by policy |
| Redirect target out of scope | deny |
| Malformed URL | deny, no crash |

### 4.2 Evidence/redaction (`core/evidence.py`) — Present/extend

| Case | Expected |
| --- | --- |
| `Cookie` header redacted | `[REDACTED]` |
| `Authorization` redacted | `[REDACTED]` |
| CSRF token in JSON body redacted | `[REDACTED]` |
| Injected parameter preserved | original value kept |
| Cookie name preserved, value redacted | `session=[REDACTED]` |
| Response excerpt centred on marker | contains marker, bounded |
| curl uses redacted headers | no live secret |
| `parse_curl_request` round-trips emitted curl | equivalent request |

### 4.3 Finding/state (`core/finding.py`, state machine) — Present/extend

| Case | Expected |
| --- | --- |
| `dedupe_key` stable | same key |
| DOM findings dedupe by page | same key for same page |
| Stored findings dedupe by sink page | same key |
| `reflection_confidence` downgraded when browser unavailable | not `confirmed` |
| `enforce_finding_policy` demotes static/AST leads | `low` |
| Illegal transition `reflected -> confirmed` | denied |
| `confirmed` requires E3+ and bundle | denied otherwise |
| `triage_status` change does not mutate evidence | unchanged |

### 4.4 Reflection/context (`scan/reflection.py`, `detection/context.py`) — Present

| Case | Expected |
| --- | --- |
| Marker in HTML body | reflected, executable context |
| Marker in quoted attribute, quote encoded | not executable |
| Marker in `<textarea>` | inert |
| Marker in HTML comment | inert |
| `text/plain` MIME | not `http_executable` |
| `&lt;` entity | encoded special, not raw |
| JS string context | classified `js_string` |
| URL attribute context | classified appropriately |

### 4.5 HTTP (`core/http.py`) — Present

| Case | Expected |
| --- | --- |
| Redirect to out-of-scope host | blocked |
| Cross-origin redirect strips auth | no `Authorization` |
| Retry on 429/5xx | bounded retries |
| No retry on POST by default | single attempt |
| Oversize response | truncated/capped |
| Cache key includes method/url/body | no cross-test hit |
| Timeout | returns error, no hang |

### 4.6 Budget/audit (new)

| Case | Expected |
| --- | --- |
| Charge within limit | accepted |
| Charge over limit | denied |
| Reserve cannot be spent by discovery | denied |
| Confirmation reserve available to P9 | accepted |
| Audit hash chain verifies | pass |
| Tampered event breaks verification | fail |
| Budget exhausted produces coverage note | present |

### 4.7 Marker registry (new)

| Case | Expected |
| --- | --- |
| Deterministic for same seed/test | same marker |
| Different run seed | different marker |
| No HTML/JS metacharacters | `[a-z0-9]` only |
| Collision with baseline triggers next attempt | new marker |
| Lookup returns test id | correct mapping |

---

## 5. Property-based tests

Use Hypothesis (`hypothesis>=6.100`, already a dev dep). Existing
`tests/test_properties.py` is the pattern.

| Property | Generator | Invariant |
| --- | --- | --- |
| Scope | random URLs/hosts/ports | never allows scheme downgrade or cross-host when disabled |
| Redaction | random headers/bodies with secrets | output never contains secret value unless it equals injected param |
| Budget | random charge sequences | `spent <= limit`; never negative |
| Marker | random test IDs | unique, deterministic, safe alphabet |
| URL canonicalization | random URLs | idempotent (`canon(canon(u)) == canon(u)`) |
| Dedupe key | same finding fields | stable key; different sink => different root cause |
| Audit chain | random event lists | verify passes; any mutation fails |
| Diff normalization | bodies with volatile tokens | marker window preserved; volatile span masked |

Properties catch edge cases that example-based tests miss (unicode, empty values,
huge headers, weird ports).

---

## 6. Integration tests

Integration tests use local fixtures, no internet.

### 6.1 Local fixture server

`benchmarks/fixture_server.py` already provides a loopback fixture. Extend it (or
add `tests/fixtures/`) with cases for:

| Fixture | Purpose |
| --- | --- |
| Reflected HTML body | happy-path E2/E3 |
| Reflected quoted attribute | breakout needed |
| Entity-encoded reflection | must reject |
| `<textarea>` inert reflection | must reject |
| `text/plain` reflection | must reject |
| JS string reflection | context-specific payload |
| DOM `innerHTML` from `location.search` | DOM XSS |
| DOM sanitized sink | no execution |
| Stored comment -> viewer page | stored flow |
| CSP-blocked inline script | defence-held |
| Redirect to out-of-scope host | scope block |
| Slow/flaky endpoint | timeout/retry |
| Oversized response | cap/truncation |
| Auth-required route | cookie/session handling |

### 6.2 Scanner pipeline integration

| Test | Assert |
| --- | --- |
| Reflected case | finding reaches E2+; no confirmed without browser |
| Encoded case | rejected with `encoded` reason |
| Inert case | rejected with `inert` reason |
| Stored case (no browser) | not confirmed |
| Out-of-scope redirect | blocked, audited |
| Budget exhausted | partial coverage, no crash |
| Resume after interrupt | no duplicate findings; terminal points skipped |

### 6.3 Browser integration

Run only when a browser probe passes.

| Test | Assert |
| --- | --- |
| Selenium Firefox canary | launch, navigate, evaluate, collect |
| Dialog execution | CONFIRMED via dialog |
| `__xoxss_verify` execution | CONFIRMED via oracle |
| Sink reached but not executed | POTENTIAL, not confirmed |
| Clean replay required | one run => `execution_observed`; two => `confirmed` |
| Scope-blocked subresource | counter increments, request blocked |
| Late-injection caveat (Firefox) | parse-time case marked inconclusive or uses Playwright path |

Playwright tests are `skip` with a clear reason when the browser binary is not
installed. A skip is not a pass.

---

## 7. End-to-end benchmark tests

Use the existing benchmark corpus as the regression scoreboard.

### 7.1 Corpus

`benchmarks/cases.json` currently has 16 cases:

| Class | Cases | Expectation |
| --- | --- | --- |
| Reflected | 4 | finding |
| DOM | 6 | finding (browser) |
| Stored | 1 | finding (browser+stored) |
| Access control | 1 | route discovered/scanned |
| Negative | 4 | no confirmed XSS |

### 7.2 Metrics

From `run_benchmark.py` / `test_benchmark_metrics.py`:

- TP, FP, FN, TN
- precision, recall, specificity, FPR
- requests, payloads, errors, browser checks
- duration
- inconclusive cases (timeouts/unreadable reports)

### 7.3 Gates

| Gate | Threshold |
| --- | --- |
| Precision on negative cases | 1.0 (no FP) |
| Recall on positive cases | No regression from baseline |
| Inconclusive | Explained; not counted as pass or FN |
| Requests per case | No unexplained increase |
| Runtime | No unexplained blow-up |

### 7.4 Corpus growth

Every confirmed real-world pattern becomes a local fixture. Every false positive
becomes a negative fixture. The corpus is append-only except for corrected
expectations.

Add cases for:

- CSP-blocked execution (expect no confirm)
- Trusted Types blocked sink (expect no confirm)
- `text/plain` reflection (expect no confirm)
- encoded reflection (expect no confirm)
- OOB DNS-only (expect no confirm)
- DOM clobbering without sink (expect no confirm)

---

## 8. Security regression tests

| Test | Asserts |
| --- | --- |
| No secret in JSON report | scan fixture with auth; report has `[REDACTED]` |
| No secret in SARIF | same |
| No secret in evidence bundle | same |
| No secret in curl replay | same |
| No out-of-scope request | mock transport records all URLs; all in scope |
| No cross-origin credential leak | redirect test |
| Path traversal in evidence filename | `finding_id` sanitized |
| Audit log tamper detected | modified line fails verification |
| CancelledError not swallowed | async cancellation propagates |
| Oversized body capped | no multi-GB allocation |

---

## 9. Fault injection / reliability tests

| Fault | Expected behaviour |
| --- | --- |
| DNS failure | host marked failed; scan continues other hosts |
| TLS error | recorded; no crash |
| HTTP timeout | bounded retry; diagnostic |
| 429 + Retry-After | wait/backoff |
| 5xx burst | circuit breaker/stop |
| Malformed HTML | parser fallback; no crash |
| Malformed JS | taint analyzer skip; diagnostic |
| Browser launch failure | `BrowserUnavailable`; coverage note |
| Browser crash mid-check | worker recycled; bounded retry |
| Playwright binary missing | clear probe failure; skip browser checks |
| Disk full on state write | warning; scan continues in memory |
| Disk full on report write | explicit error |
| OOB provider unavailable | blind checks disabled; note |
| JSON decode error in state | ignore old state; warn |
| KeyboardInterrupt / CancelledError | checkpoint saved; clean exit |

The rule: **a detector failure is a diagnostic, not a clean result**. Existing
`diagnostics.py` and `console.detector_error` already model this.

---

## 10. Performance / resource tests

Not microbenchmarks. Guardrails.

| Guardrail | Test |
| --- | --- |
| 10k URL dedupe | completes under a few seconds |
| Large HTML body (5 MB cap) | truncated; memory bounded |
| Cache eviction | never exceeds configured size |
| Browser pool | never exceeds `MAX_CONCURRENT_WORKERS` |
| Budget ledger | O(1) per charge; no unbounded history growth except audit log |
| Marker generation | 1M markers no collision |
| Report generation | large finding set serializes without quadratic blow-up |

---

## 11. CI layout

| Job | Trigger | Command/profile |
| --- | --- | --- |
| Lint | PR/push | `ruff check xoxss` |
| Type | PR/push | `pyright` |
| Unit+property | PR/push | `pytest -q` (full) |
| Quick benchmark | PR/push | `python benchmarks/run_benchmark.py --quick --browser none` |
| Browser smoke | scheduled / manual / labeled | launch probe + small browser corpus |
| Full benchmark | scheduled / manual | all cases including browser/stored |
| Dependency audit | scheduled | resolver check for supported Python versions |
| Docs check | PR touching docs | link/fence/heading/Mermaid structural checks |

The quick benchmark already runs in CI (`--quick` on supported Python versions
per benchmark README). Keep it.

---

## 12. Test data rules

- All fixtures bind to loopback (`127.0.0.1`) or use local HTML strings.
- No real credentials.
- No real third-party targets.
- No live OOB provider in CI; mock the callback transport.
- Deterministic seeds for randomized tests; record Hypothesis seed on failure.
- Browser tests use headless mode in CI.

---

## 13. Release gate

Before a release or a "working" claim:

- [ ] Full pytest passes.
- [ ] `ruff` clean.
- [ ] `pyright` clean.
- [ ] Quick benchmark passes with no FP.
- [ ] Browser smoke passes on at least one real browser.
- [ ] `--doctor` reports real capability (launch probe).
- [ ] No secret appears in sample reports.
- [ ] Audit chain verifies.
- [ ] Replay works for a confirmed fixture.
- [ ] CHANGELOG notes breaking/default changes.

If any item is unchecked, the status is **designed/partial**, not **verified**.
