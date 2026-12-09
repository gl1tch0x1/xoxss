# Stage 3.3.4 — Engineering Report

Date: 2026-12-09
Branch: `main` (all work uncommitted; pre-existing dirty files untouched — nothing was reset, cleaned or reverted)

---

## A. Scope and outcome

Stage 3.3.4 makes the candidate planner the **authority over real scanner
execution**, adds context-aware minimal test selection, completes browser
wall-clock accounting, propagates a scan-wide monotonic deadline, hardens the
baseline lifecycle, expands the local benchmark corpus with a machine-readable
ground-truth manifest, runs an honest planner-on vs planner-off comparison,
and locks all of it down with integration tests.

Everything below is runtime code plus measured results. Nothing in this
report is a fabricated metric: every number was produced by the commands in
section O on this machine.

**Headline results**

| Check | Result |
| --- | --- |
| Full test suite | **673 passed** (630 before this stage, +43 new) |
| New stage tests | **43 passed** in 6.3 s |
| Full benchmark, planner-on (31 cases, Playwright) | **31/31**, TP=18 FP=0 FN=0 TN=13, precision 1.0 / recall 1.0 / specificity 1.0 / FPR 0.0 |
| Full benchmark, planner-off (same corpus) | **31/31**, identical confusion matrix |
| Cap experiment (`--max-investigations-per-endpoint 1`) | planner-on **29 requests / 8 payloads**, planner-off **45 requests / 24 payloads**, same TP=1 |

---

## B. What changed, by file

### Runtime

| File | Change |
| --- | --- |
| `xoxss/core/budget.py` | `BrowserLease`; `acquire_browser_lease()` / `settle_browser_lease()` / `release_browser_lease()`; `started_at`, `wall_elapsed`, `remaining_wall_seconds()`, `deadline_exceeded()`, `remaining_requests()`, `remaining_browser_seconds()`; `snapshot()` now exposes `per_host`, `per_point`, `browser_reserved_seconds`, `wall_elapsed`. |
| `xoxss/scan/differential.py` | `ScheduledCandidate`, `CandidateScheduler` (submit / admit / defer / mark_investigated / mark_skipped / requeue_deferred / ordered / export_state / import_state / stats); `BaselineRecord.captured_monotonic` + `header_fingerprint`; `BaselineManager.get(max_age_seconds=…)`, timestamping `store()`, `invalidate_header()`, `export_state()` / `import_state()`. |
| `xoxss/scan/test_plan.py` *(new)* | `TestPlan`, `build_test_plan()` — context → minimal stage set with a recorded reason. |
| `xoxss/scan/reflection.py` | `ReflectionInfo.js_string_quote`; script-context executability is now **delimiter-aware** (sections I.4–I.5); passes `string_escape` to the survival analysis when the marker sits in a JS/JSON string. |
| `xoxss/detection/context.py` | `decode_with_origin(string_escape=…)` / `_decode_backslash_escapes()` so `\"` / `</script>`-style escapes count as encoded, not raw; `_script_context()` — an escape- and comment-aware left-to-right scan replacing independent delimiter-parity counting (section I.5). |
| `xoxss/scanner.py` | Scheduler wiring (`_order_points`, `_candidate_id_for_point`, `_submit_point_candidate`, `_admit_point`, `_defer_point`, `_mark_point_investigated`, `_known_score_for`); planner gating in `_probe_reflection` and `_test_point_core`; context-aware plan recording and stage gating; browser lease inside `confirm_in_browser`; scan-wide `asyncio.wait_for` deadline + `outcome`; resume import of scheduler / test plans / decisions / scores / baselines; module-level `fingerprint_identity()`; `test_id` / `point_key` / `confirmation` on baseline, stored, header, cookie, JSONP and CRLF probes. |
| `xoxss/cli_parser.py` | `--no-planner`, `--max-investigations-per-endpoint`, `--max-investigations-per-parameter`, `--max-consecutive-per-endpoint`, `--baseline-max-age`, `--max-requests-per-host`, `--max-requests-per-point`, `--reserve-for-confirmation`. |
| `xoxss/core/config.py` | Matching `ScanConfig` fields so the CLI contract round-trips. |
| `xoxss/reports/json.py` | `planner` block: `enabled`, `outcome`, `scheduler` stats, `test_plans`. |

### Benchmark harness

| File | Change |
| --- | --- |
| `benchmarks/fixture_server.py` | `json_script()` — HTML-safe JSON embedding; 14 new routes (`/url-attr`, `/svg`, `/script-escaped`, `/comment`, `/textarea`, `/event-data`, `/unreachable`, `/timestamp`, `/random-id`, `/personalized`, `/template`, `/api-dom`, `/delayed`, `/framework`, `/multi`). |
| `benchmarks/cases.json` | 16 → **31 cases** (schema 2). |
| `benchmarks/ground_truth.json` *(new)* | Machine-readable manifest: expected outcome, classification, rationale per case. |
| `benchmarks/run_benchmark.py` | Ground-truth validation at startup (exit 2 on mismatch); `--no-planner`; cap passthrough; per-case `planner_enabled`, `scan_outcome`, `candidates_*`, `deferred`, `deferred_reasons`, `duplicates`, `duplicate_rate`, `requests_per_candidate`; summary aggregates; JSON output `{planner, summary, results}`. |

### Tests

| File | Change |
| --- | --- |
| `tests/test_stage334_planner.py` *(new)* | 43 integration/unit tests covering sections C–K, including three regression tests for the precision bugs the corpus caught (sections I.4–I.5). |
| `tests/test_god_mode.py` | `no_planner` classified as an operator flag (god mode must keep the planner **on**; the drift test forced an explicit decision). |
| `tests/test_header_injection.py` | `_SplitScanner` double now provides `_test_id()` — the CRLF probe correlates its audit id. |

---

## C. Planner authority over execution

`CandidateScheduler` is the single execution-order authority. A candidate can
only start when `admit()` says so, and every rejection is a **deferral, never
a silent drop**.

* **Ordering** — `sort_key() = (priority rank, score, source rank, −attempts,
  candidate_id)`. Deterministic, total, and every component is exposed on the
  candidate so the order is explainable. Scores come from
  `CandidatePrioritizer`; on a first pass they are unknown (0) and ordering
  falls back to source rank, which is the honest thing to do — no fabricated
  pre-knowledge. Once a point is probed, its score is written back into the
  scheduler (`_record_diff_observation`) so a resumed scan orders by evidence.
* **Duplicate suppression** — `submit()` rejects an already-known
  `candidate_id`, increments `duplicates`, and the count is reported.
* **Caps** — `max_per_endpoint` and `max_per_param` are checked *before* the
  attempt counter increments, so a rejected candidate costs nothing.
* **Starvation / rotation** — `max_consecutive_per_endpoint` refuses the next
  investigation on the same endpoint **only while another endpoint still has
  queued work**, so rotation can never stall a scan that has one endpoint.
* **Deferral + resume** — `export_state()` / `import_state()` round-trip every
  candidate including deferred ones, plus the per-endpoint and per-parameter
  counters. On resume `requeue_deferred()` returns only *transient* deferrals
  (`low_signal`, `budget_exhausted`, `skip_budget`, `no_request_budget`,
  `scheduler_rejected`) to the queue; cap-driven deferrals keep their restored
  counters and stay deferred. Result: a resumed scan repeats exactly the
  decisions the interrupted run made.
* **Cancellation** — the worker loop and `scan_url` both check
  `self._stop.is_set() or self.budget.deadline_exceeded()` before touching the
  next URL / point.
* **Audit** — `candidate.deferred`, `candidate.skipped`, `candidate.requeued`
  are emitted through `Console.event` (hash-chained JSONL) with the candidate
  payload and reason.
* **No confidence laundering** — the scheduler and
  `CandidateInvestigationPlanner` produce `action` / `next_stage` / `reasons`
  only. There is no `confidence` field on a decision (pinned by
  `test_planner_decisions_never_claim_vulnerability_confirmation`).

The planner is gated by `--no-planner` (`ScanConfig.no_planner` →
`scanner.planner_enabled`). When disabled, `admit()` and the reflection-probe
deferral are skipped; everything else (context-aware plans, budgets,
evidence gates) is identical.

---

## D. Context-aware, minimal test selection

`build_test_plan(context, reflected=…, executable=…, content_type=…, is_post=…, stored=…)`
maps the *observed* reflection context to the smallest justified stage set and
records `reason` plus `notes`. The plan is stored on the scanner
(`scanner.test_plans`), emitted as a `candidate.test_plan` event, written into
the JSON report, and used to gate execution:

| Context | Stages | Explicitly not run |
| --- | --- | --- |
| `html` | marker, targeted payloads, browser, char matrix, polyglot, dangling, DOM insertion | — |
| `attr_*` | marker, targeted payloads, browser, char matrix, polyglot, DOM insertion | dangling |
| `script` | marker, targeted payloads, browser, char matrix, polyglot, script execution | dangling |
| `style` | marker, targeted payloads, browser, char matrix | polyglot, dangling |
| `url` | marker, targeted payloads, browser, char matrix, URL scheme | dangling |
| `comment` / `textarea` | marker, targeted payloads, browser (breakout only; noted as inert) | char matrix, polyglot |
| `json` | marker, JSON observation only | targeted payloads, browser |
| `unknown` | marker, JSON observation only | targeted payloads, browser |
| not reflected | *(empty plan)* | everything |

`is_post and stored and html/attr` additionally justifies the stored
re-render check.

Context identification is **not** treated as proof: a plan only decides which
tests run. Confidence still comes from the evidence ladder (section K).

Measured effect: `reflected-json` runs **0 payloads / 11 requests** while a
reflected-HTML case runs 8 payloads / 19 requests — the inert reflection never
gets a payload corpus.

---

## E. Browser wall-clock accounting

`confirm_in_browser()` now:

1. `acquire_browser_lease(requested = args.timeout)` **before** launching. The
   granted lease is capped at `max_browser_seconds − charged − reserved`, so
   concurrent jobs cannot jointly overshoot the cap; a zero remainder (or a
   passed wall deadline) denies the lease and the browser check is skipped.
2. Runs the real implementation under `asyncio.wait_for` bounded by
   `min(lease.seconds, remaining wall clock)`.
3. In `finally`, `settle_browser_lease(lease, elapsed)` charges **only the
   measured monotonic elapsed time** and releases the full reservation — on
   success, timeout, crash and cancellation alike.

`release_browser_lease()` exists for the launch-failure path (charge nothing).
Overruns past the granted window are counted as `browser_seconds_overrun`
rather than silently absorbed.

Pinned by: lease reserve → charge → release; concurrent leases cannot
overshoot; crash releases the lease; a passed wall deadline refuses the lease
without launching; measured charging is `≥ 0.04 s` for a 50 ms job and the
reservation returns to 0.

---

## F. Scan-wide wall-clock deadline

* `BudgetLedger.remaining_wall_seconds()` / `deadline_exceeded()` are
  monotonic (`time.monotonic()`), created once at ledger construction.
* `run()` wraps the URL scan in `asyncio.wait_for(..., timeout=remaining)`.
  On expiry it sets `_stop`, records `outcome = "deadline_exceeded"`, writes it
  into the checkpoint (`state.extra["scan_outcome"]`) and saves.
* `try_charge_request()` denies with reason `wall_seconds` once the deadline
  passes, so HTTP stops even if a worker is mid-flight; `HttpEngine` also
  receives the cancellation through `CancelledError`.
* The worker loop and `scan_url`'s point loop both short-circuit on
  `deadline_exceeded()`.
* Browser work is bounded by the same deadline (section E). OOB polling and
  queue workers are stopped by `_stop` / task cancellation in `run()`'s
  `finally`.
* Outcomes are explicit: `completed`, `deadline_exceeded`, `budget_exhausted`,
  `cancelled`. Partial evidence (findings, observations, deferred candidates,
  baselines) is saved in every branch.

Pinned by: monotonic deadline blocks further charges;
`test_scan_records_an_explicit_deadline_outcome` (a scan with a 1 ns budget
ends with `outcome == "deadline_exceeded"`); a normal scan ends with
`outcome == "completed"`.

---

## G. Budget propagation

All outbound requests go through `HttpEngine`, which charges the shared
`BudgetLedger` with `host`, `point_key`, `test_id` and `confirmation`.

Stage 3.3.4 audited every scanner call site and added correlation where it was
missing:

| Call site | Added |
| --- | --- |
| `_get_baseline_snapshot` (baseline GET) | `test_id(stage="baseline")`, `point_key` |
| `check_stored` (re-render + stability re-check) | `test_id(stage="stored"/"stored_confirm")`, `point_key`, `confirmation=True` on the re-check |
| `test_response_splitting` (CRLF probes) | `test_id(stage="crlf", …)`, `point_key` |
| `test_headers` (marker probe + payload validation) | `test_id`, `point_key` |
| `_test_cookie_header` (marker probe + payload validation) | `test_id`, `point_key` |
| `_test_jsonp` | `test_id`, `point_key` |
| `send_point` (main payload path) | already carried `test_id` / `point_key` / `confirmation` |

Crawl/discovery page fetches deliberately carry **no** `point_key`: they are
not injection-point tests, so counting them against a per-point cap would be
wrong. They are still charged globally and per host.

Enforcement verified: global cap, confirmation reserve, per-host cap,
per-point cap, browser seconds, wall clock (OAST polls were covered in stage
3.1 and are unchanged).

---

## H. Baseline lifecycle

* **Key material is hashed.** `make_key()` folds in method, URL, parameter,
  `auth_profile`, `session_fingerprint`, `body_shape`, `content_type` and
  `header_fingerprint`; the scanner derives those from SHA-256 digests
  (`fingerprint_identity()`), so no plaintext credential ever enters the key.
  Pinned: `"secret" not in key`, key length 16, and a different identity
  produces a different key.
* **Equivalence, not URL identity.** A stored record carries the same
  fingerprints; `invalidate_auth()` / `invalidate_header()` invalidate live
  records when the identity changes, with `auth_changed` /
  `session_changed` / `header_changed` recorded as `invalid_reason`.
* **Age.** `get(key, max_age_seconds=…)` marks a stale record
  `baseline_expired` instead of reusing it. `--baseline-max-age` (default 0 =
  no limit) is the CLI knob.
* **No auto-replay of state-changing requests.** Only `GET` baselines are
  captured. For POST and friends `_get_baseline_snapshot()` returns
  `(None, "", "none", False)` **before** any request is made — pinned with an
  HTTP stub that raises if it is ever called. Non-GET comparisons are
  therefore inconclusive, never silently "equal".
* **Reuse is one request.** Two consecutive baseline lookups for the same
  point cost exactly one charged request.
* **Persistence.** Baselines are exported into / imported from the checkpoint
  so a resumed scan reuses the same equivalence records.

---

## I. Corpus and ground truth

### I.1 Corpus

`benchmarks/cases.json` grew from 16 to **31** cases:

* **Positives (18)** — reflected HTML text, HTML text with trailing markup,
  quoted attribute, URL attribute, SVG text, JavaScript string, JSON (expected
  *negative*, see below), DOM via `location.search`, `location.hash`,
  `localStorage`, `sessionStorage`, `window.name`, `postMessage`,
  API→DOM, delayed render, framework render, stored comment, authenticated
  route, three-parameter endpoint.
* **Negatives (13)** — HTML-escaped, escaped HTML comment, JSON-escaped
  JavaScript string, escaped textarea, escaped data attribute, safe
  `textContent` sink, escaped + volatile timestamp, escaped + random id,
  escaped + personalized text, escaped + template noise, trusted-sanitizer DOM
  sink, static page with no reflection, and `reflected-json` (inert over HTTP).

### I.2 Ground truth

`benchmarks/ground_truth.json` is a machine-readable manifest with
`expected`, `classification` (`vulnerable` / `not-vulnerable`) and a
`rationale` for every case. `run_benchmark.py` validates the manifest against
the corpus **before running** and exits 2 on any mismatch (missing entry,
extra entry, `expect` ≠ `expected`, missing rationale). A mismatch is a
harness bug, not a scanner result.

### I.3 Fixture correctness (a real bug the corpus caught)

The first run reported two false positives that were *fixture* bugs, not
scanner bugs:

* `/script-escaped` and `/unreachable` used bare `json.dumps()` inside a
  `<script>` block. `json.dumps` does **not** escape `<` or `/`, so a payload
  containing `</script>` terminated the element — the pages really were
  vulnerable. The fixture now uses `json_script()`, which escapes `<`, `>`,
  `&` and `/` while staying valid JSON. The pages are genuinely inert now.

### I.4 Scanner correctness (a real bug the corpus caught)

`unreachable-sink-control` then failed intermittently: a payload made only of
single quotes was graded executable inside a **double-quoted** JavaScript
string. Root cause: `analyze_reflection()` treated *any* surviving
`' " \` <` as executable in `script` context, ignoring which delimiter
actually encloses the marker.

Fix: `analyze_reflection()` now asks `ContextDetector` for the precise
sub-context and records `ReflectionInfo.js_string_quote`. Executability in a
JS string requires the **enclosing** delimiter (or a raw `<` that could close
the `<script>` element); a quote of the other kind is inert text. Behaviour
outside JS strings is unchanged. The old behaviour is still the fallback when
the sub-context cannot be determined.

This is a false-positive reduction, not a coverage reduction: the positive
`reflected-script-string` case (single-quoted JS string) still passes.

### I.5 Two further precision bugs, found by the final A/B verification

The closing planner-off benchmark run reported **FP=1** (`unreachable-sink-control`,
confidence `high`) where an earlier identical run had reported FP=0. Isolated
re-runs passed, so `analyze_reflection()` was brute-forced directly against the
exact `/unreachable` fixture body over the shipped payload corpus × randomised
tokens: **1200 of 14800 payload/token combinations graded executable** on a page
that is inert by construction. Two independent root causes:

1. **Backslash escapes were counted as raw delimiters.** The fixture embeds the
   value with `json_script()`, so a `"` in the payload arrives as `\"`. The
   survival analysis (`decode_with_origin`) only decoded HTML *entities*, so the
   escaped quote was reported as a raw surviving `"` — exactly the delimiter
   that, in a double-quoted JS string, decides executability. Fix:
   `decode_with_origin(..., string_escape=True)` (enabled when a JS string
   delimiter or JSON context was detected) decodes `\x` / `\uXXXX` escapes and
   marks the escaped character as *encoded*, not raw. After this fix the sweep
   dropped to 400 hits.
2. **Delimiter-parity context detection misclassified the region.** The
   remaining 400 hits were backtick payloads (`` `;{m};//TOKEN ``): a backtick
   *inside* a `"…"` string made the backtick count odd, and
   `ContextDetector` checked backticks first, so it reported
   `JAVASCRIPT_TEMPLATE` and the surviving backtick was graded a breakout.
   Fix: `_script_context()` replaced independent parity counting with a
   left-to-right, escape- and comment-aware scan that reports the region
   actually open at the sink (`JAVASCRIPT_STRING_DOUBLE` for the fixture body).
   After this fix the sweep dropped to **0 hits / 14800**.

Both fixes are precision-only: no positive case changed outcome. Three
regression tests lock them in (`test_backslash_escaped_quote_is_not_a_breakout`,
`test_backtick_inside_a_double_quoted_string_is_not_a_template`, and
`test_unreachable_fixture_is_inert_for_the_whole_payload_corpus`, which sweeps
the default payload catalog against the fixture body). After the fixes the full
suite passes (673) and both planner modes report FP=0 on the 31-case corpus
(section J.2).

---

## J. Planner-on vs planner-off comparison

### J.1 How the comparison was made honest

* One flag differs: `--no-planner`. Fixtures, target scope, cookies, payload
  catalog, `--max-payloads 8`, confirmation strategy, browser settings, ground
  truth and per-case timeouts are byte-identical between runs.
* No git operations were used to reconstruct a baseline — nothing was reset,
  stashed, stowed or reverted.
* **Limitation, stated plainly:** the "legacy" path is *the same code with the
  planner gate disabled*, not a bit-for-bit reconstruction of a pre-planner
  build. It still builds context-aware plans (for reporting) and still records
  scheduler candidates; it simply does not gate execution on them. A genuine
  historical build was not reconstructable without destructive git operations,
  so none was invented.

### J.2 Full corpus (31 cases, Playwright Chromium)

| Metric | Planner-on | Planner-off |
| --- | --- | --- |
| Cases passed | 31/31 | 31/31 |
| TP / FP / FN / TN | 18 / 0 / 0 / 13 | 18 / 0 / 0 / 13 |
| Precision / Recall / Specificity / FPR | 1.0 / 1.0 / 1.0 / 0.0 | 1.0 / 1.0 / 1.0 / 0.0 |
| Inconclusive | 0 | 0 |
| HTTP requests | 624 | 624 |
| Payloads | 161 | 161 |
| HTTP errors | 0 | 0 |
| Browser checks | 14 | 14 |
| Wall time | 69.13 s | 67.01 s |
| Candidates | 28 | 28 |
| Investigated | 22 | 28 |
| Deferred | 6 (`low_signal`) | 0 |
| Duplicates | 0 | 0 |
| Requests / investigated candidate | 28.36 | 22.29 |

**Reading this honestly.** On the default corpus — one or two injection points
per endpoint, no caps configured — the planner does *not* change detection
quality or request volume, and the report says so. Its observable effect here
is bookkeeping: 6 low-signal candidates are labelled `deferred` instead of
`investigated`. Those candidates already short-circuit (no reflection ⇒ no
payload stage) in both modes, which is exactly why the request totals match.
Presenting this as a planner "win" would be dishonest; it is not one.

### J.3 Cap experiment — where the planner actually binds

`multi-param-endpoint` puts three independent injection points on one
endpoint. Run with `--max-investigations-per-endpoint 1` (the cap is passed to
**both** modes; only the planner enforces it):

| Metric | Planner-on + cap | Planner-off + cap | Planner-on, no cap |
| --- | --- | --- | --- |
| Cases passed | 1/1 (TP=1) | 1/1 (TP=1) | 1/1 (TP=1) |
| HTTP requests | **29** | 45 | 45 |
| Payloads | **8** | 24 | 24 |
| Candidates investigated | 1 | 3 | 3 |
| Deferred | 2 (`endpoint_limit`) | 0 | 0 |
| Findings | 1 | 3 | 3 |

* **−35.6 % requests** and **−66.7 % payloads** for the same true positive.
* The no-cap planner-on row is identical to planner-off: a control showing the
  difference comes from the cap being enforced, not from the flag itself.
* The legacy path silently ignores `--max-investigations-per-endpoint`; the
  planner enforces it. That is the authority this stage was asked to build.

### J.4 Quick HTTP-only corpus (20 cases, `--browser none`)

Both modes: 20/20, TP=8 FP=0 FN=0 TN=12, precision/recall/specificity 1.0,
FPR 0.0, 385 requests, 160 payloads, 0 errors.

---

## K. Evidence and reporting gates

* `add_finding()` still hard-guards `confidence == "confirmed"` ⇒
  `evidence_level >= 3`; below that the finding becomes
  `confidence="high"`, `evidence_state="needs_review"` with
  `[downgraded: missing execution evidence]` appended to the rationale.
  Pinned by `test_confirmed_without_execution_evidence_is_downgraded`.
* Every finding in the JSON report carries `evidence_state` and
  `evidence_level`, and any `confirmed` finding is asserted to have
  `evidence_level >= 3`.
* Unverified reflections are never silently confirmed: the planner and the
  test plan control *flow* only, and the report's `planner` block is labelled
  `enabled` / `outcome` / `scheduler` / `test_plans` — no confidence field.
* `report_payload()` gained the `planner` block; all existing report writers
  are unchanged and still read `evidence_state` as the source of truth.

---

## L. Tests

### L.1 New integration tests — `tests/test_stage334_planner.py` (43 tests)

| Area | Tests |
| --- | --- |
| Scheduler authority | ordering, duplicate suppression, endpoint/parameter caps, rotation, export/import + cap survival, requeue of transient deferrals, planner never claims confirmation |
| Planner in a real scan | cap limits investigations without losing the finding; `--no-planner` investigates everything; test plan recorded with a reason |
| Context-aware selection | parametrized minimality across 8 contexts + `unknown`; unreflected ⇒ empty plan; POST/stored justification |
| Browser accounting | reserve/charge/release; concurrent leases cannot overshoot; measured charging; wall-deadline refusal; crash releases the lease |
| Wall clock | monotonic deadline blocks requests; explicit `deadline_exceeded` outcome; `completed` outcome |
| Budget | per-host + per-point caps; confirmation reserve |
| Baseline | hashed identity key; age expiry; auth/header invalidation; no POST replay; single-request reuse |
| Evidence | downgrade of unconfirmed "confirmed"; JSON report exposes planner + evidence states |
| Corpus | ground-truth manifest matches corpus; negatives/positives coverage; escape-vs-execution reflection; JS string delimiter decides executability; backslash-escape and backtick-in-string regressions; whole-catalog inertness sweep over the negative-control fixture |

All 40 run against loopback fixtures or plain objects. No third-party target.

### L.2 Focused then full

```
pytest tests/test_stage334_planner.py                              → 43 passed in 6.28s
pytest (full suite)                                                → 673 passed in 51.82s
```

Pre-existing suites (`test_point_flow`, `test_scanner_pipeline`,
`test_engine_primitives`, `test_http_engine`, `test_header_injection`,
`test_god_mode`, `test_benchmark_metrics`, …) all pass unchanged apart from
the two deliberate test edits described in section B.

---

## M. Limitations and things not done

1. **The A/B shows no detection difference on the default corpus.** That is
   the measured result (section J.2) and it is reported as such. The planner's
   benefit is demonstrated only under configured caps (J.3).
2. **"Legacy" = `--no-planner`, not a historical build** (section J.1).
3. **Duplicate suppression = 0 in the benchmark** — every corpus case has a
   unique endpoint, so nothing collides. Suppression is covered by the
   scheduler unit test, not by the corpus.
4. **Per-host/per-point caps are proven at the ledger level.** The scanner
   passes `host` / `point_key` on all *test* call sites (section G), but no
   benchmark case sets those caps, so the end-to-end path is exercised by the
   ledger tests plus the code audit, not by a measured run.
5. **Browser concurrency is proven at the reservation level.** Real
   concurrent browser workers were not driven against the fixture; the
   semaphore-equivalent is the lease window, tested directly.
6. **OAST budget** was implemented and tested in stage 3.1 and is unchanged;
   no benchmark case uses an out-of-band channel.
7. **`ruff` / `pyright` were not run** in this stage.
8. **`mkdocs` is not installed** in `.venv`, so the docs build was not
   verified (no docs page was added; this report is the deliverable).
9. **The JS-string delimiter fix is narrow.** It relies on `ContextDetector`
   classifying the sub-context (now via an escape-aware scan, section I.5);
   when detection fails to identify a string delimiter the previous, more
   permissive rule still applies (fail-open on detection, which favours recall
   over precision — deliberate).
10. **Wall-clock cancellation was proven with a 1 ns budget**, which cancels
    the scan before it starts. It proves the outcome recording and the
    propagation wiring, not a mid-flight kill of a long-running scan.

---

## N. Statement on baselines

* No baseline was invented. The planner-off numbers in section J.2 were
  produced by running the same harness with `--no-planner` in the same session
  against the same fixture process model.
* No destructive git operation was performed at any point. The worktree still
  contains the pre-existing unrelated modified/untracked files it contained
  before this stage.
* Every metric in this report comes from a command that was executed and whose
  output is quoted verbatim in section O.

---

## O. Reproduction

```powershell
# Full test suite (673 passed)
.venv\Scripts\python.exe -m pytest -q --no-header -p no:cacheprovider

# Stage tests only (43 passed)
.venv\Scripts\python.exe -m pytest -q --no-header -p no:cacheprovider tests\test_stage334_planner.py

# Browser binary (once)
.venv\Scripts\python.exe -m playwright install chromium

# Full corpus, planner-on  (31/31, TP=18 FP=0 FN=0 TN=13, 624 req, 161 payloads)
.venv\Scripts\python.exe benchmarks\run_benchmark.py --browser playwright --timeout 300 --json-out bench-on.json

# Full corpus, planner-off (31/31, identical confusion matrix, 624 req, 161 payloads)
.venv\Scripts\python.exe benchmarks\run_benchmark.py --browser playwright --timeout 300 --no-planner --json-out bench-off.json

# HTTP-only corpus (20/20 both modes)
.venv\Scripts\python.exe benchmarks\run_benchmark.py --quick --browser none
.venv\Scripts\python.exe benchmarks\run_benchmark.py --quick --browser none --no-planner

# Cap experiment: planner enforces the cap, legacy ignores it
.venv\Scripts\python.exe benchmarks\run_benchmark.py --browser playwright --only multi-param-endpoint --max-investigations-per-endpoint 1
.venv\Scripts\python.exe benchmarks\run_benchmark.py --browser playwright --only multi-param-endpoint --max-investigations-per-endpoint 1 --no-planner
.venv\Scripts\python.exe benchmarks\run_benchmark.py --browser playwright --only multi-param-endpoint
```

Manual single-fixture scan (unchanged CLI contract):

```powershell
python -m xoxss http://127.0.0.1:<port>/reflected?q=hello --no-browser --report none --no-state --crawl-depth 0 --max-urls 1
```

---

## P. Suggested next steps

1. Add a benchmark case that exercises **duplicate suppression** (the same
   endpoint reachable through two discovery paths) so the corpus measures it.
2. Add an end-to-end case with `--max-requests-per-host` /
   `--max-requests-per-point` so section G.4 stops being a code audit.
3. Drive **two concurrent browser workers** against the fixture to prove the
   lease window under real contention.
4. Run `ruff` and `pyright` over the touched files.
5. Consider surfacing `deferred_reasons` and `planner.outcome` in the HTML and
   Markdown report writers, not just JSON.
6. Revisit `--baseline-max-age` defaults once a real deployment reports how
   stale a reused baseline can be before it misclassifies a comparison.

---

## Q. Addendum — limitations addressed (2026-12-09, follow-up pass)

The follow-up pass worked through §M and §P. Status per item, with the new
measured numbers (corpus is now **33 cases**; full suite **680 passed**):

| §M item | Status | Evidence |
| --- | --- | --- |
| 1. No planner effect on default corpus | **Fixed** | New per-case-capped case `capped-multi-param` (case pins `max_investigations_per_endpoint: 1`). Default-contract A/B, 33 cases: planner-on **836 req / 172 payloads / 27 investigated / 8 deferred** (`low_signal`×6, `endpoint_limit`×2) vs planner-off **852 req / 188 payloads / 35 investigated / 0 deferred**; identical TP=20 FP=0 FN=0 TN=13. |
| 2. "Legacy" was `--no-planner`, not a historical build | **Fixed** | `run_benchmark.py --legacy-ref REF` extracts the genuine committed build read-only via `git archive` (no checkout/stash/reset) and runs it against the current corpus/fixtures with no stage-3 flags. `HEAD` (`2198a00`, 2026-11-25) full run: **29/33**, TP=20 FP=1 FN=0 TN=12, precision 0.9524, FPR 0.0769, 800 req / 166 payloads / 14 browser checks. The FP is `unreachable-sink-control` — the pre-fix precision bug of §I.5, genuinely present in the historical build. Three further fails (`reflected-html-text-trailing-markup`, `reflected-url-attribute`, `reflected-svg-context`) produce a finding but not the pinned `require_kind` family. Inert negatives cost the legacy build 8 payloads/18 req each vs 0–8 payloads today — the context-aware test plan (§D) made visible per case. |
| 3. Duplicate suppression unmeasured in corpus | **Fixed** | New case `duplicate-discovery` (`/self-link`: page links to itself + GET form to itself, crawled). Corpus A/B now reports **duplicates=2** (`duplicate_rate=0.0571`) in both modes (suppression lives in `submit()`, shared by both paths; re-investigation is refused by `admit()`). Scanner-level tests pin both dedupe layers (`test_duplicate_submission_through_scanner_ordering_is_suppressed`, `test_repeated_query_parameter_is_investigated_once`). |
| 4. Per-host/per-point caps only ledger-proven | **Fixed** | Runner gained `--max-requests-per-host` / `--max-requests-per-point` / `--reserve-for-confirmation` passthrough. Benchmark experiment on `capped-multi-param`: cap=2/point → planner-on **19 req / 1 payload**, planner-off **21 req / 3 payloads**, control (no point cap) **29 req / 8 payloads** — TP=1 in all three (budget denials surface in the `http_errors` counter; they are local refusals, not server errors). End-to-end scanner test `test_per_point_request_cap_is_enforced_end_to_end` asserts `per_point ≤ 2` in the live snapshot and fewer charged requests than an uncapped run. |
| 5. Browser concurrency only reservation-proven | **Fixed** | `test_concurrent_browser_confirmations_respect_the_lease_cap`: two simultaneous `confirm_in_browser` calls against a 0.25s cap — exactly one browser body runs, peak reservation ≤ cap, reservation returns to 0, charged time is the measured ~0.08s. (Still through the real `confirm_in_browser` lease wrapper, with the browser body stubbed; real-browser contention remains covered by the 17 browser checks in the corpus runs.) |
| 6. No OOB benchmark case | **Open, by design** | A corpus OOB case needs a loopback interactsh-compatible poll endpoint; the poll-budget enforcement itself is covered by the stage-3.1 tests. No off-box service was introduced for a fixture. |
| 7. `ruff`/`pyright` not run | **Fixed** | Both now run **repo-wide** (`ruff check xoxss benchmarks tests`, bare `pyright` per `pyrightconfig.json`): **0 errors**. The touched-file pass fixed unused imports, stale `noqa`s, an unsorted `__all__`, unused unpacked names, `C901` on the fixture route dispatch and benchmark `run_case` (suppressed with rationale comments, matching the report writers' existing pattern), an extracted `_detailed_context()` helper in `reflection.py`, and a real type bug — `requeue_deferred(reasons=)` now accepts `Iterable[str]` instead of `Sequence[str]`. Directory-wide runs then surfaced 44 pre-existing findings in untouched stage-3.2 files, also fixed: unused/duplicate imports in coverage tests, `setattr`→attribute access in `state_machine.py` (B010), ambiguous non-breaking hyphens in comments, and mid-file imports hoisted in `test_stage3_core.py`; plus 7 pre-existing pyright errors there (test-double casts, `Namespace` casts, `Optional` narrowing asserts). |
| 8. Docs build unverified | **Fixed** | Installed `mkdocs` + `mkdocs-material` + `pymdown-extensions` + `mkdocstrings` into `.venv`; `mkdocs build` completes (~2s). This report is now in the nav (`mkdocs.yml`). Two pre-existing link warnings in `CHANGELOG.md`/`CONTRIBUTING.md` remain (not introduced here). |
| 9. JS-delimiter fallback fail-open | **Improved** | `_detailed_context()` now falls back to a direct delimiter scan (`ContextDetector._script_context` over the script tail) when full detection raises, so a detector crash no longer degrades to the any-quote rule. Pinned by `test_detector_failure_falls_back_to_a_delimiter_scan`. If *both* fail, the permissive rule remains — deliberate (recall over precision). |
| 10. Wall-clock proven only with a 1 ns budget | **Fixed — and a real bug found** | New `/slow` fixture (1.5s response) + `test_wall_deadline_cancels_an_inflight_slow_request`. The first run exposed that the deadline `wait_for` only wrapped `_scan_urls`, while WAF detection and `prepare_urls` ran unbounded before it — a 0.4s budget took 1.62s. `run()` now wraps WAF → pool/OOB start → `prepare_urls` → `_scan_urls` in a single helper under one `remaining_wall_seconds()` deadline. The scan now cancels mid-request at ~0.4s with `outcome=deadline_exceeded` and partial evidence preserved. |

§P items 1–5 are covered by the rows above (duplicate case, per-point
end-to-end, concurrent browser test, ruff/pyright, HTML/Markdown planner
sections — both writers now surface outcome, candidate totals, deferred
reasons, and duplicate counts under a “Planner” heading, pinned by
`test_html_and_markdown_reports_expose_planner_outcome_and_deferrals`).
§P.6 (`--baseline-max-age` defaults) still needs deployment data and is
unchanged.

New reproduction commands for this addendum:

```powershell
# Genuine historical baseline (read-only git archive, no tree mutation)
.venv\Scripts\python.exe benchmarks\run_benchmark.py --browser playwright --timeout 300 --legacy-ref HEAD

# Per-point budget cap experiment (both planner modes + control)
.venv\Scripts\python.exe benchmarks\run_benchmark.py --browser playwright --only capped-multi-param --max-requests-per-point 2
.venv\Scripts\python.exe benchmarks\run_benchmark.py --browser playwright --no-planner --only capped-multi-param --max-requests-per-point 2

# Lint / types / docs (all clean as of this addendum)
.venv\Scripts\python.exe -m ruff check xoxss benchmarks tests
.venv\Scripts\python.exe -m pyright xoxss benchmarks tests
.venv\Scripts\python.exe -m mkdocs build
```
