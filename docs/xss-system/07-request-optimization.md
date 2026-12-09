# 07. Request Optimization and Noise Control

**Status:** Design, with current defaults verified from `xoxss/cli_parser.py`.
**Objective:** maximize confirmed findings per authorized request, not requests
per second.

---

## 1. The objective function

```text
maximize    confirmed_findings
subject to  requests <= budget
            scope == enforced
            evidence(confirmed) >= E3
            false_positive_rate <= threshold
            noise(target) <= agreed profile
```

Two metrics matter, and they pull in opposite directions:

| Metric | Definition | Desired |
| --- | --- | --- |
| Efficiency | `confirmed_findings / requests_sent * 100` | Higher. |
| Coverage | `points_reaching_terminal_state / points_discovered` | Higher. |
| Precision | `true_findings / (true_findings + false_findings)` | Higher. |
| Cost per finding | `requests_sent / confirmed_findings` | Lower. |

A run that sends 40,000 requests and confirms two issues has a cost of 20,000
requests per finding. A gated run that sends 800 requests and confirms the same
two has 400. Both found the bugs; only one is sustainable on a real program.

**Do not optimize payload volume.** The current `--payload-limit 600` is a cap on
remotely fetched payloads, not a target. `--max-payloads 6` is the per-point
budget, and that is closer to the right mental model.

---

## 2. Where requests are actually spent

| Stage | Current behaviour | Typical cost | Waste risk |
| --- | --- | --- | --- |
| Crawl | BFS to `--crawl-depth 3`, cap `--max-urls 500` | 1 GET/page + assets | Deep pagination, calendars, filters. |
| Parameter discovery | Passive extraction + bounded fuzzing (`--fuzz-param-limit 10`, `--max-param-targets 100`) | Bursts of GET/POST | Fuzzing endpoints that cannot reflect. |
| Canary | One marker per point | 1-3 per point | Sending executable payloads early. |
| Payload | Up to `--max-payloads 6` per point | 6 per viable point | Full corpus on every context. |
| Header injection | Bounded by `--header-injection-limit`, `--header-injection-budget` | Tens | Testing headers the app ignores. |
| DOM/fragment | Browser navigations | 1-3 per page | Re-navigating identical documents. |
| Stored | `--stored-pages 10` | 10+ | Injecting without a known viewer. |
| OOB | `--oob-interval 5` polls | Background | Waiting on probes with no delivery path. |
| Browser verification | 1-2 navigations per candidate | Expensive | Verifying non-viable reflections. |

The largest avoidable cost is **executing payloads on points that never
reflected**, followed by **browser navigation on E2 failures**.

---

## 3. Tiered prioritization

Priority is ordinal, deterministic, and explainable. No fabricated
probabilities.

```text
tier 0  observed execution already (verification/replay only)
tier 1  reflected + context-viable + executable MIME
tier 2  reflected + context-viable, MIME uncertain
tier 3  reflected, context not yet viable
tier 4  high-value parameter, not yet reflected
tier 5  other discovered parameters
tier 6  fuzzed parameters
tier 7  static-only leads (DOM source/sink, JS intel)
```

Within a tier, sort by:

1. `cost_estimate` ascending (cheap probes first),
2. `endpoint_value` (auth surface, admin hints, search/comment/profile),
3. `discovery_depth` ascending,
4. `url` lexicographic (stable determinism).

### 3.1 Endpoint value signals

| Signal | Weight | Rationale |
| --- | --- | --- |
| Reflected before | High | Direct evidence of output handling. |
| HTML response | High | Executable document. |
| Parameter is free text (`q`, `search`, `name`, `comment`, `bio`) | High | Human-controlled input. |
| Form with `POST` | Medium | State-changing; needs permission. |
| Auth-required route discovered via browser | Medium | Higher-impact surface. |
| JSON-only response | Low | Usually not executable. |
| Static asset | Excluded | No input surface. |
| Logout/delete/admin action | Excluded by default | Destructive. |

`parameter_risk` in `xoxss/scan/parameters.py` already encodes a static risk
set. Keep it as a signal, not as a probability.

### 3.2 Point-level expected value

Use a bounded integer, not a float that looks scientific:

```text
score = tier_weight * 100
      + reflected_flag * 40
      + executable_context_flag * 30
      + executable_mime_flag * 20
      + param_source_bonus(discovered=10, fuzzed=0)
      - cost_estimate
```

The score orders work. It does not claim a likelihood of exploitation.

---

## 4. Budget ledger

The single largest gap is the absence of a scan-wide cap. Current budgets are
per feature:

- `--max-urls 500`
- `--payload-limit 600`
- `--max-payloads 6`
- `--header-injection-budget`
- `--stored-pages 10`
- `--threads 10`, `--concurrency 16`, `--per-host-concurrency 4`, `--rate-limit 0`

`--rate-limit 0` means **unlimited**, so a large crawl can generate unbounded
load. The design adds one ledger that every stage charges.

```text
Budget = {
  max_requests: 5000,
  max_bytes: 250 MiB,
  max_browser_seconds: 300,
  max_wall_seconds: 1800,
  max_oob_polls: 240,
  max_requests_per_host: 1500,
  max_requests_per_point: 30,
  reserve_for_confirmation: 40
}
```

### 4.1 Charging order

1. Scheduler asks `try_charge("request", 1, test_id)`.
2. If denied, the point is parked as `skipped_budget` with a reason.
3. On response, `charge("bytes", len(body))` is applied; oversize is truncated
   first.
4. Browser work charges `browser_seconds` around the lease.
5. Cache hits do not charge network budget, but are audited.

### 4.2 Confirmation reserve

At least 40 requests (or 2% of the budget, whichever is greater) are reserved for
P9 confirmation. Discovery cannot spend them. This guarantees that a found bug
can be replayed even if the crawl exhausts the main budget.

### 4.3 Rate control

| Control | Default | Low-noise profile | Notes |
| --- | --- | --- | --- |
| `--threads` | 10 | 4 | URL workers. |
| `--concurrency` | 16 | 8 | Global HTTP semaphore. |
| `--per-host-concurrency` | 4 | 2 | Host politeness. |
| `--rate-limit` | 0 (unlimited) | 5 | Requests/second. |
| `--browser-workers` | 1 | 1 | Memory and CPU. |
| `--timeout` | 20 s | 20 s | Request timeout. |
| `--retries` | 2 | 1 | Idempotent only. |

**Recommendation:** make `--rate-limit` default to a finite value (5 rps) and add
an explicit `--unlimited` flag. Silent unlimited is a liability on a shared
target.

### 4.4 Adaptive backoff

The repo already contains `SmartRateLimiter` (`xoxss/analysis/rate_limit.py`) with
`Retry-After` handling and error-rate adaptation, exposed via `--smart-rate`.
The ledger should consume its decisions:

| Signal | Action |
| --- | --- |
| 429 with `Retry-After` | Pause the host for the instructed interval. |
| 503 burst | Halve host rate for 60 s; restore gradually. |
| Timeouts > 20% over 50 requests | Halve host rate; reduce concurrency. |
| WAF block page detected | Park host as `needs_review`; do not evade automatically. |
| Connection reset burst | Back off; record as transport failure. |

Do not auto-evade a WAF. Evasion is an operator decision, because it may violate
program rules or raise noise beyond the agreed profile.

---

## 5. Stop rules

Every rule must be observable and testable. "The scanner felt done" is not a
stop rule.

| Scope | Stop when | Result state |
| --- | --- | --- |
| Point | Marker absent after 2 probes with different markers | `rejected: no_reflection` |
| Point | Reflection fully entity-encoded | `rejected: encoded` |
| Point | Context inert (comment/textarea/template) | `rejected: inert` |
| Point | MIME not executable | `rejected: mime` |
| Point | Sanitizer strips delimiters | `rejected: sanitized` |
| Point | `max_payloads` reached without execution | `inconclusive: payload_cap` |
| Point | WAF block page | `needs_review: blocked` |
| Point | Budget denied | `skipped_budget` |
| Candidate | Browser unavailable | `needs_review: no_browser` |
| Candidate | CSP enforced, no bypass attempted | `needs_review: defence_held` |
| Candidate | 2/2 execution | `confirmed` |
| Candidate | 1/2 execution | `needs_review: not_reproducible` |
| Host | 5 consecutive transport failures | Host circuit open |
| Run | Budget exhausted | Partial report + coverage note |
| Run | Wall clock exceeded | Partial report + coverage note |

### 5.1 The "one more payload" trap

A point has a hard payload cap. Raising it for one promising point is how scans
become noisy. The correct escalation is:

1. If E2 is strong and browser is unavailable, `needs_review`, not more payloads.
2. If E2 is weak, stop. A new payload family will not fix a broken context.
3. If execution was seen once, replay, do not fuzz further.

---

## 6. Deduplication before spending

Deduplicate at three levels before any request:

| Level | Key | Effect |
| --- | --- | --- |
| URL | method + scheme + host + normalized path + sorted query | One endpoint entry. |
| Point | `point_key` (`source\|method\|url\|param\|form_index\|path_index`) | One point. |
| Root cause | host + path + parameter + source class + sink + technique family | One finding. |

The existing `InjectionPoint.key` and `Finding.dedupe_key()` cover the first two
partially. The design adds the root-cause key so a reflected and a DOM finding
for the same sink are not double-counted, and so two payloads hitting the same
sink merge as variants.

**Cross-run dedupe:** a resumed run must not re-send a test whose `test_id` is
already terminal. The `test_id` includes the run seed, so resume within a run is
exact; across runs, use the root-cause key plus a `--retest` flag.

---

## 7. Request minimization techniques

| Technique | Saving | Risk | Status |
| --- | --- | --- | --- |
| Reuse the reflection response for context analysis | 1 request/point | None | **Present** |
| Two baselines instead of per-probe baseline | ~40% on dynamic pages | Needs normalization | **Partial** |
| Batched parameter probing + bisection | Large on fuzz-heavy targets | False negatives if batch is too large | **Present** (`--param-batch-size 100`, bisection) |
| HTTP cache (512 entries, 60 s TTL) | Duplicate GETs | Stale data | **Present** |
| Conditional requests (`ETag`, `If-None-Match`) | Bytes, not requests | Some apps ignore | **Designed** |
| Skip browser when E2 fails | 1 navigation/point | Misses client-side-only execution | **Designed** |
| Cap payloads per context family | Large | Misses exotic bypasses | **Present** (`--max-payloads 6`) |
| Stop after 2 negative canaries | 1 request/point | Rare flaky reflections | **Present** (retry once) |
| Header testing only on reflecting headers | Many requests | Needs a cheap header canary first | **Designed** |
| Parallel per-host but serialized per-point | Wall time | None | **Present** |

### 7.1 Cache correctness

The cache key must include method, URL, relevant headers, and body hash. It must
not serve a cached response for a request whose marker differs, or reflection
evidence becomes wrong. Marker-bearing requests should bypass the cache or use a
cache-buster.

---

## 8. Measurement

The repository already ships the instrument:

- `benchmarks/cases.json` — 16 cases (reflected, DOM, stored, access-control,
  negative controls).
- `benchmarks/fixture_server.py` — loopback fixture.
- `benchmarks/run_benchmark.py` — per-case requests, payloads, errors, browser
  checks, elapsed time, plus TP/FP/FN/TN, precision, recall, specificity, FPR,
  and inconclusive counts.
- `tests/test_benchmark_metrics.py` — asserts the summary math.

Use it as the scoreboard:

| Experiment | Measure | Accept if |
| --- | --- | --- |
| New gate | Precision and requests/case | Precision not lower; requests lower. |
| New payload family | Recall and false positives | Recall up; FPR unchanged. |
| New discovery source | Coverage and cost | New confirmed OR clearly new surface at acceptable cost. |
| New browser path | Confirmed rate and crashes | More E3; no crash regression. |
| Rate-limit change | Wall time and 429s | Fewer 429s; acceptable time. |

Every change records: cases run, requests, findings, precision, recall, FPR,
inconclusive count, and the diff in `docs/xss-system` changelog.

---

## 9. Anti-patterns

| Anti-pattern | Why it fails |
| --- | --- |
| Send the full payload corpus to every parameter | Noise, WAF, storage pollution. |
| Browser-verify every reflection | Slow, expensive, low yield. |
| Raise concurrency to "go faster" | More 429s, more errors, worse evidence. |
| Treat parameter name as ground truth | `q` may be safe; `utm_source` may reflect. |
| Keep fuzzing after E2 | Payloads cannot fix a dead context. |
| Auto-evade WAF | Legal and ethical risk; may break scope. |
| Retry forever on flaky endpoints | Budget sink. |
| Report every reflection as a candidate | Report noise destroys trust. |

---

## 10. Acceptance criteria

1. A scan-wide `BudgetLedger` denies work when exhausted and records why.
2. A confirmation reserve guarantees replay budget.
3. Default rate limit is finite; unlimited requires an explicit flag.
4. Points are tiered deterministically and the reason is stored.
5. No executable payload is sent before a reflection is observed.
6. No browser navigation occurs before E2.
7. Every stop produces a machine-readable reason.
8. Cache never serves a marker-bearing request from a different test.
9. Benchmark precision and requests-per-case are recorded for every change.
10. The report states requests spent, budget remaining, and coverage buckets.
