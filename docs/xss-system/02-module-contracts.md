# 02. Module Contracts

**Status:** Design, mapping existing modules to explicit contracts.
**Rule:** No module is implemented until its contract is written here and its
tests are named in [`11-scanner-test-strategy.md`](11-scanner-test-strategy.md).

---

## 1. Contract conventions

Every module obeys the same boundary rules:

| Rule | Contract |
| --- | --- |
| Async boundary | I/O modules expose `async` methods; CPU-only analyzers may be sync. |
| Typed result | Return a dataclass or a typed dict; never a bare `None` for a decision. |
| No leaking exceptions | Catch domain errors, record them in diagnostics, and return a typed failure. Re-raise only `asyncio.CancelledError`. |
| Budget | Every outbound request or browser navigation calls `budget.charge(...)` before I/O. Insufficient budget raises `BudgetExhausted` at the scheduler, not inside the transport. |
| Scope | Every URL passes `scope.in_scope()` immediately before I/O, including redirects and browser subresources. |
| Audit | Every decision that changes a finding state or consumes budget emits an `AuditEvent`. |
| Idempotency | A test ID is stable for `(run_seed, point, technique, attempt)`. Re-running the same test ID must not create a second finding. |
| Bounded work | Every loop has a configured maximum; no unbounded wordlist, body, DOM, or retry loop. |
| Redaction | A module that persists request/response data calls `evidence.redact_*` first. |
| Determinism | Ordering is by explicit key, not set/dict iteration. |

Canonical errors:

```python
class XoxssError(Exception): ...
class ScopeViolation(XoxssError): ...
class BudgetExhausted(XoxssError): ...
class PolicyDenied(XoxssError): ...
class TransportError(XoxssError): ...
class ParseError(XoxssError): ...
class BrowserUnavailable(XoxssError): ...
class OobUnavailable(XoxssError): ...
class IncompleteObservation(XoxssError): ...
```

`CancelledError` is never wrapped.

---

## 2. Shared boundary types

```python
@dataclass(frozen=True)
class TestId:
    run_id: str          # 16 hex, random per run
    point_key: str       # stable hash of source/method/url/param
    technique: str       # canary | context | payload | dom | blind | stored
    attempt: int         # 0-based, deterministic
    @property
    def id(self) -> str: ...   # sha256(run_id|point|technique|attempt)[:16]

@dataclass
class Decision:
    action: Literal["continue", "escalate", "stop", "review"]
    reason: str
    evidence_level: int   # 0..4
    next_test: Optional[TestId] = None
```

`Decision` is the only way a probe result influences scheduling. A module cannot
silently queue more work.

---

## 3. Module contract matrix

### 3.1 L0: Policy and control

| Module | Input | Output | Side effects | Failure | Budget | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `PolicyLoader` | CLI args, config file, env | `RunPolicy` (scope, auth ref, budgets, mode) | Reads files/env; no network | `PolicyDenied` on invalid/contradictory config | 0 | **Designed** |
| `Scope` | Base URL, include/exclude, subdomain flag | Boolean `in_scope(url)` | None | `False` on parse error | 0 | **Present; verified** |
| `AuthorizationGate` | `RunPolicy`, target | `AuthorizationContext` or denial | Audit event | `PolicyDenied` | 0 | **Designed** |
| `Planner` | `RunPolicy`, target profile | `ScanPlan` (phases, techniques, budgets) | None | Falls back to safe HTTP-only plan | 0 | **Present** (`auto/plan.py`) |
| `Prioritizer` | Endpoint/point inventory, evidence | Ordered work queue with tiers | None | Empty queue on no candidates | 0 | **Designed** |
| `BudgetLedger` | `Budget`, charge requests | `BudgetState`, allow/deny | Audit event per charge | `BudgetExhausted` | N/A | **Designed** |
| `AuditLog` | `AuditEvent` | Append-only record + hash | Writes JSONL | Log write failure warns once | 0 | **Partial** (`Console.event`) |
| `RunManifest` | Run metadata, versions, seed | `manifest.json` | Writes file | Warn; continue | 0 | **Designed** |

### 3.2 L1: Acquisition

| Module | Input | Output | Side effects | Failure | Budget | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `HttpEngine` | method, URL, headers, body, redirect policy | `HttpResponse` (status, headers, text, hash, timing) | Network; cache write; stats | `TransportError`, `ScopeViolation` | 1 request + bytes | **Present; verified** |
| `ResponseCache` | key, TTL, value | cached `HttpResponse` or miss | Memory/Redis | Cache error degrades to miss | 0 | **Present** |
| `RateLimiter` | rate, burst, host | permit | Sleep | None | N/A | **Present; verified** |
| `Crawler` | seed URLs, depth, max pages | `Endpoint` set | Network via HTTP; parse | Per-page skip + diagnostic | Requests | **Present** |
| `ReconRunner` | target, enabled sources | URLs, subdomains, OpenAPI ops, JS intel | Third-party network | Source unavailable -> coverage note | Requests | **Present** |
| `ParameterDiscovery` | endpoint, response, wordlists | `Parameter` set + evidence | Network for active probes | Per-parameter skip | Requests | **Present** |
| `InjectionPointBuilder` | endpoint, params, forms, JSON | `InjectionPoint` set | None | Skip malformed point | 0 | **Present** |
| `BrowserPool` | size, factory, timeout | lease of `BrowserLike` | Launches browsers | `BrowserUnavailable` | Browser seconds | **Present; Selenium verified** |
| `BrowserWorker` | URL, init script, collect script | DOM, dialogs, sinks, requests | Navigation; cookies; network | `BrowserUnavailable`, timeout | 1 navigation | **Present** |
| `OobManager` | transport, poll interval | `OobHit` set + registrations | Network; poll loop | `OobUnavailable` | Poll budget | **Present** |
| `ExternalToolRunner` | tool name, scoped args | parsed results | Subprocess; network | Tool missing/failed -> note | Requests | **Present** |

### 3.3 L2: Observation

| Module | Input | Output | Side effects | Failure | Budget | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `MarkerRegistry` | `TestId`, seed | `Marker` (string) + mapping | In-memory map | Collision -> next attempt | 0 | **Designed** |
| `ReflectionAnalyzer` | body, marker, sent payload, content-type | `ReflectionInfo` | None | Returns `reflected=False` | 0 | **Present; verified** |
| `ContextDetector` | body, position | `ContextAnalysis` | None | Fallback `HTML_BODY` with low confidence | 0 | **Present; verified** |
| `CharSurvival` | body, position, marker, payload | raw/encoded sets | None | Empty sets | 0 | **Present; verified** |
| `DifferentialEngine` | baseline, control, probe, marker | `DiffObservation` | None | `NO_DELTA` with reason | 0 | **Partial / Designed** |
| `StaticTaint` | JS source, URL | `TaintFlow` set | None | Skip file + diagnostic | 0 | **Present** (`ast_taint`, `cst_taint`, `dfg_slicer`) |
| `RuntimeInstrumentation` | page, canary prefix | JS init script | Runs in page | Page may tamper; cross-check | 0 | **Present** (`cdp_hooks`) |
| `ExecutionOracle` | browser, URL, token | `OracleVerdict` | Navigation; telemetry | `POTENTIAL` with reason | 1 navigation | **Present** |
| `OobCorrelator` | marker, hits | `OobObservation` with class | None | Unmatched hit ignored | 0 | **Partial** |

### 3.4 L3: Judgement

| Module | Input | Output | Side effects | Failure | Budget | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `EvidenceEvaluator` | observation set, policy | `EvidenceAssessment` (E0-E4) | None | `INCONCLUSIVE` | 0 | **Designed** |
| `ConfidenceClassifier` | assessment, context, mode | confidence + rationale | None | `low` | 0 | **Partial** (`reflection_confidence`) |
| `FindingStateMachine` | current state, event | next state + guard result | Audit event | Illegal transition -> `NEEDS_REVIEW` | 0 | **Designed** |
| `RootCauseDeduper` | finding, existing index | merged/replaced/new | Updates index | Keep both if uncertain | 0 | **Partial** (`dedupe_key`) |
| `StopPolicy` | point history, budget, WAF | `Decision` | None | Conservative `stop` | 0 | **Designed** |

### 3.5 L4: Assurance

| Module | Input | Output | Side effects | Failure | Budget | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `EvidenceStore` | finding, observation artifacts | bundle path + manifest | Writes files | Warn; finding stays unconfirmed | 0 | **Designed** |
| `Reporter` | findings, coverage, manifest | JSON/MD/HTML/SARIF | Writes files | Fallback JSON only | 0 | **Present** |
| `Replay` | finding ID/report, auth state | replay verdict | 1 request + 1 browser | Non-zero exit on failure | 2 operations | **Present** |
| `Diagnostics` | error, stage, URL | failure record | In-memory + report | Never raises | 0 | **Present** |
| `StateStore` | target, checkpoint | resume state | Atomic JSON write | Warn; continue | 0 | **Present; verified** |

---

## 4. Detailed contracts for critical modules

### 4.1 `BudgetLedger`

```python
@dataclass
class Budget:
    max_requests: int = 5000
    max_bytes: int = 250 * 1024 * 1024
    max_browser_seconds: float = 300.0
    max_wall_seconds: float = 1800.0
    max_oob_polls: int = 240
    max_requests_per_host: int = 1500
    max_requests_per_point: int = 30
    reserve_for_confirmation: int = 40

@dataclass
class BudgetState:
    spent_requests: int
    spent_bytes: int
    spent_browser_seconds: float
    spent_oob_polls: int
    remaining: dict[str, float]
    exhausted: bool

class BudgetLedger:
    def charge(self, kind: Literal["request","bytes","browser","oob"], amount: float, *, test_id: str) -> None: ...
    def try_charge(self, kind: str, amount: float, *, test_id: str) -> bool: ...
    def reserve(self, kind: str, amount: float) -> bool: ...
    def state(self) -> BudgetState: ...
```

**Invariants**

- `spent_*` never decreases.
- A denied charge emits `budget.denied` with the test ID and remaining values.
- Confirmation reserve cannot be spent by discovery.
- Exhaustion is checked before scheduling, not mid-request.

**Test contract**

- Property: arbitrary charge sequences never make remaining negative.
- Property: reserve + charge cannot exceed max.
- Unit: exhaustion stops the scheduler and produces a coverage note.

### 4.2 `HttpEngine` adapter

Existing signature is preserved. The contract adds:

| Field | Requirement |
| --- | --- |
| Input | Method, URL, headers, body, `test_id` in an audit context. |
| Output | `HttpResponse` with `status`, `headers`, `text`, `request_url`, `request_method`, `request_headers`, `request_body`, `elapsed`, `body_hash`. |
| Scope | `ScopeViolation` raised before the socket if the URL is out of scope. |
| Redirects | Each hop re-checked; blocked hops increment `scope_blocked_requests` and are audited. |
| Credentials | Only sent to `credential_origin`; cross-origin redirect strips auth/cookies. |
| Retry | Idempotent methods only; 429/5xx/timeout with jitter; max retries. |
| Size | Hard cap `max_response_bytes`; record truncation. |
| Cache | Cache hit does not charge the network budget, but is audited. |

**Test contract**

- Redirect to an out-of-scope host is blocked.
- `https` -> `http` downgrade is blocked unless explicitly enabled.
- Cross-origin redirect drops `Authorization` and cookies.
- Oversized body is truncated and flagged.
- Retry does not duplicate a POST unless the policy explicitly allows it.

### 4.3 `MarkerRegistry`

```python
@dataclass(frozen=True)
class Marker:
    value: str
    test_id: str
    point_key: str
    technique: str
    attempt: int

class MarkerRegistry:
    def allocate(self, test_id: TestId) -> Marker: ...
    def lookup(self, value: str) -> Optional[Marker]: ...
    def observe(self, value: str, source: str) -> None: ...
```

**Marker format**

```text
zx + base32(sha256(run_seed | point_key | technique | attempt))[:12]
```

- Alphabet: `a-z0-9`; starts with `zx`; length 14.
- No quotes, angle brackets, whitespace, or comment delimiters.
- Deterministic for a given run seed.
- Collision check against the baseline body. If the marker already exists,
  increment `attempt` until absent (bounded, e.g. 5).
- Markers are lowercase and matched case-sensitively in raw bytes; a decoded
  match records `encoded_match=true`.

**Test contract**

- Same seed + same test -> same marker.
- Different seed -> different marker.
- 1,000,000 generated markers contain no duplicates (birthday bound is safe at
  14 base32 chars).
- Marker never contains HTML/JS metacharacters.

### 4.4 `ReflectionAnalyzer`

Existing `analyze_reflection(body, token, sent_payload, content_type)` is the
contract. It returns `ReflectionInfo` with:

`reflected`, `context`, `executable`, `raw_specials`, `encoded_specials`,
`snippet`, `marker`, `static_dead_zone`, `inert_reason`, `efficiency`,
`distortion`.

**Acceptance**

- A marker inside `<textarea>` without `</textarea>` is inert.
- A marker inside an HTML comment without `-->` is inert.
- `&lt;` output is not counted as a raw `<`.
- A marker in `text/plain` is not `http_executable`.
- A marker in `text/html` with a surviving `<` in HTML body is executable E2.
- The analyzer never raises on malformed input; it returns a low-confidence
  result.

### 4.5 `DifferentialEngine`

```python
@dataclass
class DiffObservation:
    marker_seen: bool
    marker_context: str
    structural_delta: Literal["none","text","attribute","element","script","style","unknown"]
    execution_delta: bool
    execution_channel: str
    baseline_hash: str
    control_hash: str
    probe_hash: str
    normalized_diff_hash: str
    volatile_spans: list[str]
    reason: str

class DifferentialEngine:
    def normalize(self, body: str, profile: VolatilityProfile) -> str: ...
    def compare(self, baseline: str, control: str, probe: str, marker: str) -> DiffObservation: ...
```

**Normalization**

1. Obtain two benign baselines `B0` and `B1`.
2. Tokenize both; mark spans that differ and match volatile patterns
   (CSRF tokens, nonces, timestamps, UUIDs, session IDs, ad/analytics blocks).
3. Mask those spans in all three bodies.
4. Preserve the marker and payload bytes exactly; never normalize inside the
   reflected window.
5. Hash the normalized bodies with SHA-256.

**Classification**

| Class | Meaning | Maximum evidence |
| --- | --- | --- |
| `none` | No material difference beyond volatile spans. | E1 |
| `text` | Marker changes text only. | E1 |
| `attribute` | Marker lands in an attribute value. | E1/E2 |
| `element` | New element/tag appears. | E2 |
| `script` | Script-capable element or event handler appears. | E2 |
| `execution` | Browser/CDP observes execution. | E3 |
| `error` | New JS error/console event. | E1 (not execution) |

**Test contract**

- Two identical baselines produce `none`.
- A marker-only reflection produces `text`, never `execution`.
- A `<script>` injection produces `script` at HTTP level, not `execution` until
  the browser confirms.
- A volatile CSRF token does not produce a delta.
- A body over the size cap compares only the marker window and records
  `windowed=true`.

### 4.6 `BrowserPool` / `BrowserWorker`

Existing `BrowserPool` caps at 8 and recycles after 90 navigations. The contract
adds a capability probe and a clean-context lease.

```python
@dataclass
class BrowserCapability:
    backend: str          # selenium-firefox | selenium-chrome | playwright-chromium
    version: str
    headless: bool
    can_navigate: bool
    can_evaluate: bool
    can_collect: bool
    can_dialog: bool
    launch_ms: int
    error: str = ""

class BrowserPool:
    async def probe(self) -> BrowserCapability: ...
    async def lease(self) -> AsyncContextManager[BrowserWorker]: ...
    async def recycle(self, worker: BrowserWorker) -> None: ...
```

**Guarantees**

- A worker is leased to one test at a time.
- A clean context has no prior cookies, cache, or DOM, except explicit auth state.
- Every navigation passes `url_allowed`.
- A crashed worker is discarded and replaced; after two consecutive failures the
  pool reports `BrowserUnavailable`.
- Browser seconds are charged around the lease, not around individual calls.

**Test contract**

- Scope-blocked subresource increments the counter and does not load.
- A clean context does not see a cookie set by a previous test.
- A crashed worker is replaced.
- The pool never exceeds `MAX_CONCURRENT_WORKERS`.

### 4.7 `ExecutionOracle`

Existing `verify_url_payload(browser, target_url, token)` returns
`OracleVerdict(status, executed, token, channel, sink_name, dom_path,
script_url, evidence, block_reason, screenshot)`.

**Promotion rule**

| Verdict | Meaning | State |
| --- | --- | --- |
| `CONFIRMED` via `window.__xoxss_verify` or CDP `confirmed_execution` | Execution observed. | E3 candidate; needs replay. |
| `POTENTIAL` with `channel=sink-reached` | Taint reached a sink but did not execute. | E2; no confirmation. |
| `POTENTIAL` with no match | Not observed. | E1/E2; review or reject. |
| Browser error | Inconclusive. | `NEEDS_REVIEW`; never promoted. |

**Test contract**

- A token in DOM text but not in a sink is not confirmed.
- A sanitized sink that strips the token is not confirmed.
- A dialog containing the token is confirmed.
- A CSP-blocked inline script is `POTENTIAL`, not confirmed.
- A second clean-context replay is required before `CONFIRMED`.

### 4.8 `OobManager` and blind workflow

Existing `OobManager.allocate(marker, url, parameter, method, payload)` returns a
`MarkerRegistration`; `poll()` returns `OobHit` records.

The contract adds `OobObservation`:

```python
@dataclass
class OobObservation:
    marker: str
    protocol: str            # dns | http
    callback_class: str      # dns | img | script | fetch | form | unknown
    remote_address: str
    user_agent: str
    page_url: str
    observed_at: str
    bot_score: float
    evidence_level: int      # 1..3
    reason: str
```

**Classification**

| Callback class | What it proves | Max level |
| --- | --- | --- |
| DNS only | A resolver looked up the name. | E1 |
| `<img src>` / `<link>` | Markup was parsed and a resource fetched. | E1/E2 |
| `<script src>` | A script element was parsed and its resource requested. | E2/E3 |
| `fetch()` / `XMLHttpRequest` beacon | JavaScript executed. | E3 |
| Second callback from returned script | Script executed in the page. | E3 |
| Callback with authenticated marker + human timing | Stronger attribution. | E3/E4 review |

**Bot filtering**

- Reject known scanner/link-preview user agents.
- Reject callbacks before the injection timestamp or after TTL.
- Reject callbacks from hosting/cloud ranges when the viewer is expected to be a
  corporate user, unless the program uses cloud egress.
- Require a per-test random path; a bare domain hit is weak.
- Record, do not trust, cookies/headers; redact before storage.

### 4.9 `EvidenceEvaluator`

```python
@dataclass
class EvidenceAssessment:
    level: int                 # 0..4
    signals: list[str]         # marker, survival, mime, dialog, cdp, replay
    missing: list[str]
    rationale: str
    policy_version: str

class EvidenceEvaluator:
    def assess(self, observations: Sequence[Observation], mode: RunMode) -> EvidenceAssessment: ...
```

**Level rules**

| Level | Required signals |
| --- | --- |
| E0 | Static source/sink or parameter name only. |
| E1 | Unique marker in response; no viable context or MIME. |
| E2 | Marker + delimiter survival + executable context + executable MIME. |
| E3 | E2 + browser execution observed + attribution. |
| E4 | E3 + authorized impact proof (non-sensitive canary or consented action). |

No combination of E0/E1/E2 can produce `confirmed`.

### 4.10 `FindingStateMachine`

See [`04-finding-state-machine.md`](04-finding-state-machine.md). The module API:

```python
class FindingStateMachine:
    def apply(self, finding_id: str, event: FindingEvent) -> TransitionResult: ...
    def state(self, finding_id: str) -> EvidenceState: ...
```

A transition is rejected if its guard fails. Rejections are audited, not thrown.

### 4.11 `RootCauseDeduper`

```python
@dataclass(frozen=True)
class RootCauseKey:
    host: str
    path: str
    parameter: str
    source_class: str
    sink: str
    technique_family: str
    execution_path: str

class RootCauseDeduper:
    def key(self, finding: Finding) -> RootCauseKey: ...
    def merge(self, new: Finding, existing: Sequence[Finding]) -> MergeResult: ...
```

**Merge policy**

- Same key + stronger evidence -> replace, keep `related_ids`.
- Same key + weaker evidence -> suppress, increment `duplicate_count`.
- Same key + different payload but same sink -> merge as variants.
- Different sink or different execution path -> keep separate.
- Uncertain -> keep both and label `possible_duplicate`.

### 4.12 `EvidenceStore`

```python
class EvidenceStore:
    def begin(self, finding: Finding) -> EvidenceHandle: ...
    def add(self, handle: EvidenceHandle, kind: str, data: bytes | str, *, filename: str) -> str: ...
    def finalize(self, handle: EvidenceHandle) -> EvidenceManifest: ...
```

**Guarantees**

- Paths are derived from `finding_id` and sanitized; no user-controlled path
  traversal.
- Every artifact is hashed and listed in `manifest.json`.
- Redaction happens before write.
- `finalize` is atomic: write to a temporary directory, then rename.
- A finding cannot be `CONFIRMED` without a finalized manifest.

### 4.13 `AuditLog`

```python
@dataclass
class AuditEvent:
    event_id: str
    run_id: str
    timestamp: str
    actor: str
    action: str
    target: str
    test_id: str
    decision: str
    reason: str
    prev_hash: str
    hash: str
```

`hash = sha256(canonical_json(event_without_hash))`. The first event uses
`prev_hash=""`. The run manifest stores the final hash and event count.

**Guarantees**

- Append-only; no update or delete API.
- One writer per run.
- A write failure warns once and records a coverage note.
- Verification walks the chain and reports the first broken link.

---

## 5. Integration sequence

```mermaid
sequenceDiagram
    participant C as CLI
    participant P as Policy
    participant B as Budget
    participant O as Orchestrator
    participant H as HTTP
    participant W as Browser
    participant E as Evaluator
    participant S as State
    participant R as Reporter

    C->>P: parse + validate
    P->>P: scope + authorization + mode
    P->>B: create budget
    P->>O: start run manifest
    O->>H: inventory requests
    O->>W: capability probe (once)
    loop prioritized points
        O->>B: try_charge
        O->>H: canary
        O->>E: assess E1
        alt viable
            O->>H: context probe
            O->>E: assess E2
            alt prequalified
                O->>B: charge browser
                O->>W: verify
                O->>E: assess E3
                O->>S: transition
            end
        end
    end
    O->>S: finalize
    O->>R: write report + coverage
```

---

## 6. Compatibility and versioning

| Surface | Versioning rule |
| --- | --- |
| State schema | `StateStore.SCHEMA`; bump on incompatible change; old checkpoints ignored with a warning. |
| Event schema | `schema_version` in every JSONL event; additive fields only within a version. |
| Finding schema | Additive fields only; `finding_id` remains stable for a key. |
| Report schema | Semantic version in `tool.version`; SARIF version fixed at 2.1.0. |
| Evidence manifest | `manifest_version`; artifact list is additive. |
| Module API | Internal only; no external compatibility guarantee yet. |

---

## 7. Contract acceptance checklist

- [ ] Every module has an input, output, failure mode, budget charge, and test.
- [ ] Every network call has a `test_id` and scope check.
- [ ] Every state transition emits an audit event.
- [ ] Every persisted artifact is redacted and hashed.
- [ ] Every loop has a bound.
- [ ] Every missing optional dependency yields a coverage note.
- [ ] No module returns `None` where a decision is required.
- [ ] `CancelledError` is never swallowed.
