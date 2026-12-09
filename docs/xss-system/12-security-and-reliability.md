# 12. Security and Reliability Requirements

**Status:** Design, grounded in existing controls.
**Scope:** requirements for the scanner itself. This does not authorize scanning
any target; authorization is an operator responsibility.

---

## 1. Security posture

The scanner is a security tool that handles hostile inputs (target responses,
browser DOM, callback payloads) and sensitive inputs (credentials, auth state).
It must be safe to run against an authorized target without becoming an attack
vector against the operator, the target's neighbours, or the report audience.

### 1.1 Trust boundaries

| Boundary | Untrusted | Control |
| --- | --- | --- |
| Target HTTP response | body, headers, status, redirects | parse defensively; cap size; no eval; scope-check redirects |
| Target browser DOM/JS | page scripts can tamper with globals | prefer CDP/dialog evidence; treat telemetry as corroborating |
| OOB callback | headers, body, source IP, path | redact; classify; never execute; store excerpt only |
| Third-party recon data | URLs, subdomains, archived content | normalize; scope-check; dedupe |
| External tool output | subprocess stdout/stderr | parse as data; no shell interpolation |
| CLI/config/input files | paths, URLs, regexes | validate; canonicalize; reject credentials in URL |
| Report consumer | opens HTML/JSON/SARIF | escape output; no active content in evidence excerpts |

---

## 2. Scope and authorization

### 2.1 Requirements

| ID | Requirement | Current | Status |
| --- | --- | --- | --- |
| SR-SCOPE-1 | Every outbound HTTP request is checked against `Scope` before send. | `HttpEngine` checks + redirect checks | **Present** |
| SR-SCOPE-2 | Every browser navigation and subresource is checked. | `BrowserEngine` BiDi guard; Playwright route guard | **Present** |
| SR-SCOPE-3 | Redirects cannot escape scope, downgrade scheme, or cross ports unless explicitly allowed. | `Scope.allows_redirect_target` | **Present** |
| SR-SCOPE-4 | Out-of-scope attempts are counted and audited. | `scope_blocked_requests`, state counter | **Present/Partial** |
| SR-SCOPE-5 | Include/exclude patterns are first-class. | `Scope(include, exclude)` | **Present** |
| SR-SCOPE-6 | The run records an authorization reference. | None | **Gap** |
| SR-SCOPE-7 | `--doctor`/local tooling cannot be used to imply authorization. | N/A | **Design rule** |

### 2.2 Default scope policy

- Same host only unless `--allow-subdomains`.
- Same port only unless `--allow-cross-port`.
- Same scheme; no `https -> http` downgrade unless `--allow-scheme-downgrade`.
- No implicit credential forwarding across origins.
- Exclusions win over inclusions.

### 2.3 Destructive-action policy

| Action | Default | Requirement |
| --- | --- | --- |
| GET/HEAD crawl | Allowed | Bounded by budget. |
| Benign canary GET | Allowed | Unique marker. |
| POST form probe | Allowed only when enabled/safe | Prefer non-state-changing targets. |
| PUT/PATCH/DELETE | Blocked | Require explicit opt-in + program allowance. |
| File upload | Blocked | Explicit opt-in; no active payload. |
| Logout/delete/admin paths | Excluded | Configurable deny list. |
| Stored XSS injection | Explicit | Must have cleanup/expiry plan. |

The design should add `--allow-state-changing` (default off) and a default deny
list for destructive paths.

---

## 3. Credential handling

### 3.1 Requirements

| ID | Requirement | Current | Status |
| --- | --- | --- | --- |
| SR-CRED-1 | Credentials are never logged. | Redaction in evidence; console avoids bodies | **Partial** |
| SR-CRED-2 | Credentials are never written to reports/evidence. | `redact_headers`, `redact_body`, `request_to_dict` | **Present** |
| SR-CRED-3 | Auth state files are read, not copied into reports. | `--auth-state` path referenced | **Present** |
| SR-CRED-4 | URLs with embedded credentials are rejected or scrubbed. | Scope/normalization should reject | **Gap** |
| SR-CRED-5 | Cross-origin redirects strip `Authorization` and cookies. | HttpEngine redirect handling | **Present** (verify by test) |
| SR-CRED-6 | OOB callbacks do not store raw auth material. | `parse_oob_context` redacts | **Present** |
| SR-CRED-7 | Replay uses env vars / operator-supplied auth, not embedded secrets. | Replay uses stored request; needs explicit env model | **Gap** |
| SR-CRED-8 | Evidence bundles are owner-only. | Not enforced explicitly | **Gap** |

### 3.2 Sensitive data classes

Never persist:

- passwords, API keys, bearer tokens, session cookies, CSRF tokens;
- `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` values;
- private keys, OAuth tokens, signing secrets;
- real user PII encountered on pages.

May persist (redacted where needed):

- injected parameter value and marker (proof);
- header names;
- cookie names without values;
- URL path/query structure with sensitive values redacted;
- response excerpt around marker.

### 3.3 Redaction rules

Redaction is applied before persistence and before hashing. The existing
`SENSITIVE_HEADER_RE` and `SENSITIVE_KEY_RE` are the baseline. Add tests for:

- `X-Api-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-Session-Token`;
- JSON keys containing `token`, `session`, `auth`, `password`, `secret`;
- form fields with the same names;
- cookie values in `Cookie` and `Set-Cookie`;
- query params like `token=`, `session=`, `key=`.

---

## 4. Network safety and reliability

### 4.1 HTTP controls

| Control | Default / current | Requirement |
| --- | --- | --- |
| Timeout | `--timeout 20` | Always set; no infinite wait. |
| Retries | `--retries 2` | Bounded; idempotent methods only by default. |
| Concurrency | `--concurrency 16`, per-host 4 | Bounded semaphores. |
| Rate limit | `--rate-limit 0` (unlimited) | **Gap**: make finite default; explicit unlimited opt-in. |
| Max response bytes | `--max-response-bytes 5MB` | Hard cap; mark truncated. |
| Redirects | followed with scope checks | Re-check every hop; cap hop count. |
| TLS verify | on by default | `--insecure` explicit and audited. |
| Proxy | optional | Scope still enforced; credentials not leaked. |
| User-Agent | configurable | Identify as authorized scanner when appropriate. |

### 4.2 Backoff and circuit breaking

| Condition | Response |
| --- | --- |
| 429 | Honor `Retry-After`; back off host. |
| 5xx burst | Exponential backoff with jitter; circuit-open after threshold. |
| Timeout burst | Reduce rate; mark host degraded. |
| Connection errors | Bounded retry; then fail host. |
| WAF block | Stop escalating payloads; mark `needs_review/blocked`; do not auto-evade. |

`SmartRateLimiter` exists (`analysis/rate_limit.py`) but is not the same as a
scan-wide budget. Both are needed: rate limiter controls pace; budget controls
total work.

### 4.3 DNS/TLS failures

- No crash on DNS failure; record as endpoint failure.
- TLS errors are surfaced; `--insecure` is opt-in and recorded in manifest.
- Certificate details may be logged for debugging but not treated as findings.

---

## 5. Browser safety and reliability

| ID | Requirement | Current | Status |
| --- | --- | --- | --- |
| SR-BROW-1 | Browser is optional; HTTP-only mode works. | `--no-browser` | **Present** |
| SR-BROW-2 | Navigation/subresources are scope-guarded. | Selenium BiDi + Playwright route | **Present** |
| SR-BROW-3 | Worker count is capped. | `MAX_CONCURRENT_WORKERS = 8` | **Present** |
| SR-BROW-4 | Workers recycle after navigation budget. | `recycle_after = 90` | **Present** |
| SR-BROW-5 | Crashed workers are replaced; repeated crashes disable pool. | Replace exists; disable-after-threshold designed | **Partial** |
| SR-BROW-6 | Browser temp profiles are cleaned up. | Pool cleanup | **Present/verify** |
| SR-BROW-7 | No persistent profile reuse across unrelated runs unless explicit. | Fresh context | **Design** |
| SR-BROW-8 | Dialogs are drained before worker reuse. | `_drain_dialog_sync` / Playwright handler | **Present** |
| SR-BROW-9 | Launch probe verifies real capability. | Doctor imports only | **Gap** |
| SR-BROW-10 | Headless/GUI mode is explicit. | `--gui` / `--auto-gui` | **Present** |

### 5.1 Browser failure modes

| Failure | Required behaviour |
| --- | --- |
| Driver missing | Warn, disable browser, continue HTTP-only. |
| Binary missing (Playwright) | Warn with install command; disable that backend. |
| Launch timeout | Disable worker; coverage note. |
| Navigation hang | Timeout, recycle worker. |
| Dialog loop | Dismiss/accept; cap. |
| OOM/crash | Recycle; after threshold disable pool. |

Never spin up infinite replacement workers.

---

## 6. State, storage, and crash safety

### 6.1 Requirements

| ID | Requirement | Current | Status |
| --- | --- | --- | --- |
| SR-STATE-1 | Checkpoints are atomic. | `StateStore` writes tmp then replaces | **Present** |
| SR-STATE-2 | Corrupt/old schema state is ignored safely. | schema/version check | **Present** |
| SR-STATE-3 | Resume skips completed URLs. | URL status map | **Present** |
| SR-STATE-4 | Findings persist incrementally. | debounced save | **Present** |
| SR-STATE-5 | State dir is configurable. | `--state-dir` | **Present** |
| SR-STATE-6 | No secrets in state. | needs audit | **Gap** |
| SR-STATE-7 | Evidence writes are atomic. | designed | **Gap** |
| SR-STATE-8 | State/log permissions are restrictive. | not enforced | **Gap** |

### 6.2 Disk and filesystem

- Handle `OSError`/disk full on write: warn, keep in-memory state, do not crash
  the scan loop.
- Sanitize filenames (`finding_id` is hex; never use raw URL/path as filename).
- Use `Path` joins, not string concatenation.
- Do not follow symlinks when writing evidence inside the state dir.

---

## 7. Auditability

### 7.1 Requirements

| ID | Requirement | Current | Status |
| --- | --- | --- | --- |
| SR-AUD-1 | Scan lifecycle events are recorded. | `Console.event` JSONL | **Present** |
| SR-AUD-2 | Events have schema version and timestamp. | Present | **Present** |
| SR-AUD-3 | Event write failure is surfaced once. | `_events_error_reported` | **Present** |
| SR-AUD-4 | Events are hash-chained. | No | **Gap** |
| SR-AUD-5 | Scope denials are audited. | Partial | **Gap** |
| SR-AUD-6 | Budget denials are audited. | No budget ledger | **Gap** |
| SR-AUD-7 | Finding state transitions are audited. | No state machine | **Gap** |
| SR-AUD-8 | Final report includes audit hash/count. | No | **Gap** |

### 7.2 Minimum audit events

`run.start`, `run.end`, `policy.loaded`, `scope.denied`, `budget.denied`,
`request.sent`, `response.received`, `browser.blocked`, `finding.transition`,
`evidence.finalized`, `report.written`, `error`.

Audit logs must not contain secrets. They may contain URL hosts/paths, test IDs,
hashes, and reasons.

---

## 8. Parsing and hostile-input handling

Target-controlled data is hostile.

| Input | Risk | Control |
| --- | --- | --- |
| HTML | parser bugs, huge DOM | BeautifulSoup/lxml parse; cap size; no script execution in parser |
| JS | regex/parser DoS, huge files | size cap; timeout/fallback; CST optional |
| JSON | deep nesting/big payloads | size cap; safe parser |
| Headers | injection into logs/reports | sanitize/control chars; redact |
| URLs | credential leak, SSRF-like escape | canonicalize; scope-check; reject userinfo |
| Filenames/params | path traversal/log injection | sanitize; never use as raw path |
| OOB payload | log forging, secrets | store excerpt; redact; no execution |
| Report HTML | XSS in report viewer | escape evidence excerpts; no raw active payload rendering |

Do not use `shell=True`. Do not build shell commands from target data.
`build_curl` must quote/escape correctly.

---

## 9. Dependency and supply-chain hygiene

| Requirement | Action |
| --- | --- |
| Supported Python versions are explicit and tested. | `>=3.11` recommended; CI matrix. |
| Dependency resolver output is reproducible. | lock/constraints + CI `pip freeze` artifact. |
| Optional deps fail clearly. | doctor + coverage notes. |
| No broken requirements. | `pip check` in CI. |
| Security updates monitored. | scheduled dependency audit. |
| Minimal runtime deps. | keep core small; optional extras for browser/OOB/AST/redis. |
| No telemetry/exfiltration in scanner. | no phone-home; only target-authorized requests. |

---

## 10. Operational reliability requirements

| ID | Requirement | Verification |
| --- | --- | --- |
| SR-REL-1 | One detector failure does not abort the scan. | fault-injection test |
| SR-REL-2 | Cancellation leaves a resumable checkpoint. | interrupt test |
| SR-REL-3 | Partial reports are written on budget exhaustion. | integration test |
| SR-REL-4 | Browser unavailability degrades to HTTP-only with note. | integration test |
| SR-REL-5 | OOB unavailability disables blind confirmation only. | integration test |
| SR-REL-6 | No unbounded queue/file/memory growth. | caps + guardrail tests |
| SR-REL-7 | Logs are structured and machine-readable. | JSONL schema tests |
| SR-REL-8 | Exit code reflects policy (`--fail-on`), not mere finding presence unless configured. | CLI tests |
| SR-REL-9 | Re-run with same seed is deterministic in IDs/ordering. | determinism test |
| SR-REL-10 | All supported modes state their coverage limits. | report snapshot tests |

---

## 11. Secure defaults

| Default | Value | Why |
| --- | --- | --- |
| TLS verification | On | Avoid silent MITM. |
| Browser verification | On (`--confirm auto`) but optional | Better evidence. |
| Redirect scope | Same scheme/host/port | Prevent escape. |
| Credentials across origins | Stripped | Prevent leak. |
| Rate limit | Should be finite (design recommendation) | Prevent accidental overload. |
| Concurrency | Bounded (16/4) | Prevent local/remote exhaustion. |
| Max response bytes | 5 MB | Prevent memory abuse. |
| State-changing methods | Restricted | Prevent damage. |
| Report redaction | On | Prevent secret leakage. |
| Payload max per point | 6 | Prevent spray. |

---

## 12. Incident/bug handling

If a security issue is found in the scanner itself:

1. Treat as a scanner vulnerability, not a scan finding.
2. Do not include live target secrets in the bug report.
3. Add a regression test.
4. Fix redaction/scope/budget bugs before detection features.
5. Record in `SECURITY.md`/CHANGELOG as appropriate.

---

## 13. Acceptance criteria

1. No out-of-scope HTTP or browser request is issued.
2. No live credential appears in logs, reports, bundles, or audit events.
3. A missing optional dependency produces a clear warning and coverage note.
4. A detector/browser/OOB failure does not produce a clean "no findings" result
   without a limitation.
5. Interruptions preserve resumable state.
6. Budget exhaustion stops work cleanly and writes a partial report.
7. Audit log verifies end-to-end.
8. Response/body/DOM sizes are capped.
9. All file writes are atomic or safely recoverable.
10. The scanner can be run in HTTP-only mode with explicit, honest coverage.
