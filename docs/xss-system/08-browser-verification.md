# 08. Browser Verification Design

**Status:** Design plus verified smoke results from this stage.
**Purpose:** Turn a context-viable candidate (E2) into attributable execution
evidence (E3), reproducibly, without the browser becoming a discovery shotgun.

---

## 1. What the browser is for

The browser answers exactly one question:

> Did this specific marker execute as script in this specific response?

It does not answer:

- whether the input is interesting (HTTP does that),
- whether the sink exists (static analysis does that),
- whether an attacker can reach a victim (impact analysis does that).

A browser run that executes nothing is a valid, useful negative result. It is not
a failure of the scanner.

---

## 2. Verified backend status

These results were produced in this design stage on Windows with Python 3.13.14.

| Backend | Launch | Navigate `data:` | `execute_script("1+1")` | Version | Time | Status |
| --- | --- | --- | --- | --- | --- | --- |
| Selenium + Firefox (headless) | Yes | Yes | `2` | 161.0.1 | 8.77 s | **Verified** |
| Selenium + Chrome (headless) | Yes | Yes | `2` | 158.0.8127.108 | < 10 s | **Verified** |
| Playwright Chromium | Fails | — | — | package 1.65.2 | — | **Gap**: browser binary missing |

Playwright error:

```text
Executable doesn't exist at
C:\Users\Acer\AppData\Local\ms-playwright\chromium_headless_shell-1255\
chrome-headless-shell-win64\chrome-headless-shell.exe
```

Fix: `playwright install chromium` (and `--with-deps` on Linux). Until that is
done, **Playwright reliability must not be claimed**, even though the Python
package imports and `--doctor` reports it OK.

### 2.1 The doctor bug this exposes

`xoxss --doctor` currently reports:

```text
ok  playwright  --browser playwright
```

It checks importability, not launchability. A user can therefore believe
Playwright is ready when every verification will fail. The design replaces the
import check with a **launch probe** (see §4).

---

## 3. Backend routing (current behaviour)

`XSSScanner._browser_factory` selects the engine:

| Requested `--browser` | Auth state | Engine | Reason |
| --- | --- | --- | --- |
| `firefox` (default) | No | Selenium `BrowserEngine` | Default; BiDi scope guard works. |
| `firefox` | Yes | Playwright | Storage state support. |
| `chrome` / `chromium` / `edge` | Any | Playwright | Selenium Chromium BiDi request continuation is unreliable for scope enforcement. |
| `playwright` | Any | Playwright | Explicit. |

This routing is deliberate and correct: **scope enforcement outranks backend
preference.** A browser that cannot reliably cancel an out-of-scope subresource
must not be used on an authorized engagement.

---

## 4. Capability probe (designed)

The probe runs once per run and its result is stored in the manifest and coverage
report.

```python
@dataclass
class BrowserCapability:
    backend: str            # selenium-firefox | selenium-chrome | playwright-chromium
    version: str
    headless: bool
    can_launch: bool
    can_navigate: bool
    can_evaluate: bool
    can_collect: bool
    can_dialog: bool
    early_injection: bool
    scope_interception: bool
    launch_ms: int
    error: str = ""
```

Probe sequence:

1. Launch with the configured binary/options.
2. Navigate to `data:text/html,<div id="p">ok</div>`.
3. Evaluate `1+1` and require `2`.
4. Trigger `alert("probe")` injected via the same instrumentation path used for
   real tests; collect it as a dialog.
5. Navigate to an out-of-scope `data:`/loopback URL and verify it is blocked when
   a scope guard is configured.
6. Record version, timing, and every capability flag.
7. Close the probe browser.

**Pass rule:** `can_launch and can_navigate and can_evaluate and can_collect`.
Dialog and early-injection failures degrade specific evidence channels but do not
disable the browser.

---

## 5. Instrumentation layers

| Layer | What it records | Backend support | Trust |
| --- | --- | --- | --- |
| `window.__xoxss_verify(token)` | Explicit execution proof from a payload. | Both | **High** (payload-controlled). |
| Dialog interception | `alert`/`confirm`/`prompt` text containing the token. | Both | **High**. |
| `window.__xoxss_hits` | JS marker pushes. | Both | Medium (page can tamper). |
| Sink hooks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `Function`, `setTimeout`, `setInterval`, `setAttribute`, `srcdoc`, storage) | Sink, value, caller stack, script provenance, `executed` flag. | Both | Medium-high; `executed` distinguishes sink write from execution. |
| Console errors | JS errors, CSP violations. | Selenium partially; Playwright event. | Low; never execution. |
| Network requests | Navigation/XHR/fetch URLs and POST bodies. | Playwright; Selenium BiDi limited. | Medium for discovery, not execution. |
| DOM snapshot | Post-parse HTML. | Both | Medium; proves state, not execution. |
| Screenshot | Visual proof for humans. | Both | Corroborating. |

`match_token` already implements the correct rule:

- `verifications`, `hits`, `alerts`, `dialogs` → `executed = yes`.
- `sinks` → `executed = yes` **only if** `item["executed"]` is true.
- `errors` → channel only; never `executed`.
- `in_dom` is recorded separately.

Preserve this. A token in `html` is not execution.

### 5.1 Early vs late injection (real gap)

| Backend | Injection point | Consequence |
| --- | --- | --- |
| Playwright | `context.add_init_script(HOOK_JS)` before navigation. | Catches parse-time execution. |
| Selenium Chrome | CDP `Page.addScriptToEvaluateOnNewDocument`. | Catches parse-time execution. |
| Selenium Firefox | `driver.execute_script(HOOK_JS)` **after** `driver.get()`. | **Misses script that runs during initial parse**, and can miss a dialog that fires before the hook is installed. |

The default backend is Selenium Firefox. That means the default path has the
weakest early-execution coverage.

**Mitigations, in order of preference:**

1. Make Playwright the default once its browser install is provisioned and
   verified; it already owns early injection and request interception.
2. If Selenium Firefox must remain default, install the hook through BiDi
   preload scripts before navigation.
3. At minimum, treat "no signal" on Selenium Firefox as `inconclusive` rather
   than `rejected` when the payload is an inline script that could run at parse
   time.

Do not hide this behind a generic "browser verified" label.

---

## 6. Verification protocol

### 6.1 Preconditions

- Candidate is E2 with a recorded `test_id` and marker.
- Target URL is in scope.
- A worker is leased from the pool.
- A clean context is guaranteed (no prior cookies/cache), except the explicit
  auth state for authenticated tests.

### 6.2 Sequence

```mermaid
sequenceDiagram
    participant O as Oracle
    participant P as BrowserPool
    participant W as Worker
    participant T as Target
    participant E as Evaluator

    O->>P: lease (charge browser seconds)
    P-->>O: clean worker
    O->>W: install instrumentation (engine-specific)
    O->>W: clear telemetry
    O->>W: navigate(poc_url)
    W->>T: request
    T-->>W: document
    W-->>W: hooks fire, dialogs captured, sinks recorded
    O->>W: wait for load + bounded hydration
    O->>W: collect()
    W-->>O: DOM, hits, alerts, dialogs, sinks, errors, requests
    O->>E: match_token(telemetry, marker)
    E-->>O: verdict CONFIRMED / POTENTIAL + channel
    O->>W: screenshot (if E3)
    O->>P: release / recycle
```

### 6.3 Wait policy

| Event | Wait | Cap |
| --- | --- | --- |
| `readyState` complete | 100 ms polling | `min(10, page_timeout)` |
| Network idle (Playwright) | 500 ms quiet | 5 s |
| Hydration / delayed sink | 2.5 s poll via `check_token` | 2.5 s |
| Dialog | captured during collect | 1 drain |

Do not wait a fixed 10 seconds for every page. The current `check_token` default
of 2.5 s is reasonable; make it configurable for slow SPAs.

### 6.4 Verdict mapping

| Condition | Verdict | Evidence |
| --- | --- | --- |
| `window.__xoxss_verify` contains marker | CONFIRMED | E3 |
| Dialog contains marker | CONFIRMED | E3 |
| CDP status `confirmed_execution` | CONFIRMED | E3 |
| Sink entry with `executed: true` and marker | CONFIRMED | E3 |
| Marker only in DOM / sink without `executed` | POTENTIAL | E2 |
| Marker only in console error | POTENTIAL | E1 |
| No marker anywhere | POTENTIAL (not observed) | E1 |

A single CONFIRMED verdict is `execution_observed`, not `confirmed`. The state
machine requires a second clean-context run and a finalized evidence bundle.

---

## 7. Clean-context guarantees

| Guarantee | Implementation requirement |
| --- | --- |
| No prior cookies | Fresh context per verification, or explicit clear. |
| No prior cache | Cache disabled or fresh profile. |
| No prior storage | Clear `localStorage`/`sessionStorage`/IndexedDB. |
| No prior DOM | New page/navigation. |
| No extension noise | Fresh profile with no extensions (headless is usually clean). |
| Auth only when intended | `auth_state` is explicit and recorded. |

A verification that reuses a dirty context is not a clean replay. It may still
be evidence, but it cannot be the confirming run.

---

## 8. Scope enforcement in the browser

| Backend | Mechanism | Failure mode |
| --- | --- | --- |
| Selenium Firefox | WebDriver BiDi `network.add_request_handler` cancels out-of-scope requests. | If BiDi is unavailable, browser verification is disabled (fail closed). |
| Playwright | `context.route("**/*")` aborts out-of-scope URLs. | Route errors must not silently allow. |
| Selenium Chromium | Not supported reliably; routed to Playwright. | — |

Rules:

1. The top-level navigation is scope-checked **before** `get()`/`goto()`.
2. Every subresource passes the same `url_allowed`.
3. Blocked requests increment `scope_blocked_requests` and are audited.
4. A redirect to an out-of-scope host is blocked at the next hop.
5. Credentials are never attached to an out-of-scope origin.

---

## 9. Worker lifecycle and reliability

Current pool behaviour:

- `MAX_CONCURRENT_WORKERS = 8`.
- Default size 1.
- Recycle after 90 navigations.
- A dead worker is discarded and replaced.
- Browser seconds should be charged around the lease.

Design additions:

| Concern | Rule |
| --- | --- |
| Crash | Replace worker; after two consecutive failures, mark `BrowserUnavailable`. |
| Hang | Per-navigation timeout; kill and replace on timeout. |
| Memory | Recycle after `recycle_after` navigations and after a large DOM. |
| Dialog left open | Always drain/accept/dismiss before release. |
| Page leak | Close the page/context on release. |
| Auth drift | Refresh auth state on a schedule; detect login redirect. |
| Determinism | Record backend, version, viewport, user agent, and auth mode. |

A browser that cannot be made reliable must be reported as unavailable, not
retried forever. Verification failures are coverage notes.

---

## 10. False-positive controls specific to the browser

| Risk | Control |
| --- | --- |
| Extension injected the marker | Fresh profile; no extensions; compare against control page. |
| Cached old response | Cache-bust; fresh context; disable service workers. |
| SPA had not hydrated | Wait for network idle + bounded poll. |
| Page echoes the marker in text | Require a dialog/verify/sink-executed channel. |
| Page's own script generates a similar token | Marker is unique and random per test. |
| CSP blocked the script | Record violation; verdict POTENTIAL, reason `csp`. |
| Trusted Types rejected the sink | Record TypeError; verdict POTENTIAL, reason `trusted_types`. |
| Sanitizer neutralised payload | Post-parse DOM check; no executable construct → POTENTIAL. |
| Alert suppressed by driver | Do not rely on `switch_to.alert` alone; use telemetry. |
| Bot/headless detection changed behaviour | Record UA and headless flag; note as a limitation. |

---

## 11. Determinism and reproducibility

A replay must be reproducible from stored data:

| Input | Stored in |
| --- | --- |
| PoC URL or form + field + value | Finding and evidence bundle. |
| Marker | Test record. |
| Backend + version | Run manifest. |
| Viewport / UA / headless | Run manifest. |
| Auth mode / state reference | Manifest (never the secret itself). |
| Timeout / wait profile | Manifest. |
| Screenshot + DOM + console | Evidence bundle with hashes. |

`xoxss/replay.py` already re-issues one finding and re-verifies it. The design
extends the report to include everything needed for `--replay` to work from the
report alone.

---

## 12. Failure taxonomy

| Failure | Meaning | Correct state |
| --- | --- | --- |
| Launch failed | No browser | Coverage note; E3 impossible. |
| Navigation timeout | Target slow/unreachable | `inconclusive`, retry once. |
| Driver crash | Infrastructure | Replace; if repeated, unavailable. |
| Scope block | Out-of-scope subresource | Expected; audit; not a finding. |
| No telemetry | Hook not installed / page replaced document | `inconclusive`, not rejected. |
| CSP block | Defence held | `needs_review`. |
| Trusted Types block | Defence held | `needs_review`. |
| Dialog not captured | Driver limitation | Use telemetry; if all channels silent, `inconclusive`. |
| Auth redirect to login | Session expired | Coverage note; do not confirm. |

The distinction between **"executed and failed"** and **"could not observe"** is
the difference between a rejection and a coverage gap. Never blur it.

---

## 13. Acceptance criteria

1. `--doctor` launch-probes each configured browser backend and reports the real
   binary status.
2. Playwright is not described as working until `playwright install` has run and
   the capability probe passes.
3. Every verification records backend, version, headless flag, and auth mode.
4. `match_token` remains the single decision function for token attribution.
5. Sink records without `executed: true` never promote a finding.
6. Console errors never promote a finding.
7. A clean-context replay is required before `confirmed`.
8. Scope is enforced for top-level and subresource requests on every backend.
9. The Selenium Firefox late-injection gap is documented in coverage and, when
   relevant, downgrades "no signal" to `inconclusive`.
10. A browser crash produces a coverage note and a bounded retry, never an
    infinite loop.
