# 10 — Validation and False Positives

Separating four different things that are routinely conflated: reflection,
context viability, execution, and impact.

## 1. The four claims

| Claim | Question | Evidence | Common error |
| --- | --- | --- | --- |
| Reflection | Did the bytes appear in the response? | Marker search | Calling it XSS |
| Context viability | Is the position one where valid syntax would execute? | Parser model + delimiter probes | Assuming any reflection is viable |
| Execution | Did a browser run the injected code? | Oracle with a unique signal | Assuming a callback or a dialog is execution |
| Impact | What can the executed code reach? | Bounded demonstration | Asserting cookie theft without showing it |

Each claim requires its own evidence. A finding may be true at one level and
false at the next.

## 2. Evidence levels, operationally

| Level | Test that establishes it | Test that does *not* establish it |
| --- | --- | --- |
| E0 | Input and potential sink identified | A tool's "candidate" label |
| E1 | Unique marker found in a response | Marker found in a header, log, or error string only |
| E2 | Context classified; delimiter probes show executable syntax survives | Reflection at a position that is inert (comment, textarea, JSON, encoded attribute) |
| E3 | Browser executes a unique marker attributable to the input | `alert()` from a browser extension; image fetch; console error |
| E4 | Execution performs a bounded action in the victim context | A payload that *could* perform an action |

## 3. False-positive catalogue

### 3.1 Reflection and context errors

| # | False positive | Why it happens | How to detect | Correct classification |
| --- | --- | --- | --- | --- |
| 1 | "XSS" from a reflected `<` | The character appears but is encoded or inert | Inspect surrounding bytes; probe with `<b>` and check the DOM | E1 |
| 2 | Reflection inside a comment | Comments are not parsed as markup | Locate the occurrence; check `<!--` before it | E1 |
| 3 | Reflection inside `<textarea>` / `<title>` | RCDATA does not parse tags | Check the parent element | E1 until the end tag is reached |
| 4 | Reflection inside a JS string | Quotes may not escape script data | Check whether `</script` works | E1/E2 |
| 5 | Reflection inside JSON | JSON is data, not HTML | Check `Content-Type` and whether the value is later sunk | E1 |
| 6 | Reflection inside an attribute with encoded quotes | Entity encoding prevents break-out | Check whether a literal quote survives | E1 |
| 7 | Reflection in a response header only | Headers are not parsed as HTML | Check whether the body contains it | E1 (unless a client sinks it) |
| 8 | Reflection in a debug/curl echo | The app echoes the request in a diagnostic block | Check the surrounding markup | E1 |
| 9 | Payload reflected but truncated | Length limit cuts the executable part | Compare lengths; locate the truncation | E1 |
| 10 | Context changed between requests | A/B test, cache, or personalisation | Repeat the request; use a stable session | Re-test |

### 3.2 Execution errors

| # | False positive | Why it happens | How to detect | Correct classification |
| --- | --- | --- | --- | --- |
| 11 | `alert()` fires from your own extension | The extension injects into every page | Fresh browser profile, no extensions | Not a finding |
| 12 | Dialog from a previous test | State persisted | Fresh context; unique marker | Not attributable |
| 13 | DOM marker present but not from your input | Another script writes the same text | Use a unique token; check the stack | E1/E2 |
| 14 | Console error interpreted as execution | Errors are not execution | Require a positive signal | Not a finding |
| 15 | Image callback treated as execution | Link preview/email scanner fetched it | Require a JS beacon | E1/E2 |
| 16 | OAST callback from a bot | Crawlers and scanners execute JS | Correlate with authenticated/interaction signals | Execution maybe, victim unproven |
| 17 | Payload executes in a sandboxed preview | The preview origin is isolated | Check origin, sandbox, and cookies | Low/no impact |
| 18 | Browser cached an old response | Stale evidence | Cache-bust; new context | Re-test |
| 19 | SPA did not hydrate | The sink never ran | Wait for network idle; check for the framework | Incomplete test |
| 20 | CSP report-only treated as enforcement | Report-only does not block | Check the header type | Report-only is not a defence; execution can still be real |

### 3.3 Attribution and impact errors

| # | False positive | Why it happens | How to detect | Correct classification |
| --- | --- | --- | --- | --- |
| 21 | Self-XSS reported as cross-user | Only the tester's input runs | Test delivery to a second account | Self-XSS |
| 22 | Stored value seen by tester only | No other viewer | Map the viewer role | Low impact |
| 23 | Prototype pollution reported as XSS | No gadget reaches a sink | Trace a gadget; verify execution | Prototype pollution |
| 24 | DOM clobbering reported as XSS | No sink uses the clobbered value | Trace use; verify execution | DOM clobbering |
| 25 | Open redirect reported as XSS | Navigation, not script | Check whether `javascript:` executes | Open redirect |
| 26 | SSTI reported as XSS | Server-side evaluation | Check where the expression evaluated | SSTI |
| 27 | "Account takeover" asserted from cookie access | Cookies may be `HttpOnly` or useless | Demonstrate a session action | Execution only |
| 28 | "Critical" from a payload that could exfiltrate | No exfiltration demonstrated | Bound the claim to what ran | E3, not E4 |

### 3.4 Tool and process errors

| # | False positive | Why it happens | How to detect |
| --- | --- | --- | --- |
| 29 | Scanner reports a WAF block page as vulnerable | The block page echoes the payload | Check status, body signature, and context |
| 30 | Scanner reports a 403 as "filtered = vulnerable" | Absence of evidence | Reproduce with a control |
| 31 | Deduplication hides a distinct sink | Same URL, different context | Compare context and stack |
| 32 | Report says "clean" after a crash | Failure not surfaced | Check the failure ledger |
| 33 | Scope drift via redirect | Redirect followed off-host | Check the final URL |
| 34 | Evidence contains another user's data | Response stored without redaction | Review the evidence pack |

## 4. Confirmation protocol

Three gates, in order. A finding must pass all three before it is reported as
XSS.

```mermaid
flowchart TD
    A["Candidate"] --> B{"Gate A<br/>Reproducible?"}
    B -- no --> R1["Reject / retest later"]
    B -- yes --> C{"Gate B<br/>Execution observed?"}
    C -- no --> R2["E1/E2 only<br/>not XSS"]
    C -- yes --> D{"Gate C<br/>Attributable and in victim context?"}
    D -- no --> R3["Self-XSS / bot / sandbox<br/>low or no impact"]
    D -- yes --> E["Report E3/E4"]
```

### Gate A — Reproducibility

| Check | Method | Pass condition |
| --- | --- | --- |
| Same request, fresh session | Replay in a clean browser/profile | Same result |
| Same input, different order | Repeat after other requests | Same result |
| No cache | Cache-busting parameter or header | Same result |
| Stable account state | Re-login | Same result |
| Independent client | Second tool or manual request | Same result |

If the result depends on a stale cache, a prior request, or a specific browser
extension, it is not reproducible.

### Gate B — Execution

| Check | Method | Pass condition |
| --- | --- | --- |
| Unique marker | Token in the injected code | Marker appears, attributable to the input |
| Positive signal | DOM write, console message, same-origin beacon | Signal is produced by the marker |
| Control | Same request with an inert value | No signal |
| Clean browser | No extensions, fresh profile | Signal persists |
| Policy check | CSP, Trusted Types, sandbox | Execution is not an artifact of a disabled control |

### Gate C — Attribution and context

| Check | Method | Pass condition |
| --- | --- | --- |
| Origin | Beacon/stack shows the target origin | Matches the vulnerable origin |
| Victim | Second controlled account or admin role | Execution occurs in that session |
| Delivery | Stored/reflected/blind path | The victim receives the input through the application |
| Impact boundary | Bounded action | Action is within the programme's rules |
| No third-party data | Review evidence | Only your data |

## 5. Control experiments

Controls are what turn an observation into evidence.

| Control | Purpose | Example |
| --- | --- | --- |
| Inert twin | Same structure, no executable syntax | `<b>kx7f3a91</b>` versus a script-capable proof |
| Different parameter | Rules out site-wide behaviour | Send the same marker in a parameter known to be safe |
| Different endpoint | Rules out a global template | Test a static page |
| Different account | Rules out self-XSS | Low-privilege account versus second account |
| Different browser | Rules out extensions | Fresh profile |
| Different time | Rules out cache | Immediate repeat versus delayed repeat |
| Different origin | Rules out cross-origin noise | Callback records origin/path |

A finding without a control is a hypothesis.

## 6. Execution oracle design

### 6.1 Signals and strength

| Signal | Strength | Why |
| --- | --- | --- |
| DOM write with a unique token | Strong | Directly attributable to injected code |
| Console message with a unique token | Strong | JavaScript ran |
| Same-origin `fetch` to a controlled endpoint | Strong | JavaScript ran and the origin is known |
| `performance.getEntries()` entry for a callback | Medium | Fetch occurred, but not necessarily from your code |
| Image request to a callback | Weak | Bots and scanners fetch images |
| `alert()` dialog | Medium | Can be blocked, obtrusive, or spoofed |
| Response body contains the payload | None | Reflection only |

### 6.2 Implementation rules

- The marker must be unique per verification and unpredictable.
- The marker must not encode user data.
- The oracle must run in a fresh context for each finding.
- The oracle must capture console, page errors, and network.
- The oracle must record the final URL and origin.
- The oracle must fail closed: no signal means no confirmation.

### 6.3 Browser hygiene

| Risk | Control |
| --- | --- |
| Extension-injected script | Fresh profile, no extensions |
| Cached page | Disable cache or cache-bust |
| Service worker | Bypass for network, or clear storage |
| Autofill | Disable |
| Existing session | Use a dedicated test account |
| Proxy rewriting | Verify with a second client |

## 7. Harmless proof rules

| Rule | Example |
| --- | --- |
| Write a marker, do not read data | `document.title = 'kx7f3a91'` |
| Callback carries only a nonce | `fetch('https://cb.test/p/<nonce>')` |
| No cookies, storage, or DOM exfiltration | Never `document.cookie` |
| No persistence beyond the test | Do not create scheduled jobs |
| No messages to real users | Use your own accounts |
| No destructive actions | No delete, pay, or privilege change |
| Clean up | Remove test content where possible |

## 8. Severity gating

Severity follows evidence, not payload vocabulary.

| State | Minimum severity | Reportable as |
| --- | --- | --- |
| Reflection only | Informational | Hardening note, not XSS |
| Context-viable, no execution | Informational | Candidate, not a finding |
| Execution, self only | Low | Self-XSS, with delivery caveat |
| Execution, another user | Medium–High | XSS, depends on actions available |
| Execution, admin/internal | High–Critical | XSS, depends on tenant/data scope |
| Execution with demonstrated sensitive action | Critical | XSS with impact |
| Defence blocked execution | Informational | Hardening observation |

Do not assign a CVSS score before the impact is known. The vector's
`Confidentiality`, `Integrity`, and `Availability` components must reflect what
was demonstrated, not what might be possible.

## 9. Rejection log

Keep a record of rejected candidates. It prevents re-testing and demonstrates
coverage.

```json
{
  "candidate": "https://app.test/search?q=",
  "evidence_level": "E1",
  "reflection": "HTML text, entity-encoded",
  "reason_rejected": "No delimiter survives; context not executable",
  "controls": ["<b> probe encoded", "baseline stable"],
  "next_action": "none",
  "tester": "…",
  "date": "2026-12-08"
}
```

## 10. Decision tree

```mermaid
flowchart TD
    A["Candidate"] --> B{"Marker reflected?"}
    B -- no --> C["Check stored/blind/DOM"]
    B -- yes --> D{"Executable context?"}
    D -- no --> E["Reject: E1"]
    D -- yes --> F{"Delimiter survives?"}
    F -- no --> E
    F -- yes --> G["E2"]
    G --> H{"Oracle executes?"}
    H -- no --> I{"CSP / sanitiser / browser block?"}
    I -- yes --> J["Defence held<br/>hardening note"]
    I -- no --> K["Re-check context;<br/>reject if no signal"]
    H -- yes --> L{"Attributable?"}
    L -- no --> M["Reject: extension/cache/other script"]
    L -- yes --> N{"Victim context?"}
    N -- self --> O["Self-XSS<br/>low"]
    N -- other --> P["E3 XSS"]
    P --> Q{"Impact demonstrated?"}
    Q -- yes --> R["E4"]
    Q -- no --> S["E3, bounded claim"]
```

## 11. Checklist

- [ ] Reflection distinguished from execution in every note.
- [ ] Each occurrence classified; inert regions excluded.
- [ ] Delimiter probes paired with controls.
- [ ] E2 established before payload synthesis.
- [ ] Oracle uses a unique, harmless marker.
- [ ] Fresh browser context; no extensions; cache controlled.
- [ ] Control request with an inert value produces no signal.
- [ ] Callback signals classified (JS vs image).
- [ ] Bot/scanner noise excluded.
- [ ] Second account used for cross-user claims.
- [ ] Impact bounded to what was demonstrated.
- [ ] Rejected candidates logged with a reason.
- [ ] Evidence redacted; no third-party data.
- [ ] Severity matches the evidence level.

## 12. Citations

- OWASP WSTG, reflected XSS:
  <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting>
- OWASP WSTG, DOM-based XSS:
  <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting_Flaws>
- PortSwigger, XSS contexts:
  <https://portswigger.net/web-security/cross-site-scripting/contexts>
- PortSwigger, blind XSS testing:
  <https://portswigger.net/burp/documentation/desktop/testing-workflow/vulnerabilities/input-validation/xss/testing-for-blind-xss>
- MDN, XSS attacks:
  <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/XSS>
- W3C CSP Level 3:
  <https://www.w3.org/TR/CSP3/>
- Chrome, Trusted Types:
  <https://developer.chrome.com/docs/modern-web-guidance/guides/security/trusted-types>
