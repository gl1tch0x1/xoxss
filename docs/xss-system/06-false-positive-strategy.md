# 06. False-Positive Handling Strategy

**Status:** Design, extending the research programme's validation catalogue.
**Rule:** A false positive is not "a finding I dislike." It is a claim whose
evidence does not support its label.

---

## 1. Three definitions

| Term | Definition | Maximum evidence |
| --- | --- | --- |
| Reflection | The sent bytes (or a decoded equivalent) appear in a response. | E1 |
| Execution | A browser runs script attributable to the test marker. | E3 |
| Impact | The execution crosses a meaningful boundary (origin, role, viewer). | E4 |

Most false positives come from collapsing these three into one. The scanner must
keep them separate in data and in prose.

---

## 2. Confirmation gates

A finding is `confirmed` only if all five gates pass.

```mermaid
flowchart LR
    A[Attribution] --> B[Context]
    B --> C[Execution]
    C --> D[Reproducibility]
    D --> E[Scope and safety]
    E --> F[Confirmed]
    A -->|fail| R[Rejected / review]
    B -->|fail| R
    C -->|fail| R
    D -->|fail| R
    E -->|fail| R
```

### Gate 1: Attribution

- The marker is unique to this test.
- It was absent from the baseline.
- It is not a generic word (`alert`, `javascript`, `xss`).
- It is not produced by another script or a cached response.
- The request that produced it is recorded and redacted.

### Gate 2: Context

- The marker lands in a context that can execute.
- The required delimiters survive **raw**, not entity-encoded.
- The response MIME type is an executable document.
- The reflection is not in an inert zone unless the payload breaks out.
- A sanitizer did not strip the executable part.

### Gate 3: Execution

- A browser observes one of:
  - `window.__xoxss_verify(marker)`,
  - a dialog containing the marker,
  - a CDP sink record with `executed: true`,
  - a JS beacon (fetch/XHR) carrying the marker.
- A DOM marker alone is not execution.
- A console error alone is not execution.

### Gate 4: Reproducibility

- A fresh context repeats the execution with the same marker.
- The payload and URL are recorded.
- The browser version and viewport are recorded.
- A one-off execution is `needs_review`, not `confirmed`.

### Gate 5: Scope and safety

- The target is in scope.
- The method is allowed.
- No real user data was read or modified.
- The proof uses a harmless marker.
- The evidence is redacted.

---

## 3. False-positive taxonomy

| # | False positive | Why it happens | Detection | Correct classification |
| --- | --- | --- | --- | --- |
| 1 | Reflection reported as XSS | Reflection is necessary but not sufficient | Check context + execution | E1 |
| 2 | Entity-encoded reflection | `&lt;` looks like `<` in a browser view | Compare raw bytes; entity origin | E1, inert |
| 3 | Inert `<textarea>` | Marker inside a text-only element | `inert_zone` check | E1, inert |
| 4 | HTML comment reflection | Comment content is not parsed as markup | Comment/`-->` check | E1, inert |
| 5 | `<template>`/CDATA/meta dead zone | Content is not rendered | Dead-zone detection | E1, inert |
| 6 | Sanitizer strips payload | Marker survives, delimiters do not | Delimiter survival | E1 |
| 7 | CSP blocks execution | Inline script is refused | Console CSP violation; no dialog | E2 / defence held |
| 8 | Trusted Types blocks sink | `innerHTML` assignment rejected | Console TypeError/Trusted Types | E2 / defence held |
| 9 | `text/plain` reflection | Browser shows text, not markup | MIME check | E1 |
| 10 | JSON response reflection | JSON is not HTML | Content-type + context | E1 |
| 11 | `Content-Disposition: attachment` | Browser downloads, does not render | Header check | E1 |
| 12 | Sandboxed iframe | Scripts disabled by `sandbox` | Frame attributes | Low/no impact |
| 13 | Marker from another script | Page writes the same token | Unique marker + baseline | Not attributable |
| 14 | Cached old response | Stale evidence | Cache-bust; new context | Re-test |
| 15 | SPA did not hydrate | Sink never ran | Wait for network idle | Incomplete test |
| 16 | Console error treated as execution | Errors are not execution | Require positive signal | Not a finding |
| 17 | `<img>` callback treated as execution | Image fetch proves parsing, not script | Callback class | E1/E2 |
| 18 | DNS callback treated as execution | DNS proves resolution only | Callback class | E1 |
| 19 | Link preview fetched the payload | Bot/crawler executed or fetched | UA/IP/timing/attribution | Not victim execution |
| 20 | Email scanner fetched the payload | Security gateway behavior | UA/IP/headers | Not victim execution |
| 21 | CSP report-only treated as enforcement | Report-only does not block | Header type | Execution may be real |
| 22 | Browser extension injected the marker | Extension modifies DOM | Fresh profile; disable extensions | Not target XSS |
| 23 | Password manager/autofill | Browser modifies fields | Fresh profile; no autofill | Not XSS |
| 24 | Self-XSS | Only the tester's input runs | Second-account delivery | Self-XSS |
| 25 | Stored value with no viewer | Nobody else sees it | Viewer role map | Low impact |
| 26 | Second-order not persisted | Value vanished before viewer | Re-read persistence | E1 |
| 27 | Prototype pollution without gadget | No sink consumes the polluted value | Trace gadget | Prototype pollution |
| 28 | DOM clobbering without sink | Clobbered value unused | Trace use | DOM clobbering |
| 29 | CSS injection | CSS is not script | Sink type | CSS injection |
| 30 | Dangling markup | Captures data, not script | Sink type | Dangling markup |
| 31 | SSTI without script sink | Template evaluates, but no JS | Sink trace | SSTI, not XSS |
| 32 | Prompt injection | LLM instruction, not browser script | Sink trace | LLM issue |
| 33 | WAF block page reflection | The block page echoes the payload | Compare baseline/block page | Not target XSS |
| 34 | Open redirect with `javascript:` | Redirect target is not executed | Browser check | Open redirect unless executed |
| 35 | `postMessage` sent but no listener | Sending is not receiving | Runtime listener + sink | E0/E1 |
| 36 | DOM sink reached but sanitized | Value reached sink, output inert | Post-parse DOM check | E2 |

---

## 4. Negative controls

Every dynamic or ambiguous point needs a control.

| Control | Purpose | Pass condition |
| --- | --- | --- |
| Benign marker | Prove reflection without execution | Text appears, no execution. |
| Benign delimiter probe | Prove breakout without script | Delimiter survives, no execution. |
| Second baseline | Detect volatile regions | Differences are masked. |
| Different marker | Rule out a page-generated token | New marker absent/present consistently. |
| Fresh context | Rule out cache/state | Same result without prior state. |
| No-auth context | Rule out auth-only behavior | Expected difference documented. |
| Extension-free profile | Rule out browser extension noise | Same result. |

If a control fails, the probe is `inconclusive`, not confirmed.

---

## 5. Browser-specific false positives

| Source | Symptom | Mitigation |
| --- | --- | --- |
| CSP | Inline script blocked; console violation | Record violation; do not confirm. |
| Trusted Types | `innerHTML` throws; no sink record | Record TypeError; do not confirm. |
| Sanitizer | Payload becomes text | Check post-parse DOM for executable construct. |
| Framework escaping | React/Vue escapes by default | Verify raw HTML sink, not text interpolation. |
| Hydration | Sink runs after load | Wait for network idle + bounded delay. |
| Service worker | Cached old response | Bypass SW or use fresh context. |
| Browser cache | Old response | Disable cache; cache-bust. |
| Extensions | Injected scripts/DOM changes | Fresh profile; no extensions. |
| Autofill | Field values change | Disable autofill. |
| Dialog suppression | Selenium may suppress dialogs | Use CDP/telemetry, not only `switch_to.alert`. |

The existing `match_token` correctly treats `sinks` as execution only when
`item["executed"]` is true, and requires `verifications`/`hits`/`alerts`/
`dialogs` for execution. Preserve that distinction.

---

## 6. OOB and blind false positives

| Signal | What it proves | What it does not prove |
| --- | --- | --- |
| DNS lookup | A resolver resolved the name. | Script execution or a victim. |
| `<img src>` fetch | Markup was parsed and an image loaded. | Script execution. |
| `<script src>` fetch | A script element was parsed and its resource requested. | That the script ran to completion. |
| Inline `fetch()` beacon | JavaScript executed in a page. | Which user/role, unless attributed. |
| Form POST callback | Markup was parsed and a form submitted. | Script execution. |
| Callback with cookies | A browser with cookies loaded the payload. | That the cookies belong to a real victim; redact. |

Attribution checks:

1. Timestamp after injection and before expiry.
2. User agent is a browser, not a scanner/link preview.
3. Remote address is consistent with the expected viewer population.
4. Page URL/referer matches the storage surface.
5. A second, distinct interaction (JS beacon) confirms execution.
6. The marker is unique and not guessable.

If only one weak signal exists, the finding is `needs_review`.

---

## 7. Sanitizer and framework handling

Do not report "bypass" because a payload string appears. Report only when the
post-parse DOM contains an executable construct.

| Defence | Correct test | False positive to avoid |
| --- | --- | --- |
| HTML entity encoding | Check raw delimiter bytes | Looking at rendered text |
| Attribute encoding | Check quote survival in attribute context | Injecting into a text node |
| DOMPurify | Test post-sanitize DOM; known mXSS only with version evidence | Claiming a bypass from a blocked payload |
| React | Test `dangerouslySetInnerHTML`, not `{value}` | Text interpolation |
| Vue | Test `v-html`, not `{{ }}` | Mustache interpolation |
| Angular | Test bypassSecurityTrust, not interpolation | Default escaping |
| CSP | Test with a bypass that actually executes | Reporting a blocked inline script |
| Trusted Types | Test a policy that allows the sink | Reporting a TypeError as XSS |

---

## 8. Human review criteria

Send to `needs_review` when:

- Browser unavailable but E2 is strong.
- CSP/Trusted Types blocked execution but the context is otherwise viable.
- OOB callback attribution is weak.
- Replay is inconsistent.
- The sink is reached but sanitized in a way the analyzer cannot model.
- The target requires a role the scanner does not have.
- The root cause may be a duplicate.

Reviewers receive: the state timeline, evidence bundle, coverage note, and the
specific missing signal. They do not receive a vague "possible XSS."

---

## 9. Regression policy

Every false positive becomes a fixture:

1. Reproduce it in the local fixture server.
2. Add a test asserting the correct classification.
3. Add the rule to the evaluator.
4. Re-run the corpus.

Every confirmed finding also becomes a fixture, so a future refactor cannot
silently lose detection.

---

## 10. Acceptance criteria

1. No `confirmed` finding without Gates 1-5.
2. Every rejection has a machine-readable reason.
3. Every dynamic point has a control.
4. Every OOB hit has a callback class and attribution note.
5. Every sanitizer/CSP result is labelled as defence-held, not bypass.
6. The report separates reflection, context, execution, and impact.
7. The false-positive corpus contains at least one fixture per row above.
