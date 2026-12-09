# 06 — Advanced Testing

Reasoning through filters, parsers, encodings, frameworks, and browser defences
after a context-viable injection has been found.

## 1. Entry condition

Do not start here. Advanced testing begins only when
[05 — Reflection and context](05-reflection-and-context.md) has produced an
**E2**: a syntactically valid, context-matched injection survives the
application's transformation and reaches an executable position.

If you are still at E1 (a string came back), go back. Bypass techniques applied
to a non-executable context produce noise, not findings.

## 2. Diagnose before bypassing

A filter is a function. To defeat it, model it:

| Question | How to answer | Consequence |
| --- | --- | --- |
| What does it inspect? | Raw input, URL-decoded input, HTML-decoded input, normalised Unicode | Determines which encoding layer to use |
| What does it compare? | Substring blocklist, regex, allowlist of tags/attributes, schema | Determines whether novelty or structure is the lever |
| What does it do on match? | Reject, strip, replace, encode, truncate | Determines whether partial survival is possible |
| Where does it run? | Client, WAF, reverse proxy, framework, template | Determines whether a second layer re-checks |
| Is it repeated? | Once, twice, per parameter, per request | Determines double-encoding and HPP options |
| Does it normalise case/whitespace? | Probe with variants | Determines case/whitespace tricks |

### 2.1 Filter diagnosis tree

```mermaid
flowchart TD
    A["E2 injection blocked"] --> B{"Response rejected?"}
    B -- yes --> C["Status/error page/WAF block"]
    C --> C1{"Same payload encoded once?"}
    C1 -- yes --> D["Filter decodes before matching"]
    C1 -- no --> E["Filter matches raw bytes"]
    B -- no --> F{"Payload altered?"}
    F -- yes --> G["Strip / replace / encode / truncate"]
    G --> G1["Compare raw vs decoded reflection"]
    F -- no --> H{"Payload intact but inert?"}
    H -- yes --> I["Wrong context model or browser block"]
    I --> I1["Re-classify context; check CSP"]
```

### 2.2 Questions to answer with probes

| Probe | If blocked | If allowed |
| --- | --- | --- |
| `<b>` | `<` is filtered or encoded | Markup is possible |
| `<b class=x>` | Attribute space is filtered | Attributes are possible |
| `<img src=x>` | `img` tag blocked | Tag allowlist may exist |
| `<svg>` | SVG blocked | Foreign content may be available |
| `onerror=` | Event-handler attributes blocked | Handler names may be filtered individually |
| `javascript:` | Scheme blocked | URL sinks may be reachable |
| `"` / `'` | Quote filtering | Attribute break-out possible |
| `</script>` | Script-close filtering | Script context is guarded |
| `&lt;` | Entity filtering | Double-decoding may be possible |
| `<B>` | Case-sensitive blocklist | Case variation may help |
| `<b >` | Whitespace normalisation | Token boundary tricks may help |
| `<b/x>` | Slash handling | Parser differential possible |

Each row is a hypothesis, not a technique to run blindly. Stop as soon as the
model predicts the next result correctly.

## 3. Bypass families

### 3.1 Structural break-out

The most reliable "bypass" is not a bypass at all: it is using the correct
break-out for the actual context.

| Context | Wrong approach | Correct structural question |
| --- | --- | --- |
| HTML text | Sending a quote | Can you open a tag? |
| Quoted attribute | Sending `>` | Can you close the quote first? |
| Unquoted attribute | Sending a quote | Can you insert whitespace? |
| JS string | Sending `;` | Can you close the string, or close the script element? |
| Script block | Sending `<script>` | Can you send `</script`? |
| Comment | Sending a tag | Can you send `-->`? |
| RCDATA | Sending a tag | Can you send the matching end tag? |
| JSON | Sending HTML | Is there a later HTML sink? |

### 3.2 Syntactic alternatives

When a specific token is blocked, substitute within the same grammar:

| Blocked | Alternatives to consider | Caveat |
| --- | --- | --- |
| `<script>` | `<img>`, `<svg>`, `<details>`, `<video>`, `<audio>`, `<body>` with handlers | Each needs an execution trigger |
| `onerror` | Other event handlers, including newer platform events | Not every handler fires without interaction |
| `alert` | A harmless custom marker function, `console` output, DOM write | Never use a real data-exfiltration call |
| `javascript:` | `data:` in an iframe `src`, `srcdoc` | `data:` top-level navigation is restricted in modern browsers |
| Space | `/`, tab, newline, form feed | Parser rules differ by position |
| Quotes | Unquoted attribute syntax | Requires a context that accepts it |
| Parentheses | Template literals, `throw`, tagged templates | Syntax-specific |

The event-handler surface is large. Enumerate from the platform (MDN's event
reference) rather than from a fixed list. S5's
`oncontentvisibilityautostatechange` example is a valid instance of this
principle: it requires `content-visibility: auto` and a relevant element, and it
is documented on MDN.

### 3.3 Encoding and normalisation

| Layer | What to try | What it tells you |
| --- | --- | --- |
| HTML entities | Decimal, hex, named, without semicolon | Whether entity decoding happens before filtering |
| URL encoding | Single, double, mixed case | How many decode passes exist |
| JS escapes | `\x`, `\u`, octal (legacy) | Whether a JS string is decoded |
| Unicode | Fullwidth, combining, homoglyph | Whether normalisation is applied |
| Charset | Legacy encodings | Whether byte interpretation differs |
| Base64 | In `atob`, data URLs, attributes | Whether a decoder is reachable |

Do not stack encodings blindly. Each layer must be justified by a decode step
you have observed.

### 3.4 Request-level variations

| Variation | Use | Risk |
| --- | --- | --- |
| HTTP parameter pollution | Different frameworks take first/last/all values | Can change business logic |
| Content-Type switching | JSON parser vs form parser vs XML parser | May trigger different code paths |
| Method override | `_method=PUT`, `X-HTTP-Method-Override` | Can reach state-changing handlers |
| Chunked/duplicate headers | Proxy vs origin disagreement | Can desynchronise; high risk |
| Path normalisation | `//`, `..;`, encoded slashes | Can reach different routes |
| Case variation in parameter names | Framework key sensitivity | Low risk |

Request-level variations are powerful but can alter application state. Use them
only where the program allows, and prefer read-only endpoints.

### 3.5 Client-side variations

| Variation | Use |
| --- | --- |
| Different DOM sink | The same source may reach `innerHTML` in one view and `textContent` in another |
| Different route | SPA routes may share state but render differently |
| Different framework version | Older bundles may have known sink behaviour |
| Different storage origin | `localStorage` is origin-scoped; a `Domain`-scoped cookie can be shared across subdomains |

## 4. WAF behaviour

A WAF is a filter with its own parser. Treat it as one.

| Observation | Inference | Action |
| --- | --- | --- |
| Request blocked with a vendor page | Signature match | Reduce payload novelty; check which token triggered it |
| Request allowed but payload altered | Normalisation/rewrite | Compare sent vs reflected bytes |
| Only some endpoints blocked | Per-route rules | Test the less-protected route if in scope |
| Block after N requests | Rate-based | Slow down; do not attempt to defeat the rate limit |
| Block on headers only | Header inspection | Test body/query separately |

**Boundaries.**

- Do not attempt to take the WAF offline or exhaust it.
- Do not rotate source IPs to evade rate limits.
- Do not use the WAF as a proxy for testing third-party sites.
- A WAF bypass is not the finding; the XSS is. Report the injection, note the
  WAF, and do not spend the programme's budget on evasion for its own sake.

Dalfox exposes WAF detection and bypass modes (`--waf-bypass`, `--force-waf`,
`--waf-evasion`, `--skip-waf-probe`). These are useful for triage, but their
output is still a candidate until a browser confirms execution. See
[09 — Low-noise automation](09-low-noise-automation.md) for how to bound them.

## 5. Content Security Policy

### 5.1 Parse the policy

Record the effective policy, not just the header you saw. Multiple headers,
`meta` tags, and report-only policies can coexist.

| Directive | What it constrains | Common weakness |
| --- | --- | --- |
| `script-src` | Script execution | `'unsafe-inline'`, `'unsafe-eval'`, wildcards, data: |
| `script-src-elem` | `<script>` elements | Overrides `script-src` |
| `script-src-attr` | Inline event handlers | Often omitted, falling back to `script-src` |
| `style-src` | Styles | `'unsafe-inline'` enables CSS injection |
| `object-src` | Plugins | Missing `'none'` |
| `base-uri` | `<base>` injection | Missing `'none'` enables relative URL hijack |
| `frame-src` / `child-src` | Nested contexts | Wildcards |
| `connect-src` | Fetch/XHR/WebSocket | Wildcards enable exfiltration |
| `require-trusted-types-for` | DOM sinks | Report-only, or pass-through policy |

### 5.2 Reasoning about bypasses

A CSP bypass requires two things: an injection that reaches a script-capable
sink, and a way to execute under the policy. Possible routes:

| Route | Condition | Evidence needed |
| --- | --- | --- |
| `'unsafe-inline'` | Present in `script-src` | Execution of an inline handler |
| `'unsafe-eval'` | Present | Execution via `eval`/`Function` |
| Allowlisted host with a JSONP endpoint | Host serves callback-controlled JSONP | Script inclusion that runs your callback |
| Allowlisted host with a user-content upload | Host serves attacker HTML/JS | Script inclusion from that host |
| Nonce reuse / predictable nonce | Nonce appears in a user-controllable position | Ability to reference the nonce |
| `strict-dynamic` + gadget | A trusted script creates a script element from controllable data | Gadget analysis plus execution |
| Missing `base-uri` | `<base>` injection possible | Relative script URL hijack |
| `object-src` missing | Plugin/embed route | Browser-dependent |

CSP is a mitigation, not a repair. A blocked payload is not a finding; it is a
defence that held. Report it as a hardening observation only if the injection is
otherwise confirmed and the policy is materially weak.

### 5.3 Trusted Types

When `require-trusted-types-for 'script'` is enforced, string assignment to
HTML/script sinks throws unless the value comes from a policy.

| Check | Method | Interpretation |
| --- | --- | --- |
| Is it enforced or report-only? | Compare `Content-Security-Policy` vs `-Report-Only` | Report-only is monitoring, not protection |
| Which policies exist? | Search bundles for `trustedTypes.createPolicy` | Policy names and behaviour |
| Is there a `default` policy? | Search for `createPolicy('default'` | A default policy can silently sanitise or pass through |
| Is the policy a pass-through? | Read the `createHTML` implementation | `(s) => s` defeats the protection |
| Is `innerHTML` still reachable? | Trigger a violation in DevTools | Confirms enforcement at runtime |
| Is `setHTML` used? | Search for `setHTML(` | Sanitises natively; check browser support/polyfill |

A Trusted Types bypass is a real finding only if it produces execution. The
presence of a policy is not a vulnerability, and a policy name is not a bypass.

### 5.4 Sanitizer API

`Element.setHTML()` and `Document.parseHTML()` sanitise by construction in
supporting browsers; `setHTMLUnsafe()` and `parseHTMLUnsafe()` do not. Testing
questions:

- Which method is used at the sink?
- Is there a polyfill, and does it match the native behaviour?
- Does the sanitised output get serialised and re-parsed elsewhere (mXSS)?
- Is the browser version one where the API is present?

## 6. Framework-specific sinks

| Framework | Reachable dangerous pattern | Test approach | Do not assume |
| --- | --- | --- | --- |
| Angular | `bypassSecurityTrustHtml`, dynamic template compilation | Trace user data into the trust API or compiler | `[innerHTML]` is unsanitised (it is sanitised by default) |
| React | `dangerouslySetInnerHTML`, user-controlled tag names, URL props | Trace props from source; check URL validation | React escapes all text children (it does) but not raw HTML |
| Vue | `v-html`, runtime template compilation | Check whether user data reaches `v-html` or a compiler | `v-html` sanitises (it does not) |
| jQuery | `.html()`, `.append()`, `$(userInput)` | Check whether a string is treated as HTML | `.text()` is safe for text |
| Server templates | `\|safe`, `{{{ }}}`, `th:utext`, `Html.Raw`, `raw`, `mark_safe` | Grep templates for unescape markers | Auto-escaping is context-aware (it usually is) |
| Markdown | Raw HTML passthrough | Check renderer and sanitiser version | Markdown escaping equals HTML escaping (it does not) |
| Handlebars/Mustache | Triple-stash `{{{ }}}` | Check template source | Double-stash escapes HTML (it does) |

### 6.1 Client-side template injection is not SSTI

| Property | CSTI | SSTI |
| --- | --- | --- |
| Where it runs | Browser | Server |
| Mechanism | Framework template compilation | Server template engine |
| Impact | XSS if expressions reach a sink | Data exposure, RCE |
| Evidence | Browser execution | Server-side output/behaviour |
| Report as | XSS (if execution shown) | SSTI, separate class |

Do not merge them. A `{{7*7}}` reflection that becomes `49` is evidence of
template evaluation, but the impact class depends on where it evaluated.

## 7. File upload and SVG

### 7.1 Delivery matrix

| Delivery | Content-Type | Execution | What to test |
| --- | --- | --- | --- |
| `<img src>` | `image/svg+xml` | No script | Nothing beyond rendering |
| Direct navigation | `image/svg+xml` | Script if inline allowed | Upload SVG, open it directly |
| `<object>` / `<iframe>` | `image/svg+xml` | Script in nested context | Embedding path |
| Direct navigation | `text/html` | Script | HTML upload accepted |
| Download | `application/octet-stream` + `Content-Disposition: attachment` | No | Header handling |
| Inline SVG in page | N/A | Script if handler survives | Sanitiser |

### 7.2 Safe proof

Use a file that proves execution without doing anything else:

- a unique marker written to the DOM,
- a single same-origin request to a controlled endpoint,
- no credential access, no persistence, no outbound data.

Do not upload web shells, malware, or files that could affect other users.
Delete test uploads where the application allows it, and record the deletion.

## 8. Mutation XSS testing

### 8.1 Preconditions

- A sanitiser is in the path (DOMPurify, a framework sanitiser, a server-side
  library).
- The sanitised output is serialised and re-parsed (innerHTML, document.write,
  a rich-text editor, a preview pane).
- You know the sanitiser and version, or can infer behaviour.

### 8.2 Procedure

```mermaid
flowchart TD
    A["Identify sanitiser + version"] --> B["Feed harmless markup that stresses<br/>namespace / attribute / comment parsing"]
    B --> C["Observe sanitised output"]
    C --> D["Observe re-parsed DOM"]
    D --> E{"Tree differs from sanitised output?"}
    E -- no --> F["No mXSS signal"]
    E -- yes --> G{"Difference is script-capable?"}
    G -- no --> F
    G -- yes --> H["Browser execution oracle"]
    H --> I{"Executes?"}
    I -- yes --> J["E3 mXSS"]
    I -- no --> F
```

### 8.3 What to stress

| Area | Why it is fragile |
| --- | --- |
| Namespace transitions (HTML → SVG → MathML) | Different parsing rules |
| Attribute casing and duplicates | Serialiser may normalise differently |
| Comments and CDATA | Parser states differ |
| `<template>` content | Inert until cloned |
| `<noscript>` | Parsing depends on scripting flag |
| Foreign-content self-closing | HTML vs XML rules |
| Entity decoding in attributes | Sanitiser may decode, browser may not (or vice versa) |

The public research on DOMPurify bypasses (PortSwigger, 2024) is the reference
for the class. Use it to understand the shape of the bug, not as a payload list:
the specific strings are version-dependent and are usually fixed quickly.

## 9. Browser verification

### 9.1 Oracle design

| Signal | Reliability | Notes |
| --- | --- | --- |
| DOM marker inserted by injected code | High | Attributable, harmless |
| Console message with unique token | High | Requires console access |
| Same-origin `fetch` to a controlled endpoint | High | Proves execution and origin |
| `alert()` dialog | Medium | Obtrusive, breaks automation, often blocked |
| Network callback from an `<img>` | Low for execution | Proves fetch, not script |
| Response body contains payload | None | Reflection only |

### 9.2 Instrumentation

Use a browser you control (Playwright, Selenium, or Burp's browser with DOM
Invader) and capture:

- console messages,
- page errors,
- network requests,
- DOM mutations,
- the final DOM around the injection point.

For DOM XSS, set a breakpoint on the sink or use DOM Invader's canary and
augmentation features. See [07 — DOM XSS](07-dom-xss.md) for the workflow.

### 9.3 Minimise the proof

The smallest proof is best:

```js
document.title = 'kx7f3a91'
```

or a DOM text write with a unique token. It demonstrates execution, cannot
exfiltrate data, and is easy to remove from a screenshot.

## 10. Escalation within the rules

Escalation is evidence gathering, not exploitation for its own sake.

| Level | Demonstration | Allowed when |
| --- | --- | --- |
| Execution | Unique DOM marker | Always, after E2 |
| Origin access | Read a non-sensitive value you created | Program allows impact demos |
| Authenticated action | Perform a reversible action on your own account | Program allows, action is non-destructive |
| Cross-user | Execute in a second account you control | Program allows multi-account testing |
| Privileged view | Execute in an admin account you control | Program provides legitimate admin access |

Stop before:

- reading other users' data,
- changing another account's state,
- persisting beyond the test,
- contacting real people,
- exfiltrating anything.

## 11. Guardrails

| Guardrail | Rule |
| --- | --- |
| Scope | Every request host in the allowlist |
| Methods | No destructive verbs unless explicitly allowed |
| Volume | Per-host rate limit; no WAF exhaustion |
| Payloads | Harmless markers; no credential theft, no persistence, no worm behaviour |
| Data | No real user data in payloads, logs, or reports |
| Callbacks | Controlled, unique, time-bounded |
| Cleanup | Remove test content where possible; record what remains |
| Reporting | Distinguish defence-held from vulnerability |

## 12. Checklist

- [ ] E2 established before advanced testing.
- [ ] Filter model written: input, comparison, action, location, repetitions.
- [ ] Probes paired with controls; one variable at a time.
- [ ] Context re-classified if the payload is intact but inert.
- [ ] Encoding layers justified by observed decode steps.
- [ ] Request-level variations limited to read-only, allowed endpoints.
- [ ] WAF treated as a filter; no evasion at scale.
- [ ] CSP parsed from the effective policy, including report-only and meta.
- [ ] Trusted Types enforcement verified at runtime, not inferred.
- [ ] Framework sink identified from source, not from the framework name.
- [ ] CSTI and SSTI kept separate.
- [ ] Upload delivery path and content type recorded.
- [ ] mXSS tested only where a sanitise/serialise/re-parse cycle exists.
- [ ] Browser oracle used; no alert-only evidence.
- [ ] Escalation bounded and within programme rules.
- [ ] Cleanup performed and recorded.

## 13. Citations

- PortSwigger, XSS contexts and exploitation:
  <https://portswigger.net/web-security/cross-site-scripting/contexts>,
  <https://portswigger.net/web-security/cross-site-scripting/exploiting>
- PortSwigger, mutation XSS research:
  <https://portswigger.net/research/bypassing-dompurify-again-with-mutation-xss>
- PortSwigger, DOM Invader:
  <https://portswigger.net/burp/documentation/desktop/tools/dom-invader>
- W3C CSP Level 3:
  <https://www.w3.org/TR/CSP3/>
- Chrome, Trusted Types guide:
  <https://developer.chrome.com/docs/modern-web-guidance/guides/security/trusted-types>
- Chrome Lighthouse, Trusted Types audit:
  <https://developer.chrome.com/docs/lighthouse/best-practices/trusted-types-xss>
- MDN, `setHTML`:
  <https://developer.mozilla.org/en-US/docs/Web/API/Element/setHTML>
- MDN, `contentvisibilityautostatechange`:
  <https://developer.mozilla.org/en-US/docs/Web/API/Element/contentvisibilityautostatechange_event>
- DOMPurify:
  <https://github.com/cure53/DOMPurify>
- OWASP XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>
