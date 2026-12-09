# 02 — Taxonomy and Attack Surface

A shared vocabulary for what counts as XSS, where it can live, and which
adjacent bug classes must not be relabelled as XSS.

## 1. Definition

Cross-site scripting is the execution of attacker-influenced script in the
security context of a victim-visited origin, reached through content the
application did not correctly neutralise for the context in which it was
placed.

Three parts of that definition do real work:

- **Execution** — parsing into a script-capable position and running, not merely
  appearing in a response.
- **Security context** — the origin whose DOM, cookies, storage, and
  authenticated actions the script can reach.
- **Context** — the syntactic position (HTML text, attribute, URL, JavaScript,
  CSS, JSON) determines what neutralisation was required.

A fourth, often omitted part: **the victim**. Script that only runs in the
tester's own browser, on input the tester alone supplied, is self-XSS and has
little or no security impact unless it can be induced in someone else.

## 2. Two axes, not one

Most confusion comes from treating "reflected / stored / DOM" as a complete
taxonomy. It is a taxonomy of **delivery**. The second axis is the **sink**.

```mermaid
flowchart LR
    subgraph Delivery
        R["Reflected<br/>same request"]
        S["Stored<br/>persisted, later request"]
        D["DOM<br/>client-side only"]
        B["Blind<br/>executes where tester cannot see"]
    end
    subgraph Sink
        H["HTML parsing<br/>innerHTML, document.write"]
        J["JavaScript execution<br/>eval, script.src, event handler"]
        U["URL / navigation<br/>javascript:, srcdoc"]
        C["CSS / style"]
    end
    R --> H
    R --> J
    S --> H
    S --> J
    D --> H
    D --> J
    D --> U
    B --> H
    B --> J
```

Delivery tells you **how the payload arrives and when it runs**. Sink tells you
**what neutralisation was missing**. A stored bug can be an HTML-sink bug; a DOM
bug can be an HTML-sink bug. Report both axes.

## 3. Type catalogue

| Type | Delivery | Persistence | Typical sink | Distinguishing question |
| --- | --- | --- | --- | --- |
| Reflected | Response to the same request | None | Server template → HTML/JS/attribute | Does the current response contain the input in an executable position? |
| Stored | Response to a later request | Server-side database, file, cache, or log | Template, rich-text renderer, admin panel | Is the input persisted and later rendered without context-correct encoding? |
| DOM-based | Client-side only; server may never see the payload | URL, storage, `postMessage`, `window.name` | `innerHTML`, `eval`, `location`, `document.write` | Does client code move a controllable source into an executable sink? |
| Blind | Response on a surface the tester cannot access | Usually stored | Admin/support/email/log viewer | Does a privileged viewer execute it later? |
| Self | Tester's own input in own session | Usually none | Any | Can the input be delivered to another user? If not, impact is minimal |
| Mutation (mXSS) | Sanitised markup re-parsed by the browser | Often stored | `innerHTML` after sanitisation | Does parse → serialise → re-parse change the tree into executable markup? |
| File-upload / SVG | Uploaded file rendered or navigated to | File store / CDN | Direct navigation, `<object>`, `<iframe>`, inline SVG | Is the file served with a type and disposition that allows script execution? |
| Web-message | `postMessage` between windows/origins | None | `innerHTML`, `eval`, navigation | Is `event.origin` checked, and does `event.data` reach a sink? |
| Framework template | Client-side template compilation | Varies | `eval`, `Function`, framework compiler | Is user input compiled as a template rather than bound as data? |

### 3.1 Reflected

The server embeds the current request's input into the response. The payload
must survive server-side transformation and land in an executable context.
Reflected bugs are usually single-request and easy to reproduce, which makes
them good candidates for precise evidence.

### 3.2 Stored

The input is persisted and rendered later, often to a different user or a
different privilege level. Stored bugs have a longer path — create, persist,
retrieve, render, view — and each step can transform or sanitise the value. Test
each step separately; a payload that fails on the author's view may execute in
the admin view because the two templates differ.

### 3.3 DOM-based

The server response is not the injection point. Client-side JavaScript reads an
attacker-controllable **source** and writes it to an executable **sink**. The
payload may never appear in the HTTP response at all. This is why
response-body scanners miss it and why source-code review plus browser
instrumentation is required.

### 3.4 Blind

Execution happens on a surface the tester cannot see: an admin dashboard, a
support console, an email client, a log viewer, a PDF renderer, a mobile webview.
The tester's only signal is an out-of-band callback. Blind is a delivery
property; the underlying sink is usually stored HTML.

### 3.5 Self-XSS

The payload executes only when the tester themselves submits it. Without a
delivery mechanism (social engineering, a CSRF-like chain, a shared link that a
victim opens), it is not a vulnerability of the application's trust boundary.
Report it as a hardening note at most.

### 3.6 Mutation XSS

A sanitiser parses untrusted HTML, removes dangerous nodes, and serialises the
result. The browser then re-parses that serialised string. If the two parsers
disagree — for example on foreign content, namespace transitions, or attribute
normalisation — the second parse can produce executable markup the sanitiser
never saw. mXSS is a real XSS class, but it requires a specific
parse/serialise/re-parse flow, not just a sanitiser being present.

### 3.7 File-upload and SVG

An uploaded file becomes XSS only if it is later rendered as active content:

| Delivery of uploaded file | Script executes? | Why |
| --- | --- | --- |
| `<img src="upload.svg">` | No | Image context; script in SVG is not run |
| Direct navigation to `upload.svg` | Yes, if served as `image/svg+xml` and inline script is not blocked | The SVG document is its own browsing context |
| `<object data="upload.svg">` or `<iframe src="upload.svg">` | Yes, subject to type and CSP | Nested browsing context with its own document |
| Inline SVG injected into HTML | Yes, if event handlers or `<script>` survive | SVG is parsed in the HTML namespace transition |
| HTML file served as `text/html` | Yes | Ordinary document |
| HTML file served as `text/plain` or with `Content-Disposition: attachment` | No | Not rendered as a document |

The article claim "SVG upload equals stored XSS" is therefore conditional on
delivery. Record the delivery path in the finding.

## 4. Attack surface matrix

Inputs are not only query parameters. The matrix below is the enumeration model
used by [03 — Reconnaissance](03-reconnaissance.md) and
[04 — Parameter discovery](04-parameter-discovery.md).

| Surface | Examples | Usually reflected in | Storage | Notes |
| --- | --- | --- | --- | --- |
| Query string | `?q=`, `?next=`, `?utm_*` | HTML text, attribute, JS variable, redirect | No | Most tested, most instrumented |
| Path segment | `/user/<name>`, `/files/<id>` | Breadcrumb, title, error page | No | Often decoded twice |
| Fragment | `#/route`, `#<payload>` | Client-side router, `location.hash` | No | Never sent to server; pure DOM |
| Form body | `application/x-www-form-urlencoded`, `multipart/form-data` | Confirmation page, profile view | Often | File fields add filename/metadata |
| JSON body | API create/update | API response, UI render | Often | Content-type and parser differences matter |
| XML body | SOAP, SAML, feeds | Parsed and re-rendered | Varies | XXE is a different bug; do not conflate |
| Headers | `User-Agent`, `Referer`, `X-Forwarded-For`, `Accept-Language` | Logs, admin panels, analytics, error pages | Often | Frequently untested, frequently stored |
| Cookies | Preference, locale, tracking | Server template, client DOM | Varies | `HttpOnly` does not prevent DOM reads of non-HttpOnly cookies |
| File upload | Name, MIME, contents, EXIF | Gallery, preview, download page | Yes | Delivery determines execution |
| Rich text / markdown | Comments, bios, tickets | Rendered HTML | Yes | Sanitiser version and configuration matter |
| Web messages | `postMessage`, `MessageChannel` | `innerHTML`, `eval` | No | Origin check is the control |
| Storage | `localStorage`, `sessionStorage`, IndexedDB | `innerHTML`, `eval` | Client | Persistent per browser |
| URL parameters consumed by JS | `?callback=`, `?lang=` | JSONP, script src, redirect | No | JSONP is script inclusion, not JSON |
| Third-party widgets | Chat, support, analytics | Shadow DOM, iframe | Varies | Test only the program's own integration |
| Email / notification templates | Name, subject, invoice fields | Recipient's mail client | Yes | HTML email has its own rendering rules |
| Log / SIEM viewers | Request path, UA | Internal dashboard | Yes | Blind surface with high privilege |
| PDF / document generators | Invoice fields, headers | Rendered PDF | Yes | Some generators execute embedded JS |
| AI / LLM features | Chat input, retrieved documents | Rendered markdown/HTML | Varies | Prompt injection is separate; only the rendering sink is XSS |

### Privilege dimension

The same sink has different severity depending on who renders it:

| Viewer | Impact ceiling | Evidence requirement |
| --- | --- | --- |
| Unauthenticated visitor | Depends on origin data; often medium | Execution plus a bounded impact demo |
| Authenticated user (self) | Self-XSS unless delivered to others | Delivery mechanism required |
| Authenticated user (other) | Session/account actions in that user's context | Execution in a second account you control |
| Administrator / support | High; often account or tenant takeover | Execution in a privileged account you control, with a read-only proof |
| Internal operator / SIEM | High; may expose other tenants' data | Execution in the internal viewer, data minimised |
| Machine (email scanner, link preview) | Not a victim in the security sense | Do not report as user-impacting XSS |

## 5. Sources and sinks

### 5.1 Common DOM sources

| Source | Read via | Controllable by |
| --- | --- | --- |
| URL | `location.href`, `.search`, `.hash`, `.pathname` | Link, redirect, form |
| Document URL | `document.URL`, `document.documentURI` | Link |
| Referrer | `document.referrer` | Linking page, `Referrer-Policy` dependent |
| Window name | `window.name` | Prior same-origin page; modern browsers reset it on cross-domain navigation |
| Messages | `event.data` in `message` handler | Any window that can post, subject to origin checks |
| Storage | `localStorage`, `sessionStorage`, `IndexedDB` | Same-origin script; origin-scoped, not shared across subdomains |
| Cookies | `document.cookie` | Server-set, subdomain-set |
| Network responses | `fetch`, `XMLHttpRequest`, WebSocket, SSE | Server, upstream data, user content |
| History state | `history.state` | Same-origin script |
| DOM attributes | `dataset`, `getAttribute`, form values | Server-rendered markup, other scripts |
| Current script | `document.currentScript.src` | Script URL, including query parameters |

### 5.2 Common sinks

| Class | Sinks | Executes when |
| --- | --- | --- |
| HTML parsing | `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `document.writeln`, `Range.createContextualFragment`, jQuery `.html()`/`.append()`/`.prepend()`/`.before()`/`.after()`/`.replaceWith()`/`.wrap()` | Markup contains a script-capable element or event handler, and CSP permits it |
| Script execution | `eval`, `Function`, `setTimeout(string)`, `setInterval(string)`, `script.text`, `script.src`, dynamic `import()` | String or URL is attacker-influenced |
| Navigation | `location.href`, `location.assign`, `location.replace`, `window.open`, `iframe.src`, `form.action`, `a.href`, `base.href` | Scheme is `javascript:` or content is `srcdoc`/`data:` that executes |
| CSS | `style.cssText`, `element.style.*`, `insertRule`, stylesheet `href` | Legacy expression or `url()` exfiltration; script execution is browser-dependent |
| Framework | Angular `[innerHTML]` (sanitised by default), `bypassSecurityTrustHtml`, Vue `v-html`, React `dangerouslySetInnerHTML`, dynamic component/template compilation | Sanitisation bypassed, or input compiled as a template |
| Sanitised HTML | `setHTML`, `parseHTML` | Should be safe by construction; verify browser support and polyfills |
| Trusted Types | The sinks above, when `require-trusted-types-for 'script'` is enforced | A policy creates the value; a pass-through policy defeats the protection |

### 5.3 Framework notes

| Framework | Dangerous pattern | Safer pattern | What to test |
| --- | --- | --- | --- |
| Angular | `bypassSecurityTrustHtml`, dynamic template compilation, `innerHTML` binding with a bypass | Interpolation, `[innerHTML]` with default sanitiser | Whether the sanitiser is bypassed or a trust API is reachable |
| React | `dangerouslySetInnerHTML`, `javascript:` URLs in `href`, user-controlled element names | Text children, validated URLs | Whether props come from user data and whether URL schemes are validated |
| Vue | `v-html`, `v-html` on user content, runtime template compilation | Interpolation, `v-text` | Whether `v-html` receives user data |
| jQuery | `.html()`, `.append()` with HTML strings, `$(userInput)` | `.text()`, DOM APIs | Whether a string is treated as HTML |
| Server templates | `\|safe`, `{{{ }}}`, `th:utext`, `Html.Raw`, `mark_safe` | Context-aware auto-escaping | Explicit unescape markers around user data |
| Markdown | HTML passthrough enabled | Sanitised HTML output | Whether raw HTML is allowed and which sanitiser version |

## 6. Classification decision tree

```mermaid
flowchart TD
    A["Input observed"] --> B{"Persisted and rendered later?"}
    B -- yes --> C{"Rendered where tester can see it?"}
    C -- yes --> D["Stored"]
    C -- no --> E["Blind / stored"]
    B -- no --> F{"Present in server response?"}
    F -- yes --> G["Reflected"]
    F -- no --> H{"Read by client JS from URL/storage/message?"}
    H -- yes --> I["DOM-based"]
    H -- no --> J["Not a candidate<br/>record and move on"]
    D --> K{"Executable context reached?"}
    G --> K
    I --> K
    E --> K
    K -- no --> L["E1/E2 only<br/>not XSS"]
    K -- yes --> M{"Execution observed?"}
    M -- no --> N["E2<br/>context-viable"]
    M -- yes --> O{"Impact in victim context?"}
    O -- no --> P["Self-XSS / no impact"]
    O -- yes --> Q["Confirmed XSS<br/>E3/E4"]
```

## 7. What is not XSS

| Phenomenon | Why it is not XSS on its own | What it can become |
| --- | --- | --- |
| Input reflected verbatim | Appearance is not parsing or execution | XSS if context is executable and execution is shown |
| HTML injection without script | Markup may be inert, or CSP may block script | XSS if an executable element/handler survives |
| CSS injection | Style control is not script execution in modern browsers | Data exfiltration via selectors/URLs; UI redress |
| Open redirect | Navigation control, not script execution | XSS if a `javascript:` URL is accepted and executed |
| DOM clobbering | Overwrites globals/properties | XSS only when a clobbered value reaches a dangerous sink |
| Prototype pollution | Modifies object prototypes | XSS only via a gadget that reaches a sink |
| Dangling markup | Breaks out of an attribute to exfiltrate following markup | Data leak, not script execution |
| CSTI | Evaluates template expressions | XSS if expressions reach `eval`/`Function`; otherwise logic/template abuse |
| SSTI | Server-side template evaluation | RCE/info disclosure, not browser XSS |
| Prompt injection | Manipulates model behaviour | XSS only if the model output is rendered into an executable sink |
| Tabnabbing / reverse tabnabbing | Cross-window navigation | Phishing/UI attack, not script execution |
| Subresource integrity bypass | Supply-chain integrity failure | XSS if the substituted script runs |
| CSP bypass alone | Weakens a defence | XSS only if an injection exists |

### Language discipline

| Do not write | Write instead |
| --- | --- |
| "XSS found" after seeing `<` reflected | "Reflected input at `q`; context is HTML text; execution not yet demonstrated" |
| "Blind XSS" after an `<img>` callback | "Out-of-band fetch observed from an `<img>` payload; execution not confirmed" |
| "DOM XSS" after finding `innerHTML` | "Potential DOM sink at `render()`; source not yet traced" |
| "Critical" because the payload can steal cookies | "Execution confirmed in an authenticated session; impact bounded to …" |

## 8. Evidence expectations by type

| Type | Minimum evidence for E2 | Minimum evidence for E3 |
| --- | --- | --- |
| Reflected | Context classified, delivered bytes survive transformation | Browser executes marker from that response |
| Stored | Persistence and retrieval path shown; sink context classified | Second retrieval renders and executes marker |
| DOM | Source traced to sink in code; sink reached at runtime | Browser executes marker without server reflection |
| Blind | Callback payload delivered to the stored field | Callback correlates with a human/privileged viewer, not a bot |
| mXSS | Sanitiser version and parse/serialise/re-parse flow identified | Browser execution after the sanitiser round-trip |
| File upload | Delivery path and content type shown | Script executes in the viewer's origin |

## 9. Checklist

- [ ] Delivery type recorded (reflected / stored / DOM / blind).
- [ ] Sink class recorded (HTML / JS / URL / CSS / framework).
- [ ] Input channel recorded (query / path / body / header / cookie / file / message / storage).
- [ ] Privilege of the rendering viewer recorded.
- [ ] Reflection distinguished from execution in every note.
- [ ] Adjacent bugs (prototype pollution, clobbering, open redirect, SSTI) kept separate until a sink is proven.
- [ ] Self-XSS flagged as such.
- [ ] Delivery path for uploaded files stated explicitly.

## 10. Citations

- OWASP WSTG, reflected, stored, and DOM XSS test cases:
  <https://owasp.org/www-project-web-security-testing-guide/latest/>
- OWASP XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>
- OWASP DOM-based XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html>
- PortSwigger, XSS contexts:
  <https://portswigger.net/web-security/cross-site-scripting/contexts>
- PortSwigger, DOM-based XSS:
  <https://portswigger.net/web-security/cross-site-scripting/dom-based>
- WHATWG HTML Standard, parsing:
  <https://html.spec.whatwg.org/multipage/parsing.html>
- MDN, `innerHTML` and `setHTML`:
  <https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML>,
  <https://developer.mozilla.org/en-US/docs/Web/API/Element/setHTML>
- W3C CSP Level 3:
  <https://www.w3.org/TR/CSP3/>
