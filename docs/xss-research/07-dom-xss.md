# 07 — DOM XSS

Tracing attacker-controllable data through client-side JavaScript into a sink
that parses it as HTML, script, or a navigable URL.

## 1. The model

```mermaid
flowchart LR
    S["Source<br/>location, storage, message, response"] --> P["Propagation<br/>variables, functions, objects, strings"]
    P --> T{"Sanitisation?"}
    T -- yes --> R["Reduced risk<br/>verify context"]
    T -- no --> K["Sink<br/>innerHTML, eval, location, document.write"]
    K --> E["Execution"]
    R --> K
```

DOM XSS exists when **all** of the following hold:

1. A source is controllable by the attacker (URL, storage, message, etc.).
2. The value reaches a sink without context-correct neutralisation.
3. The sink parses the value as executable content.
4. The browser executes it in the page's origin.

A dangerous sink with no controllable source is not a vulnerability. A
controllable source that reaches `textContent` is not a vulnerability.

## 2. Sources

| Source | Read by | Attacker control | Notes |
| --- | --- | --- | --- |
| `location.hash` | Client JS / router | Link, same-tab navigation | Never sent to server |
| `location.search` | Client JS | Link, form GET | Server may also see it |
| `location.pathname` | Client JS / router | Link | Path normalisation matters |
| `location.href` | Client JS | Link | Full URL |
| `document.URL` / `document.documentURI` | Client JS | Link | Same as above |
| `document.referrer` | Client JS | Linking page | `Referrer-Policy` may strip |
| `window.name` | Client JS | Prior same-origin page | Modern browsers reset it to an empty string on cross-domain navigation |
| `event.data` (`message`) | Message handler | Any window that can post | Origin check is the control |
| `localStorage` / `sessionStorage` | Client JS | Same-origin script | Origin-scoped; not shared across sibling subdomains |
| IndexedDB / Cache API | Client JS | Same-origin script | Persistent |
| `document.cookie` | Client JS | Server/subdomain-set | `HttpOnly` blocks JS reads |
| `history.state` | Client JS | Same-origin script | SPA navigation |
| `fetch` / XHR / WebSocket response | Client JS | Server, user content, upstream data | Second-order DOM |
| `document.currentScript.src` | Client JS | Script URL query | Common in loaders |
| DOM attributes / form values | Client JS | Server-rendered HTML, other scripts | Clobbering risk |

### 2.1 Reflected into script is not automatically DOM XSS

This distinction matters for reporting:

| Pattern | Classification | Why |
| --- | --- | --- |
| Server writes `var x = "<input>"` into HTML, then `document.write(x)` | Reflected XSS with a script sink | The server response contains the payload; the JS sink is the execution path |
| Client reads `location.search`, writes to `innerHTML` | DOM XSS | The server response does not contain the payload |
| Server writes a safe JSON value, client reads it and writes to `innerHTML` | DOM XSS (stored or reflected, depending on JSON origin) | The sink is client-side; the source may still be server data |
| Client reads `location.hash` and writes to `textContent` | Not XSS | Safe sink |

S1's `var returnUrl` / `document.write` case is ambiguous without the request
and response. Trace whether the value comes from the server response or from
`location` at runtime before labelling it DOM XSS.

## 3. Sinks

| Class | Sink | Executes when | Safe alternative |
| --- | --- | --- | --- |
| HTML | `innerHTML`, `outerHTML`, `insertAdjacentHTML` | Markup contains script-capable element/handler and CSP allows | `textContent`, `setHTML`, DOM builders |
| HTML | `document.write`, `document.writeln` | Same, and the document is still parsing | DOM APIs |
| HTML | `Range.createContextualFragment` | Same | Build nodes |
| HTML | jQuery `.html()`, `.append()`, `.prepend()`, `.before()`, `.after()`, `.replaceWith()`, `.wrap()` | String treated as HTML | `.text()`, DOM APIs |
| Script | `eval`, `Function`, `setTimeout(string)`, `setInterval(string)` | String is code | Function references, `JSON.parse` |
| Script | `script.text`, `script.src`, dynamic `import()` | Attacker controls code/URL | Static imports, allowlisted URLs |
| Navigation | `location.href`, `assign`, `replace`, `window.open`, `iframe.src`, `form.action`, `a.href`, `base.href` | `javascript:` scheme, `data:` document, `srcdoc` | URL allowlist, `http(s)` only |
| CSS | `style.cssText`, `insertRule`, stylesheet `href` | Legacy `expression()`; `url()` exfiltration | Static classes |
| Framework | Angular `bypassSecurityTrustHtml`, dynamic template compile; Vue `v-html`; React `dangerouslySetInnerHTML` | Sanitiser bypassed or absent | Interpolation, default sanitiser |
| Sanitised HTML | `setHTML`, `parseHTML` | Should sanitise by construction | Verify browser support and polyfill |

### 3.1 Sinks that are not execution

| Sink | Why it is not XSS alone |
| --- | --- |
| `textContent`, `innerText` | Writes text, not markup |
| `setAttribute('value', …)` on a non-URL attribute | Value semantics, not code |
| `JSON.parse` | Produces data |
| `console.log` | No execution |
| `localStorage.setItem` | Storage, not execution |
| `postMessage` send | Delivery, not execution |
| `fetch` URL | Request, unless the URL is `javascript:` in a navigable context |

## 4. Static analysis

Static analysis finds candidates. It does not confirm exploitability.

### 4.1 Pipeline

```mermaid
flowchart TB
    A["Collect scripts<br/>inline + external + source maps"] --> B["Parse to AST"]
    B --> C["Locate sinks"]
    C --> D["Backward slice<br/>arguments and assignments"]
    D --> E["Locate sources"]
    E --> F["Propagation check<br/>calls, objects, strings"]
    F --> G["Sanitiser check<br/>DOMPurify, encoders, textContent"]
    G --> H["Ranked candidate flows"]
    H --> I["Dynamic verification"]
```

### 4.2 Tooling

| Tool | Role | Limitation |
| --- | --- | --- |
| AST parser (Acorn, Babel, TypeScript compiler) | Reliable syntax tree for slicing | Build/heap cost on large bundles |
| Source maps + `sourcemapper` | Recover original source | Only if maps are exposed and in scope |
| `jsluice` (via `katana -jsl`) | Extract URLs and strings from JS | Not a taint tool |
| Regex search | High-recall candidate discovery | Very high false positives |
| Semgrep / CodeQL rules | Pattern-based flow checks | Rule quality and framework modelling |
| DOM Invader | Runtime source/sink instrumentation | Burp browser only; not a code review |
| Browser DevTools breakpoints | Confirm runtime flow | Manual, per-flow |

### 4.3 What to search for

```text
sources:  location.hash|location.search|location.href|document.referrer|
          window.name|event.data|localStorage|sessionStorage|document.cookie|
          currentScript.src
sinks:    innerHTML|outerHTML|insertAdjacentHTML|document.write|eval|
          Function\(|setTimeout\(|setInterval\(|script.src|location\.|
          window.open|srcdoc|insertRule|dangerouslySetInnerHTML|v-html
```

Regex finds the needle. The AST decides whether the needle is connected to a
source.

### 4.4 Propagation patterns that defeat naive matching

| Pattern | Example | Why it matters |
| --- | --- | --- |
| Aliasing | `const h = location.hash; el.innerHTML = h` | Source and sink are on different lines |
| Function boundary | `render(location.hash)` | Sink inside a function |
| Object property | `state.q = location.search; el.innerHTML = state.q` | Data flows through objects |
| String building | `el.innerHTML = '<p>' + q + '</p>'` | Concatenation hides the source |
| Template literal | ``el.innerHTML = `<p>${q}</p>` `` | Same |
| Array join | `el.innerHTML = parts.join('')` | Flow through collections |
| Decoding | `decodeURIComponent(location.hash)` | Decoding changes the bytes |
| JSON | `JSON.parse(x).html` | Flow through parsed data |
| Framework binding | `[innerHTML]="q"` | Template, not JS |
| Event indirection | `el.addEventListener('click', () => el.innerHTML = q)` | Deferred execution |

## 5. Dynamic analysis

### 5.1 DOM Invader

DOM Invader runs in Burp's built-in browser and instruments sources and sinks.
Verified capabilities (PortSwigger documentation, updated 2026-12-08):

| Capability | Use |
| --- | --- |
| Augmented DOM view of controllable sinks | Shows the XSS context and how input is sanitised |
| Canary injection | Places a unique canary in sources and observes where it reaches |
| Web message logging/modification/replay | Tests `postMessage` handlers; can send crafted messages |
| Prototype pollution source and gadget scanning | Finds client-side pollution and sinks |
| DOM clobbering detection | Finds clobberable globals |

Workflow:

1. Open the target in Burp's browser.
2. Enable DOM Invader and its canary.
3. Navigate the application, exercising routes and interactions.
4. Review sink hits; for each, inspect the stack trace and the value.
5. Replace the canary with a harmless execution marker and confirm.

DOM Invader's output is a candidate. Confirm with a browser oracle before
calling it XSS.

### 5.2 Manual instrumentation

When DOM Invader is unavailable, instrument the sink:

```js
// In DevTools console, before triggering the flow
const desc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
Object.defineProperty(Element.prototype, 'innerHTML', {
  set(v) {
    console.log('innerHTML <-', v, new Error().stack);
    return desc.set.call(this, v);
  },
  get: desc.get,
});
```

This reveals **what** reaches the sink and **where** it came from. It does not
prove that the value is attacker-controlled; that requires tracing the source.

### 5.3 Breakpoints

Chrome DevTools supports breakpoints on:

- event listener registration and dispatch,
- DOM mutation,
- URL changes,
- Trusted Types violations,
- script execution.

A breakpoint on the sink's setter, followed by a stack inspection, is often the
fastest way to prove a source-to-sink path.

## 6. Script-block injection

This is the S7 pattern, and it is **reflected**, not DOM, when the server writes
the value into the response.

### 6.1 Mechanism

```html
<script>
  var mainmenu = "MARKER";
</script>
```

- A quote can terminate the JS string, but the parser is still inside script
  data.
- `</script` ends the script element, regardless of JS syntax.
- Markup after `</script>` is parsed as HTML.

```html
<script>
  var mainmenu = "MARKER</script><script>/* proof */</script>";
</script>
```

The first `</script>` closes the original element; the following `<script>`
executes.

### 6.2 What to verify

| Check | Why |
| --- | --- |
| Is the response HTML (not JSON)? | Script data rules apply only to HTML parsing |
| Is the script inline (not `src`)? | External scripts are not affected by response reflection |
| Is there a length limit? | The proof must fit |
| Is `</script` filtered or encoded? | Determines whether the break-out is available |
| Does CSP allow inline script? | Execution may be blocked |
| Is the value JS-escaped (`<\/script>`)? | Escaping may neutralise the break-out |

### 6.3 JS string vs JS code

| Context | Break-out | Example requirement |
| --- | --- | --- |
| Double-quoted string | `"` + statement, or `</script` | `";<proof>//` or `</script><script>…` |
| Single-quoted string | `'` + statement, or `</script` | Same |
| Template literal | `` ` `` or `${` | Expression evaluation |
| Unquoted code | Direct expression | Syntax must remain valid |
| JSON in script | `</script` or `"` + structure | JSON escaping is not HTML escaping |

## 7. Web messages

### 7.1 Handler patterns

| Pattern | Risk | Why |
| --- | --- | --- |
| No `origin` check | High | Any window can send |
| `origin.includes('trusted.com')` | High | `trusted.com.evil.test` passes |
| `origin` regex without anchors | High | Substring match |
| `origin === 'https://trusted.com'` | Low | Exact match |
| Check `event.source` only | Medium | Source can be a window you control |
| `postMessage(..., '*')` in reply | Medium | Data leak to any origin |

### 7.2 Testing

1. Identify the handler and the sink from source.
2. Determine the expected message shape.
3. Open the target in a tab or iframe you control.
4. Send a harmless message with a unique marker.
5. Observe whether it reaches the sink and executes.
6. Test from a different origin you control; do not rely on the developer console
   alone, because `event.origin` may be `null` or the page's own origin.

```js
// From a page you control, with a reference to the target window
target.postMessage({ type: 'render', html: '<b>kx7f3a91</b>' }, '*');
```

The proof is execution in the target origin, not the send.

## 8. Storage and persistence

| Storage | Test | Notes |
| --- | --- | --- |
| `localStorage` | Set a key you control, reload, observe sink | Persists across sessions |
| `sessionStorage` | Same, within the tab | Cleared on tab close |
| IndexedDB | Inspect object stores, write a marker | Async; use application code paths |
| Cache API | Less common for XSS | Service worker interactions |
| Cookies | Set a non-HttpOnly cookie, observe render | Respect session boundaries |

Storage XSS is often **self-persisting**: the payload survives reloads and may
be rendered in other views. It is still only a finding if the stored value is
attacker-controlled and reaches an executable sink.

## 9. Prototype pollution and DOM clobbering

These are **enablers**, not XSS on their own.

### 9.1 Prototype pollution

| Step | Question | Evidence |
| --- | --- | --- |
| Source | Can input reach a recursive merge, `Object.assign`, or `__proto__` assignment? | Code path or payload effect |
| Pollution | Is a prototype property changed? | `({}).polluted === value` |
| Gadget | Does any sink read the polluted property? | A sink receives the value |
| Execution | Does the sink execute? | Browser oracle |

A pollution that changes an object but never reaches a sink is not XSS. Report it
as prototype pollution, with its own impact.

### 9.2 DOM clobbering

| Step | Question | Evidence |
| --- | --- | --- |
| Injection | Can you insert elements with `id`/`name`? | Rendered DOM |
| Clobber | Does a global or property resolve to your element? | `window.x`, `document.x` |
| Use | Does code use that global as a trusted value? | Source analysis |
| Execution | Does the value reach a sink? | Browser oracle |

A clobbered variable that is never used is not XSS.

## 10. Framework routing

| Framework / router | Source | Sink risk | Test |
| --- | --- | --- | --- |
| Hash router (`#/route`) | `location.hash` | `innerHTML` in route view | Navigate to crafted hash |
| History router | `location.pathname`, `history.state` | View rendering | Use in-app navigation |
| Angular | Route params, `[innerHTML]` | Sanitised by default; trust APIs bypass | Trace trust API use |
| React | Props, `dangerouslySetInnerHTML` | Raw HTML only where used | Trace props from URL/API |
| Vue | Route params, `v-html` | Raw HTML where used | Trace `v-html` data |
| Server-rendered SPA | Inline state (`window.__STATE__`) | `innerHTML` hydration | Inspect state serialisation |

Hydration is a special case: server-rendered HTML is re-parsed by client code. A
value that was safe in the server template may become executable if hydration
writes it to an HTML sink.

## 11. Decision tree

```mermaid
flowchart TD
    A["Client-side code uses attacker-controllable data"] --> B{"Source identified?"}
    B -- no --> C["Instrument sources; re-run flow"]
    B -- yes --> D{"Reaches a sink?"}
    D -- no --> E["Not XSS; record data flow"]
    D -- yes --> F{"Sink executes markup/code?"}
    F -- no --> E
    F -- yes --> G{"Sanitised for this context?"}
    G -- yes --> H["Verify sanitiser; mXSS only if re-parse"]
    G -- no --> I["Build harmless marker"]
    H --> I
    I --> J["Browser oracle"]
    J --> K{"Executes?"}
    K -- yes --> L["E3 DOM XSS"]
    K -- no --> M["Re-check source control and sink context"]
```

## 12. Checklist

- [ ] Source identified and shown to be attacker-controllable.
- [ ] Propagation traced through aliases, functions, objects, and strings.
- [ ] Sink identified and classified (HTML, script, URL, CSS, framework).
- [ ] Sanitiser identified and its context correctness assessed.
- [ ] Server reflection vs client-side source distinguished.
- [ ] Script-block injection treated as reflected unless the source is client-side.
- [ ] `postMessage` origin check inspected, including substring/regex flaws.
- [ ] Storage sources tested with a marker and a reload.
- [ ] Prototype pollution proved only with a gadget and execution.
- [ ] DOM clobbering proved only with a use and execution.
- [ ] Framework trust APIs traced, not assumed.
- [ ] Browser oracle used; stack trace captured.
- [ ] Evidence level assigned (E2/E3).
- [ ] Harmless marker only; no data access.

## 13. Citations

- PortSwigger, DOM-based XSS:
  <https://portswigger.net/web-security/cross-site-scripting/dom-based>
- PortSwigger, DOM Invader:
  <https://portswigger.net/burp/documentation/desktop/tools/dom-invader>
- PortSwigger, web message sources:
  <https://portswigger.net/web-security/dom-based/controlling-the-web-message-source>
- PortSwigger, DOM clobbering:
  <https://portswigger.net/web-security/dom-based/dom-clobbering>
- PortSwigger, prototype pollution:
  <https://portswigger.net/web-security/prototype-pollution>
- OWASP DOM-based XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html>
- WHATWG HTML Standard, parsing:
  <https://html.spec.whatwg.org/multipage/parsing.html>
- MDN, `postMessage`:
  <https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage>
- MDN, Web Storage API:
  <https://developer.mozilla.org/en-US/docs/Web/API/Web_Storage_API>
- Chrome DevTools breakpoints:
  <https://developer.chrome.com/docs/devtools/javascript/breakpoints>
