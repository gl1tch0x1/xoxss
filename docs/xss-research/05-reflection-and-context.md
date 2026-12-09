# 05 — Reflection and Context Analysis

The discipline that turns "my string came back" into "this position can execute,
and here is what the parser requires".

## 1. Purpose

Context analysis answers four questions in order:

1. **Did the input survive to the response?** (reflection)
2. **Where exactly did it land?** (context)
3. **What transformation was applied?** (encoding / escaping / filtering)
4. **What would execution require here?** (context-viable injection)

Only question 4, answered yes and then confirmed in a browser, is XSS.

## 2. Marker design

Use a marker that is unique, harmless, and easy to find byte-for-byte:

```
kx7f3a91
```

Rules:

| Rule | Reason |
| --- | --- |
| Lowercase letters + digits only for the first probe | Avoids triggering filters and encoding before you know the context |
| Unique per parameter and per request | Attribution |
| No meaning in any language | Avoids keyword filters |
| Fixed length | Makes offset and truncation visible |
| Recorded in a run log | Reproducibility |
| Never a real name, email, or token | Data hygiene |

After locating the reflection, send **delimiter probes** to learn the parser's
rules. Delimiter probes are single characters or short pairs, not payloads:

| Probe | Question |
| --- | --- |
| `<` and `>` | Is markup parsed here? |
| `"` and `'` | Does a quote terminate the surrounding construct? |
| `` ` `` | Template literal or unquoted attribute? |
| `&` | Are character references decoded? |
| `\` | Is there backslash escaping (JS/JSON)? |
| `/` | Comment or tag close? |
| newline / tab | Does whitespace change parsing? |
| `-->` | Does a comment close? |
| `</script` | Does script data end? |
| `</style` | Does style data end? |

Each probe is paired with a control that differs in one character, so the
difference is attributable. This is the transferable core of PortSwigger's
probe-pair method, applied to reflection characterisation rather than
server-side injection detection.

## 3. Procedure

```mermaid
flowchart TD
    A["Baseline request<br/>no marker"] --> B["Marker request<br/>unique token"]
    B --> C{"Token present?"}
    C -- no --> D["No reflection<br/>check stored/blind path"]
    C -- yes --> E["Locate exact occurrences<br/>byte offsets + surrounding 80 chars"]
    E --> F["Classify context"]
    F --> G["Send delimiter probes"]
    G --> H["Map transformations"]
    H --> I{"Can a syntactically valid<br/>executable injection survive?"}
    I -- no --> J["E1 only<br/>record and stop"]
    I -- yes --> K["E2<br/>build context-matched proof"]
    K --> L["Browser execution oracle"]
    L --> M{"Executed?"}
    M -- yes --> N["E3"]
    M -- no --> O["Re-classify<br/>parser differs from model"]
```

### Step 1 — Baseline

Fetch the endpoint without the marker. Save status, headers, body hash, and the
region where you expect the input to appear. If the page is non-deterministic,
fetch twice; if the two baselines differ materially, isolate the varying regions
before proceeding.

### Step 2 — Marker

Send the marker in exactly one input. Do not send a payload yet.

### Step 3 — Locate

Search for every occurrence of the marker. For each:

- record the byte offset,
- record the surrounding 80–120 characters,
- note whether the occurrence is in the raw HTML, inside a `<script>`, inside an
  attribute, inside a JSON blob, or in a header,
- note whether it is duplicated (e.g., once in a meta tag and once in the body).

A marker that appears in three places may have three different contexts. Test
the one that matters for execution; report the others separately if they are
distinct sinks.

### Step 4 — Classify

Use the taxonomy in §4.

### Step 5 — Probe

Send delimiter probes one at a time and compare the reflection of each to the
marker baseline. Record what changed:

| Observation | Inference |
| --- | --- |
| `<` echoed raw | Markup may be parsed |
| `<` → `&lt;` | HTML-encoding applied |
| `<` → `\u003c` | JS/JSON encoding applied |
| `<` → `%3C` | URL encoding applied |
| `<` removed | Strip filter |
| `<` → `＜` (fullwidth) | Unicode normalisation |
| `"` → `\"` | Backslash escaping |
| `"` → `&quot;` | HTML entity encoding |
| Marker truncated at N chars | Length limit |
| Marker appears only after `?x=1` | Conditional rendering |
| Marker appears in a different case | Case folding |

### Step 6 — Model

Write a one-line model of the transformation, e.g.:

> `q` is HTML-entity-encoded for `<`, `>`, `"`, `'`, and `&`, then inserted
> inside a double-quoted `value` attribute of an `<input>`.

That model predicts what will and will not work. Test the prediction with one
confirmation probe before building a proof.

## 4. Context taxonomy

The table gives the **minimum syntactic requirement** for execution in each
context. It is not a payload list; it is a parser model.

| ID | Context | Example surrounding text | What must survive | What executes | Common failure |
| --- | --- | --- | --- | --- | --- |
| C1 | HTML text | `<p>MARKER</p>` | `<` and a script-capable start tag | `<script>`, event-handler element, SVG | `<` encoded; CSP blocks inline |
| C2 | RCDATA (`title`, `textarea`) | `<title>MARKER</title>` | `</title>` or `</textarea>` | A following `<script>` | Tags inside RCDATA are text until the end tag |
| C3 | Raw text (`script`) | `<script>var a="MARKER";</script>` | `</script` to end script data, or a string break-out plus code | Markup after `</script>`, or JS code inside the block | Quotes alone do not escape the script element |
| C4 | Raw text (`style`) | `<style>.a{content:"MARKER"}</style>` | `</style>` | Markup after the style element | CSS string break-out does not execute script in modern browsers |
| C5 | Quoted attribute | `<input value="MARKER">` | The matching literal quote | A new attribute (event handler) or `>` + new tag | Entity-encoded quote does not terminate the attribute |
| C6 | Single-quoted attribute | `<input value='MARKER'>` | Literal `'` | Same as C5 | Same |
| C7 | Unquoted attribute | `<input value=MARKER>` | Whitespace or `>` | New attribute or new tag | Quotes are parse errors but remain part of the value |
| C8 | Attribute name | `<input MARKER="x">` | Whitespace, `=`, or `>` | New attribute | Most filters do not consider this context |
| C9 | Tag name | `<MARKER>` | `>` or whitespace | Attributes on the element | Unknown elements may be inert |
| C10 | URL attribute | `<a href="MARKER">` | A scheme the browser executes | `javascript:` on activation | `http(s)` only; sanitised schemes |
| C11 | `src` / `srcdoc` | `<iframe src="MARKER">` | `srcdoc` attribute or a script URL | Script in the nested context | CSP `frame-src`; type restrictions |
| C12 | Event-handler attribute | `<button onclick="MARKER">` | Valid JS syntax in the handler | Handler body | Handler name filtered; CSP inline |
| C13 | `style` attribute | `<div style="MARKER">` | CSS syntax | `url()` exfiltration; legacy `expression()` | Script execution generally not available |
| C14 | JS string (single/double) | `var a = "MARKER";` | Matching quote + statement break, or `</script` | JS code | Escaped quotes; still inside script data |
| C15 | JS template literal | ``var a = `MARKER`;`` | `` ` `` or `${` | JS expression | Escaped backtick |
| C16 | JS code | `var a = MARKER;` | Valid expression/code | Direct code | Syntax errors kill the block |
| C17 | JSON string | `{"a":"MARKER"}` | `"` and JSON structure | Nothing by itself | JSON is data; execution needs an HTML/JS sink |
| C18 | JSON embedded in HTML | `<script>var d={"a":"MARKER"}</script>` | `</script` or JS break-out | JS code | JSON encoding is not HTML encoding |
| C19 | HTML comment | `<!-- MARKER -->` | `-->` | Markup after the comment | Comment parsing quirks |
| C20 | SVG / MathML | `<svg><text>MARKER</text></svg>` | Namespace-appropriate element/attribute | SVG event handlers, `<script>` | XML parsing; foreign-content rules |
| C21 | Markdown | `**MARKER**` | Raw HTML passthrough | HTML/JS if the renderer allows it | Sanitised markdown escapes or strips |
| C22 | Client template | `<div>{{MARKER}}</div>` | Template expression syntax | Framework-evaluated expression | Interpolation escapes; compilation is separate |
| C23 | Email / PDF | `<td>MARKER</td>` | Renderer-specific HTML | Depends on renderer | Email clients strip script; PDF JS is separate |
| C24 | DOM sink (post-JS) | `el.innerHTML = MARKER` | Markup in the runtime string | Whatever the sink parses | Server response may show encoded text |

### Context is not just the response body

The same input can appear in multiple places with different encodings:

```html
<!-- occurrence 1: HTML text, encoded -->
<p>Results for &lt;b&gt;kx7f3a91&lt;/b&gt;</p>

<!-- occurrence 2: JS string, JSON-encoded -->
<script>window.query = "kx7f3a91";</script>

<!-- occurrence 3: attribute, raw -->
<input value="kx7f3a91">
```

Occurrence 3 is the interesting one. A scanner that searches for the marker and
reports "reflected" without distinguishing occurrences will misclassify the
page.

## 5. Transformation mapping

### 5.1 Encoding families

| Encoding | Tell-tale | Where it is correct | Where it fails |
| --- | --- | --- | --- |
| HTML entity (`&lt;`) | `&lt;`, `&#60;`, `&#x3c;` | HTML text and attribute values | Inside `<script>` (JS does not decode entities) |
| URL (`%3C`) | Percent triplets | URL components | HTML text; double-decoding bugs |
| JS string (`\u003c`, `\x3c`) | Backslash escapes | JS string literals | HTML parsing |
| JSON (`\"`, `\\`) | Backslash escapes | JSON strings | HTML/JS when embedded raw |
| CSS (`\3c`) | Backslash hex | CSS strings | HTML/JS |
| Base64 | Alphabet + padding | Data channels | Direct HTML/JS |
| Unicode normalisation | Fullwidth or lookalike characters | Display | Parser keywords |

### 5.2 Double decoding

A value may be decoded more than once:

```
input: %253Cscript%253E
decode 1: %3Cscript%3E
decode 2: <script>
```

Test with one level and two levels of encoding. If the second level appears raw
in the response, the application decoded twice. Record the exact number of
decodes; it determines the proof.

### 5.3 Character set

If the response declares a legacy charset, byte sequences can be interpreted
differently than the tester intended. Check `Content-Type` and any `<meta
charset>`. Do not build a proof on a charset ambiguity unless you can reproduce
it in the target browser configuration.

### 5.4 Truncation and length limits

Find the limit with increasing marker lengths. A limit matters because the
shortest executable proof may exceed it. If the limit is small, look for a
shorter sink (an event handler name, a `javascript:` URL) or a different
injection point.

## 6. Parser differentials

### 6.1 Script data

Inside `<script>`, the HTML parser looks for `</script` regardless of JavaScript
string syntax. This is why S7's `</script>` break-out works and why a quote
alone does not.

Relevant tokenizer states in the WHATWG HTML Standard:

- script data,
- script data less-than sign,
- script data end tag open,
- script data escape start / escape start dash,
- script data escaped / escaped dash / escaped dash dash,
- script data double escape start / double escaped.

The escaped states matter for legacy `<!--` and `<script>` sequences inside
script data. They are a source of surprising behaviour; verify in a browser
rather than reasoning from memory.

### 6.2 Foreign content

SVG and MathML switch the parser into foreign-content rules. Attribute casing,
self-closing syntax, and namespace transitions behave differently from HTML.
Mutation XSS frequently lives at these boundaries.

### 6.3 Mutation XSS

mXSS requires a parse → serialise → re-parse cycle:

```mermaid
flowchart LR
    A["Attacker HTML"] --> B["Sanitiser parses"]
    B --> C["Sanitiser serialises safe tree"]
    C --> D["Browser re-parses"]
    D --> E{"Tree changed?"}
    E -- yes --> F["Executable markup"]
    E -- no --> G["Safe"]
```

A sanitiser being present is not evidence of safety, and a sanitiser bypass is
not evidence of XSS until the browser executes the result. See
[06 — Advanced testing](06-advanced-testing.md) for the testing approach.

## 7. Response diffing

### 7.1 What to compare

| Layer | Compare | Why |
| --- | --- | --- |
| Status | Exact code | Cheap, but noisy |
| Headers | `Content-Type`, `Location`, `Content-Security-Policy`, `X-Frame-Options` | Reveals parser and defences |
| Body length | Normalised length | Detects insertion/removal |
| Reflection offsets | Position of marker occurrences | Detects context shifts |
| Surrounding bytes | ±80 chars around each occurrence | Detects encoding |
| DOM | Rendered DOM after JS | Detects client-side rewriting |

### 7.2 Normalisation

Before diffing, mask:

- CSRF tokens and nonces,
- timestamps and dates,
- request IDs and trace IDs,
- session identifiers,
- randomised CSS class names and build hashes,
- ad and analytics slots,
- A/B-test variants.

If a region changes between two identical baseline requests, it cannot be used
as evidence.

### 7.3 Attribute-level diffing

Whole-body similarity hides small but decisive changes. Compare specific
attributes:

```
status: 200 -> 200
content-type: text/html -> text/html
reflection[0].offset: 18422 -> 18422
reflection[0].prefix: '<div class="error">' -> '<div class="error">'
reflection[0].encoding: raw -> raw
```

This is the practical lesson from PortSwigger's probe-pair research: a
difference in one attribute can be more informative than a diff of the whole
response.

## 8. Worked examples

### 8.1 Error container (S2)

Observation: `?error_msg=kx7f3a91` produces:

```html
<div class="error">kx7f3a91</div>
```

Model: HTML text (C1), raw. Requirement: `<` must survive and a script-capable
element must be allowed. Confirmation probe: send `<b>` and inspect whether a
`<b>` element appears in the DOM. If yes, C1 is confirmed; build the smallest
executable proof and verify in the browser.

### 8.2 JavaScript variable (S1)

Observation: `?returnUrl=kx7f3a91` produces:

```html
<script>
  var returnUrl = "kx7f3a91";
  document.write(returnUrl);
</script>
```

Model: JS string (C14) inside script data (C3). Requirement: either break the
string and inject JS, or send `</script` to end script data and inject markup.
Quotes alone may change the string but not the parser state. Confirm by checking
whether `</script>` produces a new element in the DOM.

Note: `document.write` is only dangerous if the value it receives is
attacker-controlled *and* interpreted as HTML. The source-to-sink path must be
shown, not assumed.

### 8.3 Quoted attribute

Observation:

```html
<input type="text" value="kx7f3a91">
```

Model: double-quoted attribute (C5). Requirement: a literal `"` to close the
attribute. An entity-encoded `&quot;` will be decoded into the value, not
treated as a delimiter. If the quote survives, a new event-handler attribute or
a `>` followed by a new element is required.

### 8.4 URL attribute

Observation:

```html
<a href="/search?q=kx7f3a91">Back</a>
```

Model: URL attribute (C10). Requirement: control of the scheme or a parser
confusion that yields `javascript:`. Many frameworks validate or encode URL
schemes. Execution requires activation, which is user interaction. This is still
XSS, but the proof must state the interaction.

### 8.5 JSON response

Observation:

```http
Content-Type: application/json

{"query":"kx7f3a91"}
```

Model: JSON string (C17). JSON alone does not execute. If the same value is later
inserted into the DOM by client code, the DOM sink is the finding; the JSON
response is a source, not a sink.

## 9. Evidence levels in context analysis

| Finding state | Level | Reportable? |
| --- | --- | --- |
| Marker reflected, context unknown | E1 | No |
| Context classified, but no executable syntax survives | E1 | No |
| Executable syntax survives, not yet run | E2 | As a candidate only |
| Browser executed a harmless marker | E3 | Yes |
| Execution produced a bounded impact demo | E4 | Yes, with impact |

## 10. Decision tree

```mermaid
flowchart TD
    A["Marker reflected?"] -->|no| B["Check stored / blind / DOM source"]
    A -->|yes| C["Multiple occurrences?"]
    C -->|yes| D["Classify each separately"]
    C -->|no| E["Classify the single occurrence"]
    D --> F{"Any executable context?"}
    E --> F
    F -->|no| G["E1 — record and stop"]
    F -->|yes| H["Delimiter probes"]
    H --> I{"Required delimiter survives?"}
    I -->|no| J["Try alternate break-out<br/>or different occurrence"]
    I -->|yes| K["Build minimal context-matched proof"]
    J --> L{"Any viable path?"}
    L -->|no| G
    L -->|yes| K
    K --> M["Browser oracle"]
    M -->|executes| N["E3"]
    M -->|blocked| O["CSP / sanitiser / parser mismatch"]
    O --> P["06 — Advanced testing"]
```

## 11. Checklist

- [ ] Baseline captured twice; non-deterministic regions masked.
- [ ] Marker unique per parameter and per request.
- [ ] Every occurrence located with offset and surrounding bytes.
- [ ] Each occurrence classified independently.
- [ ] Delimiter probes paired with controls.
- [ ] Transformation model written in one sentence.
- [ ] Model tested with a confirmation probe.
- [ ] Encoding levels (single/double) determined.
- [ ] Length limit determined where relevant.
- [ ] Script-data and foreign-content rules considered.
- [ ] Response headers (`Content-Type`, CSP) recorded.
- [ ] Evidence level assigned (E1/E2), not inflated.
- [ ] No payload sent before the context was understood.

## 12. Citations

- WHATWG HTML Standard, tokenizer and tree construction:
  <https://html.spec.whatwg.org/multipage/parsing.html>
- PortSwigger, XSS contexts:
  <https://portswigger.net/web-security/cross-site-scripting/contexts>
- PortSwigger, backslash-powered scanning:
  <https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes>
- OWASP XSS Prevention Cheat Sheet (context-specific encoding):
  <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>
- OWASP DOM-based XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html>
- MDN, XSS attacks:
  <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/XSS>
- MDN, `innerHTML`:
  <https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML>
