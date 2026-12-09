# 04 — Parameter Discovery

Finding inputs the crawl never showed: hidden parameters, source-derived names,
headers, body keys, and error-path reflections.

## 1. Why parameters are missed

| Miss reason | Example | Discovery route |
| --- | --- | --- |
| Not linked in the UI | `?debug=1`, `?auth_status=`, `?callback=` | Dictionary mining, source attributes, JS strings |
| Generated client-side | Route params assembled in a bundle | JS intelligence |
| Different role | Admin-only filter or export parameter | Role mapping |
| Different content type | JSON body key, multipart part | API docs, form extraction |
| Header-only | `X-Forwarded-Host`, `Referer`, `User-Agent` | Header inventory |
| Cookie-only | Locale, theme, affiliate | Cookie inventory |
| Path segment | `/user/<name>` | Path pattern analysis |
| Historical only | Old endpoint still routable | Wayback / Common Crawl |
| Error-triggered | Value only reflected when validation fails | Invalid-value probing |
| Case/alias variants | `userId` vs `user_id` vs `uid` | Naming variants |

## 2. Location taxonomy

| Location | How it is sent | Discovery method | Notes |
| --- | --- | --- | --- |
| Query | `?name=value` | Crawl, history, dictionary, source names | Cheapest to test |
| Path | `/segment/value` | Route analysis, history | Often decoded twice |
| Body (urlencoded) | `name=value&…` | Form extraction, docs | Content-Type matters |
| Body (multipart) | Parts with names | Form extraction, upload flows | Filename and headers are inputs too |
| Body (JSON) | Object keys | API docs, JS calls, error messages | Nested keys and arrays |
| Body (XML) | Elements/attributes | SOAP/WSDL, feeds | XXE is separate |
| Header | `Name: value` | Proxy history, framework defaults | Stored in logs/admin panels |
| Cookie | `Cookie: name=value` | Session inspection | Often rendered in account pages |
| Fragment | `#value` | JS source | Never sent to server |
| Web message | `postMessage` payload | JS source | Origin check is the control |

## 3. Discovery sources, in cost order

```mermaid
flowchart TB
    A["Cheapest: existing evidence"] --> A1["Crawl + form extraction"]
    A --> A2["Historical URLs"]
    A --> A3["OpenAPI / GraphQL schema"]
    A --> A4["JS strings + source maps"]
    B["Medium: structural inference"] --> B1["Source id/name/data-* attributes"]
    B --> B2["Route patterns and path params"]
    B --> B3["Error-message probing"]
    B --> B4["Header/cookie inventory"]
    C["Most expensive: dictionary mining"] --> C1["Small high-signal list"]
    C --> C2["Framework/common names"]
    C --> C3["Remote parameter corpora"]
    D["Validation"] --> D1["Baseline diff"]
    D --> D2["Marker reflection"]
```

Always exhaust A and B before C. Dictionary mining sends many requests and
produces many false positives.

### 3.1 Crawl and form extraction

`katana -fx` emits forms, inputs, textareas, and selects as JSON. Parse the
`name` and `id` attributes into candidates. Include:

- hidden inputs (CSRF tokens are not test targets, but their *names* reveal the
  framework),
- submit button names (some frameworks route on them),
- `<select>` names,
- `textarea` names,
- `data-*` attributes read by JS.

### 3.2 Historical URLs

Historical URLs often contain parameter names removed from the current UI.
Extract the query keys, not the values:

```bash
gau example.test --o historical.txt
# Extract unique parameter names from historical URLs
```

Then re-check each endpoint live. A historical URL that now returns `404` is not
a candidate.

### 3.3 API specifications

OpenAPI/Swagger documents are a high-yield, low-noise source.

| Source | What to extract |
| --- | --- |
| `/openapi.json`, `/swagger.json`, `/api-docs` | Paths, methods, query/body/header parameters, enums |
| GraphQL introspection (if enabled and in scope) | Types, mutations, input objects |
| Postman collections in JS or docs | Example requests with parameter names |
| SDK source in the page | Client method signatures and parameter objects |

### 3.4 JavaScript strings and source maps

Search bundles for:

- `?` followed by identifier-like text,
- `params: {`, `query: {`, `data: {`,
- `get('`, `post('`, `fetch(`,
- `location.search`, `URLSearchParams`,
- `searchParams.get('`,
- route definitions (`path: '/user/:id'`).

A parameter name found in a bundle is a hypothesis. Confirm the server accepts
it before testing for XSS.

### 3.5 Source attributes (the S2 technique, formalised)

The article's observation — inspect `id` attributes and try them as GET
parameters — works because client code and server code often share a vocabulary.
Generalise the candidate set:

| Attribute / pattern | Example | Why it may be a real parameter |
| --- | --- | --- |
| `id` | `<div id="error_message">` | JS or server may read the same name |
| `name` | `<input name="returnUrl">` | Form field name |
| `data-*` | `data-user-id="42"` | JS dataset key |
| `aria-*` | `aria-describedby="help"` | Less likely, but cheap |
| `for` | `<label for="email">` | Mirrors input name |
| `class` tokens | `js-search-query` | Sometimes used as selectors for query keys |
| `<meta>` names | `csrf-param`, `locale` | Framework configuration |

Procedure:

1. Fetch the page once.
2. Extract candidate tokens with a bounded regex over the HTML (cap at, say,
   200 unique tokens per page).
3. Rank tokens that also appear in JS or in the URL as query keys.
4. Send one marker per token, batched where safe, and compare responses.
5. Stop at the first token that reflects into an executable context.

**Limit.** Most `id` values are presentation-only. Expect a low hit rate. Treat
the technique as a cheap generator, not a reliable oracle.

### 3.6 Error-message probing

Many applications reflect invalid values in validation errors. This is both a
discovery signal and a reflection context.

| Probe | What to look for |
| --- | --- |
| Missing required value | "Field `X` is required" — reveals parameter name |
| Wrong type | "Expected integer for `page`" — reveals type and parser |
| Out-of-range | "`page` must be between 1 and 100" |
| Unknown enum | Echoes the supplied value inside an error |
| Duplicate value | Echoes the value in a conflict message |
| Malformed JSON | Parser error with a byte offset and fragment |
| Unknown field | "Unexpected field `foo`" — confirms strict schema |

Error pages are high-value because they frequently interpolate the offending
value without context-aware encoding. They are also often cached or suppressed
in production; verify per endpoint.

### 3.7 Headers and cookies

Inventory every header the application echoes or stores. High-value names:

| Header | Where it commonly appears |
| --- | --- |
| `User-Agent` | Analytics, admin "last seen" panels, error pages |
| `Referer` | Analytics, redirect-back links, logs |
| `X-Forwarded-For` / `X-Real-IP` | Admin panels, audit logs |
| `X-Forwarded-Host` | Password-reset links, absolute URL generation |
| `Origin` | CORS responses, logs |
| `Accept-Language` | Locale selection, error messages |
| Custom `X-*` headers |Debug panels, tenant routing |

Cookies are inputs when their values are rendered. Test only cookies you can set
yourself; do not tamper with other users' sessions.

## 4. Dictionary mining with baselines

Dictionary mining asks: *does adding this parameter change the response in a way
that suggests the server recognised it?*

### 4.1 Baseline design

For each endpoint, capture:

| Request | Purpose |
| --- | --- |
| `B0`: no added parameter | Baseline |
| `B1`: `name=<random-benign-token>` | Detects generic reflection |
| `B2`: `name=<random-benign-token-2>` | Detects value-dependent noise |
| `B3`: repeated `B1` | Detects caching / non-determinism |

A parameter is a candidate only if `B1` differs from `B0` **and** the difference
is stable across `B1`/`B3`, or if `B1` and `B2` differ in a value-dependent way.

### 4.2 Signals and their reliability

| Signal | Reliability | False-positive cause |
| --- | --- | --- |
| Status code change | Medium | Rate limiting, WAF, random errors |
| Content-length change | Medium | Timestamps, ads, CSRF tokens |
| New error text | High | Validation path reached |
| Value echoed | High (for reflection) | Generic search page echoes any query |
| Response time change | Low | Network jitter, cache |
| Redirect location change | Medium | Canonicalisation |
| Header change | Medium | Debug headers vary per request |
| JSON schema change | High | Strict parser accepted/rejected the key |

Normalise before diffing: remove CSRF tokens, timestamps, nonces, ad IDs, session
IDs, and randomised class names. Diff at the level of *specific attributes*
(status, selected headers, the text node around the reflection), not whole-body
similarity — the same discipline PortSwigger's probe-pair work applies to
server-side injection.

### 4.3 Arjun

```bash
# GET parameter discovery, rate-limited
arjun -u https://app.example.test/search \
  -m GET \
  -w medium \
  -t 2 \
  --ratelimit 2 \
  -oJ arjun-search.json

# JSON body keys
arjun -u https://app.example.test/api/search \
  -m JSON \
  --include '{"query":{"text":"x",$arjun$}}' \
  --ratelimit 2

# Passive names for the domain, then check them on this endpoint
arjun -u https://app.example.test/search --passive example.test
```

| Flag | Effect | Caution |
| --- | --- | --- |
| `-m GET/POST/JSON/XML` | Location to mine | Match the real request format |
| `-w small\|medium\|large` | Built-in wordlist | `large` is noisy; start small |
| `-t` | Threads | Keep at 1–2 on production |
| `--ratelimit` | Requests/second | Align with policy |
| `--stable` | 1 thread + 6–12 s delay | Use for fragile targets |
| `--passive` | Collect names from historical sources | Names still need live confirmation |
| `--include` | Persistent values/JSON skeleton | Preserve auth and required fields |
| `-c` | Query chunk size | Avoid URL length limits |

### 4.4 ffuf

```bash
ffuf -u 'https://app.example.test/search?FUZZ=khxss' \
  -w params.txt \
  -mc all \
  -ac \
  -fr '(csrf|nonce|request-id)' \
  -rate 10 -t 5 \
  -of json -o ffuf-params.json
```

| Flag | Effect | Caution |
| --- | --- | --- |
| `-mc all` | Keep all status codes | Necessary because many "hits" are errors |
| `-ac` | Auto-calibrate filters | Calibration requests count against budget |
| `-fr` | Filter regex | Removes volatile tokens from comparison |
| `-rate` / `-t` | Rate/concurrency | Set both; `-t` alone can burst |
| `-of json` | Machine-readable output | Preserve for the evidence pack |

Do not combine a large wordlist with `-mc all` and no calibration; the output
will be unreadable and the target will see a burst.

### 4.5 Dalfox discovery-only

Dalfox can mine parameters and stop before payload injection, which is useful as
a second opinion on candidates.

```bash
dalfox scan https://app.example.test/search \
  --only-discovery \
  -W params.txt \
  --rate-limit 5 \
  -f json -o dalfox-discovery.json
```

Relevant flags verified against the v3.3.0 CLI reference:

| Flag | Effect |
| --- | --- |
| `--only-discovery` | Stop after discovery; no XSS payloads |
| `--skip-discovery` | Skip discovery entirely |
| `-W, --mining-dict-word` | Custom parameter wordlist |
| `--remote-wordlists burp,assetnote` | Additional remote corpora |
| `--skip-mining-dict` | Disable dictionary mining |
| `--skip-mining-dom` | Disable mining from `<input>` `id`/`name` and query keys referenced by page scripts |
| `--skip-reflection-header` / `--skip-reflection-cookie` / `--skip-reflection-path` | Disable those reflection checks |

`--skip-mining-dom` is the closest built-in analogue of the S2 technique; it
mines names from input attributes and script-referenced query keys.

## 5. Naming variants

When a name is *almost* accepted, try variants before concluding absence.

| Variant family | Examples |
| --- | --- |
| Casing | `userId`, `userid`, `USERID` |
| Separators | `user_id`, `user-id`, `userId` |
| Prefixes | `x_user_id`, `input_user_id`, `_user_id` |
| Suffixes | `user_id[]`, `user_id[]=`, `user_id.value` |
| Aliases | `q` / `query` / `search` / `term` / `keyword` |
| Framework conventions | `__VIEWSTATE`, `_method`, `authenticity_token` |
| Duplication | `id=1&id=2` (HTTP parameter pollution) |
| Array/object syntax | `a[b]=c`, `a[]=c`, `a.b=c` |

Test variants only on endpoints where the base name showed a signal. Otherwise
the request cost multiplies without evidence.

## 6. Decision tree

```mermaid
flowchart TD
    A["Endpoint"] --> B{"Documented or observed inputs?"}
    B -- yes --> C["Enumerate from docs/forms/JS"]
    B -- no --> D{"Historical URLs?"}
    D -- yes --> E["Extract query keys, re-check live"]
    D -- no --> F{"Source tokens / JS keys?"}
    F -- yes --> G["Marker-probe top candidates"]
    F -- no --> H{"Error path reachable?"}
    H -- yes --> I["Invalid-value probing"]
    H -- no --> J["Small dictionary mining with baselines"]
    C --> K["Baseline + benign + marker"]
    E --> K
    G --> K
    I --> K
    J --> K
    K --> L{"Stable response difference?"}
    L -- no --> M["Reject; record cost"]
    L -- yes --> N{"Value reflected?"}
    N -- no --> O["Keep as behavioural candidate"]
    N -- yes --> P["05 — Context analysis"]
```

## 7. Request budget

| Activity | Default | Notes |
| --- | --- | --- |
| Source-token probing | 1 request/token | Cap 200 tokens/page |
| Error probing | 6 requests/endpoint | Missing, wrong type, range, enum, malformed, unknown field |
| Small dictionary | 100 names/endpoint | Only after cheaper sources fail |
| Medium dictionary | 500 names/endpoint | Require a P0/P1 endpoint |
| Remote corpora | Disabled by default | High noise; enable per engagement |
| Baseline set | 4 requests/endpoint | `B0`, `B1`, `B2`, `B3` |

## 8. Checklist

- [ ] Query, path, body, JSON, multipart, header, cookie, fragment, and message locations considered.
- [ ] Crawl and form extraction completed before dictionary mining.
- [ ] Historical parameter names extracted and re-checked live.
- [ ] OpenAPI/GraphQL/JS sources parsed where available.
- [ ] Source `id`/`name`/`data-*` tokens probed with a per-page cap.
- [ ] Error paths probed for reflection and parameter disclosure.
- [ ] Headers and cookies inventoried as inputs.
- [ ] Baselines captured, including a repeat for determinism.
- [ ] Normalisation removes CSRF, nonce, timestamp, and ad noise.
- [ ] Naming variants tried only after a base signal.
- [ ] Requests per activity recorded and capped.
- [ ] Candidates handed to context analysis with evidence level E0/E1.
- [ ] No parameter brute force outside policy.

## 9. Citations

- Arjun usage: <https://github.com/s0md3v/Arjun/wiki/Usage>
- `ffuf` flags: <https://github.com/ffuf/ffuf>
- Dalfox CLI reference: <https://dalfox.hahwul.com/reference/cli/>
- PortSwigger, backslash-powered scanning (baseline/probe-pair reasoning):
  <https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes>
- OWASP WSTG, testing for reflected XSS:
  <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting>
- OWASP WSTG, testing for HTTP parameter pollution:
  <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution>
