# 01 — Source Intelligence

What the eight reference articles actually teach, which parts survive contact
with current browsers and tooling, where they overlap, and what to replace.

## 1. Method

Each article was captured in full to `research/xss/sources/` and read end to
end. The analysis separates four things that are easy to conflate:

1. **Observation** — what the author says happened.
2. **Technique** — the reusable procedure implied by the observation.
3. **Mechanism** — the browser or server behaviour that makes the technique
   work.
4. **Currency** — whether the mechanism and the named tool still behave that
   way.

The articles are field reports. None is a standard. Where an article conflicts
with a primary source (WHATWG HTML, W3C CSP, MDN, OWASP, vendor documentation,
or the tool's own repository), the primary source wins and the conflict is
recorded in §6.

### Source register

| ID | Source | Author / publisher | Published | Updated | Form |
| --- | --- | --- | --- | --- | --- |
| S1 | [How I Found Multiple XSS Vulnerabilities Using Unknown Techniques](https://infosecwriteups.com/how-i-found-multiple-xss-vulnerabilities-using-unknown-techniques-74f8e705ea0d) | Medium author `180ba8c4ad77` | 2024-03-05 | — | Narrative field report, 5 cases |
| S2 | [Unlocking XSS Vulnerabilities: A Simple Technique for Bug Hunters](https://mchklt.medium.com/unlocking-xss-vulnerabilities-a-simple-technique-for-bug-hunters-1278c2b441d3) | Medium author `e601ac360603` | 2023-09-13 | — | Single-technique note |
| S3 | [The Ultimate Guide to Finding and Escalating XSS Bugs](https://www.bugcrowd.com/blog/the-ultimate-guide-to-finding-and-escalating-xss-bugs/) | Luke "hakluke" Stephens, Bugcrowd | 2021-03-25 | — | Long-form guide |
| S4 | [Backslash Powered Scanning](https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes) | James Kettle, PortSwigger Research | 2016-11-04 | 2022-08-16 | Research paper |
| S5 | [XSS attacks and exploitation: the ultimate guide](https://www.yeswehack.com/learn-bug-bounty/xss-attacks-exploitation-ultimate-guide) | YesWeHack | 2025-02-11 | — | Long-form guide |
| S6 | [Hunting for blind XSS vulnerabilities: a complete guide](https://www.intigriti.com/researchers/blog/hacking-tools/hunting-for-blind-cross-site-scripting-xss-vulnerabilities-a-complete-guide) | `blackbird-eu`, Intigriti | 2025-01-04 | 2026-10-15 | Tool-guided guide |
| S7 | [How I got reflected XSS using an unknown technique](https://medium.com/@0xmekky/how-i-got-cross-site-scripting-xss-reflected-using-an-unknown-technique-ca4984827465) | Abdelrahem "0xmekky" Mekky | 2024-07-07 | — | Single-case note |
| S8 | [Master XSS Hunting Methodology](https://chintangurjar.com/posts/xss-hunting/) | Chintan Gurjar | 2025-02-03 | — | Seven-step methodology |

Retrieval note: the three Medium articles return `403` to direct HTTP clients.
They were retrieved through the Medium JSON endpoint, with the anti-XSSI prefix
stripped and the body reconstructed from `bodyModel.paragraphs`. The captured
text is the article body, not the full page furniture.

## 2. Per-source analysis

### S1 — Five cases, one pipeline

**What it teaches.** A complete hunting loop: enumerate, filter, reflect, scan,
then verify manually. The value is not any single payload; it is the sequence
and the four unusual surfaces the author found.

| # | Technique | Context | Tooling named | Evidence offered | Limitation |
| --- | --- | --- | --- | --- | --- |
| 1.1 | Subdomain → URL → parameter funnel, then `gf xss` to keep parameterised URLs | Reflected / DOM candidates | `subfinder`, `httpx`, `gau`, `katana`, `uro`, `gf`, `Gxss`, `dalfox` | Screenshots of pipeline stages | Pipeline is only as good as the pattern file and the crawler's coverage |
| 1.2 | Probe parameters that are written into JavaScript variables (`var returnUrl`, `var applicationUri`) and later passed to `document.write` | DOM XSS inside a script block | Browser devtools, manual | Claimed account takeover | The article does not show the exact sink-to-source path; `document.write` is only dangerous with attacker-controlled input |
| 1.3 | Hidden parameter `auth_status` reflected in an error/page path | Reflected | Manual request, then `ffuf` for host enumeration | Payload accepted after case change | The `403` was a filter response, not proof of absence |
| 1.4 | Blocklist bypass by alternating case and nesting (`<sCriPt>`, `<scr<script>ipt>`) | HTML tag context | Manual | Payload executed | Works only against naive substring blocklists; says nothing about allowlists or parser-aware filters |
| 1.5 | SVG upload with script content, later rendered | Stored | Manual | Claimed execution | Depends entirely on how the SVG is served and embedded (`<img>` does not execute script; direct navigation or `<object>`/`<iframe>` can) |
| 1.6 | `robots.txt` reveals a path that returns an internal error; changing `User-Agent` to `Mediapartners-Google` reveals a different application, which contains XSS | Reflected | Burp Match & Replace, Burp Scanner | Screenshot of an XSS finding | This is **cloaking / differential serving**, a server-side behaviour. It is a reconnaissance technique, not an XSS technique, and it is only appropriate where the program permits user-agent manipulation |

**Mechanism worth keeping.** The durable idea is *the surface you see is not the
surface the server has*. Different user agents, roles, headers, and hosts can be
routed to different code. That is a reconnaissance hypothesis, and it must be
tested within scope.

**What does not transfer.**

- The named tools and flags are partly stale (see §6): `Gxss` is archived and
  `dalfox file …` is not a v3 command.
- Case-alternation and tag-nesting bypasses are only relevant to substring
  blocklists. Modern frameworks encode by context; modern WAFs normalise.
- The SVG claim needs the embedding context stated. An SVG loaded through
  `<img src="x.svg">` is a static image and does not run script.

### S2 — Source attributes as a parameter oracle

**What it teaches.** After `gau` + `httpx -mc 200`, inspect the HTML source for
`id` attributes and try those names as GET parameters. In the reported case, one
of them was reflected inside an error-message `<div>`, and a payload executed.

| Technique | Context | Evidence offered | Why it can work | Limitation |
| --- | --- | --- | --- | --- |
| Harvest `id` values from source and replay them as query keys | Reflected | Before/after screenshots | Client-side code often reads a query key that the server also uses for error rendering; the `id` names the field the page expects | Most `id` values are unrelated to request handling; the hit rate is low and the request cost is linear in source size |
| Use an error container as a reflection oracle | Reflected in HTML text | Screenshot of execution | Error pages frequently interpolate the offending value without encoding | Error pages may be cached, rate-limited, or suppressed in production |

**Improvement.** Treat this as one hypothesis generator among several, not a
"trick". Derive candidates from `id`, `name`, `data-*`, form fields, JS object
keys, and route parameters, then rank by whether the page already renders an
error, a search summary, or a personalised greeting. Send one marker per
candidate and stop at the first executable context. See
[04 — Parameter discovery](04-parameter-discovery.md).

### S3 — The escalation guide

**What it teaches.** A broad, practical map: root cause, contexts, discovery,
filter bypass, escalation, and special cases.

| Area | Useful content | Status |
| --- | --- | --- |
| Context table | HTML, attribute, URL, script, style, comment contexts each need different break-out syntax | Current; matches PortSwigger Academy |
| Discovery | Manual browsing plus parameter mining, JS inspection, header injection, hidden fields | Current as a strategy; tool names aged |
| Filter bypass | Event handlers, alternative tags, encoding, polyglot, case, comments | Partly dated; polyglots are not universal and WAF normalisation defeats most case tricks |
| Escalation | Session theft, account takeover, CSRF bypass, phishing, keylogging, Electron `nodeIntegration` | Current conceptually; impact must be demonstrated, not asserted |
| SOP / CSRF | Same-origin policy, `document.domain`, cross-window interaction | Current, but `document.domain` is deprecated in modern browsers |
| "Referer header XSS is not possible since IE6" | — | **Dated / incorrect as a universal claim.** Header values can reach server-side templates and logs; browser handling of `Referer` varies. Test only where in scope |

**What to keep.** The escalation mindset: an XSS finding's severity depends on
what the executed code can reach — session context, CSRF tokens, privileged
actions, the origin's data. Escalation is an evidence activity, not a narrative
one.

**What to drop.** Payload-as-answer framing. The guide's bypass section reads as
a list to try; the same knowledge is better applied as a model of the filter
(what does it normalise, what does it compare, what does it re-encode?) — see
[06 — Advanced testing](06-advanced-testing.md).

### S4 — Probe pairs and transformation diffs

**What it teaches.** A general method for finding injection classes that
signature scanners miss. It is explicitly about **server-side** injection, not
XSS, but two ideas transfer directly.

| Idea | Original use | XSS-relevant adaptation |
| --- | --- | --- |
| Three scanner blind spots: rare technology, variants/filters, buried inputs | Argues signature scanners miss unknown backends and rarely reached parameters | Same three gaps apply to XSS scanners: uncommon template engines, context-specific encoding, and inputs behind multi-step flows |
| Suspicious input transformation | Send a baseline character and a control character, compare responses; a difference implies the input is being interpreted | Use benign sentinel pairs to detect whether a reflection is encoded, escaped, normalised, or interpreted |
| Probe-pair fuzzing | Send two probes that differ in one meaningful way; diff status, headers, body, and specific attributes | Compare the same input in two syntactically different forms to infer the parser's rule |
| Response-attribute diffing | Compare individual attributes rather than whole-body similarity | Detect subtler differences than `diff` on HTML, e.g. only an error string changes |
| Per-host throttling | Distributed targets need host-local rate limits | Same requirement for XSS scanning; a global rate limit can still overload one host |
| Semantic false positives | A changed response is not necessarily a vulnerability | A changed reflection is not execution |

**Critical correction.** Do not cite S4 as an XSS detection method. Its probe
pairs (`'`, `"`, `\`, `\\`, `\zz`) are designed to reveal server-side parsing of
quotes and backslashes. In XSS work the same probes are useful only to
characterise *how a reflection is transformed*, and the conclusion is still
subject to context analysis and browser confirmation.

**What is dated.** The paper's examples are PHP 5-era and its `e`-flag regex
discussion (`preg_replace` with `/e`) was removed in PHP 7. Do not reproduce
those specifics.

### S5 — Taxonomy plus a modern event handler

**What it teaches.** A current, well-organised survey of reflected, stored, DOM,
and blind XSS, with detection and exploitation workflows.

| Content | Assessment |
| --- | --- |
| Four-type taxonomy | Current and useful, with the caveat that reflected/stored/DOM describe *delivery*, not *sink* |
| Context-driven payload selection | Current |
| `oncontentvisibilityautostatechange` with `style="display:block;content-visibility:auto"` | Current. The event is real and documented by MDN; it fires when an element with `content-visibility: auto` becomes relevant. It expands the event-handler surface when common handlers are filtered |
| Authenticated reflected XSS chained with login CSRF | Current pattern; impact depends on the application's login flow and CSRF defences |
| Blind XSS via OAST | Current |
| Mitigation stack: validation, encoding, CSP, WAF, cookie flags | Mostly current, with one correction: a WAF is a mitigation layer, not a fix. CSP and `HttpOnly` reduce impact; they do not repair the injection |

**What to keep.** The event-handler observation is a good example of a general
principle: the set of executable attributes is larger than the set most filters
enumerate. Enumerate from the platform, not from memory.

### S6 — Blind XSS operations

**What it teaches.** The operating model for blind XSS: a callback server, a
payload that loads external script, and a list of injection points where a
privileged user might later view the input.

| Technique | Context | Limitation |
| --- | --- | --- |
| External script include (`<script src="//callback/…">`) | Any HTML injection that allows script tags | Blocked by CSP `script-src`, by allowlist sanitizers, and by contexts that only allow text |
| SVG `onload` + `atob` payload | Attribute/event context with length limits | Requires an SVG execution context and permission for the inline event handler; CSP `script-src` without `'unsafe-inline'` blocks it. `atob` itself is a built-in, not a network call |
| `img src` callback only | Severely restricted HTML | Proves the browser fetched the image; it does **not** prove script execution. This is an E1/E2 signal, not E3 |
| Injection-point list: feedback, UTM/referrer, headers, blog search, errors, invoices | Blind and stored | Broad lists encourage indiscriminate testing; scope and program rules still apply |

**Corrections.** The article says XSSHunter can be set up "in just 5 minutes".
Treat setup time as environment-dependent; the repository is maintained but the
deployment involves DNS, TLS, a database, and mail. Also, an `<img>` callback can
be triggered by a link preview bot or an email scanner. It is not proof of
execution by a privileged human; see
[08 — Blind and second-order XSS](08-blind-and-second-order.md).

### S7 — Script-block break-out

**What it teaches.** A minimal, high-signal case: several parameters reflect, a
unique marker per parameter identifies which one lands in `var topmenu` and
`var mainmenu`, a generic tag payload fails, and `</script>` closes the block so
a following `<script>` executes.

| Step | Technique | Why it matters |
| --- | --- | --- |
| 1 | Distinct marker per parameter | Attribution: you know which input produced which reflection |
| 2 | Read the surrounding source, not just the response body text | The reflection is inside a JS string, so HTML syntax is inert there |
| 3 | Try a generic break-out | Establishes that the obvious approach fails |
| 4 | Close the script element | In a classic `<script>` block, `</script>` ends script data; markup after it is parsed as HTML |
| 5 | Inject a new script element | Execution occurs in the page origin |

**Mechanism.** The HTML parser's *script data* states treat `</script` as the
end of the element regardless of JavaScript string syntax. That is why a quote
or a semicolon inside a JS string cannot escape the script block, while the
literal characters `</script` can. This is specified in the WHATWG HTML
Standard's tokenizer states, and it is the reason "JavaScript string context"
and "script block context" are different problems.

**Limitation.** If the response is served as `application/json`, if the script
is an external file, or if the context is a JavaScript module with different
termination rules, the same break-out does not apply. Always confirm by
execution.

### S8 — Seven-step methodology

**What it teaches.** A compact process with no payloads:

1. Identify where user input can appear.
2. Classify the reflection context (raw HTML, attribute, JavaScript, client-side
   templating, callback argument).
3. Develop an injection strategy (analyse filters, encodings, break-out,
   browser behaviour).
4. Move beyond initial attempts (DOM sinks, alternative events, template
   injection, chaining).
5. Check stored/persistent XSS.
6. Adjust and refine.
7. Verify and document.

**Assessment.** The strongest of the eight as a *method*, and the weakest as an
*evidence standard*: "confirm execution" is stated but not operationalised. This
program adopts the seven steps and adds the evidence model, browser oracle, and
false-positive gates the article leaves implicit.

**Caveat on step 4.** "Template injection" in the article conflates two
different bugs: client-side template injection in a framework and server-side
template injection (SSTI). They have different mechanisms and different impact.
Do not merge them in a report.

## 3. Cross-source technique matrix

`●` = primary treatment, `○` = mentioned, blank = absent.

| Technique | S1 | S2 | S3 | S4 | S5 | S6 | S7 | S8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Asset/URL recon pipeline | ● | ○ | ○ | | | | | ○ |
| Historical URL harvesting | ● | ● | ○ | | | | | |
| Parameter mining / hidden params | ● | ● | ● | ○ | ○ | | | ○ |
| Source-attribute → parameter | | ● | ○ | | | | | ○ |
| Unique marker per input | ○ | | ○ | ● | ○ | | ● | ○ |
| Context classification | ○ | ○ | ● | ○ | ● | ○ | ● | ● |
| Reflection vs execution distinction | ○ | ○ | ● | ● | ● | ● | ● | ● |
| Filter/WAF bypass | ● | | ● | ● | ● | ○ | ● | ○ |
| DOM source→sink analysis | ● | | ● | | ● | | ● | ● |
| Script-block break-out | | | ○ | | ○ | | ● | ○ |
| Stored XSS | ● | | ● | | ● | ● | | ● |
| Blind XSS / OAST | | | ○ | | ● | ● | | ○ |
| Differential serving / cloaking | ● | | | | | | | |
| File-upload XSS (SVG) | ● | | ○ | | ○ | | | |
| Escalation to impact | ● | | ● | | ● | ○ | | ○ |
| Verification/documentation | ○ | ○ | ○ | ○ | ● | ● | ● | ● |
| Request-cost awareness | | ○ | | ● | | | | |
| False-positive reasoning | | | ○ | ● | ○ | ○ | ○ | ○ |

### What the matrix reveals

1. **No source covers the full loop.** S1 and S3 are broad but thin on evidence;
   S4 is rigorous but not about XSS; S8 is process without proof. The program
   must synthesise.
2. **Verification is the weakest shared area.** Only S4 treats false positives
   as a first-class engineering problem. Every other source assumes the reader
   will "confirm manually".
3. **Differential serving (S1) appears once.** It is a valuable recon idea that
   deserves a controlled place in the methodology, not a headline technique.
4. **DOM coverage is split** between "inspect JS variables" (S1, S7) and
   "source/sink" (S3, S5, S8). Neither half is sufficient alone.

## 4. Durable principles extracted

These survive tool changes:

1. **The input surface is larger than the visible form.** Source attributes,
   JS object keys, headers, cookies, path segments, fragments, and stored fields
   all carry input.
2. **Encoding is context-specific.** HTML text, attribute, URL, JS string, JS
   code, CSS, and JSON each have different escape requirements. A payload that
   works in one context is inert in another.
3. **The parser decides, not the filter.** `<script>` inside a JS string is
   text; `</script>` ends the element. Attribute quoting, entity decoding, and
   URL parsing each create their own rules.
4. **A reflection is a lead, not a finding.** Execution must be observed.
5. **Impact is a property of the origin, not the payload.** The same execution
   is critical in an admin session and negligible in a sandboxed preview.
6. **Cheap signals should be used to avoid expensive requests.** A marker
   reflection can eliminate a parameter before any payload is sent.
7. **Automation should narrow, not conclude.** Scanners are best at ranking
   candidates and detecting differences; humans and browsers conclude.

## 5. Gap analysis against the deliverables

| Gap in the eight sources | Addressed by |
| --- | --- |
| No formal evidence levels | [02](02-taxonomy-and-attack-surface.md), [10](10-validation-and-false-positives.md) |
| No request-budget model | [09](09-low-noise-automation.md) |
| No coverage accounting / failure ledger | [09](09-low-noise-automation.md) |
| No systematic context taxonomy | [05](05-reflection-and-context.md) |
| No treatment of Trusted Types or Sanitizer API | [06](06-advanced-testing.md) |
| No second-order flow mapping | [08](08-blind-and-second-order.md) |
| No report template or severity discipline | [11](11-reporting.md) |
| No maintenance/currency process | [12](12-rd-roadmap-and-references.md) |
| Blind XSS treated as "set up a server" | [08](08-blind-and-second-order.md) adds privacy, bot-noise, and attribution controls |

## 6. Currency audit

Verified on 2026-12-08 against primary sources and repository metadata.

| Claim / artefact | Source | Status | Correction |
| --- | --- | --- | --- |
| `Gxss` for reflection filtering | S1 | **Superseded** | Repository `KathanP19/Gxss` is archived (last push 2024-08-04). Do not depend on it. Use a maintained reflection check or the scanner's own marker logic |
| `dalfox file XSS_Ref.txt` | S1 | **Dated** | Dalfox v3 is a Rust rewrite. Subcommands are `scan`, `server`, `payload`, `mcp`, `completion`; file input is `--input-type file` or piping |
| `gf xss` pattern workflow | S1 | **Tooling-dependent** | `gf` is maintained but pattern repositories vary in quality and freshness. Pin a reviewed pattern set at a commit |
| `httpx -mc 200` as a liveness filter | S2 | **Current** | `-mc` matches status codes as documented |
| `gau` historical URLs | S2 | **Current** | Maintained; providers include Wayback, Common Crawl, OTX, URLScan |
| `<sCriPt>` / `<scr<script>ipt>` blocklist bypass | S1 | **Dated as a general technique** | Only relevant to naive substring filters. Modern sanitisers parse and re-serialise |
| SVG upload always executes | S1 | **Overgeneralised** | Execution depends on delivery: `<img>` does not run script; direct navigation, `<object>`, `<iframe>`, or inline SVG can |
| `User-Agent: Mediapartners-Google` differential | S1 | **Current mechanism, high-risk technique** | Cloaking is real; only test where policy allows, and do not use it to bypass access controls |
| "Referer XSS not possible since IE6" | S3 | **Incorrect as stated** | Header values can reach server-side templates, logs, and analytics. Browser behaviour is not the only path |
| Polyglot payloads as universal bypass | S3 | **Dated** | Polyglots are context- and filter-specific; they are a convenience, not a guarantee |
| `document.domain` relaxation | S3 | **Superseded** | Deprecated; origin-agent-cluster and browser changes reduce its relevance |
| PHP `preg_replace` `/e` modifier | S4 | **Superseded** | Removed in PHP 7. Do not use the paper's PHP examples as current |
| Backslash probe pairs as XSS detection | S4 | **Misapplication risk** | They characterise server-side parsing of quotes/backslashes; they are not an XSS oracle |
| `oncontentvisibilityautostatechange` handler | S5 | **Current** | Documented by MDN; requires `content-visibility: auto` and a relevant element |
| XSSHunter "5 minutes" setup | S6 | **Unverified / environment-dependent** | DNS, TLS, database, and mail configuration dominate deployment time |
| `<img src=callback>` as blind XSS proof | S6 | **Insufficient** | Proves a fetch, not execution; bots and scanners produce false positives |
| WAF as an XSS mitigation | S3, S5 | **Partly correct** | Defence in depth, not a fix; WAFs are bypassable and should not close a finding |
| Seven-step method | S8 | **Current** | Adopted, with evidence levels and verification gates added |

## 7. What to adopt, adapt, and reject

Before a claim becomes a technique, it passes one triage path:

```mermaid
flowchart TD
    A["Claim in an article"] --> B["Extract the mechanism<br/>not the payload"]
    B --> C{"Mechanism reproduced<br/>against a primary source?"}
    C -- no --> D["Unverified<br/>do not build on it"]
    C -- yes --> E{"Still true in current<br/>browsers and tools?"}
    E -- no --> F["Dated or Superseded<br/>keep as context only"]
    E -- yes --> G{"Permitted by the<br/>programme's rules?"}
    G -- no --> H["Reject<br/>record the reason"]
    G -- yes --> I["Adopt or Adapt"]
    I --> J["Assign to a deliverable<br/>and a test"]
    D --> K["Currency audit"]
    F --> K
    H --> K
```

### Adopt

- S1's funnel and its insistence on verifying scanner output manually.
- S2's source-derived parameter candidates, as one generator among many.
- S3's context table and escalation mindset.
- S4's baseline/probe-pair discipline and attribute-level diffing.
- S5's four-type taxonomy and its demonstration that the executable attribute
  set is larger than the common list.
- S6's callback operational model, with stronger attribution rules.
- S7's unique-marker discipline and script-block break-out mechanism.
- S8's seven-step process, extended with evidence gates.

### Adapt

- S1's cloaking check → a scoped "rendering differential" test with explicit
  policy permission, recorded as reconnaissance, never as an access-control
  bypass.
- S2's `id` trick → a ranked candidate generator covering `id`, `name`,
  `data-*`, JS keys, and route params.
- S3's polyglots → context-specific minimal probes, not a universal string.
- S6's blind payloads → minimal external-script beacons with unique tokens,
  data minimisation, and bot-noise filtering.

### Reject

- Any claim that a reflected string is an XSS finding.
- Any bypass table presented without the filter model that makes it valid.
- Any tool command not verified against the current CLI.
- Any escalation narrative that was not demonstrated within the rules.
- Any test that reads, exports, or modifies real user data.

## 8. Review checklist

- [ ] Article captured in full and dated.
- [ ] Observation separated from technique and mechanism.
- [ ] Mechanism checked against a primary source.
- [ ] Tool command checked against the current CLI.
- [ ] Browser-specific claim checked against current browser behaviour.
- [ ] Overlap with another source recorded.
- [ ] Disposition assigned: adopt, adapt, reject.
- [ ] Destination deliverable named.
- [ ] Expired claim marked Dated, Superseded, or Unverified.
- [ ] No payload, bypass, or escalation copied without its conditions.

## 9. Citations

Primary sources consulted for this analysis (all retrieved 2026-12-08):

- WHATWG HTML Standard, tokenizer states for script data:
  <https://html.spec.whatwg.org/multipage/parsing.html>
- OWASP WSTG, Testing for Reflected XSS:
  <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting>
- OWASP WSTG, Testing for Stored XSS:
  <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/02-Testing_for_Stored_Cross_Site_Scripting>
- OWASP WSTG, Testing for DOM-based XSS:
  <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting_Flaws>
- OWASP XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>
- OWASP DOM-based XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html>
- PortSwigger Web Security Academy, XSS:
  <https://portswigger.net/web-security/cross-site-scripting>
- PortSwigger, XSS contexts:
  <https://portswigger.net/web-security/cross-site-scripting/contexts>
- PortSwigger, DOM-based XSS:
  <https://portswigger.net/web-security/cross-site-scripting/dom-based>
- MDN, XSS attacks:
  <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/XSS>
- MDN, `contentvisibilityautostatechange`:
  <https://developer.mozilla.org/en-US/docs/Web/API/Element/contentvisibilityautostatechange_event>
- Dalfox CLI reference (v3.3.0):
  <https://dalfox.hahwul.com/reference/cli/>
- `KathanP19/Gxss` repository metadata (archived):
  <https://github.com/KathanP19/Gxss>
