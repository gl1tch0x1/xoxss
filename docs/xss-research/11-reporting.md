# 11 — Reporting

Turning verified execution into a report a triager can reproduce, scope, and
remediate in one pass.

## 1. Principles

| Principle | Practice |
| --- | --- |
| Impact first | The first paragraph states what an attacker gains, not how the payload was encoded |
| Reproducible | Every claim maps to a request, an account, and an observed signal |
| Bounded | The impact statement describes what was demonstrated, not what might be possible |
| Specific | Name the parameter, context, sink, and role |
| Honest | Include controls, limitations, and anything that did not work |
| Actionable | Remediation addresses the root cause, not the payload |
| Minimal | One finding per root cause; affected routes listed as evidence |

## 2. Title

**Formula:**

```
<Type> XSS in <component/endpoint> via <parameter/input> allows <demonstrated impact>
```

| Good | Bad |
| --- | --- |
| Stored XSS in support ticket subject allows an agent session to execute attacker script | XSS vulnerability |
| Reflected XSS in `/search` via `q` allows script execution in the victim's session | Alert box on search page |
| DOM XSS in the account switcher via `location.hash` allows script execution in the admin origin | DOM XSS found |
| Blind XSS in the invoice `company` field executes in the finance review console | Blind XSS in invoice |

Rules:

- Name the type (reflected, stored, DOM, blind) and the component.
- Name the input.
- State the demonstrated impact, or "script execution" if impact is not
  demonstrated.
- Do not use "could", "potentially", or "may lead to".
- Do not put a CVSS score in the title.

## 3. Structure

```mermaid
flowchart TB
    A["Title"] --> B["Summary"]
    B --> C["Severity + vector + rationale"]
    C --> D["Affected assets"]
    D --> E["Root cause"]
    E --> F["Reproduction"]
    F --> G["Evidence"]
    G --> H["Impact (demonstrated)"]
    H --> I["Remediation"]
    I --> J["References + timeline"]
```

### 3.1 Summary

Two to four sentences:

1. What the vulnerability is.
2. Where it is.
3. Who is affected.
4. What was demonstrated.

Example:

> The `company` field of an invoice is stored without encoding and rendered in
> the finance review console. A low-privilege user can store a script payload
> that executes when a finance reviewer opens the invoice, in the reviewer's
> authenticated session. In a controlled test with two accounts, the payload
> executed and wrote a unique marker to the reviewer's DOM.

### 3.2 Severity

Include:

- the rating (Critical / High / Medium / Low / Informational),
- the CVSS 3.1 vector, if the programme uses CVSS,
- a one-paragraph rationale tied to the evidence.

Do not paste a calculator score without explaining the inputs.

### 3.3 Affected assets

| Field | Example |
| --- | --- |
| Asset | `https://app.example.test` |
| Endpoint | `POST /api/invoices` → `GET /internal/invoices/{id}` |
| Parameter | `company` |
| Role required to inject | Authenticated user |
| Role required to trigger | Finance reviewer |
| Browser / version | Chromium 13x, fresh profile |
| First observed | 2026-12-08 |

### 3.4 Root cause

State the missing control in one sentence, then explain the path:

> The invoice template renders `company` with an unescaped HTML interpolation
> (`{{{ company }}}`). The value is stored verbatim by the API and is not
> sanitised on read. The finance console uses the same template.

Supporting detail:

- the sink (`innerHTML`, template unescape marker, framework trust API),
- the encoding that was missing,
- why existing controls did not apply (CSP absent, sanitiser not used, etc.).

### 3.5 Reproduction

Number every step. Include:

- account setup (roles, not credentials),
- the exact request (method, URL, headers that matter, body),
- the exact value sent,
- the expected observation,
- the control case.

Use a redacted `curl` command or an HTTP request block. Do not include live
session tokens; use placeholders.

### 3.6 Evidence

| Evidence | Required? | Notes |
| --- | --- | --- |
| Request | Yes | Redacted, reproducible |
| Response excerpt | Yes | ±100 characters around the reflection |
| Execution proof | Yes for E3 | DOM marker, console, or beacon |
| Control request/response | Yes | Shows the signal is attributable |
| Screenshot / recording | Recommended | Your own account only |
| Callback log | For blind | Nonce, timestamp, origin; no cookies |
| Tool versions | Optional | Helps reproduce scanner behaviour |

### 3.7 Impact

Use the formula:

> An attacker who can <delivery> can execute JavaScript in <origin> as
> <victim role>. In a controlled test, this allowed <demonstrated action>. The
> demonstrated action was bounded to <scope>; no other user data was accessed.

Then list the actions the role can perform that make the impact material
(read-only, if possible):

- access to the role's own account data,
- ability to perform state-changing actions the role is authorised for,
- access to other tenants' data (only if demonstrated and allowed).

Do not list speculative capabilities.

### 3.8 Remediation

Give the root-cause fix first, then defence in depth.

| Layer | Recommendation |
| --- | --- |
| Output encoding | Context-correct encoding at the sink (HTML, attribute, URL, JS, CSS) |
| Templating | Use auto-escaping; remove `\|safe` / `{{{ }}}` / `Html.Raw` around user data |
| Sanitisation | If HTML is required, use a maintained sanitiser with a strict allowlist; keep it updated |
| DOM sinks | `textContent`, `setHTML`, DOM builders; avoid `innerHTML` with user data |
| Frameworks | Use escaping defaults; remove `bypassSecurityTrustHtml` / `dangerouslySetInnerHTML` / `v-html` on user data |
| URL handling | Allowlist `http(s)`; reject `javascript:` and `data:` where not needed |
| CSP | Nonce/hash-based `script-src`, `object-src 'none'`, `base-uri 'none'`; report-only first |
| Trusted Types | Enforce `require-trusted-types-for 'script'` after migrating sinks |
| Cookies | `HttpOnly`, `Secure`, `SameSite` (impact reduction, not a fix) |
| Uploads | Serve from a separate origin; `Content-Disposition: attachment`; correct `Content-Type`; CSP |
| WAF | Defence in depth only; never the primary fix |
| Tests | Add a regression test that renders the value in each context |

### 3.9 References

Link the standards and the specific framework documentation. Do not cite the
payload source.

## 4. Severity guidance

Severity is a function of **who** executes, **where**, and **what they can do**.

| Scenario | Typical rating | Why |
| --- | --- | --- |
| Self-XSS, no delivery | Low / Informational | Only the tester's session |
| Reflected, unauthenticated victim, limited actions | Medium (CVSS ~6.1) | Requires interaction; limited demonstrated impact |
| Reflected, authenticated victim, sensitive read demonstrated | High (CVSS ~8.2) | Session context plus demonstrated access to sensitive data |
| Stored, authenticated viewer, marker-only proof | High under matrices that weight persistence; CVSS ~6.4 for marker-only impact | No interaction and a persistent payload; matrices often weight the viewer's privilege above the base score |
| Stored/DOM/blind, privileged viewer, sensitive access demonstrated | Critical (CVSS ~9.6) | Privileged context and demonstrated data access |
| Blind, privileged viewer, execution demonstrated but access not demonstrated | High–Critical (CVSS 6.4–9.6) | The score tracks demonstrated access, not the viewer's title |
| Execution blocked by CSP/Trusted Types | Informational | Defence held; report as hardening |
| Reflection only | Informational | Not XSS |

Two ratings are legitimate at once: the programme's matrix label and the CVSS
base score. State both and say which one the report is following. Never use a
label that the evidence does not support, and never let a matrix label hide a
low demonstrated impact.

### 4.1 CVSS 3.1

Use CVSS as a communication tool, not a substitute for judgement.

Common vector shapes:

| Scenario | Vector (example) | Base | Notes |
| --- | --- | --- | --- |
| Reflected XSS, network, no privileges, user interaction, scope changed | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 | The classic reflected-XSS shape; limited demonstrated impact |
| DOM XSS, no privileges, user interaction | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 | Same shape as reflected |
| Reflected XSS with a demonstrated sensitive read | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N` | 8.2 | `C:H` only after demonstrating access to sensitive data |
| Stored XSS, low-privilege injector, limited impact | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` | 6.4 | Adjust `PR` to the injecting role; many programmes rate this High |
| Stored/DOM/blind XSS with demonstrated sensitive access | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N` | 9.6 | `C/I` must reflect demonstrated access, not the viewer's title |

Base scores above were computed with the CVSS v3.1 formula; verify with a
calculator before submitting.

Rules:

- `S:C` is commonly used for XSS because the vulnerable component (server) and
  the impacted component (browser session) differ. Some programmes use `S:U`;
  follow the programme's convention.
- `UI:R` for reflected/link-based; `UI:N` for stored execution without
  interaction.
- `PR` is the privilege required to **inject**, not to view.
- `C/I/A` must be justified by demonstrated impact. Do not use `C:H` unless you
  demonstrated access to sensitive data.
- If the programme uses its own severity matrix, use it and explain the mapping.

## 5. Report templates

### 5.1 Reflected XSS

````markdown
# Reflected XSS in <endpoint> via <parameter> allows script execution in the victim's session

## Summary
The `<parameter>` parameter of `<endpoint>` is reflected into `<context>` without
context-correct encoding. An attacker who convinces a victim to open a crafted
URL can execute JavaScript in the `<origin>` origin as that victim. In a
controlled test, the payload wrote a unique marker to the DOM.

## Severity
Medium — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (base 6.1)
Rationale: no privileges required to craft the link, user interaction required,
execution in the target origin, demonstrated DOM write. If the programme's
matrix rates reflected XSS High, use that label and state the mapping.

## Affected asset
- `https://app.example.test/search?q=`
- Role: any authenticated user (victim)

## Root cause
The search results template interpolates `q` into an HTML text node without
HTML-encoding. The value is not sanitised before rendering.

## Reproduction
1. Sign in as a test user (role: user).
2. Send the request below.
3. Observe the marker in the DOM and the console message.

```http
GET /search?q=<redacted-proof> HTTP/1.1
Host: app.example.test
Cookie: <session-placeholder>
```

Control: the same request with `q=<inert-twin>` produces no marker.

## Evidence
- Response excerpt: `<h1>Results for <marker></h1>`
- DOM: `document.title === '<marker>'`
- Console: `<marker>`
- Screenshot: attached (own account)

## Impact
An attacker can execute JavaScript in `app.example.test` as an authenticated
user who opens the link. The demonstrated action was a DOM write. With the
victim's session, the script could perform actions the victim is authorised for;
no such action was performed beyond the controlled marker.

## Remediation
HTML-encode `q` at the sink. Add a regression test for the search template.
Consider CSP with nonces as defence in depth.

## References
- OWASP XSS Prevention Cheat Sheet
- PortSwigger XSS contexts
````

### 5.2 Stored XSS

````markdown
# Stored XSS in <field> executes in the <viewer> console

## Summary
The `<field>` of `<object>` is stored verbatim and rendered in the `<viewer>`
console with an unescaped HTML interpolation. A low-privilege user can store a
payload that executes when a `<viewer role>` opens the object.

## Severity
High in the programme's matrix — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N`
(base 6.4) for the marker-only proof below. If the test demonstrates access to
sensitive admin data, use `C:H/I:H` (base 9.6, Critical) and show that evidence.
Rationale: low privileges to inject, no interaction by the viewer, privileged
context, demonstrated DOM write.

## Affected asset
- `POST /api/<object>` field `<field>`
- Render: `GET /internal/<object>/{id}`
- Injector role: user
- Viewer role: admin

## Root cause
The admin template uses `{{{ <field> }}}` (unescaped). The API stores the value
without sanitisation, and the read path does not re-encode.

## Reproduction
1. Create two controlled accounts: `user-a` and `admin-a`.
2. As `user-a`, submit the object with `<field>` set to the proof.
3. As `admin-a`, open the object in the console.
4. Observe the marker and the console message.

Control: an inert twin in the same field produces no marker.

## Evidence
- Create request and response
- Admin render response excerpt
- DOM marker + console
- Callback (if used) with nonce
- Screenshots of both controlled accounts

## Impact
An attacker with a normal account can execute JavaScript in the admin console
when an admin views the object. In the controlled test, this wrote a marker to
the admin DOM. The admin role can <list demonstrated capabilities>; no
destructive action was performed.

## Remediation
Remove the unescaped interpolation; encode at the sink; add a sanitiser if rich
text is required; add a regression test for the admin template.

## References
- OWASP XSS Prevention Cheat Sheet
- Framework escaping documentation
````

### 5.3 DOM XSS

````markdown
# DOM XSS in <component> via <source> allows script execution in the <origin> origin

## Summary
The `<component>` reads `<source>` and writes it to `<sink>` without
sanitisation. A crafted link executes JavaScript in the page origin.

## Severity
Medium — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (base 6.1). If the
programme's matrix rates DOM XSS High, use that label and state the mapping.

## Affected asset
- `https://app.example.test/#/<route>`
- Source: `location.hash`
- Sink: `innerHTML` in `<function>`

## Root cause
The router passes the hash fragment to `render()` which assigns to `innerHTML`.
No sanitisation or text-only rendering is applied.

## Reproduction
1. Open the URL with the proof in the fragment.
2. Observe the marker in the DOM.
3. Confirm the stack trace points to `<function>`.

Control: a fragment with an inert twin produces no marker.

## Evidence
- URL
- Stack trace / DOM Invader screenshot
- Marker + console
- Control

## Impact
An attacker can execute JavaScript in the origin when a victim opens the link.
The demonstrated action was a DOM write.

## Remediation
Use `textContent` or `setHTML`; validate the route parameter; add a regression
test for the router.

## References
- OWASP DOM-based XSS Prevention Cheat Sheet
- PortSwigger DOM Invader
````

### 5.4 Blind XSS

````markdown
# Blind XSS in <field> executes in the <internal viewer>

## Summary
The `<field>` is stored and later rendered in `<internal viewer>`, which is not
accessible to the injecting user. A payload with a unique callback executed in
the viewer's session.

## Severity
High in the programme's matrix — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N`
(base 6.4) for the beacon-only proof; use `C:H/I:H` (base 9.6) only if sensitive
access is demonstrated.
Rationale: low privileges to inject, privileged viewer, execution confirmed by a
JavaScript beacon from the internal origin, no user data accessed.

## Affected asset
- Injection: `<form>` field `<field>`
- Render: `<internal viewer>`
- Viewer: `<role>`

## Root cause
The internal viewer renders the stored value as HTML without encoding.

## Reproduction
1. Submit the object with a callback payload carrying nonce `<nonce>`.
2. Wait for the internal review.
3. Observe the JavaScript beacon from the internal origin with the nonce.

Control: a second submission with an inert twin produced no beacon.

## Evidence
- Submission request/response
- Callback log: timestamp, origin, path, nonce (no cookies/DOM)
- Execution confirmation (JS beacon, not image fetch)
- Correlation with a human review signal

## Impact
An attacker can execute JavaScript in the internal viewer's session. The
demonstrated action was a beacon; no user data was accessed.

## Remediation
Encode the stored value in the internal viewer; add a sanitiser if rich text is
required; add a CSP with nonces.

## References
- PortSwigger blind XSS testing
- OWASP XSS Prevention Cheat Sheet
````

## 6. Anti-inflation rules

| Do not write | Write instead |
| --- | --- |
| "This could lead to account takeover" | "Execution was demonstrated; account takeover was not tested" |
| "All users are affected" | "Users who view the object in `<viewer>` are affected" |
| "Critical" without impact | Severity tied to the evidence table |
| "WAF bypass" when the WAF was absent | "No WAF was observed on this route" |
| "Full account compromise" | The specific demonstrated action |
| "Cookie theft" when cookies are `HttpOnly` | "Session actions available to the role" |
| A payload dump | The minimal proof and the context |
| Multiple unrelated issues in one report | One finding per root cause |

## 7. Pre-submit checklist

- [ ] Title states type, component, input, and demonstrated impact.
- [ ] Summary is four sentences or fewer.
- [ ] Severity matches the evidence level and programme matrix.
- [ ] CVSS vector inputs are justified; `PR` is the injector's privilege.
- [ ] Affected asset, endpoint, parameter, and roles are exact.
- [ ] Root cause names the missing control and the sink.
- [ ] Reproduction is numbered and uses redacted placeholders.
- [ ] A control request/response is included.
- [ ] Execution evidence is a positive signal, not a reflection.
- [ ] Screenshots contain only controlled accounts and no third-party data.
- [ ] Impact is bounded and does not speculate.
- [ ] Remediation addresses the root cause and adds a regression test.
- [ ] References are primary sources, not payload lists.
- [ ] No live credentials, tokens, or personal data are included.
- [ ] The report is reproducible by someone who has never seen the target.

## 8. Citations

- FIRST, CVSS v3.1 specification:
  <https://www.first.org/cvss/v3-1/specification-document>
- OWASP, XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>
- OWASP, DOM-based XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html>
- PortSwigger, XSS contexts:
  <https://portswigger.net/web-security/cross-site-scripting/contexts>
- PortSwigger, blind XSS testing:
  <https://portswigger.net/burp/documentation/desktop/testing-workflow/vulnerabilities/input-validation/xss/testing-for-blind-xss>
- CWE-79:
  <https://cwe.mitre.org/data/definitions/79.html>
