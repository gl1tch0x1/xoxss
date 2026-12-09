# 08 — Blind and Second-Order XSS

Finding execution that happens later, somewhere else, to someone else — and
proving it without collecting data you have no right to hold.

## 1. Definitions

| Term | Meaning | What the tester can see |
| --- | --- | --- |
| **Stored** | Input is persisted and rendered in a later response | The render, if the tester has access |
| **Second-order** | Input is stored in one context and rendered in a *different* context (admin panel, email, report, log viewer) | Only if the tester has access to that context |
| **Blind** | Execution occurs on a surface the tester cannot access | Only a callback signal |

Blind and second-order overlap but are not identical. A second-order bug can be
fully visible (your own profile field rendered in your own invoice); a blind bug
is defined by the tester's lack of visibility. Classify by **both** the storage
path and the visibility.

## 2. Why blind bugs matter

The viewer is usually more privileged than the injector:

```mermaid
flowchart LR
    A["Low-privilege user<br/>submits content"] --> B["Application stores it"]
    B --> C["Admin / support / email / log viewer<br/>renders it"]
    C --> D["Script runs with the viewer's session"]
    D --> E["Actions available to the viewer"]
```

The impact is a property of the viewer's origin and role, not of the payload.
That is why blind XSS is often rated higher than a reflected bug on the same
application.

## 3. Injection-point inventory

| Surface | Stored in | Rendered by | Typical viewer | Notes |
| --- | --- | --- | --- | --- |
| Contact / feedback form | Tickets DB | Support console, email | Support staff | Classic blind surface |
| Profile name / bio | User table | Admin user list, invoices, emails | Admin, other users | Often sanitised on one view only |
| Support ticket body | Ticket system | Agent console | Support | Rich text renderers vary |
| Chat / live chat | Message store | Agent dashboard | Support | May be real-time |
| Order notes / shipping instructions | Orders DB | Fulfilment UI, printer templates | Operations | Often overlooked |
| Invoice / receipt fields | Billing DB | PDF generator, email | Customer, finance | PDF JS is a separate renderer |
| Email subject / display name | Mail queue | Recipient's mail client | Anyone | Email clients strip script but render HTML |
| UTM / referrer parameters | Analytics / CRM | Marketing dashboard | Marketing | Header-derived |
| `User-Agent` / `X-Forwarded-For` | Logs / audit DB | SIEM, admin panel | Security/ops | High privilege |
| File name / metadata | Object store | File manager, preview | Admin | EXIF and filename |
| Blog comments | CMS | Moderation queue, public page | Moderator, public | Stored XSS if public |
| Webhook payloads | Integration logs | Integration dashboard | Developers | Third-party data |
| API error messages | Logs | Developer portal | Developers | Reflected in logs |
| Calendar / event invites | Calendar DB | Calendar UI | Invitees | ICS/HTML rendering |
| CSV exports | Export job | Spreadsheet app | Analyst | Formula injection is a different bug |

Only test surfaces the programme owns. A third-party support widget, mail
provider, or analytics dashboard is out of scope unless the policy says
otherwise.

## 4. Callback architecture

### 4.1 Options

| Option | Control | Data captured | When to use |
| --- | --- | --- | --- |
| `interactsh` (self-hosted or public mesh) | DNS/HTTP/SMTP interactions | Interaction metadata | Default for authorised OAST testing |
| Self-hosted HTTP endpoint | Full control | Whatever you choose to log | Simple script-include proof |
| XSSHunter Express | Self-hosted app | Historically DOM/cookies/screenshots | Avoid the data-capturing defaults; use only if permitted |
| Burp Collaborator | Burp-managed | Interaction metadata | Burp-based workflow |

**Data-minimisation rule.** A blind XSS proof needs to know *that* script ran,
*where*, and *when*. It does not need cookies, tokens, DOM contents, keystrokes,
or screenshots of user data. Configure callbacks to record only:

- a unique token,
- timestamp,
- requesting origin (if sent),
- user-agent (optional; helps distinguish bots),
- the path that identifies the injection point.

Do not capture cookies, authorization headers, form values, or page content.
If a tool captures them by default, disable that before use.

### 4.2 Token design

```
https://cb.example.test/p/<engagement>/<surface>/<nonce>
```

| Component | Purpose |
| --- | --- |
| `engagement` | Separates clients/programmes |
| `surface` | Identifies which injection point fired |
| `nonce` | Unique per submission; prevents correlation errors |

Use a different nonce for every stored value. If two callbacks share a nonce,
you cannot tell which submission executed.

### 4.3 Payload shapes

Keep them minimal and context-appropriate:

| Context | Minimal shape | Proves |
| --- | --- | --- |
| HTML with script allowed | `<script src="https://cb.example/p/…"></script>` | Script execution |
| HTML with inline handlers allowed | An element with an event handler that sends a beacon | Script execution |
| HTML with only some tags | An image with a beacon URL | A fetch, **not** execution |
| Attribute / URL context | A URL that navigates or loads the beacon | Fetch or navigation, not execution |
| Email HTML | A remote image or link | Rendering/fetch, not execution |
| CSP-restricted page | Inline marker writing to the DOM (if allowed) | Execution within policy |

The `<img>` beacon is a weak signal. Treat it as E1/E2 until you can show script
execution. Link-preview bots and email scanners fetch images without running
JavaScript.

## 5. Payload constraints

| Constraint | Effect | Adaptation |
| --- | --- | --- |
| Length limit | Payload truncated | Use an external script include or a short event handler |
| HTML sanitizer | Tags/attributes removed | Test what survives; do not assume |
| CSP `script-src` | External/inline script blocked | Check policy; a beacon may still fire via allowed `img-src`/`connect-src` |
| Email client | Script stripped | Expect fetch-only evidence; do not call it XSS |
| PDF renderer | JS support varies | Treat as a separate renderer; do not assume browser semantics |
| Encoding layer | Payload escaped | Determine the encoding before building |
| Character restrictions | Quotes/brackets blocked | Use the smallest syntax that survives |
| Sandboxed iframe | Script may be blocked | Check `sandbox` attributes |
| `Content-Disposition` | Download instead of render | No execution in the browser |

### 5.1 External script vs inline

| Approach | Advantage | Disadvantage |
| --- | --- | --- |
| External `<script src>` | Short; bypasses length limits; easy to rotate | Blocked by CSP; needs a reachable host |
| Inline handler | Works without an external host | Blocked by CSP `'unsafe-inline'`; length limits |
| `img` beacon | Works under many filters | Proves fetch, not execution |
| Navigation to `javascript:` | No external host | Requires a click; often blocked |

## 6. Second-order flow mapping

```mermaid
flowchart TB
    A["1. Create<br/>submit value"] --> B["2. Persist<br/>DB / file / queue / log"]
    B --> C["3. Retrieve<br/>query / API / export"]
    C --> D["4. Transform<br/>escape / sanitise / truncate"]
    D --> E["5. Render<br/>template / client / email / PDF"]
    E --> F["6. View<br/>role and context"]
    F --> G{"Executes?"}
    G -- yes --> H["E3"]
    G -- no --> I["Re-check each stage"]
```

At each stage, record:

| Stage | Question | Evidence |
| --- | --- | --- |
| Create | Which field, which validation? | Request + response |
| Persist | Is it stored verbatim? | Read-back in your own view |
| Retrieve | Which query/API returns it? | Response containing the value |
| Transform | What encoding/sanitisation is applied? | Byte comparison |
| Render | Which template/sink? | HTML/JS context |
| View | Which role sees it? | Screenshot/DOM in a controlled account |

A failure at stage 4 does not rule out stage 5: different views often apply
different encoders. Test each view independently.

## 7. Attribution: human vs bot

A callback is not proof of a human victim.

| Signal | Human | Bot / scanner |
| --- | --- | --- |
| JavaScript beacon (`fetch`, XHR) | Likely | Headless browsers can too |
| Image fetch only | Possible (mail client) | Very common (link preview, AV) |
| Authenticated same-origin request | Strong | Unlikely unless session is reused |
| Interaction event (click, key) | Strong | Rare |
| Timing after a human action | Suggestive | Weak |
| User-Agent | Weak | Weak |
| Repeated identical fetches | Weak | Common |
| Source IP / ASN | Weak; avoid storing | Weak |

Use a layered proof:

1. **Delivery confirmed** — the stored value is present in the viewer's response.
2. **Execution confirmed** — a JS beacon fires with the unique nonce.
3. **Context confirmed** — the beacon carries the origin/path of the privileged
   view.
4. **Human review likely** — an authenticated request or interaction follows.

Only steps 2–3 justify "blind XSS confirmed". Step 1 alone is stored reflection.

## 8. Timing and retention

| Setting | Recommendation | Reason |
| --- | --- | --- |
| Callback lifetime | Engagement duration + 7 days | Enough for delayed review; limits exposure |
| Poll interval | 30–60 s | Avoid hammering the OAST server |
| Unique nonce | Per submission | Attribution |
| Retention | Delete raw logs after report acceptance | Data minimisation |
| Screenshots | Only of your own controlled accounts | No third-party data |
| Notification | No real-time alerts to third parties | Avoid unintended disclosure |

## 9. False positives

| False positive | Cause | Control |
| --- | --- | --- |
| Email security scanner fetches the image | Automated link/image analysis | Require a JS beacon, not an image |
| Link preview bot renders the page | Chat/email unfurl | Check user-agent and timing; require authenticated context |
| Antivirus sandbox executes the page | Malware analysis | Correlate with a human action |
| Your own browser fires the callback | You opened the admin view | Use a separate controlled account and record it |
| Stale callback from a previous test | Nonce reuse | Unique nonce per submission |
| WAF/proxy fetches the URL | Rewriting/proxying | Check source origin and headers |
| CDN prefetch | Performance optimisation | Require execution, not fetch |
| Test harness retries | Automation | Idempotent nonce handling |

## 10. Safety and programme rules

| Rule | Implementation |
| --- | --- |
| No real users | Use accounts and data you create |
| No mass submissions | One submission per surface; stop after confirmation |
| No credential capture | Callback logs exclude cookies/tokens |
| No persistence | Remove stored test content where possible |
| No third-party testing | Only programme-owned surfaces |
| No spam | Do not submit to public forms that notify real staff without permission |
| No destructive actions | No deletion, payment, or privilege changes |
| Respect review queues | Do not flood moderation with test content |
| Disclose promptly | If a callback exposes sensitive data, stop and report |

If a blind payload executes in a real employee's session before you can stop it,
disable the callback, document what happened, and notify the programme according
to its policy. Do not attempt to "clean up" in the victim's session.

## 11. Decision tree

```mermaid
flowchart TD
    A["Input stored on an inaccessible surface"] --> B{"Can you read it back<br/>in your own view?"}
    B -- yes --> C["Second-order, visible<br/>classify render context"]
    B -- no --> D["Blind candidate"]
    C --> E{"Executable context?"}
    E -- yes --> F["Controlled proof in your account"]
    E -- no --> G["Record; try another view"]
    D --> H["Deliver minimal callback payload<br/>unique nonce"]
    H --> I{"Callback received?"}
    I -- no --> J["No signal; record coverage gap"]
    I -- yes --> K{"JS execution or image fetch?"}
    K -- image --> L["Fetch only<br/>E1/E2, not XSS"]
    K -- js --> M{"Origin/path matches<br/>privileged view?"}
    M -- no --> N["Investigate; likely bot or wrong surface"]
    M -- yes --> O{"Authenticated/interaction signal?"}
    O -- yes --> P["Blind XSS confirmed<br/>E3"]
    O -- no --> Q["Execution confirmed;<br/>human viewer unproven"]
```

## 12. Checklist

- [ ] Blind vs second-order vs stored classified correctly.
- [ ] Injection surfaces enumerated with viewer roles.
- [ ] Only programme-owned surfaces tested.
- [ ] Callback infrastructure controlled and time-bounded.
- [ ] Unique nonce per submission.
- [ ] Callback logs exclude cookies, tokens, DOM, and form data.
- [ ] Payload minimal and context-appropriate.
- [ ] Image-fetch signals not reported as execution.
- [ ] Bot/scanner noise considered before claiming a victim.
- [ ] Persistence and retrieval path documented.
- [ ] Each rendering view tested independently.
- [ ] Test content cleaned up where possible.
- [ ] Sensitive-data exposure reported immediately.
- [ ] Evidence level E1/E2/E3 assigned accurately.

## 13. Citations

- PortSwigger, testing for blind XSS:
  <https://portswigger.net/burp/documentation/desktop/testing-workflow/vulnerabilities/input-validation/xss/testing-for-blind-xss>
- PortSwigger, exploiting XSS:
  <https://portswigger.net/web-security/cross-site-scripting/exploiting>
- Intigriti, hunting for blind XSS:
  <https://www.intigriti.com/researchers/blog/hacking-tools/hunting-for-blind-cross-site-scripting-xss-vulnerabilities-a-complete-guide>
- YesWeHack, XSS guide (blind section):
  <https://www.yeswehack.com/learn-bug-bounty/xss-attacks-exploitation-ultimate-guide>
- Interactsh:
  <https://github.com/projectdiscovery/interactsh>
- XSSHunter Express (review data-capture defaults before use):
  <https://github.com/mandatoryprogrammer/xsshunter-express>
- Dalfox blind/OAST flags:
  <https://dalfox.hahwul.com/reference/cli/>
