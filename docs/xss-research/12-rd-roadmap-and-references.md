# 12 — R&D Roadmap and References

What remains unresolved, how to test it, and which sources are safe to build on.

## 1. Purpose

The first eleven deliverables describe what we know and how to apply it. This
one describes what we do not know, how to find out, and how to keep the
programme from decaying as browsers and tools change.

## 2. Current gaps

### 2.1 Methodology gaps

| Gap | Why it matters | Owner deliverable |
| --- | --- | --- |
| No labelled corpus for XSS contexts | Conversion rates and false-positive rates are anecdotes | This roadmap, §3 |
| No measurement of E1→E2→E3 conversion | Cannot tell whether context analysis or verification is the bottleneck | [09](09-low-noise-automation.md), §14 |
| Blind attribution is heuristic | Bot callbacks can be mistaken for victims | [08](08-blind-and-second-order.md), §7 |
| mXSS testing is technique-led, not systematic | Sanitiser regressions are missed | [06](06-advanced-testing.md), §8 |
| Framework sink coverage is partial | Angular/React/Vue trust APIs evolve | [06](06-advanced-testing.md), §6 |
| No cost model for source-token probing | The S2 technique may be uneconomical at scale | [04](04-parameter-discovery.md), §3.5 |
| Differential serving is scoped but untested | The S1 cloaking case is not quantified | [03](03-reconnaissance.md), §3.6 |

### 2.2 Project engineering gaps

Measured at the last verification run:

| Gap | Current | Target | Notes |
| --- | --- | --- | --- |
| Test coverage | 56.35% | 70% | `fail_under = 50` ratchet in place |
| `xoxss/scanner.py` size | Large monolith | Decomposed | CLI display already extracted; more seams remain |
| Broad `except Exception` | Present in several modules | Narrowed or documented | Failure ledger mitigates impact, not code smell |
| Coverage of `analysis/cst_taint.py`, `core/browser.py`, `scan/parameters.py` | Low | Improved with fixtures | High-value for DOM and parameter work |

These are engineering tasks, not research findings. They are listed here because
the research programme depends on the scanner's evidence quality.

## 3. Research questions

Each question has a hypothesis, a method, and a decision it informs.

### RQ1 — What fraction of reflections are context-viable?

**Hypothesis:** Most reflections are inert (encoded, commented, or in JSON), so
E1→E2 conversion is low, and marker gating saves the majority of payload
requests.

**Method:** Build 60 fixtures covering the context table in
[05](05-reflection-and-context.md). For each, record whether a marker reflects,
whether a delimiter survives, and whether the context is executable. Compute
E1→E2 by context.

**Decision:** If E1→E2 is below ~10%, invest in cheaper reflection
classification and earlier rejection. If it is high, invest in synthesis.

### RQ2 — Which contexts convert best from E2 to E3?

**Hypothesis:** HTML text and unquoted attributes convert more often than JS
strings and URL attributes; script-block break-out is rare but high-impact.

**Method:** For each E2 fixture, run a browser oracle with a context-matched
proof. Record E2→E3 by context. Repeat with CSP and Trusted Types variants.

**Decision:** Prioritise synthesis and verification effort by context.

### RQ3 — How much does marker gating reduce requests per finding?

**Hypothesis:** Gating reduces requests per confirmed finding by more than half
versus payload-first scanning, with no loss of findings on the corpus.

**Method:** Run two configurations on the same corpus: payload-first and
gate-first. Compare requests, findings, and false positives.

**Decision:** Adopt or revise the gate model in
[09](09-low-noise-automation.md).

### RQ4 — How reliable are image callbacks for blind XSS?

**Hypothesis:** Image callbacks have a high false-positive rate from bots and
email scanners; JS beacons are substantially more reliable.

**Method:** Deploy both payload types across controlled surfaces with known
human and bot viewers. Measure precision and recall.

**Decision:** Set the evidence threshold for blind findings.

### RQ5 — Where do framework sanitisers fail?

**Hypothesis:** Failures cluster at namespace transitions, attribute
normalisation, and trust APIs, not at ordinary HTML text.

**Method:** Build fixtures for Angular, React, Vue, and a server template.
Test default escaping, trust APIs, and sanitiser versions. Record failures by
category.

**Decision:** Prioritise framework-specific checks in
[06](06-advanced-testing.md).

### RQ6 — How common is script-block break-out versus JS-string break-out?

**Hypothesis:** Script-block reflection is less common than JS-string
reflection, but `</script>` break-out succeeds more often when present.

**Method:** Corpus of script-context reflections; test both break-outs; record
survival and execution.

**Decision:** Weight script-block checks in the scanner.

### RQ7 — What is the false-positive rate of scanners on a labelled corpus?

**Hypothesis:** Scanner "findings" include a material fraction of reflections
and non-executable contexts; verification is the differentiator.

**Method:** Run Dalfox, XSStrike, and the project scanner on the corpus. Label
each output as reflection, context-viable, execution, or false positive.

**Decision:** Decide which scanner outputs can be auto-triaged and which need
manual review.

### RQ8 — How do CSP and Trusted Types change conversion?

**Hypothesis:** CSP reduces E2→E3 substantially; Trusted Types reduces DOM
execution further; report-only policies do neither.

**Method:** Same E2 corpus with policy variants: none, report-only, enforced
with `'unsafe-inline'`, enforced without inline, enforced with Trusted Types.

**Decision:** Define "defence held" reporting and avoid false "blocked = safe"
claims.

### RQ9 — Does rendering differential reveal surfaces the crawl misses?

**Hypothesis:** Mobile and localisation variants expose distinct templates and
inputs; bot/crawler variants are policy-sensitive and should not be used for
access-control testing.

**Method:** Compare crawl inventories across allowed header variants; measure
new endpoints and inputs.

**Decision:** Decide whether header-variant crawling belongs in the default
pipeline.

### RQ10 — Is source-token probing worth its request cost?

**Hypothesis:** Source `id`/`name`/`data-*` tokens yield few real parameters but
are cheap relative to dictionary mining.

**Method:** Measure hit rate and requests per hit for source tokens versus a
small dictionary on the same endpoints.

**Decision:** Keep, limit, or remove the generator.

## 4. Experiment protocol

### 4.1 Fixture corpus

Build a local corpus, never a live third-party target.

```text
research/xss/fixtures/
  contexts/
    html-text/
    attr-double/
    attr-single/
    attr-unquoted/
    url-attr/
    script-string/
    script-code/
    script-block/
    comment/
    rcdata/
    svg/
    json/
    css/
  defences/
    csp-none/
    csp-report-only/
    csp-enforced/
    trusted-types/
    sanitizer/
  frameworks/
    angular/
    react/
    vue/
    server-template/
  blind/
    image-callback/
    js-beacon/
```

Each fixture needs:

| Field | Content |
| --- | --- |
| ID | Stable identifier |
| Context | From the [05](05-reflection-and-context.md) table |
| Encoding | None / HTML / URL / JS / JSON / double |
| Defence | None / CSP / Trusted Types / sanitiser |
| Expected | E1, E2, or E3 |
| Proof | The minimal context-matched proof |
| Control | The inert twin |
| Notes | Parser quirks |

### 4.2 Run rules

1. Freeze the fixture commit and tool versions.
2. Run each configuration three times.
3. Record requests, findings, and evidence levels.
4. Have a second reviewer label ambiguous cases.
5. Report confidence intervals, not point estimates alone.
6. Publish the fixture and the raw results, not just the conclusion.

### 4.3 Metrics

| Metric | Definition | Use |
| --- | --- | --- |
| E1→E2 | Context-viable / reflections | Context analysis quality |
| E2→E3 | Executions / context-viable | Verification quality |
| Precision | True findings / reported findings | False-positive control |
| Recall | True findings / ground-truth findings | Coverage |
| RPF | Requests / E3 finding | Efficiency |
| Coverage | Inputs tested / inputs discovered | Honesty about gaps |
| Failure rate | Failed detector calls / total | Reliability |
| Time to verify | Seconds per E3 | Operational cost |
| Duplicate rate | Duplicates / findings | Dedup quality |

Do not report a single "success rate" without the corpus, the ground truth, and
the config.

## 5. Roadmap

The phases are a loop, not a one-way plan. A measurement that does not move a
metric sends the programme back to the instrument step, not forward.

```mermaid
flowchart LR
    A["Consolidate<br/>freeze baseline"] --> B["Instrument<br/>evidence levels + ledgers"]
    B --> C["Measure<br/>RQ1-RQ10"]
    C --> D["Improve<br/>weakest stage"]
    D --> E{"Metric moved?"}
    E -- yes --> F["Lock with a regression test"]
    E -- no --> G["Revise the hypothesis"]
    F --> B
    G --> C
```

### Phase 0 — Consolidate (weeks 1–2)

- [ ] Freeze these twelve deliverables as the methodology baseline.
- [ ] Build the fixture corpus skeleton with the context table.
- [ ] Add a results schema for experiments.
- [ ] Record tool versions and repository commits.

### Phase 1 — Instrument (weeks 3–6)

- [ ] Attach evidence levels (E1–E4) to every finding in the scanner output.
- [ ] Add a coverage ledger: inputs discovered, tested, skipped, failed.
- [ ] Add a request counter per stage and per host.
- [ ] Expose conversion metrics in the run summary.
- [ ] Add regression tests for script-block and attribute contexts.

### Phase 2 — Measure (weeks 7–10)

- [ ] Run RQ1, RQ2, RQ3 on the context corpus.
- [ ] Run RQ7 against Dalfox and XSStrike outputs.
- [ ] Run RQ8 with CSP and Trusted Types variants.
- [ ] Publish an internal report with precision, recall, and RPF.

### Phase 3 — Improve (weeks 11–14)

- [ ] Prioritise the weakest conversion stage.
- [ ] Add grammar-based synthesis for the top three contexts.
- [ ] Improve blind attribution with JS-beacon correlation.
- [ ] Re-run the benchmark and compare.

### Ongoing

- [ ] Monthly tool currency check (§6).
- [ ] Quarterly standards review (§7).
- [ ] Re-run the benchmark after browser or framework major releases.

## 6. Tooling watchlist

Repository status verified 2026-12-08 via the GitHub API. "Pushed" is the last
push date, not a quality signal.

| Tool | Status | Pushed | Use | Caution |
| --- | --- | --- | --- | --- |
| Dalfox | Active | 2026-12-08 | XSS scanning, discovery, blind OAST | v3 is a Rust rewrite; v2 flags are stale |
| XSStrike | Active | 2025-04-26 | Context analysis, payload generation | GPL-3.0; older payload assumptions, verify against the target's browser |
| katana | Active | 2026-12-08 | Crawling, JS parsing, forms | `-jsl` is memory-intensive; `-aff` submits forms |
| httpx | Active | 2026-12-08 | Liveness, fingerprinting | `-cdn` is a signal, not proof |
| gau | Active | 2026-10-12 | Historical URLs | Third-party providers; re-check live |
| ffuf | Active | 2026-09-26 | Parameter/path fuzzing | `-mc all` without `-ac` is noise |
| Arjun | Active | 2025-02-20 | Parameter discovery | Rate-limit; `large` wordlist is noisy |
| kxss | Active (in `tomnomnom/hacks`) | 2025-03-13 | Reflection triage | Not a standalone repo; output is a lead |
| Gxss | **Archived** | 2024-08-04 | — | Do not depend; replace with maintained logic |
| XSSHunter Express | Active but stale | 2024-03-07 | Blind XSS | Review data-capture defaults; self-host |
| Interactsh | Active | 2026-12-07 | OAST | Public mesh is shared; prefer self-hosted |
| DOMPurify | Active | 2026-12-06 | Sanitiser | Version-specific bypasses; keep updated |
| sourcemapper | Active | 2026-07-24 | Source map recovery | Only if maps are exposed and in scope |
| LinkFinder | Slow | 2024-04-13 | JS endpoint extraction | Regex-based; high false positives |
| gf | Active | 2024-06-08 | Pattern filtering | Pattern repos vary; pin a commit |
| uro | Active | 2025-02-23 | URL normalisation | Does not validate liveness |
| waybackurls | Stale | 2024-05-01 | Wayback URLs | Wayback only; re-check live |
| nuclei | Active | 2026-12-08 | Template checks | Template quality varies; not an XSS oracle |
| hakrawler | Active | 2026-08-05 | Crawling | Less feature-rich than katana |
| Photon | Active | 2026-10-17 | Crawling | Verify scope controls |
| reNgine | Active | 2026-12-08 | Orchestration | Heavy; not a substitute for judgement |

### 6.1 Replacement notes

| Deprecated / stale | Replacement | Migration note |
| --- | --- | --- |
| `Gxss` | Dalfox discovery or a maintained reflection checker | Update pipelines that call `Gxss -p` |
| `dalfox file` | `dalfox scan --input-type file` or stdin | v3 subcommand change |
| `waybackurls` only | `gau` with multiple providers | More coverage; still third-party |
| Regex-only JS endpoint extraction | `katana -jsl` / AST | Lower noise |

## 7. Standards watchlist

| Standard | Status | What to watch |
| --- | --- | --- |
| HTML Living Standard | Living, updated 2026-12-08 | Tokenizer states, foreign content, `<template>`, `<noscript>` |
| CSP Level 3 | W3C Working Draft, 2026-12-08 | `script-src` granularity, `trusted-types`, reporting |
| Trusted Types | Chrome platform guidance | Enforcement, policy allowlists, framework support |
| Sanitizer API | `setHTML` / `parseHTML` | Browser support, polyfill behaviour, `setHTMLUnsafe` |
| Fetch Metadata | Browser implementation | `Sec-Fetch-*` as a defence-in-depth signal |
| COOP/COEP | Browser implementation | Cross-window isolation; affects some DOM XSS chains |
| CVSS 3.1 | FIRST specification | Vector conventions; programme-specific matrices |
| CWE-79 | MITRE | Classification and remediation references |

## 8. Annotated bibliography

### 8.1 The eight reference articles

| ID | Source | Use for | Do not use for |
| --- | --- | --- | --- |
| S1 | [How I Found Multiple XSS Vulnerabilities Using Unknown Techniques](https://infosecwriteups.com/how-i-found-multiple-xss-vulnerabilities-using-unknown-techniques-74f8e705ea0d) | Pipeline shape, hidden parameters, script-variable inspection, differential serving as a hypothesis | Current tool flags; universal SVG execution; case-bypass as a general technique |
| S2 | [Unlocking XSS Vulnerabilities: A Simple Technique](https://mchklt.medium.com/unlocking-xss-vulnerabilities-a-simple-technique-for-bug-hunters-1278c2b441d3) | Source-attribute parameter candidates, error-container oracle | A reliable discovery method; it is a low-hit-rate generator |
| S3 | [The Ultimate Guide to Finding and Escalating XSS Bugs](https://www.bugcrowd.com/blog/the-ultimate-guide-to-finding-and-escalating-xss-bugs/) | Context table, escalation mindset, special cases | "Referer XSS impossible" claim; polyglots as universal; `document.domain` |
| S4 | [Backslash Powered Scanning](https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes) | Probe pairs, transformation diffs, attribute-level comparison, scanner blind spots | XSS detection; PHP 5-era examples |
| S5 | [XSS attacks and exploitation](https://www.yeswehack.com/learn-bug-bounty/xss-attacks-exploitation-ultimate-guide) | Four-type taxonomy, modern event-handler surface, authenticated chains | WAF as a fix; any claim that a reflection is a finding |
| S6 | [Hunting for blind XSS](https://www.intigriti.com/researchers/blog/hacking-tools/hunting-for-blind-cross-site-scripting-xss-vulnerabilities-a-complete-guide) | Blind operating model, injection-point inventory, callback payload shapes | "Five-minute setup"; image callbacks as execution proof; default data capture |
| S7 | [Reflected XSS using an unknown technique](https://medium.com/@0xmekky/how-i-got-cross-site-scripting-xss-reflected-using-an-unknown-technique-ca4984827465) | Unique marker per parameter, script-block break-out mechanism | Generalisation beyond `<script>` contexts |
| S8 | [Master XSS Hunting Methodology](https://chintangurjar.com/posts/xss-hunting/) | Seven-step process, context categories | Evidence standards; it does not define them |

### 8.2 Standards and primary guidance

| Source | Use for |
| --- | --- |
| [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/latest/) | Test case structure, reflected/stored/DOM procedures |
| [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) | Context-specific output encoding, remediation |
| [OWASP DOM-based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html) | DOM sinks, safe APIs, sanitisation |
| [PortSwigger XSS Academy](https://portswigger.net/web-security/cross-site-scripting) | Contexts, exploitation, labs |
| [PortSwigger DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader) | Runtime source/sink instrumentation, web messages, prototype pollution, clobbering |
| [WHATWG HTML Standard](https://html.spec.whatwg.org/multipage/parsing.html) | Parser states, script data, foreign content |
| [W3C CSP Level 3](https://www.w3.org/TR/CSP3/) | Policy semantics, reporting |
| [Chrome Trusted Types](https://developer.chrome.com/docs/modern-web-guidance/guides/security/trusted-types) | Enforcement, policies, migration |
| [MDN XSS](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/XSS) | Definitions, browser behaviour |
| [MDN `setHTML`](https://developer.mozilla.org/en-US/docs/Web/API/Element/setHTML) | Sanitizer API behaviour |
| [CVSS v3.1](https://www.first.org/cvss/v3-1/specification-document) | Severity vectors |
| [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | Classification |

### 8.3 Tool documentation

| Tool | Documentation |
| --- | --- |
| Dalfox | <https://dalfox.hahwul.com/reference/cli/> |
| katana | <https://github.com/projectdiscovery/katana> |
| httpx | <https://github.com/projectdiscovery/httpx> |
| gau | <https://github.com/lc/gau> |
| ffuf | <https://github.com/ffuf/ffuf> |
| Arjun | <https://github.com/s0md3v/Arjun/wiki/Usage> |
| XSStrike | <https://github.com/s0md3v/XSStrike> |
| Interactsh | <https://github.com/projectdiscovery/interactsh> |
| DOMPurify | <https://github.com/cure53/DOMPurify> |
| sourcemapper | <https://github.com/denandz/sourcemapper> |

## 9. Maintenance cadence

| Cadence | Task | Output |
| --- | --- | --- |
| Monthly | Check tool repositories for archive status and breaking CLI changes | Watchlist update |
| Monthly | Review browser release notes for parser/CSP/Trusted Types changes | Risk note |
| Quarterly | Re-run the fixture benchmark | Metrics report |
| Quarterly | Review the eight articles for newly outdated claims | Currency audit update |
| On advisory | Review framework security advisories and sanitiser CVEs | Fixture additions |
| On programme change | Re-read scope and policy; update the engagement record | Scope note |

## 10. Risks

| Risk | Likelihood | Impact | Mitigation |
| --- | --- | --- | --- |
| Scanner output mistaken for findings | High | Wasted reports, credibility loss | Evidence levels and gates |
| Payload causes unintended state change | Medium | Programme violation | Safety checks, read-only defaults |
| Blind callback collects sensitive data | Medium | Privacy breach | Data minimisation, no cookie/DOM capture |
| Tool flag drift breaks automation | High | Silent zero findings | Version pinning, currency checks |
| Browser defence changes invalidate a bypass | Medium | False positive | Re-verify before reporting |
| Corpus overfits to the scanner | Medium | Misleading metrics | Independent fixtures and reviewers |
| Scope drift via redirects or callbacks | Low | Out-of-scope traffic | Transport-level scope enforcement |

## 11. Definition of done for this programme

- [ ] All twelve deliverables reviewed and dated.
- [ ] Fixture corpus exists with expected evidence levels.
- [ ] Every finding in the scanner carries an evidence level.
- [ ] Coverage and failure ledgers are reported.
- [ ] RQ1–RQ3 have measured answers.
- [ ] A labelled comparison against at least two other scanners exists.
- [ ] Blind attribution has a documented threshold.
- [ ] Tool and standards watchlists have an owner and a cadence.
- [ ] Reports pass the pre-submit checklist.
- [ ] No claim in any deliverable is unsupported by a primary source or a
      reproducible experiment.

## 12. Citations

All URLs were retrieved and checked on **2026-12-08**. Repository status was
read from the GitHub API on the same date.

- OWASP WSTG: <https://owasp.org/www-project-web-security-testing-guide/latest/>
- OWASP XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>
- OWASP DOM-based XSS Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html>
- PortSwigger XSS: <https://portswigger.net/web-security/cross-site-scripting>
- PortSwigger DOM Invader:
  <https://portswigger.net/burp/documentation/desktop/tools/dom-invader>
- WHATWG HTML Standard: <https://html.spec.whatwg.org/multipage/parsing.html>
- W3C CSP Level 3: <https://www.w3.org/TR/CSP3/>
- Chrome Trusted Types:
  <https://developer.chrome.com/docs/modern-web-guidance/guides/security/trusted-types>
- MDN XSS: <https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/XSS>
- MDN `setHTML`:
  <https://developer.mozilla.org/en-US/docs/Web/API/Element/setHTML>
- FIRST CVSS v3.1:
  <https://www.first.org/cvss/v3-1/specification-document>
- CWE-79: <https://cwe.mitre.org/data/definitions/79.html>
