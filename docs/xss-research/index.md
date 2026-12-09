# XSS Research Program

A methodology and evidence framework for finding, confirming, and reporting
cross-site scripting in authorized environments. This is a research program, not
a payload catalogue: every technique here is paired with the conditions under
which it is valid, the evidence required to claim it, and the reason it can be
wrong.

!!! warning "Authorization boundary"
    Everything in this program applies **only** to targets you own, targets in a
    written engagement scope, or public bug-bounty programs whose policy
    explicitly permits the activity. Read the policy before the first request.
    Where a program forbids automated scanning, brute force, out-of-band
    callbacks, or testing of specific asset classes, that prohibition overrides
    every technique in these documents.

## What this program is

| Property | This program | Not this program |
| --- | --- | --- |
| Unit of work | A hypothesis about one input reaching one sink | A list of payloads to spray |
| Success criterion | Observed script execution under stated conditions | A string appearing in a response |
| Automation role | Triage, prioritisation, differential comparison | Replacing judgement |
| Output | Reproducible evidence with a confidence level | A scanner screenshot |
| Failure mode | Explicitly recorded and bounded | Silently reported as "clean" |

## The twelve deliverables

| # | Deliverable | Question it answers |
| --- | --- | --- |
| 01 | [Source intelligence](01-source-intelligence.md) | What do the eight reference articles actually teach, and what has expired? |
| 02 | [Taxonomy and attack surface](02-taxonomy-and-attack-surface.md) | What kinds of XSS exist, where do they live, and how are they distinguished? |
| 03 | [Reconnaissance](03-reconnaissance.md) | How do we enumerate reachable, in-scope input surfaces without noise? |
| 04 | [Parameter discovery](04-parameter-discovery.md) | How do we find inputs the crawl and the docs never showed us? |
| 05 | [Reflection and context](05-reflection-and-context.md) | Where exactly does our input land, and what would execution require there? |
| 06 | [Advanced testing](06-advanced-testing.md) | How do we reason through filters, parsers, encodings, and defences? |
| 07 | [DOM XSS](07-dom-xss.md) | How do we trace client-side source-to-sink flow and prove it? |
| 08 | [Blind and second-order XSS](08-blind-and-second-order.md) | How do we find execution that happens later, elsewhere, to someone else? |
| 09 | [Low-noise automation](09-low-noise-automation.md) | How do we build a scanner that earns each request it sends? |
| 10 | [Validation and false positives](10-validation-and-false-positives.md) | How do we separate reflection, context viability, execution, and impact? |
| 11 | [Reporting](11-reporting.md) | How do we write a report a triager can reproduce in one pass? |
| 12 | [R&D roadmap and references](12-rd-roadmap-and-references.md) | What is unresolved, what should we test next, and what sources support this? |

## Evidence model

Every claim in a finding carries one of five evidence levels. The levels are
monotonic: you may not claim a higher level than you have demonstrated.

| Level | Name | Definition | Permitted wording |
| --- | --- | --- | --- |
| **E0** | Hypothesis | An input and a potential sink are identified; nothing has been sent | "Candidate", "unverified" |
| **E1** | Reflection | The input appears in a response, but its parsing position is unknown or non-executable | "Reflected", never "XSS" |
| **E2** | Context-viable | The input reaches a position where a syntactically valid injection would execute, and the delivered bytes survive transformation | "Context-confirmed injection point" |
| **E3** | Execution observed | A browser executed a unique, harmless marker attributable to the injected input | "Confirmed XSS" |
| **E4** | Impact demonstrated | The execution produced a bounded, authorised demonstration of the security consequence | "Exploitable XSS with demonstrated impact" |

The distinction between E1 and E2 is the single most common source of bad
findings. A parameter that echoes `<` is not an XSS finding. It becomes one only
when the echoed bytes are parsed as markup or code in a position that can
execute, and only E3 confirms it.

```mermaid
flowchart LR
    H["E0<br/>hypothesis"] --> R["E1<br/>reflection"]
    R --> C["E2<br/>context-viable"]
    C --> X["E3<br/>execution observed"]
    X --> I["E4<br/>impact demonstrated"]
    R -.->|"non-executable context"| N["Not XSS<br/>archive as note"]
    C -.->|"CSP / Trusted Types<br/>blocks execution"| D["Defence held<br/>report as hardening gap"]
    X -.->|"only own session affected"| S["Self-XSS<br/>low or no impact"]
```

## Phase model

The work is deliberately non-linear. Reconnaissance feeds discovery; discovery
feeds context analysis; context analysis frequently sends you back to
reconnaissance because a new parameter reveals a new surface.

```mermaid
flowchart TB
    subgraph P0["Phase 0 — Frame"]
        A["Read policy and scope"]
        B["Inventory assets and roles"]
        C["Set request budget"]
    end
    subgraph P1["Phase 1 — Discover"]
        D["Crawl rendered and raw surfaces"]
        E["Harvest historical and JS-derived URLs"]
        F["Mine parameters and headers"]
    end
    subgraph P2["Phase 2 — Locate"]
        G["Send unique markers"]
        H["Classify reflection context"]
        I["Map transformations"]
    end
    subgraph P3["Phase 3 — Prove"]
        J["Context-matched injection"]
        K["Browser execution oracle"]
        L["Impact demonstration within rules"]
    end
    subgraph P4["Phase 4 — Report"]
        M["Evidence pack"]
        N["Severity with justification"]
        O["Remediation by context"]
    end
    P0 --> P1 --> P2 --> P3 --> P4
    H -->|"new surface"| P1
    K -->|"blocked"| P2
```

## Operating rules

1. **Scope first.** Enumerate allowed hosts, methods, roles, and exclusions
   before sending a single request. Record the policy version and date.
2. **One variable at a time.** Change one input per request so attribution is
   unambiguous. Use unique markers per parameter.
3. **Baseline before injection.** Capture the unmodified response and a
   benign-value response. Without a baseline, every difference is noise.
4. **Prefer the least invasive proof.** A unique DOM marker or a single
   same-origin callback beats an `alert()` screenshot and produces better
   evidence.
5. **Never touch real user data.** Use accounts you created. Do not read,
   export, or alter other users' content. Stop if a test would cross that line.
6. **Bound the blast radius.** No persistence beyond what the test requires, no
   destructive actions, no mass messaging, no privilege changes.
7. **Record failures.** A detector that crashed, a request that timed out, or a
   session that expired is a gap in coverage, not a clean result.
8. **Rate-limit by design.** Respect program limits and default to the lower
   value when unsure.

## How to use these documents

- **Starting a new target:** 02 → 03 → 04.
- **Found a reflection:** 05 → 10.
- **Blocked by a filter:** 05 → 06.
- **Single-page application:** 03 → 07.
- **Input reaches an admin panel or email:** 08 → 10.
- **Building or tuning a scanner:** 09 → 10 → 12.
- **Writing the report:** 10 → 11.

## Source and currency policy

The eight reference articles are treated as **primary field reports**, not
standards. Each technique is re-checked against current primary sources:
OWASP WSTG and cheat sheets, PortSwigger Web Security Academy and research,
MDN, the WHATWG HTML Standard, W3C CSP, Chrome platform documentation, and the
maintained tool repositories themselves.

Currency labels used throughout:

| Label | Meaning |
| --- | --- |
| **Current** | Verified against a primary source or maintained tool at the time of writing |
| **Dated** | Still conceptually useful, but the specific syntax, tool flag, or browser behaviour has changed |
| **Superseded** | Replaced by a newer mechanism; keep only as historical context |
| **Unverified** | Not reproducible from primary sources; do not build on it |

All sources were retrieved on **2026-12-08**. Tool behaviour was checked against
the projects' own repositories and documentation on that date; it can change
without notice.

## Related project material

- [Architecture](../ARCHITECTURE.md) — how the XOXSS scanner is decomposed.
- [Security policy](../SECURITY.md) — disclosure and handling rules.
- [Contributing](../CONTRIBUTING.md) — code and test conventions.
