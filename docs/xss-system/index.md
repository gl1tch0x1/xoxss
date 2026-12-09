# XSS Hunting System: Engineering Design

**Status:** Stage 2 design, grounded in the current `xoxss` codebase.
**Date:** 2026-12-08.
**Scope:** Convert the research methodology in [`../xss-research/index.md`](../xss-research/index.md)
into a repeatable, low-noise, evidence-gated hunting system.

This is a **pre-implementation** engineering package. It defines the target
architecture, module contracts, schemas, state machine, pipeline, validation
strategy, and rollout plan. It does not claim that missing modules exist. Every
statement is tagged:

| Tag | Meaning |
| --- | --- |
| **Verified** | Executed in this stage: tests, smoke test, CLI command, or dependency probe. |
| **Present** | Code exists in the repository and its tests pass, but it was not exercised against a live target here. |
| **Designed** | Proposed contract or component; not implemented. |
| **Gap** | Required behaviour is absent, partial, or contradicted by current code. |

The evidence-scale from the research programme is retained:

| Level | Meaning | Minimum proof |
| --- | --- | --- |
| E0 | Hypothesis | Static source/sink or parameter name only; no request. |
| E1 | Reflection | Unique marker observed in a response. |
| E2 | Context-viable | Delimiters survive in an executable context and MIME type. |
| E3 | Execution observed | Browser/CDP/dialog/JS beacon proves script execution. |
| E4 | Impact demonstrated | Authorized, non-destructive impact proof; no real user data. |

A finding is **confirmed** only at E3 or E4 with a clean-context replay and an
evidence bundle. E1 and E2 are candidates, never confirmed XSS.

---

## 1. What this system optimizes

The objective is not payload count, endpoint count, or alert count. It is:

```text
maximize   confirmed_findings
subject to authorized_requests <= budget
           scope == enforced
           evidence >= E3 for every confirmed finding
           false_positive_rate below the programme threshold
```

The practical metric is **confirmed findings per 100 authorized requests**, with
a secondary guardrail of **requests per confirmed finding**. A scanner that
sends 50,000 payloads and confirms two issues is worse than one that sends 800
requests and confirms the same two with replayable evidence.

This leads to four non-negotiable design rules:

1. **Reflection is not execution.** A marker in a response is E1. It earns more
   work only if the context and MIME type are viable.
2. **The browser is a verification instrument, not a discovery shotgun.** It is
   used after HTTP prequalification, not as the first payload engine.
3. **Every probe must buy information.** If a probe cannot change the decision,
   it is not sent.
4. **A confirmed finding must survive replay.** One execution is a lead; a
   reproducible execution in a clean context is a finding.

---

## 2. Verified baseline

These results were produced during this design stage. They are the factual
starting point, not aspirations.

### 2.1 Test and runtime baseline

| Check | Result | Status |
| --- | --- | --- |
| Full test suite | `611 passed in 19.23s` | **Verified** |
| Targeted core tests | `114 passed in 9.30s` (`finding`, `state`, `scope`, `http`, `reflection`, `parameters`, `context`, `browser scope`, `reports`, `diagnostics`) | **Verified** |
| Python | 3.13.14 | **Verified** |
| Selenium + Firefox | Firefox 161.0.1, headless, `1+1` evaluated | **Verified** |
| Selenium + Chrome | Chrome 158.0.8127.108, headless, `1+1` evaluated | **Verified** |
| Playwright Chromium | Package 1.65.2 installed; browser binary missing (`chromium_headless_shell-1255`) | **Gap** |
| `--doctor` | Reports readiness, 2 optional warnings (`cryptography`, `uvloop`) | **Verified** |
| `--doctor` browser probe | Imports `playwright` and reports OK without checking its browser binary | **Gap** |
| `pip check` | No broken requirements for the installed set | **Verified** |
| Editable install | `pip show xoxss` finds no installed distribution; tests run from the checkout | **Gap** |
| HTTP-only runtime deps | `aiodns`, `cryptography`, `tree-sitter`, `redis` absent from the local environment | **Present as optional drift** |

The full suite passing means the current contracts are internally consistent. It
does not mean the scanner has been validated against live targets, and this
package does not claim that.

### 2.2 Python support lifecycle

| Version | EOL | Position |
| --- | --- | --- |
| 3.9 | 2025-10-31 | Past EOL. Keeping it requires pinned fallbacks. |
| 3.10 | 2026-10-01 | Past EOL as of this document. |
| 3.11 | 2027-10-31 | Minimum recommended security baseline. |
| 3.12 | 2028-10-31 | Supported. |
| 3.13 | 2029-10-31 | Supported; local runtime. |
| 3.14 | 2030-10-31 | Supported; CI matrix includes it. |

**Decision:** move `requires-python` to `>=3.11` and drop 3.9/3.10 from CI, or
explicitly freeze constraints for them. The current `>=3.9` declaration is
maintainable only with a constraints file; without one, the resolver silently
selects older dependency versions on older interpreters.

### 2.3 Dependency compatibility audit

`pip download --python-version 39 --only-binary=:all: --no-deps` was used to ask
the resolver what it would actually install. It backtracked successfully:

| Dependency | Declared | Latest | Latest needs | Resolver choice on 3.9 | Risk |
| --- | --- | --- | --- | --- | --- |
| `aiohttp` | `>=3.9.5` | 3.14.5 | `>=3.10` | 3.13.5 | Medium: runtime differs by interpreter |
| `aiodns` | `>=3.2.0` | 4.0.4 | `>=3.10` | 3.6.1 | Medium: same |
| `beautifulsoup4` | `>=4.12.3` | 4.15.0 | `>=3.7` | current | Low |
| `uvloop` | `>=0.19.0` | 0.23.0 | `>=3.8.1` | current | Low; non-Windows only |
| `selenium` | `>=4.22.0` | 4.54.0 | `>=3.10` | 4.36.0 | Medium |
| `playwright` | `>=1.40` | 1.65.3 | `>=3.10` | 1.60.0 | Medium; browsers separate |
| `hypothesis` | `>=6.100` | 6.170.33 | `>=3.11` | 6.141.1 | Low; dev only |
| `pytest` | `>=8.0` | 9.2.0 | `>=3.10` | 8.4.2 | Low; dev only |
| `tree-sitter` | `>=0.23` | 0.27.0 | `>=3.11` | 0.23.2 | Low; optional |
| `redis` | `>=5.0` | 8.2.0 | `>=3.11` | 7.0.1 | Low; optional |
| `curl_cffi` | `>=0.7` | 0.17.0 | `>=3.10` | 0.13.0 | Low; optional |

The resolver does not fail; it silently builds a different dependency set per
interpreter. That is a reproducibility defect, not an install failure. The fix is
one of:

- **Preferred:** require Python `>=3.11`, pin a lockfile, and test one resolved
  set per minor version.
- **If 3.9/3.10 must stay:** add `constraints/py39.txt` and `constraints/py310.txt`
  with upper bounds, and run CI from those files.
- Add a CI step that records `pip freeze` as a build artifact so the matrix is
  auditable.

The optional matrix also needs explicit provisioning:

- `playwright install chromium` (or `playwright install --with-deps chromium` on
  Linux) before any `--browser playwright` run.
- `cryptography` before `--interactsh`.
- `tree-sitter` + `tree-sitter-javascript` before CST analysis; the scanner must
  fall back to regex analysis when absent.
- `redis` only when `--cache-url redis://...` is requested.

---

## 3. Architecture at a glance

```mermaid
flowchart TB
    subgraph L0[Policy and planning]
        CLI[CLI / config]
        AUTH[Authorization and scope]
        PLAN[Planner and prioritizer]
        BUDGET[Budget ledger]
    end
    subgraph L1[Acquisition]
        HTTP[HTTP engine and cache]
        CRAWL[Crawler and inventory]
        PARAM[Parameter discovery]
        BROWSER[Browser pool]
        OOB[OOB manager]
    end
    subgraph L2[Observation]
        MARK[Marker registry]
        REFL[Reflection and context]
        DIFF[Differential engine]
        CDP[CDP source and sink telemetry]
        TAINT[Static source-to-sink]
    end
    subgraph L3[Judgement]
        EVAL[Evidence evaluator]
        STATE[Finding state machine]
        DEDUPE[Root-cause deduper]
    end
    subgraph L4[Assurance]
        EVID[Evidence store]
        AUDIT[Audit log and hash chain]
        REPORT[Reports and replay]
        DIAG[Diagnostics and failure ledger]
    end

    CLI --> AUTH --> PLAN
    BUDGET --> PLAN
    PLAN --> HTTP
    PLAN --> CRAWL
    PLAN --> PARAM
    PLAN --> BROWSER
    PLAN --> OOB
    HTTP --> MARK
    CRAWL --> MARK
    PARAM --> MARK
    MARK --> REFL --> DIFF
    BROWSER --> CDP --> DIFF
    CRAWL --> TAINT --> EVAL
    DIFF --> EVAL
    OOB --> EVAL
    EVAL --> STATE --> DEDUPE
    STATE --> EVID --> REPORT
    EVAL --> AUDIT
    EVID --> AUDIT
    DIAG --> REPORT
```

The existing repository already supplies most acquisition and observation
primitives. The design work is chiefly in **judgement and assurance**: a single
budget ledger, a formal evidence state, root-cause deduplication, an evidence
bundle, and a tamper-evident audit trail.

---

## 4. The 12 deliverables

| # | Document | Core question |
| --- | --- | --- |
| 1 | [`01-architecture.md`](01-architecture.md) | What are the layers, trust boundaries, and runtime modes? |
| 2 | [`02-module-contracts.md`](02-module-contracts.md) | What does each module accept, return, charge, and guarantee? |
| 3 | [`03-data-schemas.md`](03-data-schemas.md) | What is the canonical data model? |
| 4 | [`04-finding-state-machine.md`](04-finding-state-machine.md) | How does a lead become a confirmed finding, and when is it rejected? |
| 5 | [`05-testing-pipeline.md`](05-testing-pipeline.md) | What runs, in what order, with what exit criteria? |
| 6 | [`06-false-positive-strategy.md`](06-false-positive-strategy.md) | How is every plausible false positive classified and suppressed? |
| 7 | [`07-request-optimization.md`](07-request-optimization.md) | How are requests prioritized, budgeted, and stopped? |
| 8 | [`08-browser-verification.md`](08-browser-verification.md) | How is execution proven reliably and reproducibly? |
| 9 | [`09-evidence-and-reporting.md`](09-evidence-and-reporting.md) | What proof is stored, how is it redacted, and how is it replayed? |
| 10 | [`10-implementation-roadmap.md`](10-implementation-roadmap.md) | What is built in what order, with what exit gates? |
| 11 | [`11-scanner-test-strategy.md`](11-scanner-test-strategy.md) | How is the scanner itself tested? |
| 12 | [`12-security-and-reliability.md`](12-security-and-reliability.md) | How are scope, credentials, failures, and resources controlled? |

---

## 5. Technical assumptions

These assumptions must be accepted, rejected, or amended before implementation.
Each one changes a contract.

| ID | Assumption | Why it matters | Current evidence |
| --- | --- | --- | --- |
| A1 | One process orchestrates one target; no distributed worker fleet. | Keeps budget, state, and audit single-writer and deterministic. | Current `XSSScanner` is per-target. |
| A2 | Python `>=3.11` is the supported baseline. | Avoids resolver drift and EOL runtimes. | 3.9/3.10 are past EOL; aiohttp 3.14 needs 3.10. |
| A3 | HTTP is the primary transport; browser verification is optional but required for E3. | HTTP-only runs must degrade explicitly, not silently. | `--no-browser`, `reflection_confidence` already distinguish unavailable vs failed. |
| A4 | Selenium is the default browser backend; Playwright is used for auth-state and Chromium request interception. | The two backends have different scope and instrumentation behaviour. | `_browser_factory` routes Chrome/Chromium/Edge and auth-state to Playwright. |
| A5 | Local JSON checkpoints are sufficient at current scale. | Avoids a database dependency before it is justified. | `StateStore` uses atomic JSON writes. |
| A6 | No AI component is required for classification or confirmation. | Deterministic evidence gates are cheaper, auditable, and reproducible. | Existing AI is optional and must never confirm a finding. |
| A7 | The operator owns authorization; the scanner enforces scope but cannot grant permission. | Prevents false legal assurance. | `Scope` enforces host/port/include/exclude only. |
| A8 | A browser may be unable to execute a real vulnerability because of CSP, Trusted Types, sandboxing, or missing auth. | Absence of execution is not absence of XSS. | `reflection_confidence` already distinguishes "attempted but not confirmed." |
| A9 | OOB callbacks can be caused by bots, link previews, and scanners. | A callback alone is not proof of victim execution. | `OobHit` stores `remote_address`, `raw`, `protocol`; attribution is manual today. |
| A10 | Determinism means deterministic classification and IDs, not identical timing or byte-identical pages. | Dynamic pages legitimately differ. | Differential normalization is required; exact body equality is not. |

---

## 6. Key gaps this design closes

| ID | Gap | Current state | Design response |
| --- | --- | --- | --- |
| G1 | No global request budget. | Per-feature budgets (`fuzz_budget`, `header_injection_budget`, `max_urls`) but no hard scan-wide cap; `--rate-limit 0` is unlimited. | `BudgetLedger` with pre-charge, reserve, and stop; finite default rate. |
| G2 | No formal finding state. | `Finding.status` is a workflow string; confidence is categorical. | Separate `evidence_state` from `triage_status`; guarded transitions. |
| G3 | No evidence bundle or hash manifest. | Evidence is embedded in `Finding`; screenshots optional. | Per-finding bundle with request, response, DOM, telemetry, hashes, replay. |
| G4 | No tamper-evident audit chain. | `Console.event` writes versioned JSONL, no linkage. | Append-only events with `prev_hash` and run-root hash. |
| G5 | Dedupe is coarse and per-run. | `dedupe_key` + `finding_index`; DOM/stored collapse by page. | Root-cause key with execution-path fingerprint and cross-run stable IDs. |
| G6 | Markers are random, not deterministic. | `unique_token` uses `random.choice`; no run ID. | `MarkerRegistry` keyed by run seed + point + technique + attempt. |
| G7 | No unified differential engine. | `score_reflection`, `analyze_char_survival`, `MutationProbe` are separate. | Baseline/control-normalized diff with structural and execution classes. |
| G8 | Browser readiness is not launch-tested. | `--doctor` imports `playwright`/`selenium` and reports OK. | Capability probe launches, navigates, evaluates, and collects telemetry. |
| G9 | Blind evidence conflates fetch with execution. | OOB hits are recorded; classification is manual. | Callback classes (`dns`, `img`, `script`, `fetch`) with explicit E-levels. |
| G10 | Static taint coverage is partial. | Regex/CST/DFG analysis; CDP hooks cover many sinks and storage. | Source coverage matrix; add `window.name`, `referrer`, `postMessage`, hash/search, history state. |
| G11 | No parameter/endpoint EV queue. | `parameter_risk` is a large static set; discovery order is structural. | Tiered priority with cost and stop rules, not fabricated probabilities. |
| G12 | Reproducibility is partial. | `--replay` exists; no run seed/manifest. | Run manifest with seed, versions, browser, scope, and evidence hashes. |

---

## 7. Operating rules for the implementation

1. **Design before code.** A module is not started until its input, output,
   failure mode, budget charge, and test contract are written in
   [`02-module-contracts.md`](02-module-contracts.md).
2. **Tests before claims.** A module is not described as working until its tests
   pass in CI and, for browser paths, a real headless smoke test passes.
3. **One lever at a time.** Performance and detection changes are measured
   against the fixture corpus and benchmark cases, not intuition.
4. **No silent degradation.** Missing browser, OOB, crypto, or parser support is
   reported in the run manifest and the report's coverage section.
5. **No real user data.** Proof uses markers, synthetic accounts, and controlled
   callbacks. Credentials are never written to evidence.
6. **No AI confirmation.** An LLM may suggest a payload or triage a candidate,
   but it cannot promote a finding above its evidence level.

---

## 8. What this package does not do

- It does not add a new scanner module or change runtime behaviour.
- It does not claim any live-target finding.
- It does not replace the research programme; it operationalizes it.
- It does not introduce a database, queue, or distributed scheduler. Those are
  deferred until the single-process design is measured and found insufficient.
- It does not implement AI triage. The deterministic gates are sufficient for
  the confirmation decision; AI remains an optional suggestion layer.

---

## 9. Reading order

For an implementation lead:

1. [`01-architecture.md`](01-architecture.md)
2. [`02-module-contracts.md`](02-module-contracts.md)
3. [`03-data-schemas.md`](03-data-schemas.md)
4. [`04-finding-state-machine.md`](04-finding-state-machine.md)
5. [`05-testing-pipeline.md`](05-testing-pipeline.md)
6. [`07-request-optimization.md`](07-request-optimization.md)
7. [`08-browser-verification.md`](08-browser-verification.md)
8. [`09-evidence-and-reporting.md`](09-evidence-and-reporting.md)
9. [`06-false-positive-strategy.md`](06-false-positive-strategy.md)
10. [`10-implementation-roadmap.md`](10-implementation-roadmap.md)
11. [`11-scanner-test-strategy.md`](11-scanner-test-strategy.md)
12. [`12-security-and-reliability.md`](12-security-and-reliability.md)

For a reviewer, start with the state machine and the evidence schema; they are
where overclaiming becomes visible.
