# 10. Implementation Roadmap

**Status:** Design. No module in this roadmap is "done" until its tests pass and
its behaviour is verified against the contract.
**Planning rule:** one lever at a time. Every phase has an exit gate and a
rollback point.

---

## 1. Baseline (verified)

| Item | Value | Status |
| --- | --- | --- |
| Full test suite | 611 passed (19.23 s) | **Verified** |
| Targeted core suite | 114 passed (9.30 s) | **Verified** |
| Python runtime used | 3.13.14 | **Verified** |
| Selenium + Firefox | Works (161.0.1, headless) | **Verified** |
| Selenium + Chrome | Works (158.0.8127.108, headless) | **Verified** |
| Playwright Chromium | Binary missing | **Gap** |
| `--doctor` | Ready, 2 optional warnings (cryptography, uvloop) | **Verified** |
| Benchmark harness | `benchmarks/run_benchmark.py` + 16-case corpus | **Present** |

This is the starting point. Phases below must not regress it.

---

## 2. Sequencing principles

1. **Contracts before code.** A PR that adds behaviour without a schema/contract
   update is incomplete.
2. **Safety before detection.** Budget, scope, redaction, and audit come before
   new payloads.
3. **Evidence before volume.** The state machine and evidence bundle come before
   more discovery sources.
4. **Measurement before optimization.** Benchmark before and after every change.
5. **Small PRs.** One gap, one test set, one benchmark delta.
6. **No silent downgrade.** Missing capability => coverage note.

---

## 3. Phase map

```mermaid
flowchart LR
    P0[P0 Baseline & hygiene] --> P1[P1 Policy/budget/audit]
    P1 --> P2[P2 Evidence model]
    P2 --> P3[P3 Browser & verification]
    P3 --> P4[P4 Pipeline gating]
    P4 --> P5[P5 Optimization & dedupe]
    P5 --> P6[P6 Blind/persistence]
    P6 --> P7[P7 Reporting & replay]
    P7 --> P8[P8 Scale & hardening]
```

---

## 4. Phases

### P0 — Baseline and hygiene (1-2 days)

**Goal:** make the current system reproducible and honest.

| Work | Gap | Deliverable | Status after |
| --- | --- | --- | --- |
| Record dependency decision: bump to `>=3.11` or add py39/py310 constraints. | A2 | `pyproject.toml` change + CI matrix update | Designed |
| Add `pip freeze` artifact in CI. | Repro | CI workflow step | Designed |
| Fix `--doctor` to launch-probe browsers (not just import). | G8 | `xoxss/doctor.py` | Designed |
| Add Playwright install note/check (`playwright install chromium`). | G8 | doctor + docs | Designed |
| Make `--rate-limit` default finite (recommend 5) or require explicit `--unlimited`. | G1 | `cli_parser.py` + docs | Designed |
| Add run manifest skeleton (run_id, seed, versions, scope, budget, capabilities). | G12 | `run_manifest.json` | Designed |

**Exit gate**

- `--doctor` returns a failing/warning status when Playwright package exists but
  browser binary is missing.
- CI passes on the supported Python matrix with recorded dependency sets.
- Existing 611 tests still pass.

**Risk:** changing the default rate limit is behaviour-breaking; document in
CHANGELOG and allow explicit override.

---

### P1 — Policy, budget, audit (2-4 days)

**Goal:** no unbounded or unattributed request.

| Work | Gap | Primary files |
| --- | --- | --- |
| Add `BudgetLedger` (requests/bytes/browser seconds/wall/OOB/polls/per-host/per-point/reserve). | G1 | new `xoxss/core/budget.py` |
| Thread `test_id` through request/browser/OOB calls. | G12 | `http.py`, `browser.py`, scanner |
| Add hash-chained audit events (`prev_hash`, `hash`). | G4 | `utils/console.py` or new `core/audit.py` |
| Add `AuthorizationContext` to run manifest (reference, operator, expiry). | A7 | manifest + CLI/config |
| Add `--max-requests`, `--max-browser-seconds`, `--max-wall-seconds` CLI flags. | G1 | `cli_parser.py` |

**Exit gate**

- Unit/property tests: budget never goes negative; reserve cannot be spent by
  discovery; denied charge emits audit event.
- Integration test: a tiny budget produces partial coverage with
  `skipped_budget`, not an exception.
- Audit chain verifies end-to-end.

**Rollback:** keep feature behind defaults that match current behaviour except
for the new optional caps.

---

### P2 — Evidence model and state machine (3-5 days)

**Goal:** a finding cannot be confirmed without evidence.

| Work | Gap | Primary files |
| --- | --- | --- |
| Add `evidence_state`, `evidence_level`, `root_cause_key`, `observation_ids` to `Finding`. | G2,G3 | `core/finding.py` |
| Implement `EvidenceEvaluator` (E0-E4). | G2 | new `xoxss/core/evaluator.py` |
| Implement `FindingStateMachine` with guarded transitions. | G2 | new `xoxss/core/state_machine.py` |
| Persist transition log in state/checkpoint. | G2 | `core/state.py` |
| Separate `triage_status` from evidence state in reports. | G2 | `reports/*` |
| Add `MarkerRegistry` (deterministic marker from run seed + test id). | G6 | new `xoxss/core/markers.py` |

**Exit gate**

- Tests prove illegal transitions are denied (`reflected -> confirmed` impossible).
- Every confirmed fixture has `evidence_level >= 3`.
- Same seed + same point => same marker/test id.
- Existing reports remain readable (additive schema).

**Migration:** old findings load with derived `evidence_level` and
`evidence_state`; `status` copied to `triage_status`.

---

### P3 — Browser and verification hardening (3-5 days)

**Goal:** browser results are attributable and reproducible.

| Work | Gap | Primary files |
| --- | --- | --- |
| Add `BrowserCapability` launch probe. | G8 | `core/browser.py`, `doctor.py` |
| Record backend/version/headless/auth in manifest and evidence. | G12 | manifest/report |
| Make clean-context verification explicit (fresh context per confirm). | G5/G2 | `browser.py`, `execution_oracle.py` |
| Require 2/2 clean-context executions for `confirmed`. | G2 | state machine |
| Fix Selenium Firefox late-injection gap (BiDi preload or downgrade to inconclusive). | G8 | `core/browser.py` |
| Ensure `match_token` remains the single attribution function. | FP control | `core/browser.py` |
| Add browser crash recycle counter and `BrowserUnavailable` after repeated failures. | Reliability | `core/browser.py` |

**Exit gate**

- Smoke tests: Firefox and Chrome launch-probe pass; Playwright probe fails
  clearly when binary missing.
- Integration test: one execution + failed replay => `needs_review`, not
  `confirmed`.
- Integration test: sink-only (no `executed`) => POTENTIAL.

**Dependency:** Playwright browser install is an environment prerequisite, not a
code fix.

---

### P4 — Pipeline gating and differential engine (3-5 days)

**Goal:** no payload spray; every probe buys information.

| Work | Gap | Primary files |
| --- | --- | --- |
| Implement `DifferentialEngine` (baseline/control/probe normalization). | G7 | new `xoxss/scan/diff.py` |
| Enforce canary-before-payload rule in scan pipeline. | G1 | `scanner.py`, `scan/` |
| Enforce browser-only-after-E2 rule. | G1 | `scanner.py` |
| Add stop-policy reasons (`no_reflection`, `encoded`, `inert`, `mime`, `sanitized`, `budget`, `blocked`). | G2 | evaluator/pipeline |
| Make header/cookie testing require a cheap reflection canary first. | Cost | `scanner.py` |
| Add per-point request cap to budget ledger. | G1 | budget |

**Exit gate**

- Benchmark: requests per case do not increase versus baseline; precision does
  not decrease.
- Unit tests for diff normalization (volatile tokens masked, marker preserved).
- No code path sends an executable payload before a marker reflection is
  recorded.

---

### P5 — Optimization and dedupe (2-4 days)

**Goal:** higher confirmed-findings-per-request.

| Work | Gap | Primary files |
| --- | --- | --- |
| Add `Prioritizer` with tier/cost ordering. | G11 | new `xoxss/core/prioritizer.py` |
| Add `root_cause_key` dedupe with variants/related IDs. | G5 | `core/finding.py` |
| Make cache marker-aware (no cross-test cache hits). | G6 | `core/cache.py`, `http.py` |
| Add confirmation reserve and coverage buckets. | G1 | budget/report |
| Add `--profile low-noise` preset mapping to safe defaults. | Noise | `cli_parser.py` |

**Exit gate**

- Benchmark shows equal or better TP/FP with equal or fewer requests.
- Duplicate fixtures produce one finding + related variants, not N findings.
- Cache hit never returns a response for a different marker test.

---

### P6 — Blind, stored, and OOB evidence (2-4 days)

**Goal:** blind XSS is classified honestly.

| Work | Gap | Primary files |
| --- | --- | --- |
| Add `OobObservation` with callback class and attribution. | G9 | `oob/*` |
| Classify DNS/image/script/fetch callbacks to E1-E3. | G9 | evaluator |
| Bot/filter heuristics (UA, timestamp, path randomness). | FP | OOB |
| Stored-viewer workflow: inject -> persist check -> fresh viewer -> confirm. | Stored FP | scanner |
| Explicit expiry for blind probes. | Hygiene | OOB/state |

**Exit gate**

- Tests: DNS-only callback cannot become `confirmed`.
- Tests: JS beacon with marker can reach E3 only with replay/attribution rule.
- Stored test without viewer remains E1/E2.

---

### P7 — Reporting, replay, and SARIF stability (2-3 days)

**Goal:** reports are reproducible and safe to share.

| Work | Gap | Primary files |
| --- | --- | --- |
| Evidence bundle writer with manifest/hash/finalize. | G3 | new `xoxss/core/evidence_store.py` |
| Coverage section in all report formats. | Coverage | `reports/*` |
| Fix SARIF fingerprint drift (`finding_id` / `root_cause_key`). | Bug | `reports/sarif.py` |
| Replay reads bundle/manifest; distinguishes auth expiry from failure. | G12 | `replay.py` |
| Add redaction self-test (no `[REDACTED]` bypass, no cookie value leak). | Security | tests |

**Exit gate**

- Replay from report works on a clean machine with supplied auth.
- SARIF fingerprints are stable across reruns for the same root cause.
- Report contains no live cookie/authorization value (fixture test).

---

### P8 — Scale and hardening (ongoing)

**Goal:** reliability under long runs.

| Work | Trigger |
| --- | --- |
| SQLite state backend | State file > 10 MB or > 10k findings/URLs. |
| Redis shared cache | Multiple processes need shared dedupe. |
| Signed audit final hash | External report sharing requires stronger integrity. |
| Plugin registry for detectors | Third-party detector packaging. |
| Auth refresh hooks | Long authenticated scans expire sessions. |
| Distributed workers | Only after measured single-process saturation (not expected). |

**Exit gate:** a measured bottleneck, not anticipation.

---

## 5. PR slicing

| PR | Phase | Max diff shape | Must include |
| --- | --- | --- | --- |
| PR-1 | P0 | doctor + docs + CI | tests + doc update |
| PR-2 | P1 | budget ledger | property tests |
| PR-3 | P1 | audit hash chain | verifier test |
| PR-4 | P2 | finding fields + state machine | migration + tests |
| PR-5 | P2 | marker registry | determinism tests |
| PR-6 | P3 | browser probe + clean replay | smoke/integration tests |
| PR-7 | P4 | differential engine | fixture tests |
| PR-8 | P4 | pipeline gates | benchmark delta |
| PR-9 | P5 | prioritizer + dedupe | benchmark delta |
| PR-10 | P6 | OOB classification | mock callback tests |
| PR-11 | P7 | evidence bundle + SARIF fix | replay test |

Never combine P1 (budget/audit) with P4 (detection changes). Safety changes must
be reviewable in isolation.

---

## 6. Definition of done (per module)

A module is **done** only when:

- [ ] Contract exists in `02-module-contracts.md`.
- [ ] Schema exists in `03-data-schemas.md` (if it persists data).
- [ ] Unit tests pass.
- [ ] Failure-path tests pass.
- [ ] Benchmark/corpus shows no precision regression.
- [ ] Coverage/limitation note exists for unavailable dependencies.
- [ ] Audit event emitted for security-relevant decisions.
- [ ] Docs updated.
- [ ] `ruff` and `pyright` clean.

---

## 7. Metrics to track

| Metric | Source | Target direction |
| --- | --- | --- |
| Confirmed findings / 100 requests | benchmark + run report | Up |
| False positive rate | benchmark | Down / zero on controls |
| Inconclusive rate | benchmark | Explained, not hidden |
| Requests per confirmed finding | run report | Down |
| Browser crashes / 100 checks | diagnostics | Down |
| Budget exhaustion before confirmation | coverage | Never (reserve) |
| Audit chain verification | report | Always pass |
| Replay success rate for confirmed findings | replay runs | 100% on unchanged target |

---

## 8. What not to build

- No distributed queue/scheduler.
- No ML/LLM confirmation gate.
- No automatic WAF evasion.
- No payload-generation loop that self-modifies without a benchmark.
- No "scan everything" default profile.
- No database until JSON state is measured as the bottleneck.
- No cloud dependency for core scanning.

These add complexity without improving confirmed findings per authorized request.

---

## 9. Status update (2026-12-10)

Stages 3.1–3.3.4 plus the DOM-surface/P1 follow-ups landed the substance of
P1–P7; the per-phase "Designed" statuses above are superseded by this table.

| Phase | Status | Notes |
| --- | --- | --- |
| P0 Baseline | **Done, with two recorded deviations** | Doctor launch-probes browsers (incl. missing Playwright binary warning). `requires-python = ">=3.9"` verified against the CI matrix (3.9–3.14). `--rate-limit` default intentionally remains `0` (unlimited): finite-by-default was rejected as behavior-breaking for existing automation; budgets are opt-in via `--max-*` flags. Run manifest is realized as checkpoint state + report blocks (planner/audit/baseline stats), not a separate `run_manifest.json`. |
| P1 Policy/budget/audit | **Done** | `BudgetLedger` charged per wire exchange (redirects + retries), hash-chained audit events with a finalized head (`audit_head`/`audit_events` in state and JSON reports). AuthorizationContext not added — scope/credential-origin pinning covers the safety property. |
| P2 Evidence model | **Done** | Finding evidence fields, state machine, marker registry, evidence store; confirmed requires level ≥ 3 everywhere. |
| P3 Browser hardening | **Mostly done** | Launch probes + capability reporting done. The literal "2/2 clean-context executions" gate was **not** adopted: confirmation instead requires the execution oracle *and* dialog/sink match in one run (two independent signals), avoiding doubling browser cost. Crash recycle implemented; repeated-failure `BrowserUnavailable` semantics live in pool replacement + diagnostics. |
| P4 Pipeline gating | **Done** | Differential observations/baselines, canary-before-payload, browser-only-after-e2+ rules, per-point caps. |
| P5 Optimization/dedupe | **Done** | Planner = prioritizer + scheduler; root-cause dedupe; confirmation reserve; profiles quick/balanced/deep (no separate low-noise preset — budget flags compose the same effect). |
| P6 Blind/stored/OOB | **Done** | Callback classification (DNS-only capped at `high`, HTTP beacon `confirmed`), registration expiry (24 h TTL), stored-viewer workflow incl. print/export render variants, loopback generic-callback benchmark case. |
| P7 Reporting/replay | **Done** | Evidence bundle writer, SARIF fingerprint stability test, replay distinguishes auth expiry (401/403 → `auth_expired`) from non-reproduction, redaction covered by existing report tests. |
| P8 Scale | **Trigger-based, mostly deferred** | Redis cache done. SQLite state, signed audit final hash (lightweight head landed instead), plugin registry, auth-refresh hooks, distributed workers: not triggered by measured bottlenecks; revisit only on evidence. |

Post-roadmap additions beyond this plan: planner-authoritative scheduling
(Stage 3.3.4), DOM surface inventory + postMessage/clipboard/clobbering/
CSP-gadget dynamic stages, mXSS payload families, file-upload stage,
sanitizer fingerprinting, and per-wire budget accounting.
