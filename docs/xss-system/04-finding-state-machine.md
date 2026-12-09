# 04. Finding State Machine

**Status:** Design. The current code has `Finding.confidence` and a free-form
`Finding.status`; it does not enforce transitions.

---

## 1. Two independent axes

Mixing evidence with workflow is the most common source of overclaiming. Keep
them separate.

| Axis | Question | Values |
| --- | --- | --- |
| `evidence_state` | What have we proven? | `hypothesis`, `reflected`, `context_viable`, `execution_observed`, `confirmed`, `rejected`, `inconclusive`, `needs_review`, `duplicate`, `out_of_scope` |
| `triage_status` | What is the human workflow? | `open`, `triaged`, `confirmed`, `false_positive`, `fixed`, `accepted_risk` |

A finding can be `evidence_state=confirmed` and `triage_status=false_positive`
if a human later disproves it. That is a deliberate, auditable correction, not a
scanner bug. Conversely, `triage_status=confirmed` never upgrades the evidence;
it records a human decision.

---

## 2. State diagram

```mermaid
stateDiagram-v2
    [*] --> hypothesis: static lead or parameter selected
    hypothesis --> reflected: marker observed
    hypothesis --> out_of_scope: scope denial
    hypothesis --> rejected: no controllable source / sink unreachable

    reflected --> context_viable: delimiter survival + executable context + MIME
    reflected --> rejected: encoded / inert / text-plain / sanitizer
    reflected --> inconclusive: response unstable

    context_viable --> execution_observed: browser execution signal
    context_viable --> needs_review: browser unavailable or ambiguous
    context_viable --> rejected: negative control / CSP enforced / no signal after budget

    execution_observed --> confirmed: clean-context replay + evidence bundle
    execution_observed --> needs_review: replay inconsistent
    execution_observed --> rejected: only one-off / bot / stale

    confirmed --> duplicate: root-cause merge into stronger finding
    confirmed --> needs_review: retest regression

    needs_review --> confirmed: human supplies reproducible proof
    needs_review --> rejected: human disproves
    needs_review --> inconclusive: insufficient evidence

    rejected --> [*]
    duplicate --> [*]
    out_of_scope --> [*]
    inconclusive --> [*]
```

---

## 3. Transition table

| From | To | Guard | Required evidence | Actor |
| --- | --- | --- | --- | --- |
| `hypothesis` | `reflected` | Unique marker found in response, not present in baseline. | E1 observation with marker position. | Evaluator |
| `hypothesis` | `out_of_scope` | URL fails scope check. | Scope audit event. | Policy |
| `hypothesis` | `rejected` | No controllable source or sink unreachable. | Static flow/source map. | Evaluator |
| `reflected` | `context_viable` | Delimiters survive; context executable; MIME executable. | E2 observation + `ReflectionInfo`. | Evaluator |
| `reflected` | `rejected` | Entity-encoded, inert zone, `text/plain`, sanitizer strips. | Negative control or context evidence. | Evaluator |
| `reflected` | `inconclusive` | Baseline instability prevents attribution. | Diff reason. | Evaluator |
| `context_viable` | `execution_observed` | Browser signal attributed to marker. | Dialog, `window.__xoxss_verify`, or CDP `executed`. | Browser/Evaluator |
| `context_viable` | `needs_review` | Browser unavailable, CSP/Trusted Types block, or signal ambiguous. | Coverage note + reason. | Evaluator |
| `context_viable` | `rejected` | Negative control or budget exhausted with no signal. | Stop-policy reason. | Evaluator |
| `execution_observed` | `confirmed` | Second clean-context execution + finalized bundle. | E3 + replay + manifest. | Confirmation gate |
| `execution_observed` | `needs_review` | Replay inconsistent or context changed. | Replay mismatch. | Confirmation gate |
| `execution_observed` | `rejected` | One-off bot/cache artifact. | Attribution failure. | Confirmation gate |
| `confirmed` | `duplicate` | Same root cause as a stronger finding. | Root-cause key match. | Deduper |
| `confirmed` | `needs_review` | Retest fails. | Regression evidence. | Human/replay |
| `needs_review` | `confirmed` | Human supplies replay. | E3/E4 + bundle. | Human |
| `needs_review` | `rejected` | Human disproves. | Negative evidence. | Human |
| `needs_review` | `inconclusive` | Cannot decide within budget. | Reason. | Human |
| any | `out_of_scope` | Scope revocation. | Audit event. | Policy |

**Illegal transitions**

- `reflected -> confirmed`
- `context_viable -> confirmed`
- `hypothesis -> execution_observed`
- `rejected -> confirmed` without human `needs_review`
- `confirmed -> reflected` (evidence levels are monotonic)

Illegal transitions are recorded as `transition.denied` with the failed guard.

---

## 4. Evidence-level mapping

| State | Minimum level | Maximum level | Meaning |
| --- | --- | --- | --- |
| `hypothesis` | E0 | E0 | A lead. |
| `reflected` | E1 | E1 | Marker seen; not viable. |
| `context_viable` | E2 | E2 | Viable context; no execution. |
| `execution_observed` | E3 | E3 | Execution seen once. |
| `confirmed` | E3 | E4 | Reproduced with bundle. |
| `needs_review` | E1 | E3 | Ambiguous. |
| `rejected` | E0 | E2 | Disproved. |
| `inconclusive` | E0 | E2 | Not enough information. |

`E4` requires an authorized impact proof. Examples:

- Reading a **non-sensitive canary** placed by the tester in the origin.
- Performing a state change explicitly allowed by the program, then reverting it.
- Demonstrating access to a **synthetic** account's marker, not a real user's data.

E4 is not required for a valid XSS finding. Most confirmed findings stop at E3.

---

## 5. Confidence mapping

The existing `confidence` values remain for report compatibility.

| Confidence | Required state | Typical level | Report label |
| --- | --- | --- | --- |
| `confirmed` | `confirmed` | E3/E4 | Confirmed |
| `high` | `context_viable` with strong E2 and browser unavailable | E2 | High-confidence candidate |
| `medium` | `context_viable` with caveats, or browser attempted but not observed | E2 | Candidate |
| `low` | `reflected`, `hypothesis`, or static lead | E0/E1 | Lead / informational |

`enforce_finding_policy` already downgrades static/header/cookie/AST leads to
`low`. Keep that behavior; add `evidence_level` so the reason is machine-readable.

---

## 6. Stop rules encoded in the state machine

| Situation | Transition | Reason |
| --- | --- | --- |
| Marker absent after two independent probes | `hypothesis -> rejected` | No reflection. |
| Marker present only encoded | `reflected -> rejected` | Encoding is not a live delimiter. |
| Context inert (comment/textarea/template) | `reflected -> rejected` | No breakout. |
| MIME `text/plain` | `reflected -> rejected` | Browser does not parse as markup. |
| Sanitizer strips marker | `reflected -> rejected` | Sanitizer held. |
| Browser unavailable and no E2 | `context_viable -> needs_review` or `rejected` | Do not overclaim. |
| CSP blocks execution | `context_viable -> needs_review` | Defence held; may still be a bug under a bypass. |
| One execution, replay fails | `execution_observed -> needs_review` | Not reproducible. |
| Same root cause as stronger finding | `confirmed -> duplicate` | Merge. |
| Budget exhausted before decision | `context_viable -> inconclusive` | Coverage note. |

---

## 7. Persistence and resume

The state machine is persisted per finding in `state.extra["finding_states"]`:

```json
{
  "3a7f9c2e1b4d8065": {
    "state": "context_viable",
    "level": 2,
    "updated": "2026-12-08T10:03:00.000Z",
    "transition_ids": ["t_1b9e", "t_2c4d"]
  }
}
```

On resume:

1. Load the state map.
2. Rebuild the finding index from stored findings.
3. Skip points whose last test reached a terminal state.
4. Re-open `context_viable` and `execution_observed` findings for verification
   only if the budget reserve allows.
5. Never reset a `confirmed` finding to a lower state without an explicit
   `retest` event.

---

## 8. Worked examples

### 8.1 Reflected XSS, confirmed

| Step | Observation | State | Level |
| --- | --- | --- | --- |
| 1 | `q` reflects `zx...` in HTML body | `reflected` | E1 |
| 2 | `<` and `>` survive raw; `text/html` | `context_viable` | E2 |
| 3 | `<script>zx...</script>` triggers dialog | `execution_observed` | E3 |
| 4 | Fresh context repeats dialog; bundle finalized | `confirmed` | E3 |

### 8.2 Reflection only

| Step | Observation | State | Level |
| --- | --- | --- | --- |
| 1 | Marker reflects inside `value="..."` | `reflected` | E1 |
| 2 | `"` is entity-encoded; no breakout | `rejected` | E1 |

### 8.3 DOM XSS, static-only

| Step | Observation | State | Level |
| --- | --- | --- | --- |
| 1 | `location.hash` flows to `innerHTML` | `hypothesis` | E0 |
| 2 | Page not reachable without auth | `needs_review` | E0 |
| 3 | Human supplies auth and replay | `confirmed` (only with E3) | E3 |

### 8.4 Stored XSS, no viewer

| Step | Observation | State | Level |
| --- | --- | --- | --- |
| 1 | Marker persists in profile | `reflected` (stored) | E1 |
| 2 | Admin viewer opens profile; script executes | `execution_observed` | E3 |
| 3 | Fresh admin context repeats; bundle | `confirmed` | E3 |

If no viewer is available, the finding stays at E1/E2 and is labelled "stored
marker, viewer not verified." That is not a confirmed XSS.

### 8.5 Blind XSS, callback only

| Step | Observation | State | Level |
| --- | --- | --- | --- |
| 1 | DNS callback | `hypothesis`/`reflected` | E1 |
| 2 | `<script src>` callback | `context_viable` | E2 |
| 3 | Inline `fetch()` beacon from a browser | `execution_observed` | E3 |
| 4 | Second beacon in a fresh viewer context | `confirmed` | E3 |

A DNS or `<img>` callback never reaches `context_viable` on its own.

---

## 9. Human review queue

A finding enters `needs_review` when:

- The browser was unavailable but E2 is strong.
- CSP/Trusted Types blocked execution.
- A callback has inconsistent attribution.
- Replay is inconsistent.
- The root cause is ambiguous (possible duplicate).
- The target requires a role the scanner does not have.

The review queue is a first-class output, not a failure. It tells the operator
where human judgement adds the most value.

---

## 10. Acceptance criteria

1. No code path can set `confirmed` without `evidence_level >= 3` and a finalized
   bundle.
2. Every transition has a guard, an actor, a reason, and an audit event.
3. Illegal transitions are denied and recorded.
4. `triage_status` changes never mutate `evidence_state`.
5. Resume preserves terminal states and re-opens only verification states.
6. A report can render both axes independently.
7. A human can trace every confirmed finding from `hypothesis` to `confirmed`
   through the transition log.
