# Detection & verification

## Confidence model

| Confidence | Meaning | Appears in normal reports? |
|---|---|---|
| `confirmed` | Marker executed (browser dialog/sink oracle) or OOB callback answered with the run marker | **Yes — `findings`** |
| `high` | Unescaped reflection in an executable document context without browser confirmation (browser unavailable/disabled), or persisted stored evidence | No — `unverified_evidence` |
| `medium` | Supporting HTTP evidence without execution proof (stored persistence, dangling-markup capture, unproven CSP gadget / served upload) | No — `unverified_evidence` |
| `low` | Inert/non-executable reflections, browser-rejected reflections, static pattern hits, secret-pattern hits, external-tool claims | No — `leads` (opt-in collection) |

Passing `--min-confidence low|medium|high` is the explicit diagnostic opt-in
that promotes unverified evidence into the main findings list. Collection,
dedupe, and `--fail-on` behavior are unaffected by the reporting floor.

## Evidence levels

Findings also carry an `evidence_level` (0–4) and `evidence_state`
(`hypothesis → reflected → context_viable → execution_observed → confirmed`).
`confirmed` confidence requires level ≥ 3 — execution evidence, never a
reflection alone. Browser-rejected candidates (browser loaded the PoC and
nothing executed) are classified `low` leads: that is rejection evidence,
not a medium finding.

## Leads vs. unverified evidence

- **Leads** (`scanner.leads`): low-confidence candidates — inert
  reflections, static taint/clobber/mXSS pattern hits, extended-analyzer
  matches, external-tool claims, header/cookie reflections, JS secret
  pattern hits. Collected only with `--report-reflections` where the stage
  requires it; always reported separately, never counted as findings.
- **Unverified evidence**: medium/high candidates with real supporting
  evidence but no execution-grade confirmation. Reported in the JSON
  `unverified_evidence` array and labelled console/report sections.

## PoC lifecycle

PoCs are generated **only for confirmed findings**, typed by reproduction
method:

| Type | When | Validation |
|---|---|---|
| `url` | GET injection points, DOM/fragment routes | Fresh-marker browser re-execution → `verified` / `failed` / `inconclusive` |
| `instructions` | Stored, blind/OOB | Status `generated`; human reproduction steps, no fabricated URL |
| `request_template` | Authenticated / non-GET | Sanitized template (headers redacted); supply your own session |

A PoC starts `validation_pending` or `generated` — never `verified` at
creation. A failed reproduction marks the **PoC** `failed`; the finding
itself remains confirmed on its original evidence. PoC state (`poc_type`,
`poc_status`, `validated_at`) is persisted per finding in the candidate DB
and surfaced in console blocks and JSON reports.

## Candidate lifecycle

Every accepted candidate (findings and leads) is recorded in the finding
database with a guarded lifecycle:

```text
detected → pending_validation → validating → confirmed
                    ├→ inconclusive   (timeout / browser unavailable / auth expired — never "rejected")
                    ├→ rejected       (positive non-execution evidence, or superseded)
                    └→ expired        (30-day retention sweep)
```

Due `pending_validation`/`inconclusive` candidates are revalidated at scan
end (`--revalidate-limit`, default 10; max 3 attempts, exponential backoff).
Inspect the full lifecycle with `--list-findings`.

## False-positive discipline

- Escaped/inert reflections never become findings.
- Static candidates require runtime proof to reach `confirmed`.
- Browser-rejected reflections demote to leads.
- The benchmark corpus (41 cases, incl. negative controls for escaped,
  sanitized, comment/textarea/data-attribute, and safe-sink reflections)
  runs at FP=0 — see `benchmarks/` in the repository.
