# State, resume & finding database

XOXSS keeps three complementary stores per target. They serve different
purposes and are often confused — here is the split:

| Store | Location | Purpose |
|---|---|---|
| Checkpoint (JSON) | `<target-dir>/state/<host>-<digest>.json` | Resume: scanned URLs, findings/leads, scheduler state, baselines, markers, audit head |
| Finding database (SQLite) | `<target-dir>/temp/findings.db` | Candidate **lifecycle**: validation states, PoC records, append-only history |
| Evidence bundles | `<target-dir>/evidence/<finding-id>/` | Per-finding redacted request/response/state + SHA-256 manifest |

## Checkpoint & resume

The checkpoint is written atomically (`os.replace`) after each finding
(forced) and periodically during the scan (debounced), and always at scan
end/cancel. Re-running the same target resumes at the first unscanned URL
and dedupes findings across runs.

- `--no-state` — disables checkpoint persistence (finding DB becomes in-memory).
- `--no-resume` — ignores and resets the existing checkpoint for a clean pass.
- Tip: after significantly changing payloads, scope, auth, or crawl settings,
  re-run with `--no-resume` so already-scanned URLs are not skipped.

## Finding database

SQLite (stdlib `sqlite3`, WAL mode) at `<state-dir>/target_report/<target>/temp/findings.db`.
Every accepted candidate — confirmed findings **and** low leads — is recorded
with a guarded lifecycle:

```text
detected → pending_validation → validating → confirmed
                    ├→ inconclusive  (transient failure; next attempt scheduled)
                    ├→ rejected      (positive non-execution evidence / superseded)
                    └→ expired       (30-day retention sweep at open)
```

Rules that matter:

- **Timeouts are never `rejected`** — they become `inconclusive` with backoff.
- Stronger evidence upgrades a row in place; weaker duplicates never downgrade.
- A lead upgraded to a confirmed finding supersedes the old candidate row.
- Every transition and PoC outcome is appended to `validation_history` — results are never overwritten silently.
- **No credentials are stored** (payloads are the sanitized test payloads already in reports; request headers are not persisted in the DB).

Schema versioning uses `PRAGMA user_version`; opening a newer DB with an
older schema version runs migrations automatically.

## Revalidation

At scan end (pool still alive), due `pending_validation`/`inconclusive`
candidates are retried — bounded by `--revalidate-limit` (default 10),
max 3 attempts, exponential backoff persisted in `next_attempt_at`:

- Fresh-marker PoC execution succeeds → candidate becomes `confirmed`.
- Browser executes the PoC and nothing fires → `rejected`.
- Timeout / no browser / auth expired → `inconclusive` (retry later).
- Non-URL-reproducible candidates (stored/blind) stay `inconclusive` with a
  “manual validation required” note rather than being guessed at.

Inspect everything with `--list-findings [--finding-id <prefix>]`.

## Evidence bundles

Per finding, under `evidence/<finding-id>/`: `finding.json`, `request.json`
(redacted), `response.json`, `state.json`, `scan.json`, and `manifest.json`
(SHA-256 per artifact). Written atomically at acceptance time. Bundle
verification is available via `EvidenceStore.verify_bundle`.
