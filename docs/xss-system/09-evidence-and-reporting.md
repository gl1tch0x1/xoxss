# 09. Evidence and Reporting Design

**Status:** Design, extending `xoxss/core/evidence.py`, `xoxss/replays`, and
`xoxss/reports/*`.
**Principle:** A finding is a claim. The evidence bundle is the proof. The report
is the explanation. They must agree.

---

## 1. What must be provable

For every confirmed finding, an independent reviewer must be able to answer:

| Question | Artifact |
| --- | --- |
| What exactly was sent? | Redacted request + exact PoC URL/body + payload. |
| What came back? | Status, headers of interest, body hash, marker-centred excerpt. |
| Why is the context executable? | Context classification + delimiter survival + MIME. |
| What executed? | Dialog/verify/CDP/sink record with the marker. |
| Was it reproducible? | Second clean-context run with the same signal. |
| Was it in scope? | Scope decision + authorization reference. |
| Was anything sensitive touched? | Redaction report + method policy. |
| What was not tested? | Coverage report + limitations. |

If any answer is missing, the finding is not `confirmed`.

---

## 2. Evidence bundle layout

```text
.xoxss/runs/<run_id>/evidence/<finding_id>/
  manifest.json
  request.json
  response_meta.json
  response_excerpt.html
  dom.html
  console.jsonl
  network.jsonl
  telemetry.json
  screenshot.png
  replay.ps1
  replay.sh
  README.md
```

| File | Content | Redacted | Hashed |
| --- | --- | --- | --- |
| `manifest.json` | Artifact list, hashes, versions, timestamps, finalization. | Yes | Self-excluded |
| `request.json` | Method, URL, headers, body, payload, marker. | Yes | Yes |
| `response_meta.json` | Status, selected headers, content type, body hash, truncation. | Yes | Yes |
| `response_excerpt.html` | Marker-centred excerpt (`response_excerpt`, radius ~100). | Yes | Yes |
| `dom.html` | Post-parse DOM, capped (current collect caps at 200 000 chars). | Yes | Yes |
| `console.jsonl` | Console errors and CSP/Trusted Types violations. | Yes | Yes |
| `network.jsonl` | Requests and POST bodies observed during verification, capped. | Yes | Yes |
| `telemetry.json` | `hits`, `alerts`, `dialogs`, `sinks`, `verifications`, `in_dom`. | Yes | Yes |
| `screenshot.png` | Visual proof. | N/A | Yes |
| `replay.ps1` / `replay.sh` | Exact replay with secrets read from env vars. | Yes | Yes |
| `README.md` | Human summary and what each file proves. | Yes | Yes |

### 2.1 Manifest

```json
{
  "manifest_version": 1,
  "finding_id": "3a7f9c2e1b4d8065",
  "run_id": "9f2c1a7b4e6d8053",
  "created": "2026-12-08T10:04:00.000Z",
  "finalized": "2026-12-08T10:05:00.000Z",
  "evidence_level": 3,
  "confidence": "confirmed",
  "backend": "selenium-firefox",
  "browser_version": "161.0.1",
  "headless": true,
  "auth_mode": "anonymous",
  "artifacts": [
    {"file": "request.json", "kind": "request", "bytes": 812, "sha256": "..."},
    {"file": "response_excerpt.html", "kind": "response_excerpt", "bytes": 1820, "sha256": "..."},
    {"file": "dom.html", "kind": "dom", "bytes": 20480, "sha256": "..."},
    {"file": "telemetry.json", "kind": "telemetry", "bytes": 3220, "sha256": "..."},
    {"file": "screenshot.png", "kind": "screenshot", "bytes": 88211, "sha256": "..."}
  ],
  "redaction": {
    "applied": true,
    "headers": ["cookie", "authorization"],
    "body_keys": ["csrf_token", "session_id"],
    "notes": "Injected parameter value preserved as proof; session material removed."
  },
  "replay": {
    "command": "xoxss --replay 3a7f9c2e1b4d8065 --report-dir .xoxss/reports",
    "requires": ["network access to target", "optional auth env var"]
  }
}
```

### 2.2 Bundle rules

1. Write to a temporary directory, then rename into place. No partial bundles.
2. `finalized: true` makes the bundle immutable.
3. A finding cannot enter `confirmed` without a finalized bundle.
4. If bundle writing fails, the finding stays `execution_observed` or
   `needs_review` with a coverage note. It never silently confirms.
5. Bundles are keyed by `finding_id`. When a stronger finding replaces a weaker
   one for the same root cause, the old bundle is **retained** and linked as a
   `superseded_bundle`; it is not deleted.

---

## 3. Redaction

The existing module already implements the right primitives:

| Function | Purpose |
| --- | --- |
| `redact_headers` | Replaces cookie/auth/API-key header values with `[REDACTED]`. |
| `redact_cookie_header` | Keeps cookie names, redacts values. |
| `redact_body` | Redacts session-bound JSON/form values, preserving the injected parameter. |
| `response_excerpt` | Extracts a marker-centred window instead of the whole body. |
| `build_curl` | Emits a copy-paste command with redaction by default. |
| `request_to_dict` | Produces the redacted request record. |
| `parse_oob_context` | Extracts callback context without leaking cookies. |

### 3.1 Redaction order

```text
raw observation
  -> select minimal excerpt
  -> redact headers
  -> redact body (preserve injected value)
  -> truncate
  -> hash
  -> write
```

Redaction happens **before** hashing and writing. Therefore the hash proves the
redacted artifact, not the raw bytes. State this in the manifest:

```json
"hash_scope": "redacted_artifact"
```

If an unredacted hash is ever needed for integrity, keep it in memory only and
never persist it. Do not create a parallel unredacted store.

### 3.2 What is preserved

- The injected parameter value and payload (they are the proof).
- The marker.
- The reflected excerpt.
- Header **names**, not sensitive values.
- Content type, status, redirect chain (scope-checked).
- Timing and browser metadata.

### 3.3 What is never persisted

- `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization` values.
- API keys and CSRF tokens.
- Passwords.
- Session IDs in URLs, bodies, or storage dumps.
- Third-party PII that happens to be on the page.

If a page contains real user data, capture only the marker window and a
structural DOM excerpt, not the data.

---

## 4. Integrity and chain of custody

| Layer | Mechanism | Guarantee |
| --- | --- | --- |
| Artifact | SHA-256 per file in `manifest.json`. | Detects modification after finalization. |
| Bundle | Manifest lists every artifact and byte count. | Detects missing/extra files. |
| Audit log | Hash-chained JSONL (`prev_hash`). | Detects reordering/insertion/deletion. |
| Run | Manifest stores `audit.final_hash` and event count. | Binds the run to its log. |
| Signature (optional) | Sign `final_hash` with an operator key. | Stronger non-repudiation. |

This is **tamper-evident, not tamper-proof.** Anyone with write access can rebuild
the chain. Say so in the report; do not imply cryptographic immutability.

---

## 5. Report surfaces

| Format | Audience | Contains | Does not contain |
| --- | --- | --- | --- |
| Console summary | Operator | Counts, top findings, coverage warnings. | Full bodies. |
| JSON | Automation, replay, archival | Full structured findings, coverage, manifest reference. | Live secrets. |
| Markdown | Human review, tickets | Narrative, reproduction, impact, coverage. | Raw dumps. |
| HTML | Sharing/readout | Same as Markdown with evidence thumbnails. | Live secrets. |
| SARIF | CI/code scanning | Rule id, location, fingerprint, short message. | Long evidence. |
| Compliance | Program reporting | Scope, authorization, method policy, limitations. | Exploit detail beyond proof. |
| Collaboration | Team handoff | Assignment, status, dedupe linkage. | Credentials. |

The current `--report` values are `json`, `md`, `html`, `sarif`, `compliance`,
`collab`, `all`, `none`. Keep them; add a mandatory `coverage` section to every
format.

---

## 6. Finding narrative structure

Every human-readable finding should follow this order:

1. **Title** — `Reflected XSS in q on /search`.
2. **Severity and evidence level** — e.g. `High, E3 (execution observed)`.
3. **One-sentence impact** — what an attacker gains, in this app's terms.
4. **Reproduction** — numbered steps, exact URL/body, expected result.
5. **Proof** — marker-centred response excerpt, execution channel, screenshot.
6. **Why it is not a false positive** — controls that passed.
7. **Scope and safety** — authorization reference, method used, data touched.
8. **Remediation** — context-specific, not generic.
9. **Limitations** — what was not tested (other roles, other browsers, CSP).

Avoid:

- "could potentially" — either it executed or it did not;
- "may allow" without a demonstrated channel;
- generic remediation copy that ignores the context;
- screenshots of unrelated pages.

---

## 7. SARIF mapping

Current behaviour:

| SARIF field | Source |
| --- | --- |
| `ruleId` | `xoxss/<slug>` from finding family (`sarif_rule_id`). |
| `level` | Derived from confidence/severity. |
| `message.text` | Truncated finding detail (~300 chars). |
| `locations[].physicalLocation` | Finding URL/path. |
| `dedupeFingerprint` | `finding_dedupe_fingerprint(finding)`. |
| `partialFingerprints.xoxssFinding/v1` | `_finding_key(finding)` (sha1 of kind/url/param/method). |
| `tool.driver.version` | `xoxss.__version__`. |
| `schema` | SARIF 2.1.0. |

### 7.1 Known inconsistency

`finding_id` is `Finding.key()[:16]`, where `key()` includes `source` and
`subkey`. The SARIF fallback `_finding_key` hashes only
`kind|url|parameter|method`. For a finding that has `source`/`subkey`, the SARIF
`partialFingerprints` value can differ from the `finding_id` used by `--replay`
and by evidence paths.

**Design fix:** compute the SARIF fingerprint from the canonical `finding_id`
(or from `root_cause_key`) and keep the old value as an additional
`partialFingerprints` entry for one release. Document the migration in
`CHANGELOG.md`.

This matters in practice: CI dedupes by fingerprint. A drifting fingerprint
re-opens closed alerts.

---

## 8. Coverage is part of the report

A report without coverage is an unknown presented as a result. Every report
includes:

```json
{
  "coverage": {
    "mode": "browser_verified",
    "urls": {"discovered": 84, "scanned": 61, "failed": 3, "skipped_budget": 20},
    "points": {"discovered": 143, "tested": 98, "inert": 61, "viable": 9, "confirmed": 2},
    "requests": {"sent": 412, "cached": 77, "blocked_scope": 0, "errors": 4},
    "browser": {"available": true, "checks": 11, "crashes": 0, "blocked_scope": 0},
    "oob": {"available": false, "registered": 0, "hits": 0},
    "detectors": {"failed": 1, "kinds": {"cst_taint": 1}},
    "limitations": [
      "Playwright browser binary unavailable; Selenium Firefox only.",
      "OOB disabled; blind findings capped at E2.",
      "Selenium Firefox hooks inject after load; parse-time execution may be missed."
    ]
  }
}
```

Rules:

1. Every discovered URL lands in exactly one bucket.
2. Every limitation is machine-generated from actual capability probes, not
   hand-written.
3. "No findings" is only reported alongside coverage.
4. A run with a broken audit chain is marked `audit_broken` and cannot claim
   `confirmed` findings without human review.

---

## 9. Replay from a report

`--replay <finding-id>` already:

1. loads the report,
2. finds the finding,
3. re-issues the request from the stored redacted curl/request,
4. opens the PoC in a browser,
5. re-verifies the marker.

### 9.1 Design requirements

| Requirement | Reason |
| --- | --- |
| Replay must not require hidden local state. | Reports are shared between machines. |
| Secrets come from environment variables or `--auth-state`. | Redacted reports cannot carry cookies. |
| Replay records its own result as a new observation. | Preserves the original evidence. |
| Replay failure is reported, not silently swallowed. | A non-reproducible finding is a signal. |
| Replay obeys scope and budget. | It is still an authorized request. |
| Replay uses the same marker where possible. | Cleaner attribution. |

If the original request used a session that has expired, replay reports
`needs_auth`, not `not_reproducible`. The distinction matters.

---

## 10. Retention and handling

| Artifact | Retention | Handling |
| --- | --- | --- |
| Findings JSON | Per program policy. | Redacted; safe to archive. |
| Evidence bundles | Per program policy; default 90 days local. | Redacted; restrictive permissions. |
| Screenshots | Same as bundle. | May still show page content; review before sharing. |
| Audit log | Full engagement. | Append-only; hash-chained. |
| Raw responses | Not retained by default. | Only marker excerpts are kept. |
| Credentials | Never retained. | Memory/keyring only. |

Directory permissions: owner-only on POSIX (`0700` directories, `0600` files).
On Windows, place the state directory under the user's profile and avoid
world-readable locations.

---

## 11. Sharing checklist

Before sending a report externally:

- [ ] No `Cookie`, `Authorization`, or API-key values.
- [ ] No CSRF tokens or session IDs.
- [ ] No real user PII in screenshots or DOM.
- [ ] Marker and payload are present (they are the proof).
- [ ] Authorization reference and scope are included.
- [ ] Limitations and coverage are included.
- [ ] Evidence hashes are included.
- [ ] Severity matches evidence level.
- [ ] Reproduction steps work from a clean machine with the operator's own
      credentials.

---

## 12. Acceptance criteria

1. Every confirmed finding has a finalized, hashed bundle.
2. No bundle contains a live secret; redaction runs before hashing and writing.
3. The report states the evidence level and the execution channel.
4. The report includes coverage and machine-generated limitations.
5. SARIF fingerprints are stable and match `finding_id` or `root_cause_key`.
6. `--replay` works from a report on a different machine with operator
   credentials.
7. Replay failure is reported distinctly from auth expiry.
8. Audit verification is part of the report pipeline.
9. Superseded bundles are retained and linked, not deleted.
10. The report never uses speculative language for a confirmed finding.
