# 03. Data Schemas

**Status:** Design, aligned to existing `Finding`, `ReflectionInfo`,
`InjectionPoint`, `OobHit`, and `StateStore` fields.
**Serialization:** JSON, UTF-8, sorted keys for hashed artifacts, UTC ISO-8601
timestamps with milliseconds.

---

## 1. Conventions

| Convention | Rule |
| --- | --- |
| IDs | Lowercase hex. `run_id` 16 chars; `test_id` 16; `finding_id` 16 (existing). |
| Hashes | SHA-256, lowercase hex, over canonical JSON or raw bytes. |
| Timestamps | `YYYY-MM-DDTHH:MM:SS.sssZ`, UTC. |
| Redaction | `[REDACTED]`; applied before persistence, never after. |
| Null vs absent | Prefer absent for optional fields; `null` only when semantically meaningful. |
| Enum values | Lowercase snake_case unless matching an existing code constant. |
| Versioning | Additive within a schema version; breaking changes bump the version. |
| Determinism | Arrays that represent sets are sorted by a stable key. |

---

## 2. Run manifest

Written once at start, finalized at end. This is the reproducibility anchor.

```json
{
  "manifest_version": 1,
  "run_id": "9f2c1a7b4e6d8053",
  "seed": "b64:3f9c...",
  "started": "2026-12-08T10:00:00.000Z",
  "finished": "2026-12-08T10:18:42.120Z",
  "tool": {"name": "XOX$$", "version": "2.1.1"},
  "python": "3.13.14",
  "platform": "Windows-11-10.0.26200-SP0",
  "target": "https://app.example.test",
  "mode": "browser_verified",
  "authorization": {
    "program": "example-program",
    "reference": "AUTH-2026-12-01-001",
    "operator": "researcher@example.test",
    "expires": "2026-12-31T23:59:59.000Z"
  },
  "scope": {
    "scheme": "https",
    "host": "app.example.test",
    "port": 443,
    "allow_subdomains": false,
    "include": [],
    "exclude": ["/logout", "/delete"]
  },
  "budget": {
    "max_requests": 5000,
    "max_bytes": 262144000,
    "max_browser_seconds": 300,
    "max_wall_seconds": 1800,
    "max_oob_polls": 240
  },
  "browser": {
    "backend": "selenium-firefox",
    "version": "161.0.1",
    "headless": true,
    "workers": 1
  },
  "dependencies": {
    "aiohttp": "3.14.5",
    "beautifulsoup4": "4.15.0",
    "selenium": "4.52.0",
    "playwright": "1.65.2",
    "tree_sitter": null,
    "cryptography": null
  },
  "coverage_flags": {
    "browser_available": true,
    "playwright_browser_available": false,
    "oob_available": false,
    "cst_available": false
  },
  "audit": {
    "events": 1842,
    "final_hash": "5d0c...e91a"
  }
}
```

**Invariants**

- `run_id` and `seed` are immutable.
- `mode` determines the maximum evidence level.
- `coverage_flags` are derived from actual probes, not imports.
- `audit.final_hash` matches the last audit event.

---

## 3. Authorization context

```json
{
  "program": "example-program",
  "reference": "AUTH-2026-12-01-001",
  "operator": "researcher@example.test",
  "authorized_at": "2026-12-01T09:00:00.000Z",
  "expires": "2026-12-31T23:59:59.000Z",
  "scope_text": "app.example.test, API under /api, no destructive methods",
  "allowed_methods": ["GET", "POST"],
  "state_changing_allowed": false,
  "oob_allowed": true,
  "notes": "No real user data may be accessed."
}
```

**Rule:** this record is evidence of the operator's assertion, not proof of
authorization. The scanner enforces `scope`, not law.

---

## 4. Budget

```json
{
  "limits": {
    "max_requests": 5000,
    "max_bytes": 262144000,
    "max_browser_seconds": 300,
    "max_wall_seconds": 1800,
    "max_oob_polls": 240,
    "max_requests_per_host": 1500,
    "max_requests_per_point": 30,
    "reserve_for_confirmation": 40
  },
  "spent": {
    "requests": 412,
    "bytes": 18874368,
    "browser_seconds": 41.2,
    "oob_polls": 12
  },
  "exhausted": false,
  "exhausted_reason": ""
}
```

**Invariants**

- `spent.*` is monotonic.
- `requests <= max_requests` at all times.
- `reserve_for_confirmation` is not available to discovery.
- Exhaustion is a terminal scheduling state, not an error.

---

## 5. Endpoint and parameter

```json
{
  "endpoint_id": "e_7c1a",
  "url": "https://app.example.test/search",
  "method": "GET",
  "normalized_path": "/search",
  "content_type": "text/html",
  "status": 200,
  "source": "crawl",
  "depth": 1,
  "auth_required": false,
  "viewer_roles": ["anonymous"],
  "parameter_count": 2,
  "sink_hints": ["html_body"],
  "tier": 1,
  "score_reason": "high_value_param:q; html_response; reflected_before",
  "first_seen": "2026-12-08T10:00:03.100Z",
  "last_seen": "2026-12-08T10:00:03.100Z"
}
```

```json
{
  "parameter_id": "p_2f9d",
  "endpoint_id": "e_7c1a",
  "name": "q",
  "location": "query",
  "value_sample": "shoes",
  "risk": "high",
  "sources": ["query", "js_mined"],
  "reflected": true,
  "executable_context": "html_body",
  "last_test_id": "a1b2c3d4e5f60718",
  "status": "context_viable"
}
```

`location` is one of `query`, `form`, `json`, `cookie`, `header`, `path`,
`fragment`, `api`, `websocket`.

---

## 6. Injection point

Maps to the existing `xoxss.scan.injection.InjectionPoint`.

```json
{
  "point_key": "query|GET|https://app.example.test/search|q|None|-1",
  "url": "https://app.example.test/search",
  "method": "GET",
  "param": "q",
  "value": "shoes",
  "source": "query",
  "param_source": "discovered",
  "page_url": "https://app.example.test/search",
  "form_index": null,
  "fields": {},
  "headers": {},
  "cookies": {},
  "json_body": {},
  "content_type": "",
  "fragment": "",
  "path_index": -1,
  "extra": {}
}
```

**Invariants**

- `point_key` is stable across runs for the same point shape.
- `param_source` is `discovered` or `fuzzed`.
- A point never carries live credentials; `auth_state` is referenced by path.

---

## 7. Test record

One record per probe attempt. This is the unit of attribution and budget.

```json
{
  "test_id": "a1b2c3d4e5f60718",
  "run_id": "9f2c1a7b4e6d8053",
  "point_key": "query|GET|https://app.example.test/search|q|None|-1",
  "technique": "context_probe",
  "attempt": 0,
  "marker": "zx7k3m9q2p4v",
  "payload": "\"><zx7k3m9q2p4v>",
  "payload_hash": "e3b0...b855",
  "started": "2026-12-08T10:00:04.012Z",
  "finished": "2026-12-08T10:00:04.180Z",
  "budget_charge": {"kind": "request", "amount": 1, "bytes": 18432},
  "request": {
    "method": "GET",
    "url": "https://app.example.test/search?q=%22%3E%3Czx7k3m9q2p4v%3E",
    "headers": {"Cookie": "[REDACTED]"},
    "body": "",
    "redacted": true
  },
  "response": {
    "status": 200,
    "content_type": "text/html; charset=utf-8",
    "body_hash": "9f86...2b7c",
    "truncated": false
  },
  "outcome": "reflected",
  "reason": "marker at offset 1841; context=html_body; raw=<,>",
  "diagnostics": []
}
```

**Invariants**

- `test_id = sha256(run_id | point_key | technique | attempt)[:16]`.
- `marker` is unique to `test_id`.
- The request in the record is redacted; live values stay in memory.
- `outcome` is one of `no_reflection`, `reflected`, `inert`, `context_viable`,
  `execution`, `blocked`, `error`, `skipped_budget`.

---

## 8. Observation

Observations are the evidence atoms. A finding references their IDs.

```json
{
  "observation_id": "o_4c8e1",
  "test_id": "a1b2c3d4e5f60718",
  "kind": "reflection",
  "source": "http",
  "data": {
    "marker": "zx7k3m9q2p4v",
    "position": 1841,
    "context": "html_body",
    "raw_specials": ["<", ">"],
    "encoded_specials": [],
    "verbatim": true,
    "executable": true,
    "mime_executable": true,
    "inert_reason": ""
  },
  "evidence_level": 2,
  "captured_at": "2026-12-08T10:00:04.180Z"
}
```

`kind` is one of `reflection`, `context`, `structural_delta`, `dom_sink`,
`dialog`, `js_beacon`, `oob`, `persistence`, `static_flow`, `replay`.

`source` is one of `http`, `browser`, `oob`, `static`, `replay`.

---

## 9. Evidence assessment and bundle

```json
{
  "assessment": {
    "level": 3,
    "signals": ["marker", "delimiter_survival", "html_mime", "dialog"],
    "missing": ["clean_context_replay"],
    "rationale": "Dialog observed once; replay pending.",
    "policy_version": "2026-12-01"
  },
  "bundle": {
    "bundle_version": 1,
    "finding_id": "3a7f9c2e1b4d8065",
    "path": ".xoxss/runs/9f2c1a7b4e6d8053/evidence/3a7f9c2e1b4d8065",
    "artifacts": [
      {"kind": "request", "file": "request.json", "sha256": "..."},
      {"kind": "response_excerpt", "file": "response.html", "sha256": "..."},
      {"kind": "dom_snapshot", "file": "dom.html", "sha256": "..."},
      {"kind": "console", "file": "console.jsonl", "sha256": "..."},
      {"kind": "screenshot", "file": "screenshot.png", "sha256": "..."},
      {"kind": "replay", "file": "replay.ps1", "sha256": "..."}
    ],
    "finalized": true,
    "finalized_at": "2026-12-08T10:05:00.000Z"
  }
}
```

**Invariants**

- A bundle is immutable after `finalized`.
- Every artifact has a hash.
- `request.json` contains no live credentials.
- `replay.ps1`/`replay.sh` reference environment variables for secrets.

---

## 10. Finding

This extends the existing `xoxss.core.finding.Finding` without breaking it.

```json
{
  "finding_id": "3a7f9c2e1b4d8065",
  "kind": "Reflected XSS",
  "url": "https://app.example.test/search",
  "parameter": "q",
  "method": "GET",
  "payload": "\"><script>zx7k3m9q2p4v</script>",
  "evidence": "dialog: zx7k3m9q2p4v",
  "confidence": "confirmed",
  "confidence_rationale": "Execution observed in a clean context and replayed twice.",
  "context": "html_body",
  "detail": "marker reflected verbatim; dialog observed",
  "screenshot": "evidence/3a7f9c2e1b4d8065/screenshot.png",
  "poc_url": "https://app.example.test/search?q=...",
  "poc_command": "curl -sk 'https://app.example.test/search?q=...'",
  "poc_html": "<html>...</html>",
  "request": {"method": "GET", "url": "...", "headers": {"Cookie": "[REDACTED]"}, "body": "", "redacted": true},
  "response_status": 200,
  "response_excerpt": "...zx7k3m9q2p4v...",
  "poc_curl": "curl -sk 'https://app.example.test/search?q=...'",
  "sink": "html_body",
  "dom_path": "",
  "char_matrix": {"<": "raw", ">": "raw", "\"": "raw"},
  "oob": {},
  "source": "query",
  "param_source": "discovered",
  "subkey": "",
  "tags": ["reflected", "dialog"],
  "status": "confirmed",
  "assigned_to": "",
  "triaged_at": "",
  "notes": "",
  "timestamp": "2026-12-08T10:05:00.000Z",
  "evidence_state": "confirmed",
  "triage_status": "open",
  "evidence_level": 3,
  "root_cause_key": "sha256:...",
  "observation_ids": ["o_4c8e1", "o_9a2b3"],
  "related_finding_ids": [],
  "duplicate_count": 0
}
```

**Added fields**

| Field | Type | Purpose |
| --- | --- | --- |
| `evidence_state` | enum | `hypothesis`, `reflected`, `context_viable`, `execution_observed`, `confirmed`, `rejected`, `inconclusive`, `needs_review`, `duplicate`, `out_of_scope`. |
| `triage_status` | enum | Existing workflow status: `open`, `triaged`, `confirmed`, `false_positive`, `fixed`, `accepted_risk`. |
| `evidence_level` | int 0-4 | E0-E4. |
| `root_cause_key` | string | Dedupe key. |
| `observation_ids` | list | Evidence atoms. |
| `related_finding_ids` | list | Variants/duplicates. |
| `duplicate_count` | int | Suppressed duplicates. |

**Compatibility**

- Existing `status` remains and maps to `triage_status`.
- Existing `confidence` remains; `evidence_level` is the machine-readable basis.
- Existing `dedupe_key()` remains for backward compatibility; `root_cause_key`
  is the new merge key.

---

## 11. Finding transition event

```json
{
  "transition_id": "t_1b9e",
  "finding_id": "3a7f9c2e1b4d8065",
  "from": "context_viable",
  "to": "execution_observed",
  "trigger": "oracle_confirmed",
  "guard": "dialog contains marker; browser in scope",
  "evidence_ids": ["o_9a2b3"],
  "actor": "evaluator",
  "reason": "CDP dialog observed with unique marker",
  "at": "2026-12-08T10:04:10.000Z"
}
```

Illegal transitions are recorded with `to` unchanged and `reason` explaining the
failed guard.

---

## 12. Blind probe

```json
{
  "probe_id": "bp_5d2a",
  "test_id": "b7c1d2e3f4a50617",
  "marker": "zxb7c1d2e3f4",
  "injection_point": {
    "url": "https://app.example.test/profile",
    "method": "POST",
    "param": "bio",
    "source": "form"
  },
  "storage_surface": "profile_bio",
  "expected_viewer": "admin",
  "payload_kind": "fetch",
  "callback_url": "https://zxb7c1d2e3f4.oast.example/",
  "created": "2026-12-08T10:10:00.000Z",
  "expires": "2026-12-09T10:10:00.000Z",
  "status": "pending",
  "observations": []
}
```

`status` is `pending`, `persisted`, `viewed`, `executed`, `expired`, `rejected`.

---

## 13. Audit event

```json
{
  "schema_version": 1,
  "event_id": "ev_000001",
  "run_id": "9f2c1a7b4e6d8053",
  "timestamp": "2026-12-08T10:00:04.012Z",
  "actor": "orchestrator",
  "action": "request.sent",
  "target": "https://app.example.test/search?q=...",
  "test_id": "a1b2c3d4e5f60718",
  "decision": "allow",
  "reason": "in scope; budget 412/5000",
  "prev_hash": "0000...0000",
  "hash": "7a1c...9f02"
}
```

**Event types**

`run.start`, `policy.loaded`, `scope.allow`, `scope.deny`, `budget.charge`,
`budget.deny`, `request.sent`, `response.received`, `probe.selected`,
`observation.recorded`, `finding.transition`, `browser.start`, `browser.block`,
`oob.register`, `oob.hit`, `evidence.finalize`, `run.end`.

**Hash rule**

```text
hash = sha256(canonical_json(event without "hash"))
```

`prev_hash` is the previous event's `hash`; the first is 64 zeros. This is
tamper-evident, not tamper-proof: an attacker with write access can rebuild the
chain. For stronger guarantees, sign the final hash with a run key.

---

## 14. Coverage report

```json
{
  "run_id": "9f2c1a7b4e6d8053",
  "target": "https://app.example.test",
  "mode": "browser_verified",
  "urls": {"discovered": 84, "scanned": 61, "failed": 3, "skipped_budget": 20},
  "points": {"discovered": 143, "tested": 98, "inert": 61, "viable": 9, "confirmed": 2},
  "requests": {"sent": 412, "cached": 77, "blocked_scope": 0, "errors": 4},
  "browser": {"available": true, "checks": 11, "blocked_scope": 0, "crashes": 0},
  "oob": {"available": false, "registered": 0, "hits": 0},
  "detectors": {"failed": 1, "kinds": {"cst_taint": 1}},
  "limitations": [
    "Playwright browser binary unavailable; only Selenium Firefox used.",
    "OOB disabled; blind findings cannot exceed E2.",
    "CST analysis unavailable; regex taint only."
  ]
}
```

The coverage report is mandatory. A clean report without coverage is not a
result; it is an unknown.

---

## 15. Schema invariants

1. `test_id` is deterministic from `(run_id, point_key, technique, attempt)`.
2. `marker` maps 1:1 to `test_id`, and to at most one active probe.
3. `evidence_level` is monotonic per finding; it never decreases.
4. `confirmed` implies `evidence_level >= 3` and a finalized bundle.
5. `root_cause_key` is stable across runs for the same code path.
6. `triage_status` is independent of `evidence_state`.
7. Every observation referenced by a finding exists in the evidence store or
   the run's observation log.
8. No persisted artifact contains a live cookie, authorization header, CSRF
   token, or password.
9. The audit chain verifies end-to-end or the run is marked `audit_broken`.
10. The coverage report accounts for every discovered URL as scanned, failed, or
    skipped, with a reason.

---

## 16. Migration notes from current code

| Current field | New field | Migration |
| --- | --- | --- |
| `Finding.status` | `triage_status` | Copy value; keep `status` for compatibility. |
| `Finding.confidence` | `evidence_level` | Derive: confirmed->3/4, high->2, medium->1/2, low->0/1. |
| `Finding.dedupe_key()` | `root_cause_key` | Keep old key; add new key in report. |
| `Finding.request` | `Evidence.request.json` | Copy redacted request; add hash. |
| `Finding.screenshot` | bundle artifact | Copy path; add manifest entry. |
| `StateStore.findings` | findings + transitions | Keep list; add transition log. |
| `Console.event` | audit chain | Wrap existing events; add `prev_hash`/`hash`. |

No migration is required to keep reading old reports. New fields are additive.
