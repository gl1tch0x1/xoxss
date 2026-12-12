"""Temporary candidate-finding database with a validation lifecycle.

Candidates (including unverified leads) are persisted in a local SQLite
database (stdlib ``sqlite3``, WAL mode) under ``<state-dir>/temp/findings.db``
so interrupted scans can resume validation instead of losing candidates.
The JSON checkpoint state remains the scan-resume mechanism; this store is
the authoritative record of validation lifecycle + PoC state.

Lifecycle (Phase 6/7 of the enhancement spec):

    detected -> pending_validation -> validating -> confirmed
                     |                    |
                     +-> inconclusive <--+   (transient failure: timeout,
                     |       |              browser unavailable, auth)
                     +-> rejected          (positive non-exploitability
                     +-> expired           evidence, or retention sweep)

Timeouts are never ``rejected``.  Every transition is appended to
``validation_history``; PoC validation outcomes never overwrite earlier
results silently.  No credentials or session tokens are stored: finding
payloads are the (sanitized) test payloads already present in reports, and
request headers are not persisted here.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from xoxss.core.finding import CONFIDENCE_RANK, Finding
from xoxss.utils.helpers import now_iso

SCHEMA_VERSION = 1

LIFECYCLE_DETECTED = "detected"
LIFECYCLE_PENDING = "pending_validation"
LIFECYCLE_VALIDATING = "validating"
LIFECYCLE_CONFIRMED = "confirmed"
LIFECYCLE_INCONCLUSIVE = "inconclusive"
LIFECYCLE_REJECTED = "rejected"
LIFECYCLE_EXPIRED = "expired"

LIFECYCLES = (
    LIFECYCLE_DETECTED,
    LIFECYCLE_PENDING,
    LIFECYCLE_VALIDATING,
    LIFECYCLE_CONFIRMED,
    LIFECYCLE_INCONCLUSIVE,
    LIFECYCLE_REJECTED,
    LIFECYCLE_EXPIRED,
)

# Allowed forward transitions.  Terminal states (confirmed/rejected/expired)
# may still be re-entered only via an explicit stronger-evidence upgrade,
# handled by record_finding's upgrade path, not by transition().
_ALLOWED_TRANSITIONS: Dict[str, set] = {
    LIFECYCLE_DETECTED: {LIFECYCLE_PENDING, LIFECYCLE_CONFIRMED, LIFECYCLE_REJECTED, LIFECYCLE_EXPIRED},
    LIFECYCLE_PENDING: {LIFECYCLE_VALIDATING, LIFECYCLE_CONFIRMED, LIFECYCLE_INCONCLUSIVE, LIFECYCLE_REJECTED, LIFECYCLE_EXPIRED},
    LIFECYCLE_VALIDATING: {LIFECYCLE_CONFIRMED, LIFECYCLE_INCONCLUSIVE, LIFECYCLE_REJECTED, LIFECYCLE_EXPIRED},
    LIFECYCLE_INCONCLUSIVE: {LIFECYCLE_VALIDATING, LIFECYCLE_CONFIRMED, LIFECYCLE_REJECTED, LIFECYCLE_EXPIRED},
    LIFECYCLE_CONFIRMED: set(),
    LIFECYCLE_REJECTED: {LIFECYCLE_PENDING},
    LIFECYCLE_EXPIRED: {LIFECYCLE_PENDING},
}

POC_GENERATED = "generated"
POC_VALIDATION_PENDING = "validation_pending"
POC_VERIFIED = "verified"
POC_INCONCLUSIVE = "inconclusive"
POC_FAILED = "failed"
POC_EXPIRED = "expired"

POC_STATUSES = (
    POC_GENERATED,
    POC_VALIDATION_PENDING,
    POC_VERIFIED,
    POC_INCONCLUSIVE,
    POC_FAILED,
    POC_EXPIRED,
)

POC_TYPE_URL = "url"
POC_TYPE_INSTRUCTIONS = "instructions"
POC_TYPE_REQUEST_TEMPLATE = "request_template"

MAX_VALIDATION_ATTEMPTS = 3
DEFAULT_RETENTION_DAYS = 30


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lifecycle_for(finding: Finding) -> str:
    """Initial lifecycle state for a freshly recorded candidate.

    Confirmed-evidence findings (level >= 3) are already validated.
    Browser-rejected reflections carry positive non-execution evidence and
    are rejected; everything else awaits validation.
    """
    confidence = str(finding.confidence or "low").lower()
    if confidence == "confirmed" or int(finding.evidence_level or 0) >= 3:
        return LIFECYCLE_CONFIRMED
    if "Browser verification attempted but did not confirm" in str(finding.detail or ""):
        return LIFECYCLE_REJECTED
    return LIFECYCLE_PENDING


_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    parameter TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT 'low',
    evidence_level INTEGER NOT NULL DEFAULT 0,
    evidence_state TEXT NOT NULL DEFAULT '',
    lifecycle TEXT NOT NULL DEFAULT 'detected',
    payload TEXT NOT NULL DEFAULT '',
    poc_url TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL DEFAULT '',
    last_validated TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL DEFAULT '',
    finding_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_findings_lifecycle ON findings(lifecycle);
CREATE INDEX IF NOT EXISTS idx_findings_due ON findings(lifecycle, next_attempt_at);
CREATE TABLE IF NOT EXISTS poc_records (
    poc_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    poc_type TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'generated',
    original_payload TEXT NOT NULL DEFAULT '',
    encoded_payload TEXT NOT NULL DEFAULT '',
    reproduction_url TEXT NOT NULL DEFAULT '',
    instructions TEXT NOT NULL DEFAULT '',
    browser_metadata TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    validated_at TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_poc_finding ON poc_records(finding_id);
CREATE TABLE IF NOT EXISTS validation_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL DEFAULT '',
    poc_id TEXT NOT NULL DEFAULT '',
    event TEXT NOT NULL DEFAULT '',
    from_state TEXT NOT NULL DEFAULT '',
    to_state TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_history_finding ON validation_history(finding_id);
"""


class FindingDB:
    """SQLite-backed candidate/PoC store (WAL, per-call connections).

    ``path=":memory:"`` gives an ephemeral store (used when checkpoint state
    is disabled).  All writes are serialized by an in-process lock and use
    ``busy_timeout`` so mass-mode scanners sharing one file cannot corrupt
    each other.
    """

    def __init__(self, path: Any) -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        self._mem_conn: Optional[sqlite3.Connection] = None
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        else:
            # Per-call connections would each see a fresh empty database;
            # hold one connection for the store's lifetime instead.
            self._mem_conn = self._new_memory_connection()
        self._init_schema()

    def _new_memory_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:", timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        version = int(conn.execute("PRAGMA user_version").fetchone()[0] or 0)
        if version < SCHEMA_VERSION:
            conn.executescript(_SCHEMA)
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            conn.commit()
        return conn

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self.path == ":memory:" and self._mem_conn is None:
            # Closed earlier via close(): recreate so reuse stays safe
            # (a closed in-memory store restarts empty by definition).
            with self._lock:
                if self._mem_conn is None:
                    self._mem_conn = self._new_memory_connection()
        if self._mem_conn is not None:
            try:
                yield self._mem_conn
                self._mem_conn.commit()
            except Exception:
                self._mem_conn.rollback()
                raise
            return
        conn = sqlite3.connect(self.path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            version = int(conn.execute("PRAGMA user_version").fetchone()[0] or 0)
            if version < SCHEMA_VERSION:
                conn.executescript(_SCHEMA)
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    def close(self) -> None:
        """Close the long-lived in-memory connection, if any.

        File-backed stores open per-call connections and need no teardown;
        this only releases the connection held for ``path=":memory:"``.
        Safe to call more than once.
        """
        with self._lock:
            conn, self._mem_conn = self._mem_conn, None
        if conn is not None:
            try:
                conn.close()
            except Exception:  # pragma: no cover - interpreter shutdown
                pass

    def __del__(self) -> None:  # pragma: no cover - GC safety net
        try:
            self.close()
        except Exception:
            pass

    # -- findings -------------------------------------------------------------

    def record_finding(self, finding: Finding) -> str:
        """Upsert a candidate; stronger evidence upgrades lifecycle/confidence.

        Returns the resulting lifecycle state.  A confirmed record is never
        downgraded by a weaker duplicate.
        """
        fid = finding.finding_id
        target = lifecycle_for(finding)
        now = now_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT lifecycle, confidence, evidence_level FROM findings WHERE finding_id = ?",
                (fid,),
            ).fetchone()
            payload_json = finding.to_dict()
            payload_text = json.dumps(payload_json, ensure_ascii=False, default=str)
            if row is None:
                conn.execute(
                    "INSERT INTO findings (finding_id, kind, url, parameter, method, source,"
                    " confidence, evidence_level, evidence_state, lifecycle, payload, poc_url,"
                    " first_seen, last_validated, attempts, next_attempt_at, expires_at, finding_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', '', ?)",
                    (
                        fid,
                        finding.kind,
                        finding.url,
                        finding.parameter,
                        finding.method,
                        finding.source or "",
                        finding.confidence,
                        int(finding.evidence_level or 0),
                        finding.evidence_state or "",
                        target,
                        finding.payload or "",
                        finding.poc_url or "",
                        finding.timestamp or now,
                        payload_text,
                    ),
                )
                self._history(
                    conn, fid, "", "detected", target,
                    f"recorded ({finding.confidence}, evidence level {finding.evidence_level})", now,
                )
                return target
            existing_lifecycle = str(row["lifecycle"])
            new_rank = CONFIDENCE_RANK.get(str(finding.confidence or "low").lower(), 0)
            old_rank = CONFIDENCE_RANK.get(str(row["confidence"] or "low").lower(), 0)
            if new_rank <= old_rank and existing_lifecycle != LIFECYCLE_EXPIRED:
                return existing_lifecycle
            # Stronger evidence (or revival of an expired candidate): upgrade.
            final = target
            if existing_lifecycle == LIFECYCLE_CONFIRMED and target != LIFECYCLE_CONFIRMED:
                final = LIFECYCLE_CONFIRMED
            conn.execute(
                "UPDATE findings SET kind=?, url=?, parameter=?, method=?, source=?, confidence=?,"
                " evidence_level=?, evidence_state=?, lifecycle=?, payload=?, poc_url=?,"
                " finding_json=? WHERE finding_id=?",
                (
                    finding.kind,
                    finding.url,
                    finding.parameter,
                    finding.method,
                    finding.source or "",
                    finding.confidence,
                    int(finding.evidence_level or 0),
                    finding.evidence_state or "",
                    final,
                    finding.payload or "",
                    finding.poc_url or "",
                    payload_text,
                    fid,
                ),
            )
            self._history(
                conn, fid, "", existing_lifecycle, final,
                f"stronger evidence ({finding.confidence})", now,
            )
            return final

    def transition(
        self, finding_id: str, to_state: str, detail: str = "", event: str = "transition"
    ) -> bool:
        """Move a finding along the lifecycle; refuses illegal transitions."""
        if to_state not in LIFECYCLES:
            return False
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT lifecycle FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
            if row is None:
                return False
            current = str(row["lifecycle"])
            if current == to_state:
                return True
            if to_state not in _ALLOWED_TRANSITIONS.get(current, set()):
                return False
            now = now_iso()
            conn.execute(
                "UPDATE findings SET lifecycle=?, last_validated=? WHERE finding_id=?",
                (to_state, now if to_state == LIFECYCLE_CONFIRMED else _last_validated(conn, finding_id), finding_id),
            )
            self._history(conn, finding_id, "", current, to_state, detail, now, event=event)
            return True

    def supersede(self, old_finding_id: str, new_finding_id: str) -> bool:
        """Mark a weaker candidate superseded by a stronger duplicate."""
        if not old_finding_id or old_finding_id == new_finding_id:
            return False
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT lifecycle FROM findings WHERE finding_id = ?", (old_finding_id,)
            ).fetchone()
            if row is None or str(row["lifecycle"]) in (LIFECYCLE_CONFIRMED,):
                return False
            now = now_iso()
            conn.execute(
                "UPDATE findings SET lifecycle=? WHERE finding_id=?",
                (LIFECYCLE_REJECTED, old_finding_id),
            )
            self._history(
                conn, old_finding_id, "", str(row["lifecycle"]), LIFECYCLE_REJECTED,
                f"superseded by stronger evidence {new_finding_id}", now, event="superseded",
            )
            return True

    def get_finding(self, finding_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_findings(
        self, lifecycle: Optional[str] = None, limit: int = 200
    ) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if lifecycle:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE lifecycle = ? ORDER BY first_seen DESC LIMIT ?",
                    (lifecycle, max(1, limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM findings ORDER BY first_seen DESC LIMIT ?",
                    (max(1, limit),),
                ).fetchall()
        return [dict(row) for row in rows]

    def counts(self) -> Dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT lifecycle, COUNT(*) AS n FROM findings GROUP BY lifecycle"
            ).fetchall()
        return {str(row["lifecycle"]): int(row["n"]) for row in rows}

    # -- revalidation scheduling ---------------------------------------------

    def due_candidates(
        self, limit: int = 10, now: Optional[datetime] = None
    ) -> List[Dict[str, Any]]:
        """Candidates due for a bounded revalidation attempt."""
        moment = _iso(now or _utcnow())
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE lifecycle IN (?, ?)"
                " AND attempts < ?"
                " AND (next_attempt_at = '' OR next_attempt_at <= ?)"
                " AND (expires_at = '' OR expires_at > ?)"
                " ORDER BY first_seen ASC LIMIT ?",
                (LIFECYCLE_PENDING, LIFECYCLE_INCONCLUSIVE, MAX_VALIDATION_ATTEMPTS, moment, moment, max(1, limit)),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_attempt(
        self,
        finding_id: str,
        outcome: str,
        detail: str = "",
        *,
        backoff_seconds: float = 3600.0,
    ) -> str:
        """Record one validation attempt.

        ``outcome`` is a lifecycle state: confirmed/rejected clear the retry
        schedule; inconclusive increments attempts and schedules the next
        attempt with exponential backoff (bounded by MAX_VALIDATION_ATTEMPTS
        in due_candidates).
        """
        if outcome not in LIFECYCLES:
            outcome = LIFECYCLE_INCONCLUSIVE
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT lifecycle, attempts FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            if row is None:
                return ""
            current = str(row["lifecycle"])
            attempts = int(row["attempts"] or 0) + 1
            now = _utcnow()
            next_at = ""
            if outcome == LIFECYCLE_INCONCLUSIVE:
                delay = min(backoff_seconds * (2 ** max(0, attempts - 1)), 7 * 24 * 3600.0)
                next_at = _iso(now + timedelta(seconds=delay))
            conn.execute(
                "UPDATE findings SET lifecycle=?, attempts=?, next_attempt_at=?, last_validated=?"
                " WHERE finding_id=?",
                (outcome, attempts, next_at, _iso(now), finding_id),
            )
            self._history(conn, finding_id, "", current, outcome, detail or f"attempt {attempts}", _iso(now), event="revalidation")
            return outcome

    def expire_stale(self, retention_days: int = DEFAULT_RETENTION_DAYS) -> int:
        """Expire pending/inconclusive candidates older than the retention window."""
        cutoff = _iso(_utcnow() - timedelta(days=max(1, retention_days)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT finding_id, lifecycle FROM findings WHERE lifecycle IN (?, ?)"
                " AND first_seen != '' AND first_seen < ?",
                (LIFECYCLE_PENDING, LIFECYCLE_INCONCLUSIVE, cutoff),
            ).fetchall()
            now = now_iso()
            for row in rows:
                conn.execute(
                    "UPDATE findings SET lifecycle=? WHERE finding_id=?",
                    (LIFECYCLE_EXPIRED, row["finding_id"]),
                )
                self._history(
                    conn, str(row["finding_id"]), "", str(row["lifecycle"]),
                    LIFECYCLE_EXPIRED, f"retention sweep ({retention_days}d)", now,
                )
            return len(rows)

    # -- PoC records -----------------------------------------------------------

    def record_poc(self, finding_id: str, poc: Dict[str, Any]) -> str:
        """Insert a PoC record; returns its poc_id (generated if absent)."""
        poc_id = str(poc.get("poc_id") or uuid.uuid4().hex)
        now = now_iso()
        with self._lock, self._connect() as conn:
            exists = conn.execute(
                "SELECT poc_id FROM poc_records WHERE poc_id = ?", (poc_id,)
            ).fetchone()
            if exists:
                return poc_id
            conn.execute(
                "INSERT INTO poc_records (poc_id, finding_id, poc_type, status, original_payload,"
                " encoded_payload, reproduction_url, instructions, browser_metadata, evidence_refs,"
                " created_at, validated_at, attempts)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0)",
                (
                    poc_id,
                    finding_id,
                    str(poc.get("poc_type") or poc.get("type") or ""),
                    str(poc.get("status") or POC_GENERATED),
                    str(poc.get("original_payload") or ""),
                    str(poc.get("encoded_payload") or ""),
                    str(poc.get("reproduction_url") or ""),
                    str(poc.get("instructions") or ""),
                    str(poc.get("browser_metadata") or ""),
                    str(poc.get("evidence_refs") or ""),
                    now,
                ),
            )
            self._history(
                conn, finding_id, poc_id, "", str(poc.get("status") or POC_GENERATED),
                f"PoC recorded ({poc.get('poc_type') or poc.get('type') or ''})", now, event="poc_generated",
            )
        return poc_id

    def update_poc_status(
        self,
        poc_id: str,
        status: str,
        *,
        browser_metadata: str = "",
        evidence_refs: str = "",
        detail: str = "",
    ) -> bool:
        if status not in POC_STATUSES:
            return False
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT finding_id, status, attempts FROM poc_records WHERE poc_id = ?",
                (poc_id,),
            ).fetchone()
            if row is None:
                return False
            now = now_iso()
            conn.execute(
                "UPDATE poc_records SET status=?, attempts=?, validated_at=?"
                + (", browser_metadata=?" if browser_metadata else "")
                + (", evidence_refs=?" if evidence_refs else "")
                + " WHERE poc_id=?",
                (
                    *(
                        [status, int(row["attempts"] or 0) + 1, now]
                        + ([browser_metadata] if browser_metadata else [])
                        + ([evidence_refs] if evidence_refs else [])
                    ),
                    poc_id,
                ),
            )
            self._history(
                conn, str(row["finding_id"]), poc_id, str(row["status"]), status,
                detail or "PoC validation", now, event="poc_validation",
            )
            return True

    def poc_for_finding(self, finding_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM poc_records WHERE finding_id = ? ORDER BY created_at DESC LIMIT 1",
                (finding_id,),
            ).fetchone()
        return dict(row) if row else None

    def history(self, finding_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM validation_history WHERE finding_id = ? ORDER BY id ASC LIMIT ?",
                (finding_id, max(1, limit)),
            ).fetchall()
        return [dict(row) for row in rows]

    # -- internals -------------------------------------------------------------

    @staticmethod
    def _history(
        conn: sqlite3.Connection,
        finding_id: str,
        poc_id: str,
        from_state: str,
        to_state: str,
        detail: str,
        created_at: str,
        event: str = "transition",
    ) -> None:
        conn.execute(
            "INSERT INTO validation_history (finding_id, poc_id, event, from_state, to_state, detail, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (finding_id, poc_id, event, from_state, to_state, detail[:1000], created_at),
        )


def _last_validated(conn: sqlite3.Connection, finding_id: str) -> str:
    row = conn.execute(
        "SELECT last_validated FROM findings WHERE finding_id = ?", (finding_id,)
    ).fetchone()
    return str(row["last_validated"]) if row else ""


__all__ = [
    "DEFAULT_RETENTION_DAYS",
    "LIFECYCLES",
    "LIFECYCLE_CONFIRMED",
    "LIFECYCLE_DETECTED",
    "LIFECYCLE_EXPIRED",
    "LIFECYCLE_INCONCLUSIVE",
    "LIFECYCLE_PENDING",
    "LIFECYCLE_REJECTED",
    "LIFECYCLE_VALIDATING",
    "MAX_VALIDATION_ATTEMPTS",
    "POC_FAILED",
    "POC_GENERATED",
    "POC_INCONCLUSIVE",
    "POC_STATUSES",
    "POC_TYPE_INSTRUCTIONS",
    "POC_TYPE_REQUEST_TEMPLATE",
    "POC_TYPE_URL",
    "POC_VALIDATION_PENDING",
    "POC_VERIFIED",
    "FindingDB",
    "lifecycle_for",
]
