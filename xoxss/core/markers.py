"""Deterministic marker registry.

Markers are the correlation handle between a test case, a request, a reflected
response, browser telemetry, OOB callbacks, and stored evidence.
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, asdict
from typing import Any, Dict, Optional


def _safe(value: Any) -> str:
    return str(value if value is not None else "")


@dataclass(frozen=True)
class MarkerRecord:
    marker: str
    test_id: str
    run_seed: str
    endpoint: str
    parameter: str
    source: str
    stage: str
    attempt: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MarkerRegistry:
    """Central marker/test-id registry.

    The registry is deterministic for a given ``run_seed`` and test identity.
    It also tracks issued markers to prevent accidental collisions.
    """

    def __init__(self, run_seed: str):
        self.run_seed = str(run_seed or "0")
        self._lock = threading.RLock()
        self._by_marker: Dict[str, MarkerRecord] = {}
        self._by_test: Dict[str, MarkerRecord] = {}

    def _digest(self, *parts: Any, length: int = 12) -> str:
        material = "|".join([self.run_seed, *(_safe(p) for p in parts)])
        return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:length]

    def test_id(self, *, endpoint: str, parameter: str, source: str, stage: str, attempt: int = 0, extra: Any = "") -> str:
        return self._digest("test", endpoint, parameter, source, stage, attempt, extra, length=16)

    def marker(self, *, endpoint: str, parameter: str, source: str, stage: str, attempt: int = 0, extra: Any = "") -> MarkerRecord:
        with self._lock:
            tid = self.test_id(endpoint=endpoint, parameter=parameter, source=source, stage=stage, attempt=attempt, extra=extra)
            existing = self._by_test.get(tid)
            if existing is not None:
                return existing
            # marker alphabet is [a-z0-9], prefixed to avoid numeric/ambiguous starts.
            base = self._digest("marker", endpoint, parameter, source, stage, attempt, extra, length=12)
            candidate = f"zx{base}"
            # Collision guard (extremely unlikely): bump attempt deterministically.
            bump = attempt
            while candidate in self._by_marker and self._by_marker[candidate].test_id != tid:
                bump += 1
                base = self._digest("marker", endpoint, parameter, source, stage, bump, extra, "collision", length=12)
                candidate = f"zx{base}"
            rec = MarkerRecord(
                marker=candidate,
                test_id=tid,
                run_seed=self.run_seed,
                endpoint=_safe(endpoint),
                parameter=_safe(parameter),
                source=_safe(source),
                stage=_safe(stage),
                attempt=bump,
            )
            self._by_marker[candidate] = rec
            self._by_test[tid] = rec
            return rec

    def lookup_marker(self, marker: str) -> Optional[MarkerRecord]:
        with self._lock:
            return self._by_marker.get(str(marker or ""))

    def lookup_test(self, test_id: str) -> Optional[MarkerRecord]:
        with self._lock:
            return self._by_test.get(str(test_id or ""))

    def export_state(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "run_seed": self.run_seed,
                "records": [r.to_dict() for r in self._by_marker.values()],
            }

    def import_state(self, data: Dict[str, Any]) -> None:
        if not isinstance(data, dict):
            return
        with self._lock:
            for item in data.get("records") or []:
                if not isinstance(item, dict):
                    continue
                try:
                    rec = MarkerRecord(
                        marker=str(item.get("marker") or ""),
                        test_id=str(item.get("test_id") or ""),
                        run_seed=str(item.get("run_seed") or self.run_seed),
                        endpoint=str(item.get("endpoint") or ""),
                        parameter=str(item.get("parameter") or ""),
                        source=str(item.get("source") or ""),
                        stage=str(item.get("stage") or ""),
                        attempt=int(item.get("attempt") or 0),
                    )
                except Exception:
                    continue
                if rec.marker and rec.test_id:
                    self._by_marker[rec.marker] = rec
                    self._by_test[rec.test_id] = rec
