"""Persistent evidence bundles.

Bundles are local artifacts used for reporting/replay/debugging. They are
integrity-checked (SHA-256 manifest) but not tamper-proof.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List, Optional

from xoxss.core.evidence import redact_headers, redact_body
from xoxss.utils.helpers import now_iso


def _json_bytes(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return sha256(data).hexdigest()


def _safe_name(value: str) -> str:
    out = "".join(ch for ch in str(value or "") if ch.isalnum() or ch in ("-", "_", "."))
    return out[:128] or "artifact"


@dataclass
class EvidenceArtifact:
    name: str
    kind: str
    sha256: str
    bytes: int


class EvidenceStore:
    def __init__(self, root: str | Path, *, console: Any = None):
        self.root = Path(root)
        self.console = console
        self.root.mkdir(parents=True, exist_ok=True)

    def _finding_dir(self, finding_id: str) -> Path:
        return self.root / _safe_name(finding_id)

    def _atomic_write(self, path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except Exception:
                pass
            raise

    def _redact_request(self, request: Dict[str, Any], injected_parameter: str = "") -> Dict[str, Any]:
        req = dict(request or {})
        headers = req.get("headers") or {}
        if isinstance(headers, dict):
            req["headers"] = redact_headers(headers)
        body = req.get("body")
        if isinstance(body, str):
            req["body"] = redact_body(body, injected_parameter=injected_parameter)
        elif isinstance(body, dict):
            req["body"] = json.loads(redact_body(json.dumps(body, ensure_ascii=False), injected_parameter=injected_parameter))
        # never persist cookies/tokens fields if present
        for k in ("cookies", "cookie", "authorization", "token", "auth"):
            if k in req and k != "headers":
                req[k] = "[REDACTED]"
        req["redacted"] = True
        return req

    def save_finding_bundle(self, finding: Any, *, scan: Dict[str, Any] | None = None, extra_artifacts: Optional[List[Dict[str, Any]]] = None) -> Path:
        finding_id = str(getattr(finding, "finding_id", "") or "finding")
        fdir = self._finding_dir(finding_id)
        fdir.mkdir(parents=True, exist_ok=True)
        artifacts: List[EvidenceArtifact] = []

        def add_json(name: str, kind: str, payload: Any) -> None:
            data = _json_bytes(payload)
            self._atomic_write(fdir / name, data)
            artifacts.append(EvidenceArtifact(name=name, kind=kind, sha256=_sha256_bytes(data), bytes=len(data)))

        request = self._redact_request(getattr(finding, "request", {}) or {}, getattr(finding, "parameter", ""))
        finding_data = finding.to_dict() if hasattr(finding, "to_dict") else dict(getattr(finding, "__dict__", {}))
        # redact request inside finding copy
        if isinstance(finding_data.get("request"), dict):
            finding_data["request"] = request
        add_json("finding.json", "finding", finding_data)
        add_json("request.json", "request", request)
        add_json("response.json", "response", {
            "status": getattr(finding, "response_status", 0),
            "excerpt": getattr(finding, "response_excerpt", ""),
            "url": getattr(finding, "url", ""),
        })
        add_json("state.json", "state", {
            "evidence_state": getattr(finding, "evidence_state", ""),
            "evidence_level": getattr(finding, "evidence_level", -1),
            "confidence": getattr(finding, "confidence", ""),
            "status": getattr(finding, "status", ""),
            "history": getattr(finding, "state_history", []),
        })
        if scan:
            add_json("scan.json", "scan", scan)

        for art in extra_artifacts or []:
            if not isinstance(art, dict):
                continue
            name = _safe_name(str(art.get("name") or "artifact.bin"))
            content = art.get("content")
            if isinstance(content, str):
                data = content.encode("utf-8", "replace")
            elif isinstance(content, bytes):
                data = content
            else:
                data = _json_bytes(content)
            # size limit 2MB per artifact
            if len(data) > 2 * 1024 * 1024:
                data = data[: 2 * 1024 * 1024]
            self._atomic_write(fdir / name, data)
            artifacts.append(EvidenceArtifact(name=name, kind=str(art.get("kind") or "extra"), sha256=_sha256_bytes(data), bytes=len(data)))

        manifest = {
            "manifest_version": 1,
            "finding_id": finding_id,
            "created_at": now_iso(),
            "artifacts": [a.__dict__ for a in artifacts],
            "hash_scope": "sha256 over each listed artifact file; manifest is the index",
        }
        self._atomic_write(fdir / "manifest.json", _json_bytes(manifest))
        if self.console is not None:
            try:
                self.console.event("evidence.bundle_written", finding_id=finding_id, path=str(fdir), artifacts=len(artifacts))
            except Exception:
                pass
        return fdir

    def verify_bundle(self, finding_id: str) -> Dict[str, Any]:
        fdir = self._finding_dir(finding_id)
        manifest_path = fdir / "manifest.json"
        if not manifest_path.exists():
            return {"ok": False, "error": "manifest missing", "finding_id": finding_id}
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        problems: List[str] = []
        for art in manifest.get("artifacts") or []:
            name = _safe_name(str(art.get("name") or ""))
            path = fdir / name
            if not path.exists():
                problems.append(f"missing:{name}")
                continue
            data = path.read_bytes()
            if _sha256_bytes(data) != str(art.get("sha256") or ""):
                problems.append(f"hash:{name}")
            if int(art.get("bytes") or len(data)) != len(data):
                problems.append(f"size:{name}")
        return {"ok": not problems, "finding_id": finding_id, "problems": problems, "artifacts": len(manifest.get("artifacts") or [])}
