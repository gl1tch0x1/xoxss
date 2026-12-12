"""Hardened REST API (Phase 4): `xoxss server`.

Stdlib-only (`http.server`) JSON API:
- Binds `127.0.0.1` by default (override with `--api-host`).
- **Mandatory bearer-token authentication** on every route except
  `GET /health`: token comes from `--api-token` or `XOXSS_API_TOKEN`;
  the server refuses to start without one.
- Bounded job execution: a small semaphore caps concurrent scans;
  excess submissions get `429` instead of unbounded threads.

Routes:
- `GET  /health`            → {"status": "ok"} (unauthenticated)
- `POST /scan`              → {"job_id": ...} (202; body {url, browser?, max_payloads?})
- `GET  /jobs/<id>`         → {"status": queued|running|complete|error, ...}
- `GET  /findings?state_dir=&limit=` → candidate list from local DBs
"""

from __future__ import annotations

import asyncio
import hmac
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlsplit

from xoxss.interfaces import handlers

MAX_CONCURRENT_SCANS = 2
MAX_BODY_BYTES = 1_000_000


class JobStore:
    def __init__(self) -> None:
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)

    def submit(self, payload: Dict[str, Any]) -> Optional[str]:
        if not self._slots.acquire(blocking=False):
            return None
        job_id = uuid.uuid4().hex
        with self._lock:
            self._jobs[job_id] = {"status": "queued", "result": None, "error": ""}
        worker = threading.Thread(
            target=self._run, args=(job_id, payload), daemon=True, name=f"xoxss-job-{job_id[:8]}"
        )
        worker.start()
        return job_id

    def _run(self, job_id: str, payload: Dict[str, Any]) -> None:
        try:
            with self._lock:
                self._jobs[job_id]["status"] = "running"
            result = asyncio.run(
                handlers.scan_url(
                    str(payload.get("url") or ""),
                    max_payloads=int(payload.get("max_payloads") or 4),
                    browser=bool(payload.get("browser")),
                )
            )
            with self._lock:
                self._jobs[job_id] = {"status": "complete", "result": result, "error": ""}
        except Exception as exc:  # surfaced to the caller, never swallowed
            with self._lock:
                self._jobs[job_id] = {"status": "error", "result": None, "error": str(exc)}
        finally:
            self._slots.release()

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None


def make_handler(token: str, jobs: JobStore) -> type:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *_args: Any) -> None:
            return None

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            header = self.headers.get("Authorization") or ""
            expected = f"Bearer {token}"
            return hmac.compare_digest(header, expected)

        def _require_auth(self) -> bool:
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path == "/health":
                self._send_json(200, {"status": "ok"})
                return
            if not self._require_auth():
                return
            if parsed.path.startswith("/jobs/"):
                job_id = parsed.path.split("/", 2)[-1]
                job = jobs.get(job_id)
                if job is None:
                    self._send_json(404, {"error": "job not found"})
                    return
                self._send_json(200, {"job_id": job_id, **job})
                return
            if parsed.path == "/findings":
                query = parse_qs(parsed.query)
                state_dir = (query.get("state_dir") or [".xoxss"])[0]
                limit = int((query.get("limit") or ["100"])[0])
                self._send_json(200, {"findings": handlers.get_findings(state_dir, limit=limit)})
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path != "/scan":
                self._send_json(404, {"error": "not found"})
                return
            if not self._require_auth():
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "request body too large"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except Exception:
                self._send_json(400, {"error": "invalid JSON body"})
                return
            url = str(payload.get("url") or "")
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.netloc or parts.username:
                self._send_json(400, {"error": "url must be an http(s) URL without userinfo"})
                return
            job_id = jobs.submit(payload)
            if job_id is None:
                self._send_json(429, {"error": "scan capacity exhausted; retry later"})
                return
            self._send_json(202, {"job_id": job_id, "status": "queued"})

    return Handler


def make_server(host: str, port: int, token: str, jobs: Optional[JobStore] = None) -> ThreadingHTTPServer:
    if not token:
        raise ValueError(
            "API token required: pass --api-token or set XOXSS_API_TOKEN "
            "(the API refuses to run unauthenticated)"
        )
    server = ThreadingHTTPServer((host, int(port)), make_handler(token, jobs or JobStore()))
    server.daemon_threads = True
    return server


def serve(host: str = "127.0.0.1", port: int = 8787, token: str = "") -> None:
    server = make_server(host, port, token)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


__all__ = ["JobStore", "make_handler", "make_server", "serve"]
