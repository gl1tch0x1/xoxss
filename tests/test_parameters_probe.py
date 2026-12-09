from __future__ import annotations

import asyncio
from types import SimpleNamespace

from xoxss.scan.parameters import ParameterCandidate, ReflectionProbe


class _Console:
    quiet = False
    def ok(self,*a,**k): return None
    def error(self,*a,**k): return None
    def info(self,*a,**k): return None
    def debug(self,*a,**k): return None
    def warn(self,*a,**k): return None
    def raw(self,*a,**k): return None


class _Http:
    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.calls = []

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        if self.responses:
            r = self.responses.pop(0)
            return r(url) if callable(r) else r
        return SimpleNamespace(url=url, status=200, text="", headers={}, error=None, body=b"", content_type="text/html")

    async def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        if self.responses:
            r = self.responses.pop(0)
            return r(url) if callable(r) else r
        return SimpleNamespace(url=url, status=200, text="", headers={}, error=None, body=b"", content_type="text/html")


def _resp(url, text="", status=200, headers=None, error=None, content_type="text/html"):
    return SimpleNamespace(url=url, status=status, text=text, headers=headers or {"content-type": content_type}, error=error, body=text.encode(), content_type=content_type)


def test_reflection_probe_helpers() -> None:
    http = _Http()
    probe = ReflectionProbe(http, _Console())
    marker = probe._new_marker()
    assert "xoxss" in marker.lower()

    url = probe._query_url("http://t/?a=1", [("a", "1")], {"a": "TOK"})
    assert "TOK" in url

    norm = probe._normalized_body("hello TOK world TOK", ["TOK"])
    assert "TOK" not in norm

    paths = ReflectionProbe._json_leaf_paths({"a": "x", "b": {"c": 1, "d": [True, "z"]}})
    assert ("a",) in paths.values()
    assert ("b", "c") in paths.values()

    doc = {"a": {"b": "old"}}
    ReflectionProbe._set_json_path(doc, ("a", "b"), "new")
    assert doc["a"]["b"] == "new"


def test_probe_candidates_reflected_get() -> None:
    async def go():
        def responder(url):
            from urllib.parse import urlsplit, parse_qs
            qs = parse_qs(urlsplit(url).query)
            q = (qs.get("q") or [""])[0]
            if q:
                return _resp(url, text=f"<html>{q}</html>", headers={"content-type":"text/html"})
            return _resp(url, text="<html>ok</html>", headers={"content-type":"text/html"})
        http = _Http([responder, responder, responder, responder, responder, responder])
        probe = ReflectionProbe(http, _Console(), concurrency=2, urls_per_param=1, batch_size=10)
        candidates = [ParameterCandidate(name="q", count=1, urls=["http://t/?q=1"], sample_url="http://t/?q=1")]
        await probe.probe_candidates(candidates)
        return candidates[0]
    c = asyncio.run(go())
    assert c.reflected is True
    assert c.context is not None


def test_probe_candidates_post_json_and_form() -> None:
    async def go_json():
        http = _Http()
        async def post(url, **kwargs):
            http.calls.append(("POST", url, kwargs))
            body = (kwargs.get("json") or {})
            name = body.get("name", "")
            return _resp(url, text=f'{{"echo":"{name}"}}', headers={"content-type":"application/json"})
        async def get(url, **kwargs):
            http.calls.append(("GET", url, kwargs))
            return _resp(url, text="ok")
        http.post = post  # type: ignore[assignment]
        http.get = get  # type: ignore[assignment]
        probe = ReflectionProbe(http, _Console(), concurrency=2, urls_per_param=1, batch_size=10)
        c = ParameterCandidate(name="name", count=1, urls=["http://t/api"], sample_url="http://t/api")
        c.sources = ["post-json"]
        c.method = "POST"
        await probe.probe_candidates([c])
        return c
    cj = asyncio.run(go_json())
    assert cj.name == "name"

    async def go_form():
        http = _Http()
        async def post(url, **kwargs):
            data = kwargs.get("data") or {}
            v = data.get("q", "")
            return _resp(url, text=f"<p>{v}</p>", headers={"content-type":"text/html"})
        async def get(url, **kwargs):
            return _resp(url, text="ok")
        http.post = post  # type: ignore[assignment]
        http.get = get  # type: ignore[assignment]
        probe = ReflectionProbe(http, _Console(), concurrency=2, urls_per_param=1, batch_size=10)
        c = ParameterCandidate(name="q", count=1, urls=["http://t/form"], sample_url="http://t/form")
        c.sources = ["post-form"]
        c.method = "POST"
        await probe.probe_candidates([c])
        return c
    cf = asyncio.run(go_form())
    assert cf.name == "q"
