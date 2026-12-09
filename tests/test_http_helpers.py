from __future__ import annotations


from xoxss.core.http import HttpEngine, HttpResponse


class _Console:
    quiet = False
    def debug(self, *a, **k): return None
    def warn(self, *a, **k): return None
    def info(self, *a, **k): return None
    def raw(self, *a, **k): return None


class _Stats:
    errors = 0
    requests = 0
    blocked = 0
    truncated_responses = 0


def _engine() -> HttpEngine:
    return HttpEngine(_Console(), _Stats(), cache_ttl=10.0, cache_size=4)


def test_http_default_and_request_headers() -> None:
    e = _engine()
    h = e._default_headers()
    assert isinstance(h, dict)
    merged = e._request_headers("http://t/", {"X-Test": "1"})
    assert merged["X-Test"] == "1"
    # user agent default present
    assert any(k.lower() == "user-agent" for k in merged)


def test_http_cache_key_and_local_cache() -> None:
    e = _engine()
    k1 = e._cache_key("GET", "http://t/", None, None, None)
    k2 = e._cache_key("GET", "http://t/?a=1", None, None, None)
    assert k1 != k2

    resp = HttpResponse(url="http://t/", status=200, text="ok")
    e._store_cache(k1, resp)
    hit = e._cache_hit(k1)
    assert hit is not None
    assert hit.text == "ok"


def test_http_encode_decode_none_on_bad_payload() -> None:
    e = _engine()
    assert e._decode_cached("not json") is None

def test_http_response_properties() -> None:
    r = HttpResponse(url="http://t", status=200, text="ok", headers={"Content-Type":"text/html"})
    assert r.ok is True
    r2 = HttpResponse(url="http://t", status=500, text="err", error="boom")
    assert r2.ok is False
    r3 = HttpResponse(url="http://t", status=302, text="", headers={"Location": "/x"})
    assert r3.status == 302
    assert r3.headers.get("Location") == "/x"

def test_http_cache_store_and_miss() -> None:
    e = _engine()
    key = e._cache_key("GET", "http://example.com/?q=1", None, None, None)
    assert e._cache_hit(key) is None
    resp = HttpResponse(url="http://example.com/?q=1", status=200, text="hello", headers={"X":"1"})
    e._store_cache(key, resp)
    got = e._cache_hit(key)
    assert got is not None
    assert got.status == 200
    assert got.text == "hello"

def test_http_normalize_cache_controls() -> None:
    e = _engine()
    # _build_request_url / _cache_key sanity with params/data
    k1 = e._cache_key("POST", "http://t/", {"a":"1"}, None, {"json":"1"})
    k2 = e._cache_key("POST", "http://t/", {"a":"2"}, None, {"json":"1"})
    assert k1 != k2
