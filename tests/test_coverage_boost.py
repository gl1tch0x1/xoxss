"""Additional coverage-boosting tests for low-coverage modules."""
# pyright: ignore[reportMissingImports]
from __future__ import annotations

import asyncio
from typing import Any, Dict

from hypothesis import given, settings, HealthCheck  # type: ignore
from hypothesis import strategies as st  # type: ignore

from xoxss.analysis.context_mutator import ContextMutator, DomSyntaxContext
from xoxss.analysis.payload_grammar import assemble_variants
from xoxss.analysis.rate_limit import SmartRateLimiter
from xoxss.scan.parameters import ParameterCandidate, _clean_url, _query_pairs, parameter_risk
from xoxss.scan.vectors import build_path_vectors, path_vector_label, render_path_payload
from xoxss.detection.matrix import (
    analyze_character_matrix,
    build_matrix_probe,
    format_matrix_summary,
    matrix_delta,
)
from xoxss.core.cache import MemoryCache, RedisCache
from xoxss.core.http import HttpEngine, HttpResponse
from xoxss.recon.openapi import (
    APIOperation,
    APIParameter,
    _example_for,
    _origin,
    _params_from_schema,
    _resolve_ref,
    parse_openapi,
)
from xoxss.tools.external import parse_arjun_json

# ----------------------------------------------------------------------
# ContextMutator property tests (already partially covered)
# ----------------------------------------------------------------------
@given(
    st.text(min_size=1, max_size=500),
    st.text(min_size=1, max_size=20),
)
@settings(max_examples=30, deadline=None, suppress_health_check=[HealthCheck.too_slow])
def test_context_mutator_reflection_always_has_payloads(html: str, token: str) -> None:
    mutator = ContextMutator()
    reflection = mutator.classify_reflection(html, token)
    payloads = mutator.generate_breakout_payloads(reflection, token)
    # At least one payload must contain the token
    assert payloads, "Reflection must yield at least one payload"
    assert all(token in p for p in payloads), "All payloads should contain the token"


@given(st.text(min_size=1, max_size=200))
@settings(max_examples=30, deadline=None)
def test_context_mutator_classify_dom_context_is_valid(html: str) -> None:
    mutator = ContextMutator()
    ctx = mutator.classify_dom_context(html, canary="test")
    # The enum value must be one of the defined contexts
    assert isinstance(ctx, DomSyntaxContext)


# ----------------------------------------------------------------------
# Cache property tests (already partially covered)
# ----------------------------------------------------------------------
@given(
    st.text(min_size=1, max_size=200),
    st.text(min_size=1, max_size=2000),
)
@settings(max_examples=30, deadline=None)
def test_memory_cache_round_trip_and_respects_its_bound(key: str, value: str) -> None:
    cache = MemoryCache(max_entries=3, default_ttl=10)
    async def scenario() -> None:
        await cache.set(key, value, 10)
        assert await cache.get(key) == value
        assert len(cache._entries) <= 3
    asyncio.run(scenario())


def test_redis_cache_degrades_to_local_when_redis_is_unavailable(monkeypatch: Any) -> None:
    # Simulate missing redis package
    import builtins

    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("redis"):
            raise ImportError("redis is not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    local = MemoryCache()
    cache = RedisCache("redis://127.0.0.1:1/0", fallback=local)

    async def scenario() -> None:
        await cache.set("key", "value", 10)
        assert await cache.get("key") == "value"
        assert cache._degraded is True
        await cache.close()

    asyncio.run(scenario())


# ----------------------------------------------------------------------
# Arjun JSON parser property tests (already partially covered)
# ----------------------------------------------------------------------
@given(st.text(min_size=1, max_size=400))
@settings(max_examples=30, deadline=None)
def test_arjun_parser_never_raises_and_returns_sorted_lists(text: str) -> None:
    parsed = parse_arjun_json(text)
    assert isinstance(parsed, dict)
    for url, names in parsed.items():
        assert isinstance(url, str)
        assert isinstance(names, list)
        assert all(isinstance(name, str) for name in names)
        assert names == sorted(names)


@given(
    st.text(min_size=1, max_size=200),
)
@settings(max_examples=30, deadline=None)
def test_arjun_parser_always_returns_nonempty_lists(text: str) -> None:
    parsed = parse_arjun_json(text)
    for names in parsed.values():
        assert isinstance(names, list)
        assert len(names) > 0, "Arjun JSON must contain at least one name list"


# ----------------------------------------------------------------------
# OpenAPI parser property tests (already partially covered)
# ----------------------------------------------------------------------
@given(
    st.dictionaries(st.text(max_size=5), st.text(max_size=50), max_size=3),
)
@settings(max_examples=30, deadline=None)
def test_openapi_parser_never_raises(document: Dict[str, Any]) -> None:
    operations = parse_openapi(document, "https://target.test/openapi.json")
    assert isinstance(operations, list)
    for operation in operations:
        assert operation.method
        assert isinstance(operation.url, str)


# ----------------------------------------------------------------------
# HttpEngine caching property tests (extended)
# ----------------------------------------------------------------------
class _SilentConsole:
    quiet = True

    def debug(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def warn(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class _QuietStats:
    errors = 0
    requests = 0
    blocked = 0
    truncated_responses = 0


@given(st.text(min_size=1, max_size=500), st.binary(max_size=2000))
@settings(max_examples=30, deadline=None)
def test_http_engine_serialises_and_restores_cached_responses(text: str, raw: bytes) -> None:
    engine = HttpEngine(_SilentConsole(), _QuietStats())
    response = HttpResponse(
        url="https://target.test/",
        status=200,
        text=text,
        raw=raw,
        headers={"x-test": "1"},
    )
    encoded = engine._encode_cached(response)
    assert encoded is not None
    restored = engine._decode_cached(encoded)
    assert restored is not None
    assert restored.text == text
    assert restored.raw == raw
    assert restored.headers == {"x-test": "1"}
    assert restored.from_cache is True


# ----------------------------------------------------------------------
# Additional HttpEngine cache round-trip test with Redis fallback
# ----------------------------------------------------------------------
@given(st.text(min_size=1, max_size=500))
@settings(max_examples=30, deadline=None)
def test_http_engine_shared_cache_round_trip_preserves_body(text: str) -> None:
    engine = HttpEngine(_SilentConsole(), _QuietStats())
    engine._cache_backend = MemoryCache()
    response = HttpResponse(
        url="https://t/",
        status=200,
        text=text,
        raw=b"hello",
        headers={"x-test": "1"},
    )
    async def scenario() -> None:
        await engine._cache_put("k", response)
        # Clear the process-local layer to prove the shared backend is used.
        engine._cache.clear()
        hit = await engine._cache_get("k")
        assert hit is not None
        assert hit.text == text
        assert hit.from_cache is True
        await engine.close()

    asyncio.run(scenario())


# ----------------------------------------------------------------------
# Additional low-coverage module tests
# ----------------------------------------------------------------------
def test_assemble_variants_returns_bounded_variants() -> None:
    # No allowed characters -> only delimiter escapes for spaces.
    out = assemble_variants(["hello world"], ["other"])
    assert out == ["hello\tworld", "hello\nworld", "hello/world"]

    # Empty allowed set -> all delimiter substitutions apply.
    out = assemble_variants(["hello world"], [])
    assert out == ["hello\tworld", "hello\nworld", "hello/world"]

    # Double quotes allowed -> no substitution.
    out = assemble_variants(['a"b'], ['"'])
    assert out == []

    # Double quotes forbidden -> substitution applied.
    out = assemble_variants(['a"b'], [])
    assert out == ['ab']

    # Nothing to substitute -> empty list.
    out = assemble_variants(["x"], [])
    assert out == []

    # Limit is respected.
    templates = [f"tpl {i}" for i in range(30)]
    out = assemble_variants(templates, [])
    assert len(out) <= 24


def test_smart_rate_limiter_stats_and_set_rate() -> None:
    limiter = SmartRateLimiter(initial_rate=2.0, min_rate=0.5, max_rate=10.0)
    stats = limiter.get_stats()
    assert stats.total_requests == 0

    limiter.set_rate(3.0)
    assert limiter.current_rate == 3.0

    limiter.record_request(True, 0.2)
    limiter.record_request(False, 3.0)
    stats = limiter.get_stats()
    assert stats.total_requests == 2
    assert stats.successful_requests == 1
    assert stats.failed_requests == 1


def test_path_vector_build_and_render() -> None:
    vectors = build_path_vectors("http://target.test/a/b")
    assert vectors
    templated, index = vectors[0]
    assert templated.endswith("/a/b/[PATH_BASED_TESTING]")
    assert index == -1
    assert render_path_payload(templated, "xss") == templated.replace(
        "[PATH_BASED_TESTING]", "xss"
    )
    assert path_vector_label(-1) == "PATH(appended)"
    assert path_vector_label(2) == "PATH[2]"


def test_path_vector_empty_origin_returns_empty() -> None:
    assert build_path_vectors("not-a-url") == []


def test_matrix_probe_build_and_analyse() -> None:
    probe = build_matrix_probe("tok", chars=["'", '"'])
    assert probe.startswith("tok0'")
    assert 'tok1"' in probe

    matrix = analyze_character_matrix(f"<{probe}>", "tok", chars=["'", '"'])
    assert matrix["'"] == "allowed"
    assert matrix['"'] == "allowed"

    absent = analyze_character_matrix("", "tok", chars=["'"])
    assert absent["'"] == "absent"


def test_matrix_summary_and_delta() -> None:
    summary = format_matrix_summary({"<": "allowed", '"': "escaped", "x": "absent"})
    assert summary["allowed"] == ["<"]
    assert summary["escaped"] == ['"']
    assert "absent" not in summary
    delta = matrix_delta({"<": "allowed"}, {"<": "escaped"})
    assert delta == "<:allowed->escaped"
    assert matrix_delta({}, {"<": "allowed"}) == ""


def test_matrix_status_branches_covered() -> None:
    # Escaped: the encoded representation is present.
    escaped_matrix = analyze_character_matrix("<tok0&#39;tok>", "tok", chars=["'"])
    assert escaped_matrix["'"] == "escaped"

    # Filtered: the stripped marker survived but the delimiter did not.
    filtered_matrix = analyze_character_matrix("<tok0tok>", "tok", chars=["'"])
    assert filtered_matrix["'"] == "filtered"

    # Replaced: the token/index survived but no known encoding matched.
    replaced_matrix = analyze_character_matrix("<tok0>", "tok", chars=["'"])
    assert replaced_matrix["'"] == "replaced"


def test_parameter_risk_and_url_helpers() -> None:
    assert parameter_risk("Q") == "high"
    assert parameter_risk("redirect_uri") == "high"
    assert parameter_risk("utm_source") == "low"
    assert parameter_risk("page") == "high"
    assert parameter_risk("") == "low"

    assert _clean_url("HTTPS://Example.COM:443/a?b=1") == "https://example.com:443/a?b=1"
    assert _clean_url("//example.com/a") == "https://example.com/a"
    assert _clean_url("ftp://example.com/a") == ""
    assert _clean_url("") == ""

    assert _query_pairs("https://t.test/a?b=1&c=2") == [("b", "1"), ("c", "2")]
    assert _query_pairs("") == []


def test_parameter_candidate_round_trip() -> None:
    candidate = ParameterCandidate(name="q", risk="high", reflected=True, status=200)
    candidate.add("https://t.test/?q=1", source="wayback")
    candidate.add("https://t.test/?q=2", source="wayback")
    candidate.add("https://t.test/?q=1", source="wayback")
    assert candidate.count == 3
    assert len(candidate.urls) == 2
    assert candidate.sample_url == "https://t.test/?q=1"
    assert candidate.sources == ["wayback"]
    data = candidate.to_dict()
    assert data["name"] == "q"
    assert data["count"] == 3
    assert data["risk"] == "high"
    assert data["reflected"] is True
    assert data["status"] == 200


def test_openapi_helpers_and_dataclasses() -> None:
    param = APIParameter(name="q", location="query", required=True, example="x", schema_type="string")
    assert param.to_dict() == {
        "name": "q",
        "location": "query",
        "required": True,
        "example": "x",
        "type": "string",
    }

    operation = APIOperation(url="https://t.test/", method="GET", parameters=[param])
    assert operation.query_names() == ["q"]
    assert operation.body_names() == []

    body_op = APIOperation(url="https://t.test/", method="POST", parameters=[APIParameter(name="body", location="body")])
    assert body_op.body_names() == ["body"]

    op_dict = operation.to_dict()
    assert op_dict["url"] == "https://t.test/"
    assert op_dict["method"] == "GET"
    assert op_dict["parameters"][0]["name"] == "q"

    assert _origin("https://example.com/a?b=1") == "https://example.com"
    assert _origin("http://example.com/a") == "http://example.com"

    assert _example_for({"type": "integer"}) == "1"
    assert _example_for({"type": "boolean"}) == "true"
    assert _example_for({"type": "string"}) == "xoxss"
    assert _example_for({"example": "abc"}) == "abc"
    assert _example_for({"default": "def"}) == "def"
    assert _example_for({"enum": ["a", "b"]}) == "a"
    assert _example_for("not-a-dict") == "xoxss"  # type: ignore[arg-type]

    schema = {
        "properties": {
            "q": {"type": "string"},
            "n": {"type": "integer"},
        },
        "required": ["n"],
    }
    params = _params_from_schema(schema, "query", required=True)
    assert [p.name for p in params] == ["q", "n"]
    assert params[1].required is True
    assert params[0].required is False

    assert _resolve_ref({"components": {"x": {"y": {"z": 1}}}}, "#/components/x/y") == {"z": 1}
    assert _resolve_ref({}, "#/nope") == {}


# ----------------------------------------------------------------------
# End of file
# ----------------------------------------------------------------------