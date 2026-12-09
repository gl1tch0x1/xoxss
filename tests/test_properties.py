"""Property-based tests for parsers and bounded data structures.

These complement the example-based suite: they assert invariants that must hold
for arbitrary input (never raise, always bounded, round-trip preserving), which
is exactly where hand-written examples tend to miss edge cases.
"""

# pyright: ignore[reportMissingImports]
from __future__ import annotations

import asyncio
import json
from typing import Any

from hypothesis import HealthCheck, given, settings  # type: ignore
from hypothesis import strategies as st  # type: ignore

from xoxss.analysis.context_mutator import ContextMutator
from xoxss.analysis.csp import CSPAnalyzer, CSPSeverity
from xoxss.core.cache import MemoryCache
from xoxss.core.diagnostics import MAX_ERROR_LENGTH, Diagnostics
from xoxss.core.http import HttpEngine, HttpResponse
from xoxss.recon.openapi import parse_openapi
from xoxss.tools.external import parse_arjun_json

SETTINGS = settings(
    max_examples=30,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)


@given(st.text())
@SETTINGS
def test_diagnostics_error_text_is_always_one_bounded_line(text: str) -> None:
    failure = Diagnostics().record("property", text)

    assert "\n" not in failure.error
    assert "\r" not in failure.error
    assert len(failure.error) <= MAX_ERROR_LENGTH
    assert failure.error


@given(
    st.text(min_size=1, max_size=200),
    st.text(min_size=1, max_size=2000),
)
@SETTINGS
def test_memory_cache_round_trips_and_respects_its_bound(
    key: str, value: str
) -> None:
    cache = MemoryCache(max_entries=3, default_ttl=10)

    async def scenario() -> None:
        await cache.set(key, value, 10)
        assert await cache.get(key) == value
        assert len(cache._entries) <= 3

    asyncio.run(scenario())


@given(st.text())
@SETTINGS
def test_arjun_parser_never_raises_and_returns_sorted_lists(text: str) -> None:
    parsed = parse_arjun_json(text)

    assert isinstance(parsed, dict)
    for url, names in parsed.items():
        assert isinstance(url, str)
        assert isinstance(names, list)
        assert all(isinstance(name, str) for name in names)
        assert names == sorted(names)


@given(
    st.dictionaries(
        st.text(max_size=20),
        st.recursive(
            st.one_of(
                st.none(),
                st.booleans(),
                st.integers(),
                st.floats(allow_nan=False, allow_infinity=False),
                st.text(max_size=30),
            ),
            lambda children: st.lists(children, max_size=3)
            | st.dictionaries(st.text(max_size=10), children, max_size=3),
            max_leaves=8,
        ),
        max_size=6,
    )
)
@SETTINGS
def test_openapi_parser_never_raises(document: dict) -> None:
    operations = parse_openapi(document, "https://target.test/openapi.json")

    assert isinstance(operations, list)
    for operation in operations:
        assert operation.method
        assert isinstance(operation.url, str)


@given(st.text(min_size=1, max_size=400), st.text(min_size=1, max_size=30))
@SETTINGS
def test_context_mutator_always_returns_targeted_payloads(html: str, token: str) -> None:
    mutator = ContextMutator()
    reflection = mutator.classify_reflection(html, token)
    payloads = mutator.generate_breakout_payloads(reflection, token)

    assert payloads, "a reflection must always yield at least one candidate"
    assert all(isinstance(payload, str) and payload for payload in payloads)
    assert all(token in payload for payload in payloads)


@given(st.text(max_size=500))
@SETTINGS
def test_csp_analysis_is_internally_consistent(header: str) -> None:
    analysis = CSPAnalyzer().analyze_csp(header)

    high = any(
        issue.severity in (CSPSeverity.CRITICAL, CSPSeverity.HIGH)
        for issue in analysis.issues
    )
    assert analysis.is_strict == (not analysis.bypass_possible and not high)
    assert analysis.raw_csp == header


@given(st.text(max_size=500), st.binary(max_size=2000))
@SETTINGS
def test_cached_response_round_trip_preserves_body(text: str, raw: bytes) -> None:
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
    # The serialised form must stay valid JSON for non-ASCII content too.
    json.loads(encoded)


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
