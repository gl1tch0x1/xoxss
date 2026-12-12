"""Character-survival canary probing (Phase 2).

Sends one lightweight canary per parameter (the per-character probe string
from `analysis.per_char`) and converts the response into a spec
`FilterProfile`.  Reuses the existing `PerCharProbe.analyze_probe` pure
analysis — no duplicate survival logic lives here.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, Optional, Tuple

from xoxss.analysis.per_char import PerCharProbe, ProbeAnalysis, ProbeContext
from xoxss.models import PROBE_CHARS, CharState, FilterProfile
from xoxss.scan.injection import replace_query_param
from xoxss.utils.console import unique_token


def _blocked_analysis() -> ProbeAnalysis:
    return ProbeAnalysis(
        detected_context=ProbeContext.UNKNOWN,
        surviving_chars=set(),
        escaped_chars=set(),
        encoded_chars=set(),
        blocked_chars=set(PROBE_CHARS),
        confidence=0.0,
        snippet="",
        position=0,
        suggested_payloads=[],
    )


async def probe_parameter(
    http: Any,
    url: str,
    parameter: str,
    *,
    method: str = "GET",
    data: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
) -> Tuple[FilterProfile, ProbeAnalysis]:
    """Probe one parameter and return (FilterProfile, ProbeAnalysis).

    Transport errors/timeouts yield an all-BLOCKED profile (the parameter
    is indistinguishable from filtered at this layer); callers must not
    treat that as proof of safety — see `FilterProfile.is_blocked_for`.
    """
    marker = unique_token("char")
    probe = PerCharProbe()
    probe_string = probe.generate_probe_string(marker)
    try:
        if (method or "GET").upper() == "POST":
            body = dict(data or {})
            body[parameter] = probe_string
            response = await asyncio.wait_for(
                http.post(url, data=body, allow_redirects=False), timeout=timeout
            )
        else:
            probe_url = replace_query_param(url, parameter, probe_string)
            response = await asyncio.wait_for(
                http.get(probe_url, allow_redirects=False), timeout=timeout
            )
    except Exception:
        analysis = _blocked_analysis()
        return FilterProfile(url=url, parameter=parameter, states={
            char: CharState.BLOCKED for char in PROBE_CHARS
        }), analysis
    if getattr(response, "error", None):
        analysis = _blocked_analysis()
        return FilterProfile(url=url, parameter=parameter, states={
            char: CharState.BLOCKED for char in PROBE_CHARS
        }), analysis
    analysis = probe.analyze_probe(str(getattr(response, "text", "") or ""), marker)
    profile = FilterProfile.from_probe_analysis(analysis, url=url, parameter=parameter)
    return profile, analysis


def breakout_blocked(profile: FilterProfile, context: Optional[str] = None) -> bool:
    """Early-exit predicate: no payload for this context can break out."""
    return profile.is_blocked_for(context)


__all__ = ["breakout_blocked", "probe_parameter"]
