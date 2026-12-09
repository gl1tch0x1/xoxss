"""Mass-mode scope enforcement (analysis finding #3).

``run_mass`` previously built one ``Scope`` per listed target (tautologically
admitting each target) and never validated the input list, so ``--exclude``
patterns and malformed/userinfo URLs were swept anyway.  Every listed target
must now pass ``Scope.in_scope`` before enqueueing, and ``sweep`` re-checks.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, ClassVar, Dict, List, Optional, cast
from argparse import Namespace

import pytest

from xoxss.scan import mass as mass_module
from xoxss.scan.mass import run_mass
from xoxss.utils.console import Console


class FakeResponse:
    def __init__(self, text: str = "no reflection here") -> None:
        self.text = text
        self.status = 200
        self.error: Optional[str] = None
        self.headers: Dict[str, str] = {"content-type": "text/html"}

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def request_dict(self, _param: str = "") -> Dict[str, Any]:
        return {}


class FakeEngine:
    instances: ClassVar[List["FakeEngine"]] = []

    def __init__(self, console: Any, stats: Any, **_kwargs: Any) -> None:
        self.stats = stats
        self.probed: List[str] = []
        FakeEngine.instances.append(self)

    async def start(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def get(self, url: str, **_kwargs: Any) -> FakeResponse:
        self.probed.append(url)
        self.stats.requests += 1
        return FakeResponse()


def _args(targets: List[str], **overrides: Any) -> Namespace:
    base: Dict[str, Any] = dict(
        target=targets,
        target_list=None,
        payload_file=None,
        payload_files=None,
        payload_dir=None,
        lazy_payloads=False,
        payload_catalog=False,
        allow_subdomains=False,
        include=None,
        exclude=[r"evil\.test"],
        headers=None,
        cookies=None,
        cookie_file=None,
        timeout=1,
        retries=0,
        rate_limit=0,
        concurrency=2,
        proxy=None,
        insecure=False,
        max_response_bytes=1024 * 1024,
        cache_url="",
        cache_ttl=60,
        cache_size=512,
        http2=False,
        impersonate=None,
        mass_params="",
        mass_payloads=1,
        tamper=None,
        encoder=None,
        jsonl=None,
    )
    base.update(overrides)
    return cast(Namespace, SimpleNamespace(**base))


@pytest.fixture(autouse=True)
def _fake_engine(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeEngine.instances = []
    monkeypatch.setattr(mass_module, "HttpEngine", FakeEngine)


def test_mass_skips_excluded_and_userinfo_targets() -> None:
    args = _args([
        "http://good.test/?q=1",
        "http://evil.test/?q=1",
        "http://user:pass@good.test/?q=1",
    ])
    code, actionable = asyncio.run(run_mass(args, Console(quiet=True, log_file=None)))
    assert code == 0
    assert actionable == 0
    assert len(FakeEngine.instances) == 1
    probed = FakeEngine.instances[0].probed
    assert probed, "the in-scope target should have been probed"
    assert all(url.startswith("http://good.test/") for url in probed)
    assert not any("evil.test" in url for url in probed)
    assert not any("user:pass" in url for url in probed)


def test_mass_all_targets_excluded_returns_error_without_probing() -> None:
    args = _args(["http://evil.test/?q=1"])
    code, actionable = asyncio.run(run_mass(args, Console(quiet=True, log_file=None)))
    assert code == 1
    assert actionable == 0
    # Engine is never built when nothing in scope remains.
    assert FakeEngine.instances == []


def test_mass_include_pattern_is_enforced_on_listed_urls() -> None:
    args = _args(
        ["http://good.test/search?q=1", "http://good.test/other?q=1"],
        exclude=None,
        include=[r"/search\?"],
    )
    code, _actionable = asyncio.run(run_mass(args, Console(quiet=True, log_file=None)))
    assert code == 0
    probed = FakeEngine.instances[0].probed
    assert probed
    assert all("/search" in url for url in probed)
