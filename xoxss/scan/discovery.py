"""Injection-point discovery (mixin for XSSScanner)."""

from __future__ import annotations

from typing import Any, List, Set
from urllib.parse import parse_qsl, urljoin, urlsplit

from xoxss.core.scope import looks_like_page
from xoxss.detection.dom_static import HAS_BS4, _soup, parse_form
from xoxss.scan.injection import InjectionPoint, endpoint_accepts_query_params
from xoxss.scan.payloads import FUZZ_PARAM_NAMES
from xoxss.scan.vectors import build_path_vectors
from xoxss.utils.urlpolicy import looks_like_dangerous



class DiscoveryMixin:
    """discover_points for XSSScanner."""

    # Attributes/methods supplied by XSSScanner (see CrawlerMixin pattern).
    _api_points: Any
    _browser_points: Any
    _candidate_param_wordlist: Any
    _mined_params: Any
    args: Any
    fetch_page: Any
    scope: Any

    async def discover_points(self, url: str) -> List[InjectionPoint]:
        points: List[InjectionPoint] = []
        seen: Set[str] = set()
        discovered_names: Set[str] = set()

        def add(point: InjectionPoint) -> None:
            key = point.key()
            if key not in seen:
                seen.add(key)
                points.append(point)

        # ----------------------------------------------------------------------
        # Parameter Discovery Phase 1: High-priority discovered parameters
        # ----------------------------------------------------------------------
        # 1. URL Query String
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            discovered_names.add(name)
            add(
                InjectionPoint(
                    url=url,
                    method="GET",
                    param=name,
                    value=value,
                    source="query",
                    param_source="discovered",
                    page_url=url,
                )
            )

        # 2. Browser-observed points
        for point in self._browser_points.get(url, []):
            discovered_names.add(point.param)
            point.param_source = "discovered"
            add(point)

        # 3. OpenAPI request bodies (JSON/form)
        for point in self._api_points(url):
            discovered_names.add(point.param)
            point.param_source = "discovered"
            add(point)

        # 4. JavaScript mined parameters
        for name in self._mined_params.get(url, [])[:25]:
            discovered_names.add(name)
            add(
                InjectionPoint(
                    url=url,
                    method="GET",
                    param=name,
                    value="",
                    source="query",
                    param_source="discovered",
                    page_url=url,
                )
            )

        # 5. Explicit parameter wordlists
        wordlist = self._candidate_param_wordlist()
        if wordlist:
            limit = max(1, int(getattr(self.args, "param_wordlist_limit", 50) or 50))
            for name in wordlist[:limit]:
                discovered_names.add(name)
                add(
                    InjectionPoint(
                        url=url,
                        method="GET",
                        param=name,
                        value="",
                        source="query",
                        param_source="discovered",
                        page_url=url,
                    )
                )

        # 6. Path-segment injection
        if getattr(self.args, "path_xss", False) and not looks_like_dangerous(url):
            for templated, path_index in build_path_vectors(url)[:8]:
                add(
                    InjectionPoint(
                        url=templated,
                        method="GET",
                        param="PATH",
                        value="",
                        source="path",
                        param_source="discovered",
                        path_index=path_index,
                        page_url=url,
                    )
                )

        response = await self.fetch_page(url, cache=True)
        resp_text = response.text if (response and not response.error and response.text) else ""

        # 7. HTML Forms and Links discovery
        if HAS_BS4 and resp_text:
            content_type = response.header("content-type", "").lower()
            if not content_type or "html" in content_type:
                soup = _soup(resp_text)
                for index, form in enumerate(soup.find_all("form")):
                    action, method, fields = parse_form(form, url)
                    if not self.scope.in_scope(action):
                        continue
                    for name, spec in list(fields.items())[:40]:
                        discovered_names.add(name)
                        add(
                            InjectionPoint(
                                url=action,
                                method=method.upper(),
                                param=name,
                                value=spec.value,
                                source="form",
                                param_source="discovered",
                                form_index=index,
                                fields=fields,
                                page_url=url,
                            )
                        )

                # Links carrying query strings
                if not self.args.crawl:
                    count = 0
                    for tag in soup.find_all("a", href=True):
                        href = tag.get("href")
                        if not isinstance(href, str):
                            continue
                        link = urljoin(url, href)
                        if "?" not in link or not self.scope.in_scope(link):
                            continue
                        if not looks_like_page(link):
                            continue
                        for name, value in parse_qsl(urlsplit(link).query, keep_blank_values=True):
                            discovered_names.add(name)
                            add(
                                InjectionPoint(
                                    url=link,
                                    method="GET",
                                    param=name,
                                    value=value,
                                    source="query",
                                    param_source="discovered",
                                    page_url=link,
                                )
                            )
                        count += 1
                        if count >= 25:
                            break

        # ----------------------------------------------------------------------
        # Parameter Discovery Phase 2: Gated fallback fuzzing
        # ----------------------------------------------------------------------
        # Gate: Do NOT fuzz invented parameter names blindly.
        # Only fuzz this list against an endpoint that shows evidence of accepting
        # query params (URL already has a query string, or the page/JS references
        # "?", location.search, or URLSearchParams).
        # Parameters discovered from HTML/forms/links/JS take precedence; the fuzz
        # list is used only as a fallback.
        if (
            getattr(self.args, "fuzz_params", False)
            and not looks_like_dangerous(url)
            and endpoint_accepts_query_params(url, resp_text)
        ):
            limit = max(1, int(getattr(self.args, "fuzz_param_limit", 10)))
            fallback_candidates = [
                name for name in FUZZ_PARAM_NAMES if name not in discovered_names
            ]
            for name in fallback_candidates[:limit]:
                add(
                    InjectionPoint(
                        url=url,
                        method="GET",
                        param=name,
                        value="",
                        source="query",
                        param_source="fuzzed",
                        page_url=url,
                    )
                )

        return points
