"""Payload safety filters.

The bundled corpus is a catalogue of *proofs*, not a weapon.  Several upstream
lists contain live exfiltration vectors that point at third-party domains
(``attacker.com``, ``webhook.site``, collaborator hosts) and read
``document.cookie``.  A scanner must never send a target's cookies to a domain
it does not control, so every payload is normalised before it can be fired,
and the result is *verified*:

* every absolute or protocol-relative URL with a real FQDN host is rewritten
  to the reserved ``xoxss.invalid`` domain (RFC 6761: guaranteed not to
  resolve) — loading attributes, XHR/fetch targets, ``object``/``embed``
  data, stylesheet links, ``window.open`` targets, ``view-source:`` frames;
* XML namespace declarations (``xmlns`` / ``xmlns:*``) are left untouched:
  they are identifiers, never fetches, and rewriting them would break every
  SVG payload.  IANA documentation hosts (``example.com`` et al.) and
  loopback names are likewise left alone;
* cookie/DOM exfiltration expressions are replaced with an inert marker when
  the payload also performs a network request;
* the cleaned payload is then re-checked in decoded forms (HTML entities,
  percent-encoding, ``\\uXXXX``/``\\xXX`` escapes, and quote/concatenation
  squashing for known callback hosts).  A payload whose exfiltration URL
  survives in any decoded form — because it was encoded precisely so naive
  rewriting misses it — is dropped (``sanitize_payload`` returns ``""``)
  rather than fired best-effort.  ``PayloadEngine`` filters empty results
  at load time, so the pools it serves are provably free of third-party
  FQDN fetch targets in raw and decoded forms alike.

Known residual, documented rather than hidden: a payload that *constructs*
an unknown intranet hostname at runtime (single-label names such as
``fetch('//intranet')``, or string concatenation of a host that is neither
known nor FQDN-visible) cannot be seen by static rewriting; single-label
names are loopback/intranet scope, not internet exfiltration.

The transforms are deliberately conservative: they keep the executable shape
(``<img onerror=...>``, ``<script>...``) so the payload still proves execution,
but remove the data-leaving behaviour.
"""

from __future__ import annotations

import html as _html_lib
import re
from typing import Iterable, List
from urllib.parse import unquote

#: Domains used by public XSS proof-of-concept payloads.  None of these are
#: controlled by XOXSS, so a fired payload must not contact them.
CALLBACK_HOSTS = (
    "attacker.com",
    "attacker.org",
    "attacker.tld",
    "evil.com",
    "evil.tld",
    "webhook.site",
    "requestbin.net",
    "requestbin.com",
    "pipedream.net",
    "burpcollaborator.net",
    "oastify.com",
    "oast.fun",
    "interact.sh",
    "dnslog.cn",
    "ceye.io",
    "html5sec.org",
    "ha.ckers.org",
)

#: Reserved, non-resolvable destination (RFC 6761).
SAFE_CALLBACK = "https://xoxss.invalid"

#: Hosts that may legitimately appear in a payload: the reserved sink itself,
#: loopback names, and the IANA documentation domains (RFC 2606).
SAFE_HOSTS = frozenset(
    {
        "xoxss.invalid",
        "localhost",
        "127.0.0.1",
        "example.com",
        "example.org",
        "example.net",
    }
)

_CALLBACK_RE = re.compile(
    r"(?:https?:)?//(?:[A-Za-z0-9._-]+\.)?(?:"
    + "|".join(re.escape(host) for host in CALLBACK_HOSTS)
    + r")(?::\d+)?",
    re.IGNORECASE,
)

#: Any absolute or protocol-relative URL token.  Stops at whitespace, quotes
#: and markup delimiters, which is where a URL in HTML/JS source ends.
_ABSOLUTE_URL_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]*:)?//[^\s\"'<>)\]]+")

#: A plausible fully-qualified domain name (labels separated by dots).
_FQDN_RE = re.compile(r"[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+")

#: XML namespace declaration attributes; their URLs are identifiers, not fetches.
_XMLNS_ATTR_RE = re.compile(
    r"xmlns(?::[A-Za-z0-9_\-]+)?\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)",
    re.IGNORECASE,
)

#: Network sinks that turn a cookie read into an exfiltration.
_NETWORK_SINK_RE = re.compile(
    r"(?:fetch\s*\(|XMLHttpRequest|sendBeacon|new\s+Image|\.src\s*=|"
    r"location(?:\.href)?\s*=|window\.open\s*\()",
    re.IGNORECASE,
)

_COOKIE_RE = re.compile(r"document\s*\.\s*cookie", re.IGNORECASE)
_STORAGE_RE = re.compile(
    r"(?:localStorage|sessionStorage)\s*\.\s*(?:getItem|key)\s*\([^)]*\)",
    re.IGNORECASE,
)

_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _host_of(url_token: str) -> str:
    token = url_token
    host = ""
    for _ in range(3):
        match = re.match(r"(?:[A-Za-z][A-Za-z0-9+.\-]*:)?//", token)
        if not match:
            return ""
        rest = token[match.end():]
        authority = re.split(r"[/?#\s\"'<>)\]]", rest, maxsplit=1)[0]
        host = authority.split("@")[-1].split(":", 1)[0].strip().lower().rstrip(".")
        # Nested scheme (`http://http://google.com`): the first authority was
        # really a scheme name; peel it and read the real host behind it.
        if re.match(r"(?:[A-Za-z][A-Za-z0-9+.\-]*)?://", rest):
            token = rest
            continue
        return host
    return host


def _is_fqdn(host: str) -> bool:
    return bool(host) and _FQDN_RE.fullmatch(host) is not None


def _is_numeric_host(host: str) -> bool:
    """Decimal/hex IP literal forms (``//3334957647/``) resolve as hosts too."""
    return host.isdigit() or re.fullmatch(r"0x[0-9a-f]+", host) is not None


def _is_external_host(host: str) -> bool:
    return (_is_fqdn(host) or _is_numeric_host(host)) and host not in SAFE_HOSTS


def _xmlns_spans(text: str) -> List[tuple]:
    return [(m.start(), m.end()) for m in _XMLNS_ATTR_RE.finditer(text)]


def _in_spans(position: int, spans: List[tuple]) -> bool:
    return any(start <= position < end for start, end in spans)


def _decoded_variants(text: str) -> List[str]:
    """The forms a browser/parser can recover from ``text``.

    HTML entity decoding happens for attribute values, percent-decoding for
    URLs the payload itself decodes, and ``\\u``/``\\x`` unescaping inside JS
    string literals.  Checking only the raw source misses exfiltration URLs
    hidden in exactly those encodings.
    """
    variants = [text]
    unescaped = _html_lib.unescape(text)
    variants.append(unescaped)
    unquoted = unquote(text)
    variants.append(unquoted)
    variants.append(_html_lib.unescape(unquoted))
    unicode_decoded = _UNICODE_ESCAPE_RE.sub(
        lambda m: chr(int(m.group(1), 16)), text
    )
    variants.append(_HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), unicode_decoded))
    return variants


def contains_external_url(payload: str) -> bool:
    """True when ``payload`` still references a third-party FQDN URL.

    Checks raw and decoded forms, ignores ``xmlns`` declarations and
    reserved/documentation/loopback hosts, and also flags known callback
    hosts hidden by quote/whitespace concatenation (``'html5sec'+'.org'``).
    """
    text = payload or ""
    for variant in _decoded_variants(text):
        spans = _xmlns_spans(variant)
        for match in _ABSOLUTE_URL_RE.finditer(variant):
            if _in_spans(match.start(), spans):
                continue
            host = _host_of(match.group(0))
            if _is_external_host(host):
                return True
        squashed = re.sub(r"[\s\"'`\\]+", "", variant).lower()
        if any(host in squashed for host in CALLBACK_HOSTS):
            return True
    return False


def sanitize_payload(payload: str) -> str:
    """Return ``payload`` with third-party exfiltration made inert.

    Absolute FQDN URLs are rewritten to the reserved sink; if an encoded
    external URL still survives decoding afterwards the payload is dropped
    (empty string) instead of being fired best-effort.  Idempotent.
    """
    if not payload:
        return payload

    cleaned = _CALLBACK_RE.sub(SAFE_CALLBACK, payload)
    spans = _xmlns_spans(cleaned)

    def _rewrite(match: "re.Match[str]") -> str:
        if _in_spans(match.start(), spans):
            return match.group(0)
        host = _host_of(match.group(0))
        if _is_external_host(host):
            return SAFE_CALLBACK
        return match.group(0)

    cleaned = _ABSOLUTE_URL_RE.sub(_rewrite, cleaned)

    # Only neuter cookie/storage reads when the payload also performs a
    # network request.  ``alert(document.cookie)`` is a harmless proof and is
    # intentionally left alone.
    if _NETWORK_SINK_RE.search(cleaned):
        cleaned = _COOKIE_RE.sub("'xoxss-cookie'", cleaned)
        cleaned = _STORAGE_RE.sub("'xoxss-storage'", cleaned)

    if contains_external_url(cleaned):
        return ""
    return cleaned


def sanitize_corpus(payloads: Iterable[str]) -> List[str]:
    """Sanitize a pool, dropping entries that cannot be made safe."""
    result: List[str] = []
    for payload in payloads or []:
        cleaned = sanitize_payload(str(payload))
        if cleaned:
            result.append(cleaned)
    return result


def has_external_callback(payload: str) -> bool:
    """Return True when a payload still points at a known callback host."""
    return bool(_CALLBACK_RE.search(payload or ""))


__all__ = [
    "CALLBACK_HOSTS",
    "SAFE_CALLBACK",
    "SAFE_HOSTS",
    "contains_external_url",
    "has_external_callback",
    "sanitize_corpus",
    "sanitize_payload",
]
