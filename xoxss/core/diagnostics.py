"""Per-run detector failure ledger.

A scanner that silently drops a broken detector reports a clean target: the
report says "no findings" and the operator has no way to tell that an analyzer
crashed.  Every detector guard records here, and the run reports the count in
its statistics, console summary, report files and ``--doctor``.

There is one ledger per :class:`~xoxss.scanner.XSSScanner`, i.e. one per run.
Detectors that live outside the scanner receive it as an argument, so nothing is
shared between runs and two scans in one process cannot contaminate each
other's counts.

Attaching a :class:`~xoxss.core.finding.ScanStats` keeps its counters live, so
there is no separate sync step that could be forgotten.  Recording is not
thread-safe by design: detector guards run on the scan's event loop.
"""

from __future__ import annotations

import logging
import traceback
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if TYPE_CHECKING:  # pragma: no cover - typing only
    from xoxss.core.finding import ScanStats

_LOGGER = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 300
MAX_TRACEBACK_LENGTH = 4000
MAX_STORED_FAILURES = 200


@dataclass(frozen=True)
class DetectorFailure:
    """One caught exception from detector code."""

    detector: str
    error: str
    stage: str = ""
    url: str = ""
    trace: str = ""

    def to_dict(self) -> Dict[str, str]:
        payload = {"detector": self.detector, "error": self.error}
        if self.stage:
            payload["stage"] = self.stage
        if self.url:
            payload["url"] = self.url
        return payload

    def to_debug_dict(self) -> Dict[str, str]:
        """Machine-readable record including the stack trace for log shipping."""
        payload = self.to_dict()
        if self.trace:
            payload["traceback"] = self.trace
        return payload


def _describe(error: Any) -> str:
    """Render an exception (or a plain string) as one bounded line."""
    if isinstance(error, BaseException):
        text = f"{type(error).__name__}: {error}"
    else:
        text = str(error)
    text = " ".join(text.split())
    if len(text) > MAX_ERROR_LENGTH:
        text = text[: MAX_ERROR_LENGTH - 3] + "..."
    return text or "unknown error"


def _traceback_text(error: Any) -> str:
    """Return a bounded stack trace for a real exception, else ``""``.

    ``traceback.format_exc`` would print ``NoneType: None`` when called outside
    an active exception, so only capture when the exception carries a traceback.
    """
    if not isinstance(error, BaseException):
        return ""
    tb = error.__traceback__
    if tb is None:
        return ""
    text = "".join(traceback.format_exception(type(error), error, tb))
    if len(text) > MAX_TRACEBACK_LENGTH:
        text = "..." + text[-MAX_TRACEBACK_LENGTH:]
    return text


class Diagnostics:
    """Detector failures recorded during one scan."""

    def __init__(self, stats: Optional["ScanStats"] = None) -> None:
        self._failures: List[DetectorFailure] = []
        self._counts: Dict[str, int] = {}
        self._stats = stats

    def record(
        self,
        detector: str,
        error: Any,
        *,
        stage: str = "",
        url: str = "",
    ) -> DetectorFailure:
        """Record one failure.  Never raises: it is called from ``except`` blocks."""
        failure = DetectorFailure(
            detector=str(detector or "unknown"),
            error=_describe(error),
            stage=str(stage or ""),
            url=str(url or ""),
            trace=_traceback_text(error),
        )
        # Emit a structured record for log shippers.  Debug level keeps a normal
        # scan quiet; ``-v`` or logging configuration surfaces the stack trace.
        _LOGGER.debug(
            "detector failure",
            extra={
                "detector": failure.detector,
                "stage": failure.stage,
                "url": failure.url,
                "error": failure.error,
            },
            exc_info=error if isinstance(error, BaseException) else None,
        )
        self._counts[failure.detector] = self._counts.get(failure.detector, 0) + 1
        # The detail list is capped; the counts above stay complete.
        if len(self._failures) < MAX_STORED_FAILURES:
            self._failures.append(failure)
        if self._stats is not None:
            self._stats.analyzer_errors = self.count
            self._stats.analyzer_failure_kinds = dict(self._counts)
        return failure

    @property
    def failures(self) -> Tuple[DetectorFailure, ...]:
        return tuple(self._failures)

    @property
    def count(self) -> int:
        """Total failures, including ones dropped past the storage cap."""
        return sum(self._counts.values())

    def counts(self) -> Dict[str, int]:
        return dict(self._counts)

    def summary(self) -> str:
        """One line for the console: ``3 detector failure(s): hpp (2), csp``."""
        if not self._counts:
            return ""
        detail = ", ".join(
            f"{name} ({count})" if count > 1 else name
            for name, count in sorted(
                self._counts.items(), key=lambda item: (-item[1], item[0])
            )
        )
        return f"{self.count} detector failure(s): {detail}"


__all__ = ["DetectorFailure", "Diagnostics"]
