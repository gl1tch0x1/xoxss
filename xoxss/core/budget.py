"""Scan-wide resource budget ledger.

The budget is enforced in the execution path (HTTP/browser/OOB), not only in
CLI parsing. Charges are monotonic and thread/async-safe for single-process use.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


class BudgetExhausted(RuntimeError):
    """Raised when a required budget cannot be charged."""


@dataclass
class BudgetLimits:
    max_requests: int = 0  # 0 = unlimited
    max_bytes: int = 0  # 0 = unlimited
    max_browser_seconds: float = 0.0  # 0 = unlimited
    max_wall_seconds: float = 0.0  # 0 = unlimited
    max_oob_polls: int = 0  # 0 = unlimited
    max_requests_per_host: int = 0  # 0 = unlimited
    max_requests_per_point: int = 0  # 0 = unlimited
    reserve_for_confirmation: int = 0


@dataclass
class BudgetState:
    requests: int = 0
    bytes: int = 0
    browser_seconds: float = 0.0
    oob_polls: int = 0
    denied: int = 0
    reasons: Dict[str, int] = field(default_factory=dict)


@dataclass
class BrowserLease:
    """A reservation of browser wall-clock capacity.

    ``seconds`` is the maximum the lease holder may run; the actual elapsed
    time is settled back into the ledger so unused capacity is released.
    """

    lease_id: str
    seconds: float
    started: float


class BudgetLedger:
    """Monotonic budget ledger.

    A denied charge returns False from ``try_charge`` and records a reason.
    ``charge`` raises ``BudgetExhausted`` for callers that prefer exceptions.
    """

    def __init__(self, limits: Optional[BudgetLimits] = None, *, console: Any = None):
        self.limits = limits or BudgetLimits()
        self.console = console
        self.state = BudgetState()
        self._lock = asyncio.Lock()
        self._started = time.monotonic()
        self._per_host: Dict[str, int] = {}
        self._per_point: Dict[str, int] = {}
        self._reserved_browser: float = 0.0
        self._browser_leases: Dict[str, BrowserLease] = {}

    @property
    def started_at(self) -> float:
        return self._started

    @property
    def wall_elapsed(self) -> float:
        return time.monotonic() - self._started

    def remaining_wall_seconds(self) -> Optional[float]:
        """Seconds left before the wall-clock deadline (``None`` = unlimited)."""
        if not self.limits.max_wall_seconds:
            return None
        return max(0.0, self.limits.max_wall_seconds - self.wall_elapsed)

    def deadline_exceeded(self) -> bool:
        return bool(self.limits.max_wall_seconds) and self.wall_elapsed >= self.limits.max_wall_seconds

    def remaining_requests(self) -> Optional[int]:
        if not self.limits.max_requests:
            return None
        return max(0, self.limits.max_requests - self.state.requests)

    def remaining_browser_seconds(self) -> Optional[float]:
        if not self.limits.max_browser_seconds:
            return None
        return max(0.0, self.limits.max_browser_seconds - self.state.browser_seconds - self._reserved_browser)

    @property
    def exhausted(self) -> bool:
        lim = self.limits
        st = self.state
        if lim.max_requests and st.requests >= lim.max_requests:
            return True
        if lim.max_bytes and st.bytes >= lim.max_bytes:
            return True
        if lim.max_browser_seconds and st.browser_seconds >= lim.max_browser_seconds:
            return True
        if lim.max_oob_polls and st.oob_polls >= lim.max_oob_polls:
            return True
        if lim.max_wall_seconds and (time.monotonic() - self._started) >= lim.max_wall_seconds:
            return True
        return False

    def _deny(self, reason: str) -> bool:
        self.state.denied += 1
        self.state.reasons[reason] = self.state.reasons.get(reason, 0) + 1
        if self.console is not None:
            try:
                self.console.event("budget.denied", reason=reason, **self.snapshot())
            except Exception:
                pass
        return False

    def snapshot(self) -> Dict[str, Any]:
        lim = self.limits
        st = self.state
        return {
            "requests": st.requests,
            "bytes": st.bytes,
            "browser_seconds": round(st.browser_seconds, 3),
            "browser_reserved_seconds": round(self._reserved_browser, 3),
            "oob_polls": st.oob_polls,
            "denied": st.denied,
            "per_host": dict(self._per_host),
            "per_point": dict(self._per_point),
            "max_requests": lim.max_requests,
            "max_bytes": lim.max_bytes,
            "max_browser_seconds": lim.max_browser_seconds,
            "max_wall_seconds": lim.max_wall_seconds,
            "max_oob_polls": lim.max_oob_polls,
            "max_requests_per_host": lim.max_requests_per_host,
            "max_requests_per_point": lim.max_requests_per_point,
            "reserve_for_confirmation": lim.reserve_for_confirmation,
            "wall_elapsed": round(self.wall_elapsed, 3),
        }

    async def try_charge_request(
        self,
        *,
        host: str = "",
        point_key: str = "",
        test_id: str = "",
        confirmation: bool = False,
    ) -> bool:
        async with self._lock:
            lim = self.limits
            st = self.state
            if lim.max_wall_seconds and (time.monotonic() - self._started) >= lim.max_wall_seconds:
                return self._deny("wall_seconds")
            if lim.max_requests:
                reserve = 0 if confirmation else max(0, int(lim.reserve_for_confirmation))
                if st.requests + 1 > max(0, lim.max_requests - reserve):
                    return self._deny("requests")
            if host and lim.max_requests_per_host:
                used = self._per_host.get(host, 0)
                if used + 1 > lim.max_requests_per_host:
                    return self._deny("requests_per_host")
            if point_key and lim.max_requests_per_point:
                used = self._per_point.get(point_key, 0)
                if used + 1 > lim.max_requests_per_point:
                    return self._deny("requests_per_point")
            st.requests += 1
            if host:
                self._per_host[host] = self._per_host.get(host, 0) + 1
            if point_key:
                self._per_point[point_key] = self._per_point.get(point_key, 0) + 1
            if self.console is not None:
                try:
                    self.console.event("budget.charge", kind="request", test_id=test_id, **self.snapshot())
                except Exception:
                    pass
            return True

    async def charge_request(self, **kwargs: Any) -> None:
        if not await self.try_charge_request(**kwargs):
            raise BudgetExhausted("request budget exhausted")

    async def try_charge_bytes(self, amount: int) -> bool:
        async with self._lock:
            lim = self.limits
            st = self.state
            if amount < 0:
                amount = 0
            if lim.max_bytes and st.bytes + amount > lim.max_bytes:
                return self._deny("bytes")
            st.bytes += amount
            return True

    async def try_charge_browser_seconds(self, seconds: float) -> bool:
        async with self._lock:
            lim = self.limits
            st = self.state
            if seconds < 0:
                seconds = 0.0
            if lim.max_browser_seconds and st.browser_seconds + seconds > lim.max_browser_seconds:
                return self._deny("browser_seconds")
            st.browser_seconds += seconds
            return True

    async def acquire_browser_lease(self, requested_seconds: float) -> Optional[BrowserLease]:
        """Reserve browser wall-clock capacity before launching a browser job.

        Returns ``None`` when the remaining capacity is zero (or the wall-clock
        deadline has already passed).  With a limited budget the granted lease
        is capped at the remaining capacity, so concurrent jobs cannot jointly
        overshoot the configured cap.
        """
        async with self._lock:
            if self.deadline_exceeded():
                self._deny("wall_seconds")
                return None
            requested = max(0.0, float(requested_seconds or 0.0))
            lim = self.limits
            if lim.max_browser_seconds:
                available = lim.max_browser_seconds - self.state.browser_seconds - self._reserved_browser
                grant = min(requested, max(0.0, available))
                if grant <= 0.0:
                    self._deny("browser_seconds")
                    return None
            else:
                grant = requested
            lease = BrowserLease(
                lease_id="bl_" + uuid.uuid4().hex[:16],
                seconds=grant,
                started=time.monotonic(),
            )
            self._browser_leases[lease.lease_id] = lease
            self._reserved_browser += grant
            if self.console is not None:
                try:
                    self.console.event(
                        "budget.browser_reserve",
                        lease=lease.lease_id,
                        requested=round(requested, 3),
                        granted=round(grant, 3),
                        **self.snapshot(),
                    )
                except Exception:
                    pass
            return lease

    async def settle_browser_lease(self, lease: BrowserLease, elapsed_seconds: float) -> float:
        """Charge the actual elapsed browser time and release the reservation.

        The full granted window is released whether the job finished, timed out
        or crashed; only the measured elapsed time is charged.
        """
        async with self._lock:
            self._browser_leases.pop(lease.lease_id, None)
            self._reserved_browser = max(0.0, self._reserved_browser - lease.seconds)
            charge = max(0.0, float(elapsed_seconds or 0.0))
            lim = self.limits
            self.state.browser_seconds += charge
            if lim.max_browser_seconds and charge > lease.seconds:
                self.state.reasons["browser_seconds_overrun"] = (
                    self.state.reasons.get("browser_seconds_overrun", 0) + 1
                )
            if self.console is not None:
                try:
                    self.console.event(
                        "budget.browser_settle",
                        lease=lease.lease_id,
                        charged=round(charge, 3),
                        **self.snapshot(),
                    )
                except Exception:
                    pass
            return charge

    async def release_browser_lease(self, lease: BrowserLease) -> None:
        """Release a reservation without charging (launch failure/cancellation)."""
        async with self._lock:
            self._browser_leases.pop(lease.lease_id, None)
            self._reserved_browser = max(0.0, self._reserved_browser - lease.seconds)

    async def try_charge_oob_poll(self) -> bool:
        async with self._lock:
            lim = self.limits
            st = self.state
            if lim.max_oob_polls and st.oob_polls + 1 > lim.max_oob_polls:
                return self._deny("oob_polls")
            st.oob_polls += 1
            return True
