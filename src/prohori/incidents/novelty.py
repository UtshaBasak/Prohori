# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Account novelty: was a sign-in's IP address or client seen earlier for the same account?

Rules stay history-free; this bounded history is incident context. It records every successful
sign-in in the input, not only the ones in alerts, and answers "earlier" by timestamp, so slightly
out-of-order input gives the same answer. The same history gives each sign-in's baseline (the
account's earlier sign-ins) for the travel, network and hour checks in
:mod:`prohori.incidents.baselines`.
"""

import bisect
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from prohori.incidents.summary import EventSummary

#: Actions that count as a successful sign-in.
SIGNIN_SUCCESS_ACTIONS = frozenset({"auth.signin.success", "ssh.login.success"})
#: Actions that count as a failed sign-in.
SIGNIN_FAILURE_ACTIONS = frozenset({"auth.signin.failure", "ssh.login.failure"})

#: Accounts tracked by default; sign-ins to further accounts are not recorded.
MAX_ACCOUNTS = 50_000
#: Distinct IP addresses (and, separately, clients) remembered per account.
MAX_VALUES_PER_ACCOUNT = 64
#: Sign-ins (time and address) remembered per account; the oldest are dropped first.
MAX_SIGNINS_PER_ACCOUNT = 64


class NoveltyStatus(StrEnum):
    """What the history can say about one sign-in."""

    KNOWN = "known"  # the account signed in from this IP before
    NEW = "new"  # the account signed in before, but never from this IP
    NO_HISTORY = "no_history"  # no earlier sign-in to the account in the input
    UNKNOWN = "unknown"  # the history limits were reached for this account


@dataclass(frozen=True, slots=True)
class Novelty:
    """The answer for one sign-in."""

    account: str
    ip: str | None
    ip_status: NoveltyStatus
    client: str | None
    client_status: NoveltyStatus
    earlier_ips: int  # distinct IPs the account signed in from before this sign-in
    #: The browser and system family from the user agent (:func:`device_family`).
    device: str | None = None
    device_status: NoveltyStatus = NoveltyStatus.UNKNOWN


@dataclass(frozen=True, slots=True)
class Baseline:
    """A successful sign-in and the account's sign-ins strictly before it."""

    account: str
    timestamp: datetime
    ip: str | None
    #: Earlier sign-ins, oldest first: (time, address).
    earlier: tuple[tuple[datetime, str | None], ...]
    #: Whether older sign-ins were dropped (the history holds the latest ones only).
    truncated: bool

    @property
    def previous(self) -> tuple[datetime, str | None] | None:
        """The latest earlier sign-in."""
        return self.earlier[-1] if self.earlier else None


@dataclass
class _Account:
    ips: dict[str, datetime] = field(default_factory=dict)
    clients: dict[str, datetime] = field(default_factory=dict)
    devices: dict[str, datetime] = field(default_factory=dict)
    full: bool = False
    signins: list[tuple[datetime, str]] = field(default_factory=list)
    #: The newest sign-in dropped to keep the list bounded.
    dropped_until: datetime | None = None


def _remember(values: dict[str, datetime], value: str | None, at: datetime) -> bool:
    """Record the earliest time ``value`` was seen; return False if there was no room."""
    if value is None:
        return True
    if value in values:
        values[value] = min(values[value], at)
        return True
    if len(values) >= MAX_VALUES_PER_ACCOUNT:
        return False
    values[value] = at
    return True


def _status(
    values: Mapping[str, datetime], value: str | None, at: datetime, full: bool
) -> NoveltyStatus:
    if value is None:
        return NoveltyStatus.UNKNOWN
    first = values.get(value)
    if first is not None and first < at:
        return NoveltyStatus.KNOWN
    return NoveltyStatus.UNKNOWN if full else NoveltyStatus.NEW


class SignInHistory:
    """Earliest sign-in time per account and IP address (and per account and client)."""

    def __init__(self, *, max_accounts: int = MAX_ACCOUNTS) -> None:
        self.max_accounts = max_accounts
        self.accounts_dropped = 0
        self._accounts: dict[str, _Account] = {}

    def add(self, event: EventSummary) -> None:
        """Record ``event`` if it is a successful sign-in with a known account."""
        account = event.account
        if event.action not in SIGNIN_SUCCESS_ACTIONS or account is None:
            return
        state = self._accounts.get(account)
        if state is None:
            if len(self._accounts) >= self.max_accounts:
                self.accounts_dropped += 1
                return
            state = self._accounts[account] = _Account()
        entry = (event.timestamp, event.source_ip or "")
        bisect.insort(state.signins, entry)  # by time, whatever order events arrive in
        if len(state.signins) > MAX_SIGNINS_PER_ACCOUNT:
            dropped, _ = state.signins.pop(0)
            if state.dropped_until is None or dropped > state.dropped_until:
                state.dropped_until = dropped
        fitted = _remember(state.ips, event.source_ip, event.timestamp)
        fitted = _remember(state.clients, event.client, event.timestamp) and fitted
        device = device_family(event.user_agent)
        fitted = _remember(state.devices, device, event.timestamp) and fitted
        if not fitted:
            state.full = True

    def signins(self, account: str, start: datetime, end: datetime) -> list[tuple[datetime, str]]:
        """The account's recorded sign-ins from ``start`` to ``end`` (inclusive): (time, address).

        The address is ``""`` when the sign-in had none.
        """
        state = self._accounts.get(account)
        if state is None:
            return []
        low = bisect.bisect_left(state.signins, (start, ""))
        return [s for s in state.signins[low:] if s[0] <= end]

    def baseline(self, account: str, timestamp: datetime, ip: str | None) -> Baseline | None:
        """The account's sign-ins strictly before a sign-in at ``timestamp``, or ``None``.

        ``None`` when the account is not tracked, or when ``timestamp`` is not later than the
        sign-ins dropped to bound the history (its predecessors are no longer known).
        """
        state = self._accounts.get(account)
        if state is None:
            return None
        if state.dropped_until is not None and timestamp <= state.dropped_until:
            return None
        end = bisect.bisect_left(state.signins, (timestamp, ""))
        earlier = tuple((at, address or None) for at, address in state.signins[:end])
        return Baseline(
            account=account,
            timestamp=timestamp,
            ip=ip,
            earlier=earlier,
            truncated=state.dropped_until is not None,
        )

    def check(self, event: EventSummary) -> Novelty | None:
        """Say whether a successful sign-in came from an IP and client new to the account.

        Returns None for events that are not successful sign-ins with a known account.
        """
        account = event.account
        if event.action not in SIGNIN_SUCCESS_ACTIONS or account is None:
            return None
        state = self._accounts.get(account)
        unknown = NoveltyStatus.UNKNOWN if self.accounts_dropped else NoveltyStatus.NO_HISTORY
        device = device_family(event.user_agent)
        if state is None:
            return Novelty(
                account, event.source_ip, unknown, event.client, unknown, 0, device, unknown
            )
        earlier = [ip for ip, first in state.ips.items() if first < event.timestamp]
        earlier_clients = [c for c, first in state.clients.items() if first < event.timestamp]
        if not earlier and not earlier_clients:
            status = NoveltyStatus.UNKNOWN if state.full else NoveltyStatus.NO_HISTORY
            return Novelty(
                account, event.source_ip, status, event.client, status, 0, device, status
            )
        earlier_devices = [d for d, first in state.devices.items() if first < event.timestamp]
        device_status = (
            _status(state.devices, device, event.timestamp, state.full)
            if earlier_devices
            else NoveltyStatus.UNKNOWN  # no earlier sign-in had a user agent to compare with
        )
        return Novelty(
            account=account,
            ip=event.source_ip,
            ip_status=_status(state.ips, event.source_ip, event.timestamp, state.full),
            client=event.client,
            client_status=_status(state.clients, event.client, event.timestamp, state.full),
            earlier_ips=len(earlier),
            device=device,
            device_status=device_status,
        )


_PRODUCT = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,29}")
_BROWSERS = (
    ("Edg/", "Edge"),
    ("OPR/", "Opera"),
    ("Firefox/", "Firefox"),
    ("Chrome/", "Chrome"),
    ("CriOS/", "Chrome"),
    ("Safari/", "Safari"),
)
_SYSTEMS = (
    ("Windows", "Windows"),
    ("iPhone", "iOS"),
    ("iPad", "iOS"),
    ("Android", "Android"),
    ("Mac OS X", "macOS"),
    ("Macintosh", "macOS"),
    ("CrOS", "ChromeOS"),
    ("Linux", "Linux"),
)


def device_family(user_agent: str | None) -> str | None:
    """The browser family and operating system of a user agent, such as "Chrome on Windows".

    Versions are left out on purpose, so a browser update is not a new device. A program that
    is not a browser is named by its product token ("okhttp", "python-requests").
    """
    if not user_agent:
        return None
    text = user_agent.strip()
    system = next((name for token, name in _SYSTEMS if token in text), None)
    if text.startswith("Mozilla/"):
        browser = next((name for token, name in _BROWSERS if token in text), "a browser")
        return f"{browser} on {system}" if system else browser
    # The user agent is attacker-controlled: only a plain product token is repeated in reasons.
    product = text.split("/", 1)[0].split(" ", 1)[0]
    return product if _PRODUCT.fullmatch(product) else "an unrecognised program"
