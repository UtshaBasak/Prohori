# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service notices when somebody gets between the PC and the internet (step 71a, ADR-0133).

It compares :class:`~prohori.endpoint.netstate.NetState` every :data:`EVERY`:

- **the router answers from other hardware** while the PC stayed in the same network
  (``prohori.network.router_changed``, PRH-LAN-001). Coming home to another router with the same
  address is no change: only two looks close together, in the same network, are compared;
- **a known Wi-Fi is protected less than ever before** (``prohori.network.wifi_weaker``,
  PRH-LAN-002): a false one of the same name mostly has no password;
- **an authority was added** whose certificates the PC trusts (``prohori.trust.authority_added``,
  PRH-LAN-003).

What is known of Wi-Fis and authorities is kept in the audit log; the first look is a baseline.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.netstate import RANK_WORDS, NetState
from prohori.endpoint.service.looks import Looks
from prohori.schema import Event

RECORD_KIND = "network"
LOG_SOURCE = "prohori-network"
ROUTER = "prohori.network.router_changed"
WIFI = "prohori.network.wifi_weaker"
AUTHORITY = "prohori.trust.authority_added"
EVERY = timedelta(seconds=15)
FIRST_DELAY = timedelta(seconds=30)
#: Two looks further apart than this are not the same stay in a network.
SAME_STAY = timedelta(seconds=60)
MAX_WIFIS = 500


@dataclass
class NetWatch(Looks[NetState | None]):
    every: timedelta = EVERY
    first_delay: timedelta = FIRST_DELAY

    what: ClassVar[str] = "the local network"
    thread_name: ClassVar[str] = "prohori-network"

    def __post_init__(self) -> None:
        super().__post_init__()
        #: The best protection each Wi-Fi was seen with.
        self.wifis: dict[str, int] = {}
        self.authorities: dict[str, str] | None = None
        #: The last router seen: (when, network, address, hardware).
        self._router: tuple[datetime, str, str, str] | None = None

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for record in records:
            data = record.get("data")
            if record.get("kind") != RECORD_KIND or not isinstance(data, dict):
                continue
            for name, rank in (data.get("wifis") or {}).items():
                self.wifis[str(name)] = int(rank)
            if isinstance(data.get("authorities"), dict):
                self.authorities = self.authorities or {}
                self.authorities.update({str(k): str(v) for k, v in data["authorities"].items()})
            for gone in data.get("removed") or []:
                if self.authorities is not None:
                    self.authorities.pop(str(gone), None)

    def _failed(self, error: str) -> None:
        self.latest = {"error": error}

    def _finish(self, _trigger: str, reading: NetState | None) -> None:
        now = self.clock()
        self.last_look = now
        if reading is None:
            return
        events = [*self._look_router(reading, now)]
        news: dict[str, Any] = {}
        events += self._look_wifi(reading, now, news)
        events += self._look_authorities(reading, now, news)
        self.latest = {
            "time": now.isoformat(),
            "network": reading.network,
            "authorities": len(self.authorities or {}),
        }
        if news:
            self.record(news)
        if events:
            self.feed(events)

    def _look_router(self, seen: NetState, now: datetime) -> Iterable[Event]:
        if not seen.router or not seen.router_hardware:
            return
        before, self._router = (
            self._router,
            (now, seen.network, seen.router, seen.router_hardware),
        )
        if before is None or now - before[0] > SAME_STAY or before[1:3] != self._router[1:3]:
            return
        if before[3] != seen.router_hardware:
            yield _event(
                ROUTER,
                "network",
                now,
                f"the router {seen.router} answers from {seen.router_hardware}, was {before[3]}",
                router=seen.router,
                before=before[3],
                after=seen.router_hardware,
                shared_with=", ".join(seen.shared_with),
                network=seen.network[:100],
            )

    def _look_wifi(self, seen: NetState, now: datetime, news: dict[str, Any]) -> Iterable[Event]:
        if seen.wifi is None:
            return []
        name, rank = seen.wifi.name, seen.wifi.protection
        best = self.wifis.get(name)
        if best is None or rank > best:
            self.wifis[name] = rank
            while len(self.wifis) > MAX_WIFIS:
                self.wifis.pop(next(iter(self.wifis)))
            news["wifis"] = {name: rank}
            self._told_wifi = ""
            return []
        if rank == best:
            self._told_wifi = ""
            return []
        if self._told_wifi == name:
            return []  # told already for this stay
        self._told_wifi = name
        words = f"{RANK_WORDS[rank]}, was {RANK_WORDS[best]}"
        extra = {"wifi": name, "before": RANK_WORDS[best], "after": RANK_WORDS[rank]}
        return [_event(WIFI, "network", now, f"Wi-Fi {name}: protection {words}", **extra)]

    _told_wifi: str = ""

    def _look_authorities(
        self, seen: NetState, now: datetime, news: dict[str, Any]
    ) -> Iterable[Event]:
        if seen.authorities is None:
            return []
        known = self.authorities
        self.authorities = dict(seen.authorities)
        if known is None:
            news["authorities"] = seen.authorities
            return []
        added = {k: v for k, v in seen.authorities.items() if k not in known}
        removed = [k for k in known if k not in seen.authorities]
        if added:
            news["authorities"] = added
        if removed:
            news["removed"] = removed
        return [
            _event(
                AUTHORITY,
                "admin",
                now,
                f"trusted authority added: {name}",
                authority=name,
                thumbprint=print_,
            )
            for print_, name in added.items()
        ]

    def status(self) -> dict[str, Any]:
        return dict(self.latest or {})


def _event(action: str, category: str, now: datetime, words: str, **extra: str) -> Event:
    return Event.model_validate(
        {
            "timestamp": now,
            "log_source": LOG_SOURCE,
            "event": {"action": action, "category": category, "outcome": "success"},
            "raw": f"{now.isoformat()} {words}",
            "extra": extra,
        }
    )
