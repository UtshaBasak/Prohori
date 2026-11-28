# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Per-account baselines: impossible travel, a new country or network, an unusual hour.

Each check compares one successful sign-in with the same account's sign-ins strictly before it
in the input (:class:`prohori.incidents.novelty.Baseline`), so the answer does not depend on
later events, and batch and stream agree. Locations come from local data only (GeoLite2 files or
the bundled offline data, :mod:`prohori.enrich.location`) and are approximate, so the
thresholds are conservative; ``docs/INCIDENTS.md`` states them. Reasons give distances, times,
speeds and country codes, never coordinates or cities.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from prohori.enrich.addresses import is_public, parse_ip
from prohori.enrich.location import Location, distance_km
from prohori.incidents.novelty import Baseline

#: Faster than this between two sign-ins is impossible travel (a long-haul airliner flies at
#: about 900 km/h, and every journey has more than the flight).
MAX_SPEED_KMH = 1000.0
#: Shorter than this, after subtracting both locations' uncertainty, is never travel: city-level
#: geolocation is often wrong by hundreds of kilometres (mobile carriers, national gateways).
MIN_TRAVEL_KM = 500.0
#: Uncertainty assumed for a location whose data gives no accuracy radius.
DEFAULT_ACCURACY_KM = 100.0
#: Earlier sign-ins needed before an hour can be called unusual for an account.
MIN_HOUR_BASELINE = 10
#: Hours either side of a sign-in's hour that count as usual (clock changes, a late evening).
HOUR_WINDOW = 1

Locate = Callable[[str], Location | None]
#: Why an address is left out of the comparisons (an allow-list entry id), or ``None``.
Allowed = Callable[[str, Location | None], str | None]


@dataclass(frozen=True, slots=True)
class Travel:
    """Two successive sign-ins too far apart for the time between them."""

    account: str
    ip: str | None
    from_country: str | None
    to_country: str | None
    distance_km: float
    #: Both locations' uncertainty, subtracted from the distance before the speed is computed.
    uncertainty_km: float
    minutes: float
    #: ``None`` when both sign-ins have the same time.
    speed_kmh: float | None

    @property
    def effective_km(self) -> float:
        return self.distance_km - self.uncertainty_km


@dataclass(frozen=True, slots=True)
class NewPlace:
    """A sign-in from a country (or, in a known country, a network) new for the account."""

    account: str
    ip: str | None
    kind: str  # "country" or "network"
    value: str
    #: The distinct countries or networks of the account's earlier located sign-ins.
    earlier: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class UnusualHour:
    """A sign-in at an hour (UTC) when the account never signed in before."""

    account: str
    ip: str | None
    hour: int
    #: Earlier sign-ins in the baseline, none of them within :data:`HOUR_WINDOW` of ``hour``.
    earlier: int


@dataclass(frozen=True, slots=True)
class BaselineCheck:
    """What the checks found for one sign-in, and what they could not check."""

    travel: Travel | None = None
    new_place: NewPlace | None = None
    unusual_hour: UnusualHour | None = None
    #: The account had earlier sign-ins, and a public address among them could not be located.
    unlocated: bool = False
    #: Allow-list entries that kept an address out of the comparisons.
    allowed: tuple[str, ...] = ()


def _accuracy(location: Location) -> float:
    return location.accuracy_km if location.accuracy_km is not None else DEFAULT_ACCURACY_KM


def _travel(
    baseline: Baseline, here: Location | None, locate: Locate, allowed: Allowed, notes: set[str]
) -> Travel | None:
    previous = baseline.previous
    current = baseline.ip
    if previous is None or current is None:
        return None
    then, before_ip = previous
    if before_ip is None or before_ip == current:
        return None
    there = locate(before_ip)
    for ip, location in ((before_ip, there), (current, here)):
        entry = allowed(ip, location)
        if entry is not None:
            notes.add(entry)
            return None
    if here is None or there is None or not here.has_point or not there.has_point:
        return None
    distance = distance_km(there, here)
    uncertainty = _accuracy(there) + _accuracy(here)
    effective = distance - uncertainty
    if effective < MIN_TRAVEL_KM:
        return None
    minutes = (baseline.timestamp - then).total_seconds() / 60
    speed = effective / (minutes / 60) if minutes > 0 else None
    if speed is not None and speed <= MAX_SPEED_KMH:
        return None
    return Travel(
        account=baseline.account,
        ip=baseline.ip,
        from_country=there.country,
        to_country=here.country,
        distance_km=distance,
        uncertainty_km=uncertainty,
        minutes=minutes,
        speed_kmh=speed,
    )


def _new_place(
    baseline: Baseline, here: Location | None, locate: Locate, allowed: Allowed, notes: set[str]
) -> NewPlace | None:
    """A sign-in from a country, or a network, none of the earlier located sign-ins came from."""
    if baseline.ip is None or here is None:
        return None
    entry = allowed(baseline.ip, here)
    if entry is not None:
        notes.add(entry)
        return None
    countries: set[str] = set()
    networks: set[int] = set()
    for ip in dict.fromkeys(ip for _, ip in baseline.earlier if ip is not None):
        there = locate(ip)
        if there is None or allowed(ip, there) is not None:
            continue
        if there.country:
            countries.add(there.country)
        if there.asn is not None:
            networks.add(there.asn)
    if here.country and countries and here.country not in countries:
        earlier = tuple(sorted(countries))
        return NewPlace(baseline.account, baseline.ip, "country", here.country, earlier)
    if here.asn is not None and networks and here.asn not in networks:
        earlier = tuple(f"AS{n}" for n in sorted(networks))
        return NewPlace(baseline.account, baseline.ip, "network", f"AS{here.asn}", earlier)
    return None


def _unusual_hour(baseline: Baseline) -> UnusualHour | None:
    if len(baseline.earlier) < MIN_HOUR_BASELINE:
        return None
    hour = baseline.timestamp.hour
    for at, _ in baseline.earlier:
        apart = abs(at.hour - hour)
        if min(apart, 24 - apart) <= HOUR_WINDOW:
            return None
    return UnusualHour(baseline.account, baseline.ip, hour, len(baseline.earlier))


def check_baseline(baseline: Baseline, locate: Locate, allowed: Allowed) -> BaselineCheck:
    """Run the three checks for one sign-in (hours are compared in UTC)."""
    if not baseline.earlier:
        return BaselineCheck()
    here = locate(baseline.ip) if baseline.ip is not None else None
    notes: set[str] = set()
    travel = _travel(baseline, here, locate, allowed, notes)
    new_place = _new_place(baseline, here, locate, allowed, notes)
    addresses = dict.fromkeys(ip for ip in (baseline.ip, *(i for _, i in baseline.earlier)) if ip)
    # Private and reserved addresses have no location anywhere: not worth a note.
    unlocated = any(_public(ip) and locate(ip) is None for ip in addresses)
    return BaselineCheck(
        travel=travel,
        new_place=new_place,
        unusual_hour=_unusual_hour(baseline),
        unlocated=unlocated,
        allowed=tuple(sorted(notes)),
    )


def _public(ip: str) -> bool:
    try:
        return is_public(parse_ip(ip))
    except ValueError:
        return False


def summarise(checks: Sequence[BaselineCheck]) -> BaselineCheck:
    """One incident's result: the fastest travel, the first new place and unusual hour."""
    travels = [c.travel for c in checks if c.travel is not None]
    travel = max(
        travels,
        key=lambda t: (t.speed_kmh is None, t.speed_kmh or 0.0, t.distance_km),
        default=None,
    )
    return BaselineCheck(
        travel=travel,
        new_place=next((c.new_place for c in checks if c.new_place is not None), None),
        unusual_hour=next((c.unusual_hour for c in checks if c.unusual_hour is not None), None),
        unlocated=any(c.unlocated for c in checks),
        allowed=tuple(sorted({a for c in checks for a in c.allowed})),
    )
