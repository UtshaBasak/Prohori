# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Approximate locations of IP addresses from local data only, for comparing sign-ins.

The incident builder compares where an account's sign-ins came from (impossible travel, a new
country or network). It asks local providers only (GeoLite2 files, the bundled offline data):
an account's earlier addresses are never sent to an online service. Coordinates are used for
distances and never shown; GeoLite2 data must not be used to locate a person or a household.
"""

import math
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from prohori.enrich.addresses import IPAddress

#: Mean Earth radius used for great-circle distances.
EARTH_RADIUS_KM = 6371.0088


@dataclass(frozen=True, slots=True)
class Location:
    """Where an address probably is. Any part may be unknown."""

    latitude: float | None = None
    longitude: float | None = None
    #: The radius around the point the address is likely to be within, in km.
    accuracy_km: float | None = None
    country: str | None = None
    asn: int | None = None

    @property
    def has_point(self) -> bool:
        return self.latitude is not None and self.longitude is not None


@runtime_checkable
class Locator(Protocol):
    """A provider that can place an address without leaving the machine."""

    def locate(self, address: IPAddress) -> Location | None:
        """The address's approximate location, or ``None`` if the data has none."""


def distance_km(a: Location, b: Location) -> float:
    """Great-circle (haversine) distance between two located points, in km.

    Raises:
        ValueError: if either location has no coordinates.
    """
    if a.latitude is None or a.longitude is None or b.latitude is None or b.longitude is None:
        raise ValueError("both locations need coordinates")
    lat1, lon1, lat2, lon2 = map(math.radians, (a.latitude, a.longitude, b.latitude, b.longitude))
    h = (
        math.sin((lat2 - lat1) / 2) ** 2
        + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    )
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(h)))
