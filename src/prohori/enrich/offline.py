# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Bundled, synthetic enrichment data for offline runs, tests and demos.

The fixture covers only documentation addresses (RFC 5737 and RFC 3849), which never reach real
providers or the real cache, so fake and real data cannot mix.
"""

import ipaddress
import json
from datetime import datetime, timedelta
from importlib.resources import files
from typing import ClassVar

from prohori.enrich.addresses import IPAddress
from prohori.enrich.location import Location
from prohori.enrich.provider import Provider, ProviderData
from prohori.schema import JsonScalar


class OfflineProvider(Provider):
    """Answers from the bundled fixture ``prohori/enrich/data/offline.json``."""

    name: ClassVar[str] = "offline"
    external: ClassVar[bool] = False
    note: ClassVar[str] = "Synthetic offline fixture for documentation addresses; not real data."

    def __init__(self) -> None:
        super().__init__(ttl=timedelta(0))
        raw = json.loads(files("prohori.enrich").joinpath("data/offline.json").read_text("utf-8"))
        self.retrieved_at_fixed = datetime.fromisoformat(raw["retrieved_at"])
        self._data: dict[str, dict[str, JsonScalar]] = raw["addresses"]
        self._exact: dict[str, Location] = {}
        networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Location]] = []
        for key, value in raw.get("locations", {}).items():
            location = Location(**value)
            if "/" in key:
                networks.append((ipaddress.ip_network(key), location))
            else:
                self._exact[key] = location
        # The most specific network first.
        self._networks = sorted(networks, key=lambda item: -item[0].prefixlen)

    def retrieved_at(self, now: datetime) -> datetime:
        return self.retrieved_at_fixed

    def lookup(self, address: IPAddress) -> ProviderData | None:
        found = self._data.get(str(address))
        return dict(found) if found is not None else None

    def locate(self, address: IPAddress) -> Location | None:
        """The fixture's synthetic location: the exact address, else its network."""
        exact = self._exact.get(str(address))
        if exact is not None:
            return exact
        return next(
            (
                loc
                for net, loc in self._networks
                if net.version == address.version and address in net
            ),
            None,
        )

    def addresses(self) -> list[str]:
        """Return the addresses the fixture knows."""
        return sorted(self._data)
