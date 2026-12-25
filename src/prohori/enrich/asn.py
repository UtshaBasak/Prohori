# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Notes on each event whose network its address belongs to, before the rules run (step 94a).

A network here is an *autonomous system*: a provider, a university, a large company. The number
comes from a GeoLite2 file on this computer; no address is sent anywhere. Rules can then count by
``source.asn``, for example guesses that come from many addresses of one rented-server provider.

No built-in rule does. In many countries a few providers carry nearly all customers, so a count
that is odd for one provider is an ordinary morning for another. Only who knows the site can say.
"""

import ipaddress
from collections.abc import Callable, Iterable, Iterator
from functools import lru_cache
from pathlib import Path

from prohori.enrich.addresses import IPAddress
from prohori.enrich.geolite import GeoLiteProvider
from prohori.schema import Event

#: Addresses remembered: an attack comes from the same ones again and again.
KEPT = 50_000


def with_networks(
    events: Iterable[Event], number_of: Callable[[IPAddress], int | None]
) -> Iterator[Event]:
    """``events``, each public address with the number of its network where that is known."""
    known = lru_cache(maxsize=KEPT)(number_of)
    for event in events:
        address = event.source.ip
        if address is None or event.source.asn is not None or not address.is_global:
            yield event
            continue
        number = known(ipaddress.ip_address(str(address)))
        if number is None:
            yield event
        else:
            source = event.source.model_copy(update={"asn": number})
            yield event.model_copy(update={"source": source})


def from_file(path: Path) -> Callable[[IPAddress], int | None]:
    """Looks numbers up in a GeoLite2 ASN file. Raises ``ProviderError`` when it is not there."""
    provider = GeoLiteProvider(asn_db=path)

    def number_of(address: IPAddress) -> int | None:
        found = provider.lookup(address)
        number = found.get("asn") if found else None
        return number if isinstance(number, int) else None

    return number_of
