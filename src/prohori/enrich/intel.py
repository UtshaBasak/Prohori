# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The ``intel`` provider: IP addresses on the blocklists stored by ``prohori intel update``.

Lookups read the stored lists and never leave the machine, online or offline. A listing is
evidence, not proof: lists contain mistakes and entries that are no longer true.
"""

from datetime import datetime, timedelta
from typing import ClassVar

from prohori.enrich.addresses import IPAddress
from prohori.enrich.provider import Provider, ProviderData, clean_text
from prohori.intel.formats import ListType
from prohori.intel.store import IntelStore

#: Result keys the provider adds (see :data:`prohori.enrich.provider.RESULT_KEYS`).
LISTED_IN = "listed_in"
LIST_AS_OF = "list_as_of"


class IntelProvider(Provider):
    """Answers from the stored IP blocklists."""

    name: ClassVar[str] = "intel"
    external: ClassVar[bool] = False
    note: ClassVar[str] = (
        "Offline blocklists (prohori intel update). A listing is evidence, not proof: lists "
        "contain mistakes and entries that are no longer true."
    )

    def __init__(self, store: IntelStore) -> None:
        super().__init__(ttl=timedelta(0))
        self.store = store
        self._retrieved: datetime | None = None

    @property
    def available(self) -> bool:
        """Whether any IP list is stored."""
        return self.store.has(ListType.IP)

    def lookup(self, address: IPAddress) -> ProviderData | None:
        matches = self.store.lookup_ip(str(address))
        self._retrieved = None
        if not matches:
            return None
        metas = [m.meta for m in matches]
        # The oldest list sets the age: the answer is never presented as newer than its data.
        self._retrieved = min(m.retrieved_at for m in metas)
        credits = [
            f"{m.name}: {m.copyright or m.attribution}"
            for m in metas
            if m.copyright or m.attribution
        ]
        data: ProviderData = {
            LISTED_IN: clean_text(", ".join(m.name for m in metas)),
            "list_category": clean_text("; ".join(f"{m.name}: {m.category}" for m in metas)),
            "list_entry": clean_text("; ".join(f"{m.meta.name}: {m.entry}" for m in matches)),
            LIST_AS_OF: min(m.as_of for m in metas).isoformat(),
        }
        if credits:
            data["list_credit"] = clean_text("; ".join(credits))
        return {k: v for k, v in data.items() if v is not None}

    def retrieved_at(self, now: datetime) -> datetime:
        """When the oldest matching list was downloaded (called right after :meth:`lookup`)."""
        return self._retrieved or now
