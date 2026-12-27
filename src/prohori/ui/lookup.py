# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Address lookups for the API, with one :class:`Enricher` over a long time.

An enricher leaves a provider out "for the rest of the run" once its quota is used up. Here a run
can last for days, so it is made anew now and then. The daily budgets are in the cache file and
stay. Lookups go one after another: a provider that must not be asked too often makes them wait.
"""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from prohori.endpoint.content import links
from prohori.enrich import Enricher, EnrichmentReport
from prohori.intel.store import IntelStore

RENEW_AFTER = 15 * 60.0
#: How long a lookup waits for those before it.
PATIENCE = 20.0


class BusyError(Exception):
    """Too many lookups at once."""


@dataclass
class Lookups:
    make: Callable[[], Enricher]
    online: bool = False
    clock: Callable[[], float] = time.monotonic
    patience: float = PATIENCE
    #: The blocklists on this PC, for links.
    lists: IntelStore | None = None
    _enricher: Enricher | None = None
    _made: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def look_up(self, address: str) -> EnrichmentReport:
        """What is known about ``address``.

        Raises:
            ValueError: if it is not an IP address.
            BusyError: if others are still being looked up.
        """
        if not self._lock.acquire(timeout=self.patience):
            raise BusyError
        try:
            if self._enricher is None or self.clock() - self._made > RENEW_AFTER:
                self._close()
                self._enricher = self.make()
                self._made = self.clock()
            return self._enricher.enrich_ip(address)
        finally:
            self._lock.release()

    def look_at(self, link: str) -> links.Report:
        """What is odd about a link. It is not opened, and nobody is asked about it.

        Raises:
            links.LinkError: if it is no address of a page.
        """
        return links.check(link, self.lists)

    def _close(self) -> None:
        if self._enricher is not None:
            self._enricher.close()
            self._enricher = None

    def close(self) -> None:
        with self._lock:
            self._close()
