# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Offline threat-intel blocklists: downloaded on request, stored with their dates, read offline.

``prohori intel update`` is the only command that downloads; enrichment reads the stored lists
through the ``intel`` provider (:mod:`prohori.enrich.intel`). See ``docs/ENRICHMENT.md`` and
ADR-0049.
"""

from prohori.intel.catalogue import BUILTIN, ListSource
from prohori.intel.formats import ListFormatError, ListType, ParsedList
from prohori.intel.store import IntelStore, IntelStoreError, ListMeta, Match
from prohori.intel.update import UpdateResult, import_list, update_list, update_lists

__all__ = [
    "BUILTIN",
    "IntelStore",
    "IntelStoreError",
    "ListFormatError",
    "ListMeta",
    "ListSource",
    "ListType",
    "Match",
    "ParsedList",
    "UpdateResult",
    "import_list",
    "update_list",
    "update_lists",
]
