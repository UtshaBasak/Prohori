# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Prohori: finds attacks in logs and on a PC, and explains them.

As a library (docs/LIBRARY.md), the names below are for you and stay the same within a major
version. They are loaded when they are first used, so that ``import prohori`` costs nothing.
"""

from importlib import import_module
from typing import TYPE_CHECKING

from prohori.version import __version__

if TYPE_CHECKING:
    from prohori.enrich import EnrichmentReport
    from prohori.library import (
        LogCheck,
        ProhoriError,
        check_log,
        find_alerts,
        load_rules,
        look_up,
        make_report,
        read_log,
    )
    from prohori.schema import Alert, Confidence, Event, Incident, Severity

#: Where each name lives.
_PLACES = {
    "Alert": "prohori.schema",
    "Confidence": "prohori.schema",
    "EnrichmentReport": "prohori.enrich",
    "Event": "prohori.schema",
    "Incident": "prohori.schema",
    "LogCheck": "prohori.library",
    "ProhoriError": "prohori.library",
    "Severity": "prohori.schema",
    "check_log": "prohori.library",
    "find_alerts": "prohori.library",
    "load_rules": "prohori.library",
    "look_up": "prohori.library",
    "make_report": "prohori.library",
    "read_log": "prohori.library",
}

__all__ = [
    "Alert",
    "Confidence",
    "EnrichmentReport",
    "Event",
    "Incident",
    "LogCheck",
    "ProhoriError",
    "Severity",
    "__version__",
    "check_log",
    "find_alerts",
    "load_rules",
    "look_up",
    "make_report",
    "read_log",
]


def __getattr__(name: str) -> object:
    if name not in _PLACES:
        raise AttributeError(f"module 'prohori' has no attribute {name!r}")
    found = getattr(import_module(_PLACES[name]), name)
    globals()[name] = found
    return found


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})
