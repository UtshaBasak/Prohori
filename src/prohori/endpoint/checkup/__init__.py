# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The security checkup (step 47; Linux and macOS: step 77): which protections are on.

:mod:`.model` holds the facts and results, :mod:`.checks` the checks (pure, tested on every OS),
:mod:`.collect` turns Windows' answers into facts, and :mod:`.windows` reads them (Windows only,
read-only). See ADR-0071.
"""

from prohori.endpoint.checkup.check import Check
from prohori.endpoint.checkup.checks import (
    CHECK_IDS,
    CHECKS,
    checks_for,
    registry_values,
    run_checks,
)
from prohori.endpoint.checkup.model import (
    STATUS_LABELS,
    Area,
    Facts,
    Reason,
    Result,
    Risk,
    Status,
    System,
    Unreadable,
    WindowsVersion,
    attention_order,
)

__all__ = [
    "CHECKS",
    "CHECK_IDS",
    "STATUS_LABELS",
    "Area",
    "Check",
    "Facts",
    "Reason",
    "Result",
    "Risk",
    "Status",
    "System",
    "Unreadable",
    "WindowsVersion",
    "attention_order",
    "checks_for",
    "registry_values",
    "run_checks",
]
