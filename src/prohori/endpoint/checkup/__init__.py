# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The security checkup (step 47): which Windows protections are on, in plain words.

:mod:`.model` holds the facts and results, :mod:`.checks` the checks (pure, tested on every OS),
:mod:`.collect` turns Windows' answers into facts, and :mod:`.windows` reads them (Windows only,
read-only). See ADR-0071.
"""

from prohori.endpoint.checkup.checks import CHECK_IDS, CHECKS, Check, registry_values, run_checks
from prohori.endpoint.checkup.model import (
    STATUS_LABELS,
    Area,
    Facts,
    Reason,
    Result,
    Risk,
    Status,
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
    "Unreadable",
    "WindowsVersion",
    "attention_order",
    "registry_values",
    "run_checks",
]
