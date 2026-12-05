# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The response engine: reversible actions, the undo journal and Prohori's self-limit
(ADR-0064, ``docs/ENDPOINT.md#the-response-engine``).

It acts only through :class:`~prohori.endpoint.os.OperatingSystem`; the tests run it on
``FakeOS`` (R8); on Windows it uses :class:`~prohori.endpoint.os.windows.WindowsOS`.
"""

from prohori.endpoint.response.actions import (
    CONTAINMENT,
    DEFAULT_QUARANTINE_DIR,
    DEFAULT_SNAPSHOT_DIR,
    NOT_LOOPBACK,
    PLANS,
    TIMED,
    UNDO,
    Context,
    Plan,
)
from prohori.endpoint.response.engine import (
    BREAKER_RULE,
    DEFAULT_BREAKER_LIMIT,
    DEFAULT_BREAKER_WINDOW,
    Breaker,
    Handled,
    Proposal,
    ResponseEngine,
    Result,
    Status,
    UndoResult,
)
from prohori.endpoint.response.journal import (
    ActionRecord,
    JournalState,
    Phase,
    State,
    UndoReason,
    load_journal,
    replay,
)
from prohori.endpoint.response.targets import RefusedError, protected_by, resolve_process

__all__ = [
    "BREAKER_RULE",
    "CONTAINMENT",
    "DEFAULT_BREAKER_LIMIT",
    "DEFAULT_BREAKER_WINDOW",
    "DEFAULT_QUARANTINE_DIR",
    "DEFAULT_SNAPSHOT_DIR",
    "NOT_LOOPBACK",
    "PLANS",
    "TIMED",
    "UNDO",
    "ActionRecord",
    "Breaker",
    "Context",
    "Handled",
    "JournalState",
    "Phase",
    "Plan",
    "Proposal",
    "RefusedError",
    "ResponseEngine",
    "Result",
    "State",
    "Status",
    "UndoReason",
    "UndoResult",
    "load_journal",
    "protected_by",
    "replay",
    "resolve_process",
]
