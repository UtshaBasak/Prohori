# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The endpoint policy: file format, loader, never-touch list and decision function (ADR-0060).

See ``docs/ENDPOINT.md`` for the format and the safety rules it follows.
"""

from prohori.endpoint.policy.decide import Decision, Outcome, can_restore, decide
from prohori.endpoint.policy.loader import (
    PolicyFileError,
    PolicyWarning,
    load_policy,
    parse_policy,
    policy_warnings,
)
from prohori.endpoint.policy.model import (
    BUILTIN_PROTECTED_PATHS,
    DEFAULT_POLICY,
    Action,
    AllowEntry,
    Mode,
    Playbook,
    Policy,
    Quota,
    Target,
    format_duration,
    parse_duration,
)
from prohori.endpoint.policy.never_touch import (
    NEVER_TOUCH_NAMES,
    NEVER_TOUCH_PIDS,
    never_touch_reason,
    process_key,
)

__all__ = [
    "BUILTIN_PROTECTED_PATHS",
    "DEFAULT_POLICY",
    "NEVER_TOUCH_NAMES",
    "NEVER_TOUCH_PIDS",
    "Action",
    "AllowEntry",
    "Decision",
    "Mode",
    "Outcome",
    "Playbook",
    "Policy",
    "PolicyFileError",
    "PolicyWarning",
    "Quota",
    "Target",
    "can_restore",
    "decide",
    "format_duration",
    "load_policy",
    "never_touch_reason",
    "parse_duration",
    "parse_policy",
    "policy_warnings",
    "process_key",
]
