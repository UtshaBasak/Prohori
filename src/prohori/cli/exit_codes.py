# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Process exit codes shared by all commands."""

from enum import IntEnum


class ExitCode(IntEnum):
    """Exit codes. ``2`` is also what Typer uses for usage errors."""

    OK = 0
    NO_EVENTS = 1
    INVALID_RULES = 1  # alias: the same code, named for the rules commands
    REDACTION_FAILED = 1  # alias: a redacted report would still contain personal data
    UPDATE_FAILED = 1  # alias: a list could not be downloaded; the earlier one is kept
    NOTIFY_FAILED = 1  # alias: a notification could not be delivered
    AUDIT_BROKEN = 1  # alias: the audit log does not verify
    UNDO_FAILED = 1  # alias: an action could not be undone, or the journal is not trusted
    SERVICE_DOWN = 1  # alias: the Prohori service is not running or cannot be trusted
    SERVICE_FAILED = 1  # alias: installing, starting, stopping or removing it failed
    USAGE = 2
    ALERTS_FOUND = 3
    SIGNS_FOUND = 3  # alias: prohori scan found signs of hidden instructions
    GUARD_REFUSED = 4  # prohori guard exec: the guard refused, or you did not approve
