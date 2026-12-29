# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Times as the clock of this PC shows them. Everything Prohori keeps is in UTC."""

from datetime import UTC, datetime, tzinfo

#: The zone of the pages; ``None`` is the one of this PC. Tests set another.
ZONE: tzinfo | None = None


def here(moment: datetime) -> datetime:
    """A moment without a zone is one of ours, so UTC."""
    known = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    return known.astimezone(ZONE)


def shown(moment: object) -> str:
    """``2026-12-29 22:52``; empty for what is no time."""
    try:
        at = moment if isinstance(moment, datetime) else datetime.fromisoformat(str(moment))
        return f"{here(at):%Y-%m-%d %H:%M}"
    except (ValueError, OverflowError, OSError):
        return ""
