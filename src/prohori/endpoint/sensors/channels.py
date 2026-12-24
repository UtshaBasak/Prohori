# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Windows event channels Prohori reads live, and which events of each (step 46).

Each channel has an XPath query that selects only the events :mod:`prohori.parsers.windows`
maps, so Windows filters the rest before they reach Prohori. Sysmon is read whole: its own
configuration decides which events exist.

The event ids come from the mapping itself (:data:`~prohori.parsers.windows.OTHER_EVENTS`,
:data:`~prohori.parsers.windows.SUPPORTED_EVENT_IDS`, the Sysmon table), so a new mapped event
is read without a second list to keep in step.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from prohori.parsers.sysmon import SYSMON_PROVIDER
from prohori.parsers.windows import (
    DEFENDER_CHANNEL,
    OTHER_EVENTS,
    POWERSHELL7_CHANNEL,
    POWERSHELL_CHANNEL,
    PROVIDER_CHANNELS,
    SESSION_CHANNEL,
    SUPPORTED_EVENT_IDS,
    SYSTEM_CHANNEL,
    TASK_CHANNEL,
    WMI_CHANNEL,
)

SYSMON_CHANNEL = f"{SYSMON_PROVIDER}/Operational"
SECURITY_CHANNEL = "Security"
#: Security events Prohori reads: every mapped one (1102, a cleared Security log, included).
SECURITY_EVENT_IDS = frozenset(SUPPORTED_EVENT_IDS)
#: Most event ids in one query. Windows refuses long XPath queries ("the specified query is
#: invalid"); the live test runs every query below on a Windows runner.
MAX_IDS_PER_QUERY = 20


@dataclass(frozen=True)
class Channel:
    """One event channel to subscribe to."""

    name: str
    #: The XPath query (``*`` for every event of the channel).
    query: str
    #: What the channel adds, in plain words (shown when it cannot be read).
    covers: str
    #: Whether Windows has this channel on every supported PC (Sysmon and Defender may be
    #: missing; that is a gap to report, not an error).
    always_present: bool = True


def event_query(event_ids: Iterable[int]) -> str:
    """An XPath query selecting the given event ids."""
    ids = sorted(set(event_ids))
    if not ids:
        msg = "a channel query needs at least one event id"
        raise ValueError(msg)
    if len(ids) > MAX_IDS_PER_QUERY:
        msg = f"{len(ids)} event ids in one query; at most {MAX_IDS_PER_QUERY}"
        raise ValueError(msg)
    chain = " or ".join(f"EventID={number}" for number in ids)
    return f"*[System[({chain})]]"


def _other_ids(channel: str) -> list[int]:
    return [
        number
        for (provider, number) in OTHER_EVENTS
        if PROVIDER_CHANNELS[provider] == channel.lower()
    ]


CHANNELS: tuple[Channel, ...] = (
    Channel(
        SYSMON_CHANNEL,
        "*",
        "process starts with hashes, network connections, DNS lookups, file and registry changes",
        always_present=False,
    ),
    Channel(
        SECURITY_CHANNEL,
        event_query(SECURITY_EVENT_IDS),
        "sign-ins, account changes, process starts (4688) and object access (4663)",
    ),
    Channel(
        POWERSHELL_CHANNEL,
        event_query(n for n in _other_ids(POWERSHELL_CHANNEL) if n == 4104),
        "PowerShell script blocks (4104)",
    ),
    Channel(
        POWERSHELL7_CHANNEL,
        event_query(n for n in _other_ids(POWERSHELL7_CHANNEL) if n == 4104),
        "script blocks of PowerShell 7 (4104)",
        always_present=False,
    ),
    Channel(
        TASK_CHANNEL,
        event_query(_other_ids(TASK_CHANNEL)),
        "scheduled tasks created, changed or deleted",
    ),
    Channel(
        DEFENDER_CHANNEL,
        event_query(_other_ids(DEFENDER_CHANNEL)),
        "Microsoft Defender detections and protection changes",
        always_present=False,
    ),
    Channel(
        SYSTEM_CHANNEL,
        event_query(_other_ids(SYSTEM_CHANNEL)),
        "new services, cleared logs, start-up, shutdown, sleep and wake",
    ),
)

#: Logs only ``prohori check-pc`` reads (step 84b). The service compares WMI subscriptions and the
#: Remote Desktop switch themselves.
HISTORY_CHANNELS: tuple[Channel, ...] = (
    Channel(
        WMI_CHANNEL,
        event_query(_other_ids(WMI_CHANNEL)),
        "commands bound to an event of Windows (WMI)",
    ),
    Channel(
        SESSION_CHANNEL,
        event_query(_other_ids(SESSION_CHANNEL)),
        "who used this PC through Remote Desktop",
    ),
)
