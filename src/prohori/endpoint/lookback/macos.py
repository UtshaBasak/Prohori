# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Sign-ins and uses of ``sudo`` on a Mac, from its own log (step 92c, ADR-0184). Read-only.

``log show`` prints what macOS keeps, one JSON object on each line. Any program may write to that
log, but not in the name of another: each entry has the path of the program that wrote it, set by
the system. Names that macOS marks as private stay hidden, also for root.
"""

import json
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime

from prohori.endpoint.lookback.linux import COVERS
from prohori.endpoint.lookback.logs import MAX_EVENTS, Coverage
from prohori.endpoint.sensors.hub import ChannelState
from prohori.parsers.base import ParseError
from prohori.parsers.journald import JournaldParser
from prohori.schema import Event

LOG = "/usr/bin/log"
NAME = "macOS log"
#: The programs that are believed, and what the parser knows them as.
PROGRAMS = {
    "/usr/sbin/sshd": "sshd",
    "/usr/libexec/sshd-session": "sshd",
    "/usr/bin/sudo": "sudo",
    "/usr/bin/su": "su",
}


def command(since: datetime) -> list[str]:
    paths = " OR ".join(f'processImagePath == "{path}"' for path in PROGRAMS)
    start = since.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    return [LOG, "show", "--style", "ndjson", "--start", start, "--predicate", paths]


def as_entry(line: str) -> str | None:
    """One line of the log in the form of a journal's entry, or ``None`` for another program's."""
    try:
        told = json.loads(line)
        program = PROGRAMS[told["processImagePath"]]
        moment = datetime.strptime(told["timestamp"], "%Y-%m-%d %H:%M:%S.%f%z")
        message = str(told["eventMessage"])
    except (ValueError, KeyError, TypeError):
        return None
    entry = {
        "__REALTIME_TIMESTAMP": str(int(moment.timestamp() * 10**6)),
        "SYSLOG_IDENTIFIER": program,
        "_PID": str(told.get("processID") or ""),
        "MESSAGE": message,
    }
    return json.dumps(entry)


def read_log(
    since: datetime, run: Callable[[list[str]], tuple[int, str]]
) -> tuple[Coverage, list[tuple[Event, str]]]:
    try:
        code, text = run(command(since))
    except (OSError, subprocess.SubprocessError):
        return Coverage(NAME, COVERS, ChannelState.MISSING), []
    if code != 0:
        return Coverage(NAME, COVERS, ChannelState.DENIED), []
    parser, found = JournaldParser(), []
    for number, line in enumerate(text.splitlines()):
        entry = as_entry(line)
        if entry is None:
            continue
        try:
            event = parser.parse_line(entry, number, NAME)
        except ParseError:
            continue
        if event is not None:
            found.append((event, line))
    found.sort(key=lambda pair: pair[0].timestamp)
    found = found[-MAX_EVENTS:]
    # The log does not say how far back it goes; the first entry found is all that is known.
    oldest = found[0][0].timestamp if found else since.astimezone(UTC)
    return Coverage(NAME, COVERS, ChannelState.READING, oldest, len(found)), found
