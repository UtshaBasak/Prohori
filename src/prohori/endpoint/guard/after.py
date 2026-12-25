# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""After a tool call: note that it ran, and what it left behind (step 54a).

Before a call the guard only knows what is asked for. Claude Code runs a hook when a call
finished (``PostToolUse``) or failed (``PostToolUseFailure``), with the same ``tool_use_id``;
it runs none when the user says no. So this is how Prohori learns the answer to a question, and
the only moment to see what a shell command left in the files it changed: later, a difference
could be the user's own work.

What each kept item looks like now goes into the snapshot's manifest
(:meth:`~prohori.endpoint.guard.snapshot.SnapshotStore.seal`), and the outcome into the session
log. A command started in the background is still running, so what it leaves is not recorded.
"""

from collections.abc import Mapping
from typing import Any

from prohori.endpoint.guard import registry
from prohori.endpoint.guard.sessionlog import SessionLog
from prohori.endpoint.guard.snapshot import SnapshotError, SnapshotStore

#: The file tools whose calls are noted, besides the shells (a matcher, as in the settings).
FILE_TOOLS = "Write|Edit|MultiEdit|NotebookEdit"
RESULTS = {"PostToolUse": "ran", "PostToolUseFailure": "failed"}


def note(
    payload: Mapping[str, Any],
    log: SessionLog | None = None,
    snapshots: SnapshotStore | None = None,
) -> None:
    """Record how one call ended. A call the guard did not log is left alone."""
    result = RESULTS.get(str(payload.get("hook_event_name")))
    session, call = payload.get("session_id"), payload.get("tool_use_id")
    if result is None or not isinstance(session, str) or not isinstance(call, str) or not call:
        return
    log = log or SessionLog()
    tool_input = payload.get("tool_input")
    background = isinstance(tool_input, Mapping) and tool_input.get("run_in_background") is True
    if background or payload.get("tool_name") == "Monitor":
        log.finish(session, call, "started" if result == "ran" else result, {})
        return
    snapshot = log.snapshot_of(session, call)
    left: dict[str, str] = {}
    if snapshot is not None:
        store = snapshots or SnapshotStore(registry=registry.system_registry())
        try:
            left = store.seal(snapshot)
        except (SnapshotError, OSError):
            left = {}  # pruned or unreadable: the call still ran
    log.finish(session, call, result, left)
