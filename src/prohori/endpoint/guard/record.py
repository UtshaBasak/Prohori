# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The ``agent`` audit record: what an agent's tool call did, sent to the Prohori service.

The hook runs as the user and cannot write the audit log, which belongs to the service. So for
each tool call that changes something (or that the guard refuses), the hook sends a record over
the service's pipe (the ``agent_record`` command) and the service appends it, signed and
chained, to the audit log. Once there, the agent cannot change it.

A record says what happened without carrying content that could hold secrets: the programs a
command ran, the command line with every secret the scanner finds replaced by
``[REDACTED:kind]`` (cut to 500 characters) and the SHA-256 of the whole original line, and for
each file its SHA-256 before and after and the SHA-256 and size of the diff. The content itself
(the full command, the copies, the diff) stays in the user's snapshot, where
``prohori guard show`` checks it against these hashes.

Without a service (or when it does not answer within a moment) nothing is sent and the call
goes on: the snapshot is still kept.
"""

import hashlib
import importlib
import os
import queue
import re
import threading
from collections.abc import Mapping
from typing import Any

from prohori.endpoint.guard import dlp
from prohori.endpoint.guard.model import Decision, Verdict
from prohori.endpoint.guard.snapshot import Snapshot

#: The service's pipe, as :mod:`prohori.endpoint.service.pipe` names it.
PIPE_FOLDER = "\\\\.\\pipe\\"
PIPE_BASENAME = "prohori-service-v1"
#: How long the hook waits for a busy pipe, and for the whole exchange: a service that does
#: not answer in time (busy, or stuck) is left behind, and the call goes on.
TIMEOUT_MS = 200
DEADLINE_SECONDS = 0.5
COMMAND = "agent_record"

MAX_TEXT = 1024
#: The command, secrets replaced (step 49b), is cut to this many characters.
MAX_COMMAND = 500
MAX_ITEMS = 50
MAX_LIST = 20
_SHA = re.compile(r"^[0-9a-f]{64}$")
_SNAPSHOT_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")
_FIELDS: dict[str, type | tuple[type, ...]] = {
    "session": str,
    "tool": str,
    "verdict": str,
    "checks": list,
    "programs": list,
    "command_sha256": (str, type(None)),
    "command": (str, type(None)),
    "cwd": str,
    "snapshot": (str, type(None)),
    "items": list,
    "not_kept": int,
    "unknown": int,
    "agent": str,
    "hosts": list,
}
#: Fields a hook from an earlier version does not send (step 49b added the command, step 53a
#: the agent and the hosts).
OPTIONAL = frozenset({"command", "agent", "hosts"})
#: A host as the record carries it: a name, an address, or ``?`` (not read).
_HOST = re.compile(r"^(?:\?|[a-z0-9._:-]{1,253})$")
_ITEM_FIELDS: dict[str, type | tuple[type, ...]] = {
    "kind": str,
    "target": str,
    "kept": bool,
    "before": (str, type(None)),
    "after": (str, type(None)),
    "diff_sha256": (str, type(None)),
    "added": int,
    "removed": int,
}


def build(
    *,
    session: str,
    tool: str,
    decision: Decision,
    verdict: Verdict | None = None,
    cwd: str,
    command: str | None,
    programs: list[str],
    snapshot: Snapshot | None,
    agent: str = "",
    hosts: list[str] | None = None,
) -> dict[str, Any]:
    """The record for one tool call; ``verdict`` is the one given to the agent when it differs
    from the decision's (an ask refused because the session skips prompts)."""
    items: list[dict[str, Any]] = []
    for item in snapshot.items[:MAX_ITEMS] if snapshot else []:
        data = item.data
        items.append(
            {
                "kind": item.kind,
                "target": item.target[:MAX_TEXT],
                "kept": item.kept,
                "before": data.get("sha256") or data.get("index_sha256"),
                "after": data.get("after_sha256") or _left(data),
                "diff_sha256": data.get("diff_sha256"),
                "added": int(data.get("added", 0)),
                "removed": int(data.get("removed", 0)),
            }
        )
    checks = list(dict.fromkeys(f.check.value for f in decision.findings))
    record: dict[str, Any] = {
        "session": session[:128],
        "tool": tool[:64],
        "verdict": (verdict or decision.verdict).value,
        "checks": checks[:MAX_LIST],
        "programs": [p[:64] for p in programs[:MAX_LIST]],
        "command_sha256": (
            hashlib.sha256(command.encode("utf-8")).hexdigest() if command is not None else None
        ),
        "command": dlp.redacted_command(command, MAX_COMMAND),
        "cwd": cwd[:MAX_TEXT],
        "snapshot": snapshot.id if snapshot else None,
        "items": items,
        "not_kept": len(snapshot.not_kept) if snapshot else 0,
        "unknown": len(snapshot.unknown) if snapshot else 0,
    }
    # Sent only when there is something to say: a service from before step 53a refuses records
    # with fields it does not know, so the others still reach it.
    kept = [h for h in (hosts or []) if _HOST.match(h)][:MAX_LIST]
    if kept:
        record["hosts"] = kept
        if agent:
            record["agent"] = agent[:64]
    return record


def _left(data: Mapping[str, Any]) -> str | None:
    """The hash of the file an action left, where that was recorded (a rollback's snapshot)."""
    kind, _, sha = str(data.get("left") or "").partition(":")
    return sha if kind == "file" else None


def problem(record: Mapping[str, Any]) -> str | None:
    """Why ``record`` is not a well-formed agent record, or ``None`` (the service checks)."""
    if not set(_FIELDS) - OPTIONAL <= set(record) <= set(_FIELDS):
        return "the record's fields are not the agent record's"
    for name, kind in _FIELDS.items():
        if name not in record:
            continue
        value = record[name]
        if not isinstance(value, kind) or (isinstance(value, bool) and kind is not bool):
            return f"{name} has the wrong type"
    if record["verdict"] not in ("allow", "ask", "deny"):
        return "verdict is not allow, ask or deny"
    for name in ("session", "tool", "cwd"):
        if len(record[name]) > MAX_TEXT:
            return f"{name} is too long"
    for name in ("checks", "programs"):
        values = record[name]
        if len(values) > MAX_LIST or not all(isinstance(v, str) and len(v) <= 64 for v in values):
            return f"{name} must be a short list of short strings"
    if len(record.get("agent", "")) > 64:
        return "agent is too long"
    hosts = record.get("hosts", [])
    if len(hosts) > MAX_LIST or not all(isinstance(h, str) and _HOST.match(h) for h in hosts):
        return "hosts must be a short list of host names"
    if record["command_sha256"] is not None and not _SHA.match(record["command_sha256"]):
        return "command_sha256 is not a SHA-256"
    if record.get("command") is not None and len(record["command"]) > MAX_COMMAND:
        return "command is too long"
    if record["snapshot"] is not None and not _SNAPSHOT_ID.match(record["snapshot"]):
        return "snapshot is not a snapshot id"
    if len(record["items"]) > MAX_ITEMS:
        return "too many items"
    return next((p for p in map(_item_problem, record["items"]) if p), None)


def _item_problem(item: object) -> str | None:
    if not isinstance(item, dict) or set(item) != set(_ITEM_FIELDS):
        return "an item's fields are not an agent record item's"
    for name, kind in _ITEM_FIELDS.items():
        value = item[name]
        if not isinstance(value, kind) or (isinstance(value, bool) and kind is not bool):
            return f"item {name} has the wrong type"
    if len(item["kind"]) > 16 or len(item["target"]) > MAX_TEXT:
        return "an item's kind or target is too long"
    for name in ("before", "after", "diff_sha256"):
        if item[name] is not None and not _SHA.match(item[name]):
            return f"item {name} is not a SHA-256"
    return None


def service_listening() -> bool:
    """Whether the service's pipe exists (listing the pipes connects to nothing)."""
    try:  # outside Windows there is no such folder: OSError
        return PIPE_BASENAME in os.listdir(PIPE_FOLDER)  # noqa: PTH208 - the pipe namespace
    except OSError:
        return False


def send(
    record: Mapping[str, Any], deadline: float = DEADLINE_SECONDS, command: str = COMMAND
) -> bool:
    """Send ``record`` to the service (as ``command``: the agent record by default); whether it
    was recorded within ``deadline`` seconds. Never raises and never waits longer: a record that
    cannot be sent must not hold up the agent's call (the snapshot is kept either way). The
    exchange runs in a daemon thread, which the hook's process leaves behind when it exits."""
    if not service_listening():
        return False
    answers: queue.Queue[bool] = queue.Queue(maxsize=1)
    worker = threading.Thread(target=_exchange, args=(record, answers, command), daemon=True)
    worker.start()
    try:
        return answers.get(timeout=deadline)
    except queue.Empty:
        return False


def _exchange(record: Mapping[str, Any], result: queue.Queue[bool], command: str = COMMAND) -> None:
    try:
        # Loaded only with a service listening (Windows only, so not imported by name).
        pipe = importlib.import_module("prohori.endpoint.service.pipe")
        response = pipe.PipeClient(timeout_ms=TIMEOUT_MS).send(command, **record)
    except Exception:  # best effort; the reason is not the agent's business
        result.put(False)
        return
    result.put(bool(response.ok))
