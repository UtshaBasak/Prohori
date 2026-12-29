# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the administrator's steps do alike on Windows and Linux: undo containment through the
service or on its journal, tell what is still recorded, and pass requests on.

The part that installs, starts and removes differs: :mod:`prohori.endpoint.service.installer` and
:mod:`prohori.endpoint.service.linux`.
"""

import contextlib
import time
from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

from prohori.endpoint.os import OperatingSystem, ProcessRef
from prohori.endpoint.service.layout import Layout
from prohori.endpoint.service.protocol import Response
from prohori.version import __version__

#: How long a security fix may take.
FIX_TIMEOUT = 15 * 60
#: How long an updated service may take until it answers.
ANSWER_SECONDS = 60.0


class Sender(Protocol):
    """Sends one command to the running service."""

    def send(self, cmd: str, **args: object) -> Response:
        """The service's answer."""


class CommonControl(ABC):
    layout: Layout

    @abstractmethod
    def client(self) -> Sender:
        """A client for the running service."""

    @abstractmethod
    def machine(self) -> OperatingSystem:
        """This PC, for undoing without the service."""

    def alone(self) -> contextlib.AbstractContextManager[None]:
        """Only Windows has a prompt that somebody may answer twice."""
        return contextlib.nullcontext()

    def answers(self, *, any_version: bool = False) -> bool:
        deadline = time.monotonic() + ANSWER_SECONDS
        while time.monotonic() < deadline:
            with contextlib.suppress(Exception):  # not there yet, or not ready
                answer = self.client().send("ping")
                if answer.ok:
                    version = (answer.result or {}).get("version")
                    return any_version or bool(version == __version__)
            time.sleep(0.5)
        return False

    # Only Windows has a build of its own to put in place; elsewhere the package is updated.

    def place(self, source: Path) -> str:
        raise NotImplementedError

    def point(self, command_line: str) -> None:
        raise NotImplementedError

    def halt(self) -> None:
        raise NotImplementedError

    def clear(self, keep: str) -> None:
        raise NotImplementedError

    def release_containment(self, *, running: bool) -> list[dict[str, Any]]:
        if running:
            answer = self.client().send("release_all", only="containment")
            if not answer.ok:
                return [{"id": "service", "ok": False, "detail": answer.message}]
            return list(answer.result or [])
        return self._release_directly()

    def _release_directly(self) -> list[dict[str, Any]]:
        from prohori.endpoint.audit import AuditLog, FileKeyStore
        from prohori.endpoint.response import ResponseEngine

        if not self.layout.audit_dir.is_dir():
            return []
        machine = self.machine()
        with AuditLog(
            self.layout.audit_dir,
            clock=machine.now,
            keys=FileKeyStore(self.layout.key_file),
            copy_dir=self.layout.checkpoint_dir,
            lock_file=self.layout.audit_lock,
        ) as audit:
            engine = ResponseEngine(
                machine,
                audit,
                quarantine_dir=str(self.layout.quarantine_dir),
                snapshot_dir=str(self.layout.snapshot_dir),
            )
            left = _agent_rules_removed(machine)
            return [
                {"id": r.record.id, "action": r.record.action, "ok": r.ok, "detail": r.detail}
                for r in engine.release_containment()
            ] + left

    def hand_out(self, run_id: str, user_sid: str) -> int:
        msg = f"run {run_id} for {user_sid}: on this system it is done in a terminal"
        raise NotImplementedError(msg)

    def remediation_in_effect(self) -> list[dict[str, Any]]:
        from prohori.endpoint.response import CONTAINMENT, load_journal

        if not self.layout.audit_dir.is_dir():
            return []
        from prohori.endpoint.audit import read_records
        from prohori.endpoint.checkup.fixes import Journal

        journal = load_journal(self.layout.audit_dir)
        found = [
            a.as_dict()
            for a in journal.actions.values()
            if a.in_effect and a.action not in CONTAINMENT
        ]
        fixes = Journal.replay(read_records(self.layout.audit_dir))
        return found + [{**a.as_dict(), "action": f"fix {a.fix}"} for a in fixes.in_effect()]

    # ------------------------------------------------------------------ fixes (step 47b)

    def checkup_fix(self, fix_id: str, *, undo: bool) -> dict[str, Any]:
        client = self.client()
        answer = client.send("checkup_fix", id=fix_id, undo=undo)
        if not answer.ok:
            return {"ok": False, "detail": answer.message}
        number = (answer.result or {}).get("job")
        deadline = time.monotonic() + FIX_TIMEOUT
        while time.monotonic() < deadline:
            time.sleep(0.5)
            status = client.send("checkup_fixes")
            if not status.ok:
                return {"ok": False, "detail": status.message}
            job = next((j for j in status.result["jobs"] if j["job"] == number), None)
            if job is None:
                return {"ok": False, "detail": "the service no longer knows the job"}
            if not job["running"]:
                return dict(job["result"] or {"ok": False, "detail": "no result"})
        return {"ok": False, "detail": "the fix did not finish in time"}

    # ------------------------------------------------------------------ acting at once (step 61b)

    def contain(self, what: str, processes: Sequence[ProcessRef]) -> list[dict[str, Any]]:
        named = [{"pid": p.pid, "started": p.started.isoformat()} for p in processes]
        return self.request("contain", what=what, processes=named)

    def undo(self, action_id: str) -> list[dict[str, Any]]:
        return self.request("undo", id=action_id)

    def request(self, cmd: str, **args: object) -> list[dict[str, Any]]:
        answer = self.client().send(cmd, **args)
        if not answer.ok:
            return [{"ok": False, "detail": answer.message}]
        if isinstance(answer.result, dict):  # one answer about the service itself
            problems = answer.result.get("problems") or []
            return [{"ok": not problems, "detail": "; ".join(str(p) for p in problems)}]
        return list(answer.result or [])


def _agent_rules_removed(machine: OperatingSystem) -> list[dict[str, Any]]:
    """Remove the agents' firewall rules (step 53d) the service would have removed, had it been
    running: they are not in the response journal."""
    from prohori.endpoint.attribution.firewall import remove_left_rules
    from prohori.endpoint.os import OSActionError

    try:
        removed = remove_left_rules(machine)
    except OSActionError as error:
        return [{"id": "agent-firewall", "ok": False, "detail": str(error)[:300]}]
    if not removed:
        return []
    return [{"id": "agent-firewall", "ok": True, "detail": f"removed {removed} agent rules"}]
