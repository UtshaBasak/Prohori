# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The response engine: carries out policy decisions, records them, and undoes them.

- **Only** ``enforce`` **acts.** An ``ask`` decision becomes a :class:`Proposal` that acts only
  when approved; ``observe`` and ``nothing`` do nothing.
- **Every action is checked again** against the machine as it is now (the process is still the
  one the alert named, it is not on the never-touch list, the file is not in a protected
  folder), journaled with its undo, and only then carried out.
- **Timed actions** (network blocks, isolation, lowered priority) end when their playbook's
  ``ttl`` passes: :meth:`ResponseEngine.expire` undoes them. The service calls it at start and on
  a timer.
- **Prohori limits itself** (R5): more than ``breaker_limit`` enforced actions within
  ``breaker_window`` trip the breaker. From then on ``enforce`` decisions become proposals, a
  ``PRH-SELF-001`` alert is raised, and it stays so, across restarts, until the user resets it.
- **A freeze is tried out at once:** a small program has to start afterwards. If it cannot, the
  rest of the PC waits for what was frozen; it is let go, and not frozen again.
- **A signed program that runs as a service** (another antivirus, a backup, a VPN) is never frozen
  without asking, whatever the policy says.
- **The journal is only trusted when the audit log checks out.** At start the log is verified;
  if it is broken, the actions it lists are not acted on (not undone, not expired), and
  :attr:`ResponseEngine.journal_problems` says why.
"""

import contextlib
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from prohori.endpoint.attribution import ROOT_FIELD, Attribution
from prohori.endpoint.audit import AuditError, AuditLog, read_records, verify
from prohori.endpoint.os import OperatingSystem, OSActionError
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.pathstyle import path_key
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import DEFAULT_POLICY, Action, Outcome, Policy, Target
from prohori.endpoint.policy.never_touch import runs_what_others_wrote
from prohori.endpoint.policy.templates import honest_too, level_of
from prohori.endpoint.response.actions import (
    CONTAINMENT,
    DEFAULT_QUARANTINE_DIR,
    DEFAULT_SNAPSHOT_DIR,
    PLANS,
    TIMED,
    UNDO,
    Context,
    frozen_refs,
)
from prohori.endpoint.response.journal import (
    ActionRecord,
    JournalState,
    Phase,
    State,
    UndoReason,
    format_time,
    replay,
)
from prohori.endpoint.response.targets import RefusedError
from prohori.schema import Alert, Severity

DEFAULT_BREAKER_LIMIT = 10
DEFAULT_BREAKER_WINDOW = timedelta(minutes=1)
#: The rule id of the alert Prohori raises about itself when the breaker trips.
BREAKER_RULE = "PRH-SELF-001"
#: How long an approved proposal's timed action lasts when its playbook is unknown.
DEFAULT_TTL = timedelta(minutes=15)
_RANK = {severity: rank for rank, severity in enumerate(Severity)}
#: Actions that make a program stand still.
FREEZES = frozenset(
    {Action.SUSPEND_PROCESS, Action.SUSPEND_PROCESS_TREE, Action.SUSPEND_AGENT_TREE}
)
#: Actions that keep a program from working.
HOLDS = frozenset(
    {Action.SUSPEND_PROCESS, Action.SUSPEND_PROCESS_TREE, Action.BLOCK_PROCESS_NETWORK}
)
#: Signs that are enough also against a signed program.
SURE = frozenset({"PRH-RANSOM-001", "PRH-RANSOM-002", "PRH-RANSOM-005", "PRH-STORY-001"})
#: Seconds in which a small program has to start and end after a freeze. It takes a tenth of one.
WELL_WITHIN = 8.0
STANDS_STILL = "the PC stood still after it, so it was let go again at once"


#: How long a question waits. Later the program has mostly ended, and cutting the PC off for
#: something of yesterday helps nobody.
PROPOSAL_LIFE = timedelta(hours=12)
#: Most questions kept; the least serious go first.
MAX_PROPOSALS = 100
#: What a question is about, the first an alert names.
_SHOWN = ("process.executable", "process.name", "file.path", "destination.ip", "source.ip")


class Status(StrEnum):
    DONE = "done"
    FAILED = "failed"
    REFUSED = "refused"
    PROPOSED = "proposed"
    #: Already done for this agent's process tree; nothing was journaled or counted.
    SKIPPED = "skipped"


@dataclass(frozen=True)
class Result:
    """What happened to one action of a decision."""

    action: Action
    status: Status
    #: The journal id (``act-<seq>``), or the proposal id for a proposal.
    id: str
    detail: str


@dataclass(frozen=True)
class Proposal:
    """An action waiting for the user's approval (``ask``)."""

    id: str
    alert: Alert
    action: Action
    ttl: timedelta
    asked: datetime

    def as_dict(self) -> dict[str, object]:
        about = self.alert.entities.get
        return {
            "id": self.id,
            "action": self.action.value,
            "rule": self.alert.detector_id,
            "title": self.alert.title,
            "severity": self.alert.severity.value,
            "target": next((v for f in _SHOWN if (v := about(f, "").strip())), ""),
            "asked": format_time(self.asked),
            "until": format_time(self.asked + PROPOSAL_LIFE),
        }


@dataclass(frozen=True)
class Handled:
    results: tuple[Result, ...]
    #: Alerts Prohori raises about itself (the breaker tripping).
    raised: tuple[Alert, ...] = ()


@dataclass(frozen=True)
class UndoResult:
    record: ActionRecord
    ok: bool
    detail: str


@dataclass
class Breaker:
    """Counts enforced actions in a sliding window; trips when there are too many (R5)."""

    limit: int = DEFAULT_BREAKER_LIMIT
    window: timedelta = DEFAULT_BREAKER_WINDOW
    tripped: bool = False
    times: list[datetime] = field(default_factory=list)

    def admit(self, now: datetime) -> bool:
        """Count one more action now, or trip and refuse it."""
        if self.tripped:
            return False
        self.times = [t for t in self.times if now - t < self.window]
        if len(self.times) >= self.limit:
            self.tripped = True
            return False
        self.times.append(now)
        return True

    def take_back(self) -> None:
        """The last one admitted was not carried out."""
        if self.times:
            self.times.pop()


class ResponseEngine:
    """Carries out decisions on ``machine`` and records everything in ``audit``."""

    def __init__(
        self,
        machine: OperatingSystem,
        audit: AuditLog,
        policy: Policy = DEFAULT_POLICY,
        *,
        quarantine_dir: str = DEFAULT_QUARANTINE_DIR,
        snapshot_dir: str = DEFAULT_SNAPSHOT_DIR,
        own_pids: frozenset[int] = frozenset(),
        breaker_limit: int = DEFAULT_BREAKER_LIMIT,
        breaker_window: timedelta = DEFAULT_BREAKER_WINDOW,
        attribution: Attribution | None = None,
        signature: Callable[[str], Signature] | None = None,
    ) -> None:
        if breaker_limit < 1:
            msg = "breaker_limit must be at least 1"
            raise ValueError(msg)
        self.machine = machine
        self.audit = audit
        self.context = Context(machine, policy, quarantine_dir, snapshot_dir, own_pids, attribution)
        self.breaker = Breaker(breaker_limit, breaker_window)
        self.proposals: dict[str, Proposal] = {}
        self.signature = signature
        #: Programs the PC turned out to wait for, as :func:`path_key` writes them.
        self.waited_for: set[str] = set()
        #: The process each action was about; and what the user let go: rule, number and start.
        self._about: dict[str, tuple[tuple[str, str], ...]] = {}
        self._let_go: set[tuple[str, str, str]] = set()
        #: (action, agent tree) -> (journal id, files the tree had deleted then)
        self._agent_done: dict[tuple[Action, str], tuple[str, int]] = {}
        #: The alert each tree's files were put back for, to put back late deletes too.
        self._restored_for: dict[str, tuple[Alert, timedelta]] = {}
        report = verify(audit.directory, key=audit.key, copy_dir=audit.copy_dir)
        #: Why the journal in the audit log is not trusted (empty: it is).
        self.journal_problems = tuple(p.message for p in report.problems)
        journal = replay(read_records(audit.directory)) if report.ok else JournalState()
        self.actions: dict[str, ActionRecord] = journal.actions
        self.breaker.tripped = journal.breaker_tripped

    # ------------------------------------------------------------------ deciding

    def handle(self, response: Response) -> Handled:
        """Carry out (``enforce``) or propose (``ask``) a decision's actions."""
        decision, alert = response.decision, response.alert
        if decision.outcome not in {Outcome.ASK, Outcome.ENFORCE}:
            return Handled(())
        ttl = decision.playbook.ttl if decision.playbook is not None else DEFAULT_TTL
        results: list[Result] = []
        raised: list[Alert] = []
        for action in decision.actions:
            if action is Action.ALERT:
                continue  # the alert itself is the notification
            repeat = self._repeat(alert, action)
            if repeat is not None:
                results.append(Result(action, Status.SKIPPED, "", repeat))
                continue
            if (
                decision.outcome is Outcome.ASK
                or self.breaker.tripped
                or (action in FREEZES and self._program(alert) in self.waited_for)
                or (action in HOLDS and (self._was_let_go(alert) or self._to_be_asked(alert)))
            ):
                results.append(self._propose(alert, action, ttl))
                continue
            if not self.breaker.admit(self.machine.now()):
                raised.append(self._trip(alert))
                results.append(self._propose(alert, action, ttl))
                continue
            result = self._execute(alert, action, ttl, approved=False)
            if result.status in (Status.REFUSED, Status.SKIPPED):
                # Nothing was done. If that counted, programs that end at once could use up the
                # limit, and with it switch Prohori's own answers off.
                self.breaker.take_back()
            self._note_agent_action(alert, action, result, ttl)
            results.append(result)
        return Handled(tuple(results), tuple(raised))

    @staticmethod
    def _program(alert: Alert) -> str:
        return path_key(alert.entities.get("process.executable", ""))

    def _was_let_go(self, alert: Alert) -> bool:
        """The user already let this very process go after the same rule: holding it again at its
        next event would be a fight against the user. Another start is judged anew."""
        pid = alert.entities.get("process.pid", "").strip()
        if not any((rule, number) == (alert.detector_id, pid) for rule, number, _ in self._let_go):
            return False
        entry = self.machine.process(int(pid))
        return entry is not None and (
            (alert.detector_id, pid, entry.ref.started.isoformat()) in self._let_go
        )

    def _to_be_asked(self, alert: Alert) -> bool:
        return self._vouched_for(alert) or self._only_honest_signs(alert)

    def _only_honest_signs(self, alert: Alert) -> bool:
        """Under the ready-made levels: whether every sign of a story is one that honest programs
        give as well. Three of those together are no proof; one that they do not give is needed."""
        rules = alert.entities.get("extra.sign_rules", "")
        if not rules or level_of(self.context.policy) is None:
            return False
        return all(honest_too(rule) for rule in rules.split(", "))

    def _vouched_for(self, alert: Alert) -> bool:
        """Whether the user is asked first, because somebody vouches for the program with a
        signature. Always for a service of Windows (another antivirus, a backup, a VPN: much may
        wait for one). Under the ready-made levels for every other program too, unless it runs
        what somebody else wrote or the signs are of the few that no honest program gives."""
        pid = alert.entities.get("process.pid", "").strip()
        if self.signature is None or not pid.isdigit():
            return False
        try:
            entry = self.machine.process(int(pid))
            above = self.machine.process(entry.parent_pid or 0) if entry is not None else None
            if entry is None or entry.executable is None:
                return False
            service = above is not None and above.name.casefold() == "services.exe"
            sure = alert.detector_id in SURE or level_of(self.context.policy) is None
            names = (entry.executable, *self.machine.made_as(entry.executable))  # renamed, too
            if not service and (sure or any(map(runs_what_others_wrote, names))):
                return False
            return self.signature(entry.executable) is Signature.VALID
        except (OSError, OSActionError):
            return False

    def _deleted(self, key: str) -> int:
        attribution = self.context.attribution
        root = attribution.root_named(key) if attribution is not None else None
        return root.deleted_total if root is not None else 0

    def _repeat(self, alert: Alert, action: Action) -> str | None:
        """Why an action on an agent's tree is not needed again: every burst of deletes raises
        its own alert, and a frozen tree or files already put back need nothing more."""
        if action.target is not Target.AGENT:
            return None
        key = alert.entities.get(f"extra.{ROOT_FIELD}", "").strip()
        for proposal in self.proposals.values():
            if proposal.action is action and (
                proposal.alert.entities.get(f"extra.{ROOT_FIELD}", "").strip() == key
            ):
                return f"already waiting for your approval ({proposal.id})"
        done = self._agent_done.get((action, key))
        if done is None:
            return None
        action_id, deleted = done
        if action is Action.SUSPEND_AGENT_TREE:
            record = self.actions.get(action_id)
            if record is not None and record.in_effect:
                return f"the tree is frozen already ({action_id})"
            return None
        if self._deleted(key) == deleted:
            return f"no file deleted since {action_id} put files back"
        return None

    def _held_by(self, undo: dict[str, Any] | None) -> str | None:
        """The action that holds this very process now. Windows counts how often a process was
        suspended, so holding it twice would keep it frozen after the user's undo."""
        if undo is None or undo.get("kind") != "resume":
            return None
        wanted = (undo.get("pid"), undo.get("started"))
        for record in self.in_effect():
            held = record.undo or {}
            if held == undo:
                return record.id
            if held.get("kind") == "resume_tree" and any(
                (p.get("pid"), p.get("started")) == wanted for p in frozen_refs(self.context, held)
            ):
                return record.id
        return None

    def _note_agent_action(
        self, alert: Alert, action: Action, result: Result, ttl: timedelta = DEFAULT_TTL
    ) -> None:
        if action.target is Target.AGENT and result.status is Status.DONE:
            key = alert.entities.get(f"extra.{ROOT_FIELD}", "").strip()
            self._agent_done[action, key] = (result.id, self._deleted(key))
            if action is Action.RESTORE_AGENT_FILES:
                self._restored_for[key] = (alert, ttl)

    def restore_late_deletes(self) -> list[Result]:
        """Put back files a frozen tree deleted whose events came after the last restore.

        The sensors report deletes up to a second or two late, so a tree frozen on its first
        alert has often deleted more by then, too few for another alert. Only while the tree's
        freeze is in effect: a running agent's later deletes wait for their own alert.
        """
        results: list[Result] = []
        for key, (alert, ttl) in list(self._restored_for.items()):
            frozen = self._agent_done.get((Action.SUSPEND_AGENT_TREE, key))
            record = self.actions.get(frozen[0]) if frozen else None
            if record is None or not record.in_effect:
                continue
            if self._repeat(alert, Action.RESTORE_AGENT_FILES) is not None:
                continue
            if self.breaker.tripped or not self.breaker.admit(self.machine.now()):
                continue
            result = self._execute(alert, Action.RESTORE_AGENT_FILES, ttl, approved=False)
            self._note_agent_action(alert, Action.RESTORE_AGENT_FILES, result, ttl)
            results.append(result)
        return results

    def _propose(self, alert: Alert, action: Action, ttl: timedelta) -> Result:
        self.expire_proposals()
        same = next(
            (
                p
                for p in self.proposals.values()
                if (p.action, p.alert.detector_id, p.alert.entities)
                == (action, alert.detector_id, alert.entities)
            ),
            None,
        )
        if same is not None:
            # The newer alert counts: its process may be another one with the same number.
            self.proposals[same.id] = replace(same, alert=alert)
            return Result(action, Status.PROPOSED, same.id, "waiting for approval")
        # The number of its record in the audit log, so that an id never means two questions.
        proposal = Proposal(
            f"prop-{self.audit.seq + 1}", alert, action, ttl, asked=self.machine.now()
        )
        while len(self.proposals) >= MAX_PROPOSALS:
            # The least serious goes first, then the oldest: many small ones that somebody brought
            # about must not push out the one that counts.
            least = min(self.proposals.values(), key=lambda p: (_RANK[p.alert.severity], p.asked))
            self._close(least.id, "dropped")
        self.proposals[proposal.id] = proposal
        self._record_proposal(proposal, "asked")
        return Result(action, Status.PROPOSED, proposal.id, "waiting for approval")

    def _record_proposal(self, proposal: Proposal, phase: str) -> None:
        data = {k: v for k, v in proposal.as_dict().items() if k in {"id", "action", "rule"}}
        self.audit.append("proposal", {**data, "alert": proposal.alert.id, "phase": phase})

    def _close(self, proposal_id: str, phase: str) -> Proposal:
        proposal = self.proposals.pop(proposal_id)
        self._record_proposal(proposal, phase)
        return proposal

    def expire_proposals(self) -> list[str]:
        """Close the questions nobody answered in time; their ids."""
        now = self.machine.now()
        old = [p.id for p in self.proposals.values() if now - p.asked >= PROPOSAL_LIFE]
        for proposal_id in old:
            self._close(proposal_id, "expired")
        return old

    def approve(self, proposal_id: str) -> Result:
        """Carry out a proposal the user approved. It does not count towards the breaker."""
        proposal = self._close(proposal_id, "approved")
        result = self._execute(proposal.alert, proposal.action, proposal.ttl, approved=True)
        self._note_agent_action(proposal.alert, proposal.action, result)
        return result

    def act_now(self, alert: Alert, action: Action, ttl: timedelta) -> Result:
        """Carry out what the user asked for. Checked and journaled like any other action; it does
        not count towards the breaker, which limits what Prohori does by itself."""
        return self._execute(alert, action, ttl, approved=True)

    def decline(self, proposal_id: str) -> None:
        self._close(proposal_id, "declined")

    # ------------------------------------------------------------------ acting

    def _execute(self, alert: Alert, action: Action, ttl: timedelta, *, approved: bool) -> Result:
        now = self.machine.now()
        id_ = f"act-{self.audit.seq + 1}"
        expires = now + ttl if action in TIMED else None
        base = {"id": id_, "action": action.value, "alert": alert.id, "rule": alert.detector_id}
        program = self._program(alert)
        try:
            plan = PLANS[action](self.context, alert, id_, now + ttl)
            if (held := self._held_by(plan.undo)) is not None:
                return Result(
                    action, Status.SKIPPED, "", f"{plan.target} is frozen already ({held})"
                )
        except RefusedError as refused:
            written = self.audit.append(
                "action", base | {"phase": Phase.REFUSED.value, "error": str(refused)}
            )
            self.actions[id_] = ActionRecord(
                id_,
                action.value,
                alert.id,
                alert.detector_id,
                target="",
                time=written.time,
                expires=None,
                undo=None,
                state=State.REFUSED,
                error=str(refused),
            )
            return Result(action, Status.REFUSED, id_, str(refused))
        intent = base | {
            "phase": Phase.INTENT.value,
            "target": plan.target,
            "undo": plan.undo,
            "expires": format_time(expires),
            "approved": approved,
        }
        written = self.audit.append("action", intent)
        record = ActionRecord(
            id_,
            action.value,
            alert.id,
            alert.detector_id,
            plan.target,
            written.time,
            expires,
            plan.undo,
            State.PENDING,
            approved=approved,
        )
        self.actions[id_] = record
        self._about[id_] = self._process_of(alert)
        try:
            plan.run()
            if action in FREEZES and not self.machine.starts_programs(WELL_WITHIN):
                # Not for what runs the scripts of others: the next one is another script.
                if program and not runs_what_others_wrote(program):
                    self.waited_for.add(program)
                raise OSActionError(STANDS_STILL)
        except Exception as error:
            cleanup = self._clean_up(record)
            self.audit.append(
                "action", {"id": id_, "phase": Phase.FAILED.value, "error": str(error)} | cleanup
            )
            record.error = str(error)
            record.state = State.PENDING if cleanup.get("cleanup") == "failed" else State.FAILED
            if not isinstance(error, OSActionError):
                raise
            return Result(action, Status.FAILED, id_, str(error))
        self.audit.append("action", {"id": id_, "phase": Phase.DONE.value})
        record.state = State.ACTIVE if plan.undo is not None else State.PERMANENT
        return Result(action, Status.DONE, id_, plan.target)

    def _clean_up(self, record: ActionRecord) -> dict[str, Any]:
        """Undo whatever part of a failed action happened."""
        if record.undo is None:
            return {}
        try:
            UNDO[str(record.undo["kind"])](self.context, record.undo)
        except Exception as error:
            return {"cleanup": "failed", "cleanup_error": str(error)}
        return {"cleanup": "done"}

    def _trip(self, alert: Alert) -> Alert:
        now = self.machine.now()
        self.audit.append(
            "breaker",
            {
                "phase": "tripped",
                "limit": self.breaker.limit,
                "window_seconds": int(self.breaker.window.total_seconds()),
                "alert": alert.id,
            },
        )
        return Alert(
            detector_id=BREAKER_RULE,
            title="Prohori limited itself: too many actions in a short time",
            severity=Severity.HIGH,
            event_ids=alert.event_ids,
            entities={"rule.id": alert.detector_id},
            first_seen=now,
            last_seen=now,
            explanation=(
                f"More than {self.breaker.limit} actions within "
                f"{int(self.breaker.window.total_seconds())} seconds. Prohori now asks before "
                "acting, until you reset it."
            ),
        )

    def reset_breaker(self) -> None:
        """The user lets Prohori enforce again."""
        self.breaker.tripped = False
        self.breaker.times.clear()
        self.audit.append("breaker", {"phase": "reset"})

    # ------------------------------------------------------------------ undoing

    def undo(self, action_id: str, reason: UndoReason = UndoReason.USER) -> UndoResult:
        """Undo one action. Undoing one that is not in effect changes nothing."""
        record = self.actions[action_id]
        if not record.in_effect:
            return UndoResult(record, ok=True, detail=f"{action_id} is {record.state.value}")
        if record.undo is None:
            # A permanent action whose outcome was never recorded: nothing can be undone.
            self.audit.append(
                "action",
                {"id": action_id, "phase": Phase.FAILED.value, "error": "outcome unknown"},
            )
            record.state = State.FAILED
            return UndoResult(record, ok=True, detail="nothing to undo")
        base = {"id": action_id, "reason": reason.value}
        self._note_undo(base | {"phase": Phase.INTENT.value})
        held = [
            (str(item["pid"]), str(item["started"]))
            for item in (record.undo, *frozen_refs(self.context, record.undo))
            if "pid" in item
        ]
        try:
            detail = UNDO[str(record.undo["kind"])](self.context, record.undo)
        except Exception as error:  # the others in effect must not wait for this one
            self._note_undo(base | {"phase": Phase.FAILED.value, "error": str(error)[:500]})
            record.error = str(error)
            return UndoResult(record, ok=False, detail=str(error) or type(error).__name__)
        self._note_undo(base | {"phase": Phase.DONE.value, "detail": detail})
        record.state = State.UNDONE
        record.error = None
        if reason in (UndoReason.USER, UndoReason.RELEASE):
            for pid, started in (*self._about.get(action_id, ()), *held):
                self._let_go.add((record.rule, pid, started))
        return UndoResult(record, ok=True, detail=detail)

    def _process_of(self, alert: Alert) -> tuple[tuple[str, str], ...]:
        pid = alert.entities.get("process.pid", "").strip()
        try:
            entry = self.machine.process(int(pid)) if pid.isdigit() else None
        except (OSError, OSActionError):
            entry = None
        return ((pid, entry.ref.started.isoformat()),) if entry is not None else ()

    def _note_undo(self, data: dict[str, Any]) -> None:
        """The way back must work when nothing can be written any more, as on a full disk."""
        with contextlib.suppress(OSError, AuditError):
            self.audit.append("undo", data)

    def sweep(self, *, every: bool = False) -> int:
        """Remove Prohori's own firewall rules whose time is over, or ``every`` one, from what the
        rules say of themselves. The journal may be lost or not to be trusted, and a block without
        an end would cut a program or the whole PC off for ever."""
        now = self.machine.now()
        kept = {
            str(name)
            for record in self.in_effect()
            if record.undo and record.undo.get("kind") == "firewall"
            for name in record.undo.get("rules", ())
        }
        removed = 0
        for rule in self.machine.firewall_rules():
            if every or (rule.expires <= now and rule.name not in kept):
                self.machine.remove_firewall_rule(rule.name)
                removed += 1
        return removed

    def _swept(self) -> list[UndoResult]:
        """After a release nothing of Prohori may block anything, whatever the journal knows."""

        def about(what: str, target: str) -> ActionRecord:
            at = format_time(self.machine.now()) or ""
            return ActionRecord(what, what, "", "", target, at, None, None, State.UNDONE)

        found = []
        if self.journal_problems:
            detail = (
                "the audit log does not check out, so it cannot be told what is frozen: restart "
                "the PC to let every program go"
            )
            found.append(UndoResult(about("journal", "the audit log"), ok=False, detail=detail))
        rules = about("firewall", "Prohori's firewall rules")
        try:
            if removed := self.sweep(every=True):
                detail = f"removed {removed} rules nobody knew of"
                found.append(UndoResult(rules, ok=True, detail=detail))
        except Exception as error:
            detail = str(error) or type(error).__name__
            found.append(UndoResult(rules, ok=False, detail=detail))
        return found

    def expire(self) -> list[UndoResult]:
        """Undo every timed action whose time is up, and close questions nobody answered."""
        self.expire_proposals()
        now = self.machine.now()
        due = [
            r
            for r in self.actions.values()
            if r.state is State.ACTIVE and r.expires is not None and r.expires <= now
        ]
        return [self.undo(r.id, UndoReason.EXPIRED) for r in due]

    def recover(self) -> list[UndoResult]:
        """Undo actions whose outcome was never recorded (Prohori stopped part-way)."""
        pending = [r for r in self.actions.values() if r.state is State.PENDING]
        return [self.undo(r.id, UndoReason.RECOVERY) for r in pending]

    def release_all(self) -> list[UndoResult]:
        """Undo everything still in effect that holds or blocks something. Files Prohori put back
        stay: taking them away again would delete them (``undo ID`` does it)."""
        held = [r for r in self.in_effect() if r.action != Action.RESTORE_AGENT_FILES]
        return [self.undo(r.id, UndoReason.RELEASE) for r in held] + self._swept()

    def release_containment(self) -> list[UndoResult]:
        """Undo the temporary containment still in effect (frozen or slowed processes, network
        blocks, isolation); quarantined files and disabled startup entries stay as they are."""
        return [
            self.undo(r.id, UndoReason.RELEASE) for r in self.in_effect() if r.action in CONTAINMENT
        ] + self._swept()

    def in_effect(self) -> list[ActionRecord]:
        return [r for r in self.actions.values() if r.in_effect]
