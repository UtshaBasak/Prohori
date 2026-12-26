# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Claude Code hook: ``python -m prohori.endpoint.guard.hook``.

Claude Code runs the hook before every tool call (``PreToolUse``) with the call as JSON on
standard input. The hook answers on standard output:

- **No objection:** nothing, exit 0. The hook never answers ``allow``, because that would skip
  Claude Code's own permission prompt: the guard only ever adds questions and refusals.
- **Ask:** ``permissionDecision: ask`` with the reason; Claude Code asks the user. In
  ``bypassPermissions`` mode, where a prompt is not promised, the guard refuses instead.
- **Deny:** ``permissionDecision: deny`` with the reason, which Claude reads.

It fails closed: if the guard itself fails on a call it asks, and input it cannot read at all
blocks the call (exit 2, the reason on standard error).

Step 48b adds two things that look at this PC, not only at the command:

- **Staged deletes.** A delete the guard asks about (a wide, home-folder or bulk delete) that
  is a single plain delete command is rewritten with ``updatedInput`` to ``prohori guard rm``,
  still with ``ask``: if the user allows it, the files go to the staging folder instead of
  being deleted. Bulk means more files than the policy's ``guard.bulk_delete_files``.
- **The velocity breaker.** Each changing call is counted per Claude Code session; above
  ``guard.velocity`` the session is paused and its changes refused until the user runs
  ``prohori guard resume``.

Step 49c adds the agent's own files (:mod:`~prohori.endpoint.guard.agentfiles`): writes to
instruction, memory and settings files are checked for hidden instructions and for Prohori's
hook, and a file changed outside the guard that now carries problems is raised once.

Step 49b adds secrets (:mod:`~prohori.endpoint.guard.dlp`): a sending command that holds a
secret, or sends a file that does, is refused; reading a secret file and writing a key into code
are asked about; the record carries the command with secrets replaced.

Step 49a adds snapshots and records:

- **Snapshots.** Before a changing call the guard may allow or ask about, what it is about to
  change (files, folders, registry keys, environment variables, a repository's refs and index)
  is copied into a snapshot that ``prohori guard rollback`` puts back. What cannot be kept
  (too large, unreadable) is asked about first. A delete that is staged is not copied as well.
- **Records.** Each changing or refused call is sent to the Prohori service, when one is
  running, as an ``agent`` audit record with hashes of the command, the files and the diffs
  (:mod:`~prohori.endpoint.guard.record`).

Step 54a adds the session log (:mod:`~prohori.endpoint.guard.sessionlog`): every command and
change, with the guard's answer, kept on this PC for ``prohori agents session``.

Step 52a adds other agents: ``python -m prohori.endpoint.guard.hook --agent NAME`` reads the
call as Cursor, Gemini CLI, Codex CLI or Cline sends it and answers in that agent's form
(:mod:`~prohori.endpoint.guard.adapters`); where the agent cannot ask a person, the guard's asks
become refusals.

A new process starts for every tool call, so this module imports only the guard (no command
line framework, no policy model unless a policy file exists). The policy is read only from
``C:\\ProgramData\\Prohori\\policy.yml``, which only administrators can change (R6): nothing an
agent running as the user can write loosens the guard.
"""

import contextlib
import functools
import json
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO, TypeGuard

from prohori.endpoint.guard import agentfiles, dlp, network, packages, record, staging, weblinks
from prohori.endpoint.guard import registry as registry_module
from prohori.endpoint.guard.decide import FileCounter, check_command, check_paths
from prohori.endpoint.guard.model import (
    Check,
    Decision,
    Finding,
    PathKind,
    PathOp,
    Verdict,
    combine,
)
from prohori.endpoint.guard.paths import Environment
from prohori.endpoint.guard.sessionlog import SessionLog
from prohori.endpoint.guard.settings import DEFAULT_SETTINGS, GuardSettings
from prohori.endpoint.guard.shell import Shell
from prohori.endpoint.guard.snapshot import AfterContent, Limits, Snapshot, SnapshotStore
from prohori.endpoint.guard.state import Breaker, BreakerBusyError, BreakerResetError, Budget

if TYPE_CHECKING:
    from prohori.endpoint.policy import Policy
from prohori.endpoint.guard.touches import Touch, TouchKind, program_names, shell_touches

#: The installed service's policy (``Layout.policy_file``); only administrators can change it.
POLICY_FILE = Path(
    {
        "win32": "C:\\ProgramData\\Prohori\\policy.yml",
        "darwin": "/Library/Application Support/Prohori/policy.yml",
    }.get(sys.platform, "/var/lib/prohori/policy.yml")
)
#: Larger input is refused rather than read (Claude Code's own calls are far smaller).
MAX_INPUT_BYTES = 8 * 1024 * 1024
PREFIX = "Prohori guard: "
#: Permission modes in which Claude Code's documentation does not promise that a hook's "ask"
#: reaches a person; there the guard refuses instead (``dontAsk`` already turns asks into
#: refusals).
NO_PROMPT_MODES = frozenset({"bypassPermissions"})

#: ``Cmd`` is only sent by the guarded shell (``prohori-shell /c``, step 52b).
_SHELL_TOOLS = {"Bash": Shell.BASH, "PowerShell": Shell.POWERSHELL, "Cmd": Shell.CMD}
#: File tools and the input field that names the file.
_WRITE_TOOLS = {
    "Write": "file_path",
    "Edit": "file_path",
    "MultiEdit": "file_path",
    "NotebookEdit": "notebook_path",
}
_READ_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}
#: Asks that a staged delete answers: the delete can be taken back.
_STAGEABLE = frozenset(
    {Check.DELETE_WIDE, Check.DELETE_HOME, Check.BULK_DELETE, Check.OUTSIDE_PROJECT}
)
#: The content an ``Edit`` is computed from is read only up to this size.
MAX_EDIT_INPUT_BYTES = 8 * 1024 * 1024

Reporter = Callable[[Mapping[str, Any]], bool]


@dataclass(frozen=True)
class Context:
    """What the hook needs besides the payload; tests build their own."""

    env: Environment
    settings: GuardSettings = DEFAULT_SETTINGS
    breaker: Breaker | None = None
    counter: FileCounter | None = None
    #: The Python a staged delete runs ``prohori guard rm`` with.
    python: str = sys.executable
    #: Where snapshots go; ``None`` takes none.
    snapshots: SnapshotStore | None = None
    #: Sends the call's ``agent`` record to the service; ``None`` sends nothing.
    report: Reporter | None = None
    #: Approved copies of the agent's instruction, memory and settings files; ``None``: none.
    integrity: agentfiles.IntegrityStore | None = None
    #: The session log (step 54a); ``None`` keeps none.
    log: SessionLog | None = None
    #: The agent the call comes from (``claude-code``, ``codex``); empty when not known (the
    #: guarded shell). Picks its network mode.
    agent: str = ""


def check_tool(
    tool_name: str,
    tool_input: Mapping[str, Any],
    env: Environment,
    counter: FileCounter | None = None,
) -> Decision:
    """The guard's decision for one Claude Code tool call; unknown tools get no objection."""
    if tool_name in _SHELL_TOOLS:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return Decision(Verdict.ALLOW)
        return check_command(command, _SHELL_TOOLS[tool_name], env, counter)
    if tool_name in ("Delete", "Patch"):
        ops = [PathOp(kind, path, by=by) for kind, path, by in _file_changes(tool_name, tool_input)]
        return check_paths(ops, env) if ops else Decision(Verdict.ALLOW)
    for tools, kind in ((_WRITE_TOOLS, PathKind.WRITE), (_READ_TOOLS, PathKind.READ)):
        field = tools.get(tool_name)
        if field is None:
            continue
        target = tool_input.get(field)
        if not isinstance(target, str) or not target:
            return Decision(Verdict.ALLOW)
        return check_paths([PathOp(kind, target, by=tool_name)], env)
    return Decision(Verdict.ALLOW)


def _file_changes(tool_name: str, tool_input: Mapping[str, Any]) -> list[tuple[PathKind, str, str]]:
    """What a ``Delete`` (Cursor) or a ``Patch`` (Codex's ``apply_patch``) changes: (kind,
    path as given, by)."""
    if tool_name == "Delete":
        target = tool_input.get("file_path")
        return [(PathKind.DELETE, target, "Delete")] if isinstance(target, str) and target else []
    changes = tool_input.get("changes")
    found = []
    for change in changes if isinstance(changes, list) else []:
        path = change.get("file_path") if isinstance(change, Mapping) else None
        if isinstance(path, str) and path:
            kind = PathKind.DELETE if change.get("kind") == "delete" else PathKind.WRITE
            found.append((kind, path, "apply_patch"))
    return found


@dataclass(frozen=True)
class Judged:
    """The guard's objection to a call: ask or deny, the reason (with the checks), and the
    staged command and item count when a delete is rewritten into ``prohori guard rm``."""

    verdict: Verdict
    reason: str
    staged: tuple[str, int] | None = None


def answer(payload: Mapping[str, Any], ctx: Context) -> dict[str, Any] | None:
    """The hook's JSON answer to one payload, or ``None`` for no objection."""
    if payload.get("hook_event_name") != "PreToolUse" or "cursor_version" in payload:
        # Cursor also runs Claude Code's hooks, with its own payloads; its adapter
        # (``--agent cursor``) checks those calls.
        return None
    judged = judge(payload, ctx)
    if judged is None:
        return None
    output = _output(judged.verdict, judged.reason)
    if judged.verdict is Verdict.ASK and judged.staged is not None:
        raw_input = payload.get("tool_input")
        tool_input = raw_input if isinstance(raw_input, Mapping) else {}
        command, count = judged.staged
        specific = output["hookSpecificOutput"]
        specific["updatedInput"] = {**tool_input, "command": command}
        specific["permissionDecisionReason"] += (
            f". If you allow it, Prohori moves the {count} item(s) to its staging folder "
            "instead of deleting them; `prohori guard restore` brings them back"
        )
    return output


def _known_shape(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    """Claude Code's ``Monitor`` runs a command in the background, or listens to an address."""
    if payload.get("tool_name") != "Monitor":
        return payload
    raw = payload.get("tool_input")
    given = raw if isinstance(raw, Mapping) else {}
    socket = given.get("ws")
    address = socket.get("url") if isinstance(socket, Mapping) else None
    if isinstance(given.get("command"), str) and address is None:
        return {**payload, "tool_name": "Bash"}
    return {**payload, "tool_name": "Fetch", "tool_input": {"urls": [address]}}


def judge(
    payload: Mapping[str, Any], ctx: Context, *, can_ask: bool = True, why: str = ""
) -> Judged | None:
    """The guard's objection to one call in the Claude Code shape, or ``None``.

    ``can_ask=False`` is for a caller that cannot put a question to a person (``why`` says
    why, as "Cursor's hooks cannot ask"): what the guard would ask about is refused instead,
    no delete is staged (the rewritten command would need the person's yes) and nothing is
    snapshotted for a call that will not run.
    """
    payload = _known_shape(payload)
    raw_input = payload.get("tool_input")
    tool_input = raw_input if isinstance(raw_input, Mapping) else {}
    tool_name = str(payload.get("tool_name", ""))
    session = str(payload.get("session_id") or "unknown")
    decision = check_tool(tool_name, tool_input, ctx.env, ctx.counter)
    secrets = dlp.check(tool_name, tool_input, ctx.env, decision, ctx.settings.secret_allow_paths)
    if secrets:
        decision = combine([*decision.findings, *secrets], decision.changes)
    files, approve = _agent_files(ctx, tool_name, tool_input)
    if files:
        decision = combine([*decision.findings, *files], decision.changes)
    reached = network.check(tool_name, tool_input, ctx.settings, ctx.agent)
    if reached.findings:
        decision = combine([*decision.findings, *reached.findings], decision.changes)
    hosts = reached.hosts
    sites = weblinks.check(tool_name, tool_input, hosts, ctx.settings, ctx.agent)
    if sites:
        decision = combine([*decision.findings, *sites], decision.changes)
    names = packages.check(tool_name, tool_input, ctx.settings)
    if names:
        decision = combine([*decision.findings, *names], decision.changes)
    decision, paused = _breaker(ctx, session, decision, _transcript(payload))
    if paused is not None:
        refused = Decision(Verdict.DENY, (Finding(Check.PAUSED, Verdict.DENY, paused),), True)
        with contextlib.suppress(Exception):  # the record and the log never change the answer
            _report(ctx, payload, refused, None, Verdict.DENY, hosts)
        with contextlib.suppress(Exception):
            _log(ctx, payload, refused, None, Verdict.DENY, hosts)
        return Judged(Verdict.DENY, paused)
    staged = None
    if decision.verdict is Verdict.ASK and can_ask:
        staged = _staged_command(decision, tool_name, tool_input, session, ctx)
    snapshot = None
    runs = decision.verdict is Verdict.ALLOW or (decision.verdict is Verdict.ASK and can_ask)
    if runs and staged is None:
        snapshot, extra = _snapshot(ctx, tool_name, tool_input, session)
        if extra:
            decision = combine([*decision.findings, *extra], True)
    verdict, reason = decision.verdict, decision.reason
    if verdict is Verdict.ASK and not can_ask:
        verdict = Verdict.DENY
        reason += (
            f"; Prohori would ask you first, but {why or 'no one can be asked here'}, so it is "
            "refused (run it yourself if you mean it)"
        )
    elif verdict is Verdict.ASK and payload.get("permission_mode") in NO_PROMPT_MODES:
        verdict = Verdict.DENY
        reason += "; Prohori would ask you first, but this session skips permission prompts"
    with contextlib.suppress(Exception):  # the record never changes the answer
        _report(ctx, payload, decision, snapshot, verdict, hosts)
    if verdict is not Verdict.ASK:
        staged = None
    with contextlib.suppress(Exception):  # the log never changes the answer
        _log(ctx, payload, decision, snapshot, verdict, hosts, staged[1] if staged else 0)
    if verdict is Verdict.ALLOW and approve is not None and ctx.integrity is not None:
        with contextlib.suppress(OSError):  # the next look approves or reports it instead
            ctx.integrity.expect(*approve, by=tool_name)
    if verdict is Verdict.ALLOW:
        return None
    checks = ", ".join(
        dict.fromkeys(f.check.value for f in decision.findings if f.verdict is decision.verdict)
    )
    return Judged(verdict, f"{reason} [{checks}]", staged)


def _transcript(payload: Mapping[str, Any]) -> Path | None:
    """The record Claude Code keeps of this session, if it names one."""
    named = payload.get("transcript_path")
    if not isinstance(named, str) or not named.endswith(".jsonl"):
        return None
    path = Path(named)
    return path if path.is_absolute() else None


def _breaker(
    ctx: Context, session: str, decision: Decision, transcript: Path | None = None
) -> tuple[Decision, str | None]:
    """Count a changing call; the refusal to give when the session is paused."""
    if ctx.breaker is None:
        return decision, None
    counts = decision.changes and decision.verdict is not Verdict.DENY
    try:
        pause = ctx.breaker.check(session, counts, transcript=transcript)
    except BreakerBusyError:
        extra = "the velocity breaker's record was busy, so this call could not be counted"
        return _add(decision, extra), None
    except BreakerResetError:
        extra = "the velocity breaker's record could not be read and was started again"
        return _add(decision, extra), None
    if pause is None or not (decision.changes or pause.everything):
        return decision, None
    what = "everything it does" if pause.everything else "its changes"
    reason = (
        f"this agent session is paused ({pause.reason}), so Prohori refuses {what}. "
        f"Tell the user; they can check what happened and run "
        f"`prohori guard resume {session}` at their own terminal [{Check.PAUSED.value}]"
    )
    return decision, reason


def _add(decision: Decision, reason: str) -> Decision:
    extra = Finding(Check.PAUSED, Verdict.ASK, reason)
    return combine([*decision.findings, extra], decision.changes)


def _staged_command(
    decision: Decision,
    tool_name: str,
    tool_input: Mapping[str, Any],
    session: str,
    ctx: Context,
) -> tuple[str, int] | None:
    """A plain delete the guard asks about, rewritten into ``prohori guard rm`` (staged), and
    how many items it stages; ``None`` when it is not such a delete."""
    shell = _SHELL_TOOLS.get(tool_name)
    asked = {f.check for f in decision.findings if f.verdict is Verdict.ASK}
    command = tool_input.get("command")
    if shell is None or not isinstance(command, str) or not asked <= _STAGEABLE:
        return None
    plan = staging.plan(command, shell, ctx.env)
    if plan is None:
        return None
    return staging.command_for(plan, shell, ctx.python, session), len(plan.paths)


# ---------------------------------------------------------------- snapshots and records


def _snapshot(
    ctx: Context, tool_name: str, tool_input: Mapping[str, Any], session: str
) -> tuple[Snapshot | None, list[Finding]]:
    """Copy what the call is about to change; findings for what could not be kept."""
    if ctx.snapshots is None:
        return None, []
    after: dict[str, AfterContent] = {}
    unknown: tuple[str, ...] = ()
    shell = _SHELL_TOOLS.get(tool_name)
    command = tool_input.get("command")
    field = _WRITE_TOOLS.get(tool_name)
    target = tool_input.get(field) if field else None
    if shell is not None and isinstance(command, str):
        found = shell_touches(command, shell, ctx.env)
        touches, unknown = list(found.found), found.unknown
        summary = dlp.redact(command)  # the manifest keeps the command, not its secrets
    elif isinstance(target, str) and target:
        path = os.path.normpath(os.path.join(ctx.env.cwd, target))  # noqa: PTH118 - no links
        touches, summary = [Touch(TouchKind.FILE, path, tool_name)], f"{tool_name} {target}"
        after[path] = functools.partial(after_content, tool_name, tool_input)
    elif changes := _file_changes(tool_name, tool_input):
        touches = [
            Touch(TouchKind.FILE, os.path.normpath(os.path.join(ctx.env.cwd, p)), by)  # noqa: PTH118
            for _, p, by in changes
        ]
        summary = f"{changes[0][2]} {', '.join(dict.fromkeys(p for _, p, _ in changes))}"
    else:
        return None, []
    if not touches:
        return None, []
    try:
        snapshot = ctx.snapshots.take(
            touches,
            session=session,
            tool=tool_name,
            cwd=ctx.env.cwd,
            summary=summary,
            unknown=unknown,
            after=after,
            limits=Limits.of(ctx.settings),
        )
    except OSError as exc:
        reason = f"Prohori could not keep a copy before this change ({exc.strerror or exc})"
        return None, [Finding(Check.NO_SNAPSHOT, Verdict.ASK, reason)]
    with contextlib.suppress(OSError):  # pruning waits for the next call
        ctx.snapshots.prune_now_and_then(ctx.settings, keep=[snapshot.id], added=snapshot.bytes)
    findings = [
        Finding(
            Check.NO_SNAPSHOT,
            Verdict.ASK,
            f"Prohori cannot keep a copy of {item.target} ({item.reason}), so this change "
            "could not be rolled back",
        )
        for item in snapshot.asks
    ]
    return snapshot, findings


def _agent_files(
    ctx: Context, tool_name: str, tool_input: Mapping[str, Any]
) -> tuple[list[Finding], tuple[str, bytes] | None]:
    """Findings about the agent's instruction, memory and settings files: this call's write to
    one, and any changed outside the guard since (raised once); the write to approve if the
    call goes ahead."""
    findings: list[Finding] = []
    written = agentfiles.check_write(
        tool_name, tool_input, ctx.env, after_content, agentfiles.read_agent_file
    )
    findings.extend(written.findings)
    findings.extend(_file_agent_files(ctx, tool_name, tool_input))
    shell = _SHELL_TOOLS.get(tool_name)
    command = tool_input.get("command")
    if shell is not None and isinstance(command, str):
        ops = [
            (PathKind.WRITE, t.target, t.by)
            for t in shell_touches(command, shell, ctx.env).found
            if t.kind is TouchKind.FILE and agentfiles.kind_of(t.target) not in (None, "wiring")
        ]
        findings.extend(agentfiles.check_shell_paths(ops))
    if ctx.integrity is not None:
        with contextlib.suppress(OSError):  # looked at again on the next call
            findings.extend(_changed_outside(ctx.integrity, ctx.env.cwd))
    return findings, written.approve


def _file_agent_files(ctx: Context, tool_name: str, tool_input: Mapping[str, Any]) -> list[Finding]:
    """A ``Delete`` or ``Patch`` that changes agent files: a new file's whole content is
    checked like a ``Write``; anything else is asked about, since what it leaves cannot be
    read first."""
    findings: list[Finding] = []
    ops = []
    changes = tool_input.get("changes") if tool_name == "Patch" else None
    whole = {
        c["file_path"]: c.get("content", "")
        for c in (changes if isinstance(changes, list) else [])
        if isinstance(c, Mapping) and c.get("whole") and isinstance(c.get("file_path"), str)
    }
    for kind, target, by in _file_changes(tool_name, tool_input):
        if kind is PathKind.WRITE and target in whole:
            written = agentfiles.check_write(
                "Write",
                {"file_path": target, "content": whole[target]},
                ctx.env,
                after_content,
                agentfiles.read_agent_file,
            )
            findings.extend(written.findings)
            continue
        path = ctx.env.resolve(target) or os.path.normpath(os.path.join(ctx.env.cwd, target))  # noqa: PTH118
        ops.append((kind, path, by))
    findings.extend(agentfiles.check_shell_paths(ops))
    return findings


def _changed_outside(store: agentfiles.IntegrityStore, cwd: str) -> list[Finding]:
    store.remember_project(cwd)
    states = store.first_seen() if store.due() else []
    states += store.to_raise(cwd)
    return [
        Finding(
            Check.AGENT_FILES,
            Verdict.ASK,
            _raised(state),
        )
        for state in states
    ]


def _raised(state: agentfiles.State) -> str:
    """Why a file changed outside the guard is raised; it names what was found, never quotes
    it, since the agent reads this."""
    what = state.problems.words()
    if state.state == "new":
        return (
            f"{state.path} has {what}; `prohori guard integrity` shows it, and "
            "`prohori guard integrity --accept` approves it if it is yours"
        )
    return (
        f"{state.path} was changed outside Prohori and now has {what}; "
        "`prohori guard integrity` shows it and `--restore` puts the approved copy back"
    )


def after_content(
    tool_name: str, tool_input: Mapping[str, Any], current: bytes | None
) -> bytes | None:
    """What a file tool will leave in a file that holds ``current`` (``None``: missing), when the
    input says exactly: ``Write``'s content, or ``Edit`` / ``MultiEdit`` applied to it. The
    snapshot calls this with the copy it just took, so the file is read once."""
    if tool_name == "Write":
        content = tool_input.get("content")
        return content.encode("utf-8") if isinstance(content, str) else None
    if tool_name == "Edit":
        edits: Any = [tool_input]
    elif tool_name == "MultiEdit":
        edits = tool_input.get("edits")
    else:
        return None
    if not isinstance(edits, list):
        return None
    if current is not None and len(current) > MAX_EDIT_INPUT_BYTES:
        return None
    try:
        text = current.decode("utf-8") if current is not None else ""
    except UnicodeDecodeError:
        return None
    for edit in edits:
        changed = _apply(text, edit)
        if changed is None:
            return None
        text = changed
    return text.encode("utf-8")


def _apply(text: str, edit: object) -> str | None:
    if not isinstance(edit, Mapping):
        return None
    old, new = edit.get("old_string"), edit.get("new_string")
    if not isinstance(old, str) or not isinstance(new, str):
        return None
    if old == "":
        return new if text == "" else None
    if old not in text and "\r\n" in text and "\n" in old:
        old, new = old.replace("\n", "\r\n"), new.replace("\n", "\r\n")
    count = text.count(old)
    if edit.get("replace_all") is True:
        return text.replace(old, new) if count else None
    return text.replace(old, new, 1) if count == 1 else None


def _report(
    ctx: Context,
    payload: Mapping[str, Any],
    decision: Decision,
    snapshot: Snapshot | None,
    verdict: Verdict,
    hosts: list[str] | None = None,
) -> None:
    """Send the call's ``agent`` record, with the verdict Claude Code gets, when the call
    changes something, connects somewhere, or is asked about or refused."""
    if ctx.report is None or not (decision.changes or snapshot or verdict.rank or hosts):
        return
    ctx.report(_record(ctx, payload, decision, snapshot, verdict, hosts))


def _record(
    ctx: Context,
    payload: Mapping[str, Any],
    decision: Decision,
    snapshot: Snapshot | None,
    verdict: Verdict,
    hosts: list[str] | None,
) -> dict[str, Any]:
    raw_input = payload.get("tool_input")
    tool_input = raw_input if isinstance(raw_input, Mapping) else {}
    tool_name = str(payload.get("tool_name", ""))
    command = tool_input.get("command")
    shell = _SHELL_TOOLS.get(tool_name)
    is_command = shell is not None and isinstance(command, str)
    return record.build(
        session=str(payload.get("session_id") or "unknown"),
        tool=tool_name,
        decision=decision,
        verdict=verdict,
        cwd=ctx.env.cwd,
        command=command if is_command else None,
        programs=program_names(command, shell) if shell and isinstance(command, str) else [],
        snapshot=snapshot,
        agent=ctx.agent,
        hosts=hosts or [],
    )


def _log(
    ctx: Context,
    payload: Mapping[str, Any],
    decision: Decision,
    snapshot: Snapshot | None,
    verdict: Verdict,
    hosts: list[str] | None = None,
    staged: int = 0,
) -> None:
    """Add the call to the session log: every command, and every other call the service would get
    a record of. The record is the same, plus the agent, the project folder, the reason and how
    many items a delete stages."""
    if ctx.log is None:
        return
    is_command = str(payload.get("tool_name", "")) in _SHELL_TOOLS
    if not (is_command or decision.changes or snapshot or verdict.rank or hosts):
        return
    data = _record(ctx, payload, decision, snapshot, verdict, hosts)
    kinds = (
        {i.target[: record.MAX_TEXT]: i.data.get("type") for i in snapshot.items}
        if snapshot
        else {}
    )
    for item in data["items"]:
        item["type"] = kinds.get(item["target"])
    data["agent"] = ctx.agent[:64]
    data["project"] = (ctx.env.project or ctx.env.cwd)[: record.MAX_TEXT]
    data["staged"] = staged
    if verdict.rank:
        data["reason"] = dlp.redact(decision.reason)[: record.MAX_COMMAND]
    ctx.log.record(
        data["session"],
        str(payload.get("tool_use_id") or "")[:128],
        data,
        keep_days=ctx.settings.snapshot_keep_days,
    )


def _output(verdict: Verdict, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": verdict.value,
            "permissionDecisionReason": PREFIX + reason,
        }
    }


def context(payload: Mapping[str, Any]) -> Context:
    """Where the call runs: the payload's working folder, this user, the installed policy."""
    cwd = payload.get("cwd")
    settings = installed_settings()
    breaker = breaker_for(settings)
    folder = cwd if isinstance(cwd, str) and cwd else None
    bounded = settings.boundary_mode != "off"
    env = Environment.from_os(
        cwd=folder,
        extra_protected=settings.extra_protected,
        project=project_folder(payload, breaker, folder) if bounded else "",
        boundary=settings.boundary_mode,
        boundary_allow=settings.boundary_allow,
    )
    limit = settings.bulk_delete_files
    return Context(
        env=env,
        settings=settings,
        breaker=breaker,
        counter=FileCounter(limit, lambda path: staging.count_files(path, limit)),
        snapshots=SnapshotStore(registry=registry_module.system_registry()),
        report=record.send,
        integrity=agentfiles.IntegrityStore(),
        log=SessionLog(),
    )


#: Variables in which agents tell their hooks the project folder: Claude Code, and Gemini CLI.
PROJECT_VARIABLES = ("CLAUDE_PROJECT_DIR", "GEMINI_PROJECT_DIR")


def project_folder(
    payload: Mapping[str, Any],
    breaker: Breaker | None,
    cwd: str | None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """The agent's project folder (step 53b): what the agent names in its hook's environment,
    otherwise the folder the session started in (kept per session, so a ``cd`` later does not
    move it), widened to the git work tree around it. Empty when not known."""
    variables = os.environ if environ is None else environ
    folder = next((variables[n] for n in PROJECT_VARIABLES if variables.get(n)), "")
    session = payload.get("session_id")
    if not folder and cwd:
        folder = cwd
        if breaker is not None and _own_session(session):
            with contextlib.suppress(BreakerBusyError, BreakerResetError, OSError):
                folder = breaker.first_folder(session, cwd)
    return git_top(folder) if folder else ""


def _own_session(session: object) -> TypeGuard[str]:
    """Whether ``session`` is an id the agent gave: only then is a folder kept for it. A
    stand-in (``shell``, ``cursor:unknown``) repeats across projects."""
    return (
        isinstance(session, str)
        and bool(session)
        and session not in ("unknown", "shell", "exec")
        and not session.endswith(":unknown")
    )


def git_top(folder: str, home: str | None = None) -> str:
    """The git work tree ``folder`` is in (a folder with ``.git`` above it), or ``folder``. The
    home folder and a drive's root are never taken: they are not a project."""
    home_folder = os.path.normcase(str(Path(home or Path.home()).absolute()))
    current = Path(folder).absolute()
    for _ in range(32):
        if (current / ".git").exists():
            if os.path.normcase(str(current)) == home_folder or current.parent == current:
                return folder
            return str(current)
        if current.parent == current:
            break
        current = current.parent
    return folder


def breaker_for(settings: GuardSettings) -> Breaker:
    """The velocity breaker in this user's Prohori folder, with the policy's limits."""
    return Breaker(
        staging.default_root() / "breaker.db",
        settings.velocity_actions,
        settings.velocity_window_seconds,
        Budget(settings.budget_changes, settings.budget_tokens),
    )


def installed_settings(file: Path = POLICY_FILE) -> GuardSettings:
    """The installed policy's guard settings; the defaults when there is no readable policy."""
    try:
        # Never a path that begins in the current folder: an agent may write there.
        if not file.is_absolute() or not file.is_file():
            return DEFAULT_SETTINGS
    except OSError:  # on Linux and macOS only root may look into the folder
        return DEFAULT_SETTINGS
    from prohori.endpoint.policy import PolicyFileError, load_policy  # only when needed: slow

    try:
        policy = load_policy(file)
    except (PolicyFileError, OSError):
        return DEFAULT_SETTINGS
    return settings_from_policy(policy)


def settings_from_policy(policy: "Policy") -> GuardSettings:
    """The guard's settings in a loaded policy: the hook and the service read the same."""
    return GuardSettings(
        extra_protected=policy.extra_protected_paths,
        bulk_delete_files=policy.guard_bulk_delete_files,
        velocity_actions=policy.guard_velocity_actions,
        velocity_window_seconds=policy.guard_velocity_window.total_seconds(),
        snapshot_file_bytes=policy.guard_snapshot_file_mb * 1024 * 1024,
        snapshot_action_bytes=policy.guard_snapshot_action_mb * 1024 * 1024,
        snapshot_total_bytes=policy.guard_snapshot_total_mb * 1024 * 1024,
        snapshot_keep_days=policy.guard_snapshot_keep_days,
        secret_allow_paths=policy.guard_secret_allow_paths,
        mcp_rules=policy.guard_mcp_rules,
        network_mode=policy.guard_network_mode,
        network_builtin=policy.guard_network_builtin,
        network_allow=policy.guard_network_allow,
        network_agents=policy.guard_network_agents,
        boundary_mode=policy.guard_boundary_mode,
        boundary_allow=policy.guard_boundary_allow,
        packages_mode=policy.guard_packages_mode,
        packages_allow=policy.guard_packages_allow,
        packages_internal=policy.guard_packages_internal,
        packages_online=policy.guard_packages_online,
        links_mode=policy.guard_links_mode,
        links_allow=policy.guard_links_allow,
        budget_changes=policy.guard_budget_changes,
        budget_tokens=policy.guard_budget_tokens,
    )


def _read_payload(stdin: TextIO) -> dict[str, Any]:
    text = stdin.read(MAX_INPUT_BYTES + 1)
    if len(text) > MAX_INPUT_BYTES:
        raise ValueError("the hook input is too large")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("the hook input is not a JSON object")
    return payload


def run(stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    """Read one payload, write the answer; the exit code for Claude Code."""
    try:
        payload = _read_payload(stdin)
    except (ValueError, OSError, RecursionError) as exc:
        stderr.write(f"{PREFIX}cannot read the hook input ({exc}); the call is blocked\n")
        return 2
    try:
        result = answer(payload, replace(context(payload), agent="claude-code"))
    except Exception as exc:
        failed = f"the check failed ({type(exc).__name__})"
        if payload.get("permission_mode") in NO_PROMPT_MODES:  # nobody would see the question
            result = _output(Verdict.DENY, f"{failed}, so the call is refused")
        else:
            result = _output(Verdict.ASK, f"{failed}, so you are asked instead")
    if result is not None:
        stdout.write(json.dumps(result))
        stdout.write("\n")
    return 0


def run_agent(
    name: str,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
    *,
    windows: bool | None = None,
    make_context: Callable[[Mapping[str, Any]], Context] = context,
) -> int:
    """The hook for another agent (:mod:`~prohori.endpoint.guard.adapters`): read its payload,
    check the call in the Claude Code shape, answer in the agent's own form. Everything that
    goes wrong refuses the call with a JSON answer (see the adapters' docstring)."""
    from prohori.endpoint.guard import adapters  # only for other agents

    agent = adapters.agent_named(name)
    if agent is None:
        stderr.write(f"{PREFIX}unknown agent {name!r}; the call is blocked\n")
        return 2
    parse, render = adapters.ADAPTERS[agent]
    title = adapters.TITLES[agent]
    try:
        payload = _read_payload(stdin)
        call = parse(payload, adapters.on_windows() if windows is None else windows)
    except (ValueError, OSError, RecursionError) as exc:
        reason = f"cannot read the hook input ({exc}); the call is blocked"
        answer_ = render(Verdict.DENY, PREFIX + reason)
    else:
        judged: Judged | None = None
        if call is not None:
            try:
                judged = judge(
                    call.payload,
                    replace(make_context(call.payload), agent=agent.value),
                    can_ask=call.can_ask,
                    why=f"{title}'s hooks cannot ask",
                )
            except Exception as exc:
                failed = f"the check failed ({type(exc).__name__})"
                judged = (
                    Judged(Verdict.ASK, f"{failed}, so you are asked instead")
                    if call.can_ask
                    else Judged(Verdict.DENY, f"{failed}, so the call is refused")
                )
        answer_ = (
            render(None, "") if judged is None else render(judged.verdict, PREFIX + judged.reason)
        )
    if answer_.stdout is not None:
        stdout.write(answer_.stdout)
        stdout.write("\n")
    return answer_.code


def main() -> None:
    # Claude Code sends UTF-8; Windows consoles default to a legacy code page, and a PowerShell
    # pipe adds a byte-order mark, which utf-8-sig drops.
    for stream, encoding in (
        (sys.stdin, "utf-8-sig"),
        (sys.stdout, "utf-8"),
        (sys.stderr, "utf-8"),
    ):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding=encoding)
    if len(sys.argv) == 3 and sys.argv[1] == "--agent":
        raise SystemExit(run_agent(sys.argv[2], sys.stdin, sys.stdout, sys.stderr))
    raise SystemExit(run(sys.stdin, sys.stdout, sys.stderr))


if __name__ == "__main__":
    main()
