# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Endpoint scenarios: a YAML script of timed activity on ``FakeOS`` and the expected outcome.

A scenario replays activity (programs starting, files written, devices plugged in, ...) on a
fresh :class:`~prohori.endpoint.os.FakeOS`, runs the events through the rules and the policy on
the low-latency path, and checks the alerts and decisions against what it expects. Time comes
from the script, so a replay is deterministic.

With ``expect.actions`` the response engine carries the decisions out on that machine, what it did
is compared, and everything is taken back at the end. Without it a scenario checks decisions only,
and fails if the machine was acted on at all. An event that was not evaluated fails it either way.

The format is in ``docs/ENDPOINT.md#scenarios``.
"""

import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import Device, FakeOS
from prohori.endpoint.pipeline import EndpointPath, PathCounts, Response
from prohori.endpoint.policy import DEFAULT_POLICY, Action, Outcome, Policy, parse_policy
from prohori.endpoint.response import ResponseEngine, Status
from prohori.endpoint.response.journal import UndoReason
from prohori.rules import CompiledRule, builtin_rules_dir, load_rules
from prohori.rules.loader import LocatedError, RuleLoadError, locate, read_yaml_file
from prohori.rules.matching import RuleError
from prohori.schema import PowerState

_CONFIG = ConfigDict(extra="forbid", frozen=True)
MAX_STEPS = 10_000
#: Names a step can use for processes that run from boot.
BOOT_ALIASES = {"system": 4, "explorer": 4312}

Alias = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,31}$")]
Seconds = Annotated[float, Field(ge=0.0, le=86_400.0, allow_inf_nan=False)]


class _Step(BaseModel):
    model_config = _CONFIG

    #: Seconds since the scenario started; steps run in this order and never go back in time.
    at: Seconds = 0.0


class StartProcess(_Step):
    do: Literal["start_process"]
    #: The name later steps use for this process.
    name: Alias
    executable: Annotated[str, Field(min_length=1, max_length=1024)]
    parent: Alias = "explorer"
    command_line: Annotated[str, Field(max_length=8192)] | None = None
    user: Annotated[str, Field(max_length=256)] = "me"
    signer: Annotated[str, Field(max_length=256)] | None = None


class EndProcess(_Step):
    do: Literal["end_process"]
    process: Alias


class WriteFile(_Step):
    do: Literal["write_file"]
    path: Annotated[str, Field(min_length=1, max_length=1024)]
    by: Alias
    size: Annotated[int, Field(ge=0)] = 1024
    entropy: Annotated[float, Field(ge=0.0, le=8.0)] | None = None


class DeleteFile(_Step):
    do: Literal["delete_file"]
    path: Annotated[str, Field(min_length=1, max_length=1024)]
    by: Alias


class SetRegistry(_Step):
    do: Literal["set_registry"]
    path: Annotated[str, Field(min_length=1, max_length=1024)]
    data: Annotated[str, Field(max_length=8192)]
    by: Alias


class Connect(_Step):
    do: Literal["connect"]
    ip: Annotated[str, Field(max_length=64)]
    port: Annotated[int, Field(ge=0, le=65535)]
    by: Alias
    domain: Annotated[str, Field(max_length=253)] | None = None


class Resolve(_Step):
    do: Literal["resolve"]
    question: Annotated[str, Field(min_length=1, max_length=253)]
    by: Alias


class RunScript(_Step):
    do: Literal["run_script"]
    text: Annotated[str, Field(min_length=1, max_length=8192)]
    by: Alias


class PlugDevice(_Step):
    do: Literal["plug_device"]
    id: Annotated[str, Field(min_length=1, max_length=512)]
    type: Annotated[str, Field(min_length=1, max_length=64)]
    name: Annotated[str, Field(max_length=256)] | None = None
    vendor_id: Annotated[str, Field(max_length=8)] | None = None
    product_id: Annotated[str, Field(max_length=8)] | None = None
    bus: Annotated[str, Field(max_length=64)] | None = None


class UnplugDevice(_Step):
    do: Literal["unplug_device"]
    id: Annotated[str, Field(min_length=1, max_length=512)]


class Power(_Step):
    do: Literal["power"]
    state: PowerState


Step = Annotated[
    StartProcess
    | EndProcess
    | WriteFile
    | DeleteFile
    | SetRegistry
    | Connect
    | Resolve
    | RunScript
    | PlugDevice
    | UnplugDevice
    | Power,
    Field(discriminator="do"),
]


class ExpectedDecision(BaseModel):
    model_config = _CONFIG

    rule: Annotated[str, Field(min_length=1, max_length=64)]
    outcome: Outcome
    actions: list[Action] = []
    dropped: list[Action] = []


class ExpectedAction(BaseModel):
    """Something the response engine did, tried or asked for."""

    model_config = _CONFIG

    action: Action
    status: Status = Status.DONE
    #: Part of what it was done to, such as the name of a program or an address.
    target: Annotated[str, Field(min_length=1, max_length=400)] | None = None


class Expectation(BaseModel):
    model_config = _CONFIG

    #: The rule ids of the alerts raised, in the order they were raised.
    alerts: list[Annotated[str, Field(min_length=1, max_length=64)]]
    #: The decision for each alert, in the same order; leave out to check alerts only.
    decisions: list[ExpectedDecision] | None = None
    #: What was done on the machine, in order. With it the response engine carries the decisions out
    #: and takes them back at the end; without it nothing is carried out at all.
    actions: list[ExpectedAction] | None = None


class ScenarioDocument(BaseModel):
    model_config = _CONFIG

    name: Alias
    description: Annotated[str, Field(min_length=1, max_length=2000)]
    #: A policy document (``docs/ENDPOINT.md#the-policy-file``); the default only observes.
    policy: dict[str, object] | None = None
    steps: Annotated[list[Step], Field(min_length=1, max_length=MAX_STEPS)]
    expect: Expectation


class ScenarioError(ValueError):
    """A scenario file that cannot be used; ``errors`` says where and why."""

    def __init__(self, file: Path, errors: list[LocatedError]) -> None:
        super().__init__(f"{file}: {len(errors)} problem(s)")
        self.file = file
        self.errors = errors


@dataclass(frozen=True)
class Scenario:
    document: ScenarioDocument
    policy: Policy

    @property
    def name(self) -> str:
        return self.document.name


def parse_scenario(document: object) -> tuple[Scenario | None, list[RuleError]]:
    try:
        scenario = ScenarioDocument.model_validate(document)
    except ValidationError as exc:
        return None, [
            RuleError(tuple(error["loc"]), error["msg"].removeprefix("Value error, "))
            for error in exc.errors()
        ]
    errors: list[RuleError] = []
    last = 0.0
    for index, step in enumerate(scenario.steps):
        if step.at < last:
            errors.append(RuleError(("steps", index, "at"), "steps must not go back in time"))
        last = max(last, step.at)
    policy = DEFAULT_POLICY
    if scenario.policy is not None:
        parsed, policy_errors = parse_policy(scenario.policy)
        errors.extend(RuleError(("policy", *e.path), e.message) for e in policy_errors)
        policy = parsed or DEFAULT_POLICY
    if errors:
        return None, errors
    return Scenario(scenario, policy), []


def load_scenario(file: Path) -> Scenario:
    """Read and validate a scenario file.

    Raises:
        ScenarioError: if the file cannot be read or has any problem.
    """
    try:
        document, lines = read_yaml_file(file)
    except RuleLoadError as exc:
        raise ScenarioError(file, [LocatedError(exc.line, "", str(exc))]) from None
    scenario, errors = parse_scenario(document)
    if scenario is None:
        raise ScenarioError(file, [locate(e, lines) for e in errors])
    return scenario


@dataclass(frozen=True)
class ScenarioResult:
    scenario: Scenario
    responses: tuple[Response, ...]
    counts: PathCounts
    machine: FakeOS
    #: What the engine did, as (what, how it went, to what); empty without ``expect.actions``.
    done: tuple[tuple[Action, Status, str], ...] = ()
    #: What could not be taken back at the end.
    left: tuple[str, ...] = ()

    @property
    def rule_ids(self) -> list[str]:
        return [r.alert.detector_id for r in self.responses]

    def problems(self) -> list[str]:
        """Every way the run differs from what the scenario expects (empty: it passed)."""
        expect = self.scenario.document.expect
        found: list[str] = []
        if self.rule_ids != expect.alerts:
            found.append(f"alerts: expected {expect.alerts}, got {self.rule_ids}")
        if expect.decisions is not None:
            if len(expect.decisions) != len(self.responses):
                found.append(
                    f"decisions: expected {len(expect.decisions)}, got {len(self.responses)}"
                )
            for index, (want, got) in enumerate(
                zip(expect.decisions, self.responses, strict=False)
            ):
                decision = got.decision
                actual = {
                    "rule": decision.detector_id,
                    "outcome": decision.outcome,
                    "actions": list(decision.actions),
                    "dropped": [a for a, _ in decision.dropped],
                }
                wanted = {
                    "rule": want.rule,
                    "outcome": want.outcome,
                    "actions": want.actions,
                    "dropped": want.dropped,
                }
                for key, value in wanted.items():
                    if actual[key] != value:
                        found.append(
                            f"decision {index + 1}: {key}: expected {value}, got {actual[key]}"
                        )
        if self.counts.lost:
            found.append(
                f"{self.counts.lost} event(s) not seen by every rule (late "
                f"{self.counts.late_events}, future {self.counts.future_events}, unreadable "
                f"{self.counts.dead_letters})"
            )
        if expect.actions is not None:
            return found + self._wrong_actions(expect.actions)
        acted = self.machine.actions()
        if acted:
            found.append(f"the machine was acted on: {[c.name for c in acted]}")
        return found

    def _wrong_actions(self, expected: list[ExpectedAction]) -> list[str]:
        found = [f"not taken back: {words}" for words in self.left]
        if [(e.action, e.status) for e in expected] != [(a, s) for a, s, _ in self.done]:
            told = [f"{action} {status}" for action, status, _ in self.done]
            wanted = [f"{e.action} {e.status}" for e in expected]
            return [*found, f"actions: expected {wanted}, got {told}"]
        for index, (want, (_, _, target)) in enumerate(zip(expected, self.done, strict=True)):
            if want.target is not None and want.target.casefold() not in target.casefold():
                found.append(
                    f"action {index + 1}: target: expected {want.target!r} in it, got {target!r}"
                )
        return found


def builtin() -> list[CompiledRule]:
    return [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]


def run_scenario(scenario: Scenario, rules: Sequence[CompiledRule] | None = None) -> ScenarioResult:
    """Replay ``scenario`` on a fresh FakeOS through ``rules`` (default: the built-in ones)."""
    if scenario.document.expect.actions is None:
        return _replay(scenario, rules, None)
    with tempfile.TemporaryDirectory(prefix="prohori-scenario-") as folder:
        return _replay(scenario, rules, Path(folder))


class _Hands:
    """The response engine for one replay, and what it did."""

    def __init__(self, machine: FakeOS, policy: Policy, folder: Path) -> None:
        self.log = AuditLog(
            folder / "audit", clock=machine.now, keys=MemoryKeyStore(b"s" * 32), fsync=False
        )
        self.engine = ResponseEngine(machine, self.log, policy)
        self.done: list[tuple[Action, Status, str]] = []

    def carry_out(self, responses: Iterable[Response]) -> None:
        for response in responses:
            for result in self.engine.handle(response).results:
                record = self.engine.actions.get(result.id)
                words = f"{record.target} {result.detail}" if record else result.detail
                self.done.append((result.action, result.status, words))

    def take_back(self) -> tuple[str, ...]:
        """Undo what is in effect, as the user would, and tell what did not work."""
        left = []
        for record in reversed(self.engine.in_effect()):
            result = self.engine.undo(record.id, UndoReason.USER)
            if not result.ok:
                left.append(f"{record.action} {record.target}: {result.detail}")
        self.log.close()
        return tuple(left)


def _replay(
    scenario: Scenario, rules: Sequence[CompiledRule] | None, folder: Path | None
) -> ScenarioResult:
    machine = FakeOS()
    hands = _Hands(machine, scenario.policy, folder) if folder is not None else None
    path = EndpointPath(machine, builtin() if rules is None else rules, scenario.policy)
    start = machine.now()
    pids = dict(BOOT_ALIASES)
    responses: list[Response] = []

    def pid(alias: str, index: int) -> int:
        if alias not in pids:
            msg = f"step {index + 1}: no process named {alias!r} is running"
            raise ValueError(msg)
        return pids[alias]

    for index, step in enumerate(scenario.document.steps):
        target = start + timedelta(seconds=step.at)
        machine.advance((target - machine.now()).total_seconds())
        match step:
            case StartProcess():
                entry = machine.start_process(
                    step.executable,
                    parent=pid(step.parent, index),
                    command_line=step.command_line,
                    user=step.user,
                    signer=step.signer,
                )
                pids[step.name] = entry.pid
            case EndProcess():
                machine.end_process(pid(step.process, index))
                del pids[step.process]
            case WriteFile():
                machine.write_file(
                    step.path, by=pid(step.by, index), size=step.size, entropy=step.entropy
                )
            case DeleteFile():
                machine.delete_file(step.path, by=pid(step.by, index))
            case SetRegistry():
                machine.set_registry(step.path, step.data, by=pid(step.by, index))
            case Connect():
                machine.connect(step.ip, step.port, by=pid(step.by, index), domain=step.domain)
            case Resolve():
                machine.resolve(step.question, by=pid(step.by, index))
            case RunScript():
                machine.run_script(step.text, by=pid(step.by, index))
            case PlugDevice():
                machine.plug_device(
                    Device(step.id, step.type, step.name, step.vendor_id, step.product_id, step.bus)
                )
            case UnplugDevice():
                machine.unplug_device(step.id)
            case Power():
                machine.power(step.state)
        new = path.feed(machine.take_events())
        responses.extend(new)
        if hands is not None:
            hands.carry_out(new)
    last = path.finish()
    responses.extend(last)
    if hands is None:
        return ScenarioResult(scenario, tuple(responses), path.counts, machine)
    hands.carry_out(last)
    left = hands.take_back()
    return ScenarioResult(scenario, tuple(responses), path.counts, machine, tuple(hands.done), left)
