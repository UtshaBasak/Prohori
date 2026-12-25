# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The endpoint policy file, version 1 (ADR-0060, ``docs/ENDPOINT.md``).

The documents here check what was written; :mod:`prohori.endpoint.policy.loader` compiles them
into a :class:`Policy`. Every mode defaults to ``observe`` (safety rule R1): ``ask`` and
``enforce`` are written out, never implied.
"""

import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from prohori.endpoint.guard.settings import (
    DEFAULT_BULK_DELETE_FILES,
    DEFAULT_SNAPSHOT_ACTION_BYTES,
    DEFAULT_SNAPSHOT_FILE_BYTES,
    DEFAULT_SNAPSHOT_KEEP_DAYS,
    DEFAULT_SNAPSHOT_TOTAL_BYTES,
    DEFAULT_VELOCITY_ACTIONS,
    DEFAULT_VELOCITY_WINDOW_SECONDS,
    NETWORK_AGENT_NAMES,
    McpRule,
    NetworkRule,
)
from prohori.endpoint.protected import BUILTIN_PROTECTED_PATHS as BUILTIN_PROTECTED_PATHS

# Re-exported: the list lives in a module without imports, for the guard's hook.
from prohori.endpoint.vault import Settings as VaultSettings
from prohori.schema import Severity
from prohori.suppress import Entry, EntryDocument

MAX_PLAYBOOKS = 200
MAX_QUOTAS = 100
MAX_PROTECTED_PATHS = 200
MAX_ACTIONS = 14  # every action once

_CONFIG = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

#: Ids of playbooks and quotas: the same form as suppression entry ids.
POLICY_ID_PATTERN = r"^[a-z0-9][a-z0-9_.-]{0,63}$"
#: Rule patterns: rule ids in capitals, with ``*`` standing for any run of characters.
RULE_PATTERN = r"^[A-Z0-9*-]{1,64}$"


class Mode(StrEnum):
    """How far Prohori may go: alert only, propose and wait, or act and then tell."""

    OBSERVE = "observe"
    ASK = "ask"
    ENFORCE = "enforce"

    @property
    def rank(self) -> int:
        return _MODE_RANK[self]

    def cap(self, ceiling: "Mode") -> "Mode":
        """This mode, lowered to ``ceiling`` if it is above it."""
        return self if self.rank <= ceiling.rank else ceiling


_MODE_RANK = {Mode.OBSERVE: 0, Mode.ASK: 1, Mode.ENFORCE: 2}


class Target(StrEnum):
    """What an action needs the alert to name before it can act."""

    NONE = "none"
    PROCESS = "process"
    FILE = "file"
    ADDRESS = "address"
    #: An AI agent's process tree, as process attribution names it (``extra.agent_root``).
    AGENT = "agent"


class Action(StrEnum):
    """Response actions. Every one is reversible (R3) except ``kill_process``, which no default
    uses; :mod:`prohori.endpoint.response` carries them out."""

    ALERT = "alert"
    SUSPEND_PROCESS = "suspend_process"
    #: The process, what it started, and the script or unknown program that started it.
    SUSPEND_PROCESS_TREE = "suspend_process_tree"
    KILL_PROCESS = "kill_process"
    LOWER_PRIORITY = "lower_priority"
    BLOCK_PROCESS_NETWORK = "block_process_network"
    SNAPSHOT_TARGETS = "snapshot_targets"
    BLOCK_ADDRESS = "block_address"
    QUARANTINE_FILE = "quarantine_file"
    DISABLE_PERSISTENCE = "disable_persistence"
    ISOLATE_HOST = "isolate_host"
    LOCK_SCREEN = "lock_screen"
    SUSPEND_AGENT_TREE = "suspend_agent_tree"
    RESTORE_AGENT_FILES = "restore_agent_files"

    @property
    def target(self) -> Target:
        return _TARGETS[self]


_TARGETS = {
    Action.ALERT: Target.NONE,
    Action.SUSPEND_PROCESS: Target.PROCESS,
    Action.SUSPEND_PROCESS_TREE: Target.PROCESS,
    Action.KILL_PROCESS: Target.PROCESS,
    Action.LOWER_PRIORITY: Target.PROCESS,
    Action.BLOCK_PROCESS_NETWORK: Target.PROCESS,
    Action.SNAPSHOT_TARGETS: Target.PROCESS,
    Action.BLOCK_ADDRESS: Target.ADDRESS,
    Action.QUARANTINE_FILE: Target.FILE,
    Action.DISABLE_PERSISTENCE: Target.FILE,
    Action.ISOLATE_HOST: Target.NONE,
    Action.LOCK_SCREEN: Target.NONE,
    Action.SUSPEND_AGENT_TREE: Target.AGENT,
    Action.RESTORE_AGENT_FILES: Target.AGENT,
}

#: What a quota may do: it watches every process, so it never quarantines or isolates.
QUOTA_ACTIONS = frozenset({Action.ALERT, Action.LOWER_PRIORITY, Action.SUSPEND_PROCESS})

_DURATION = re.compile(r"^([1-9][0-9]{0,5})([smhd])$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(text: str) -> timedelta:
    """``30s``, ``15m``, ``2h`` or ``7d``."""
    found = _DURATION.fullmatch(text.strip())
    if found is None:
        msg = f"invalid duration {text!r}; write a number and a unit, such as 30s, 15m, 2h or 1d"
        raise ValueError(msg)
    return timedelta(seconds=int(found.group(1)) * _UNITS[found.group(2)])


def _bounded_duration(low: timedelta, high: timedelta) -> AfterValidator:
    def check(value: str) -> str:
        span = parse_duration(value)
        if not low <= span <= high:
            msg = f"{value!r} is outside {format_duration(low)} to {format_duration(high)}"
            raise ValueError(msg)
        return value

    return AfterValidator(check)


def format_duration(span: timedelta) -> str:
    """``timedelta(minutes=30)`` -> ``30m``."""
    seconds = int(span.total_seconds())
    for unit in ("d", "h", "m"):
        if seconds % _UNITS[unit] == 0:
            return f"{seconds // _UNITS[unit]}{unit}"
    return f"{seconds}s"


Ttl = Annotated[
    str, Field(max_length=8), _bounded_duration(timedelta(minutes=1), timedelta(days=7))
]
Window = Annotated[
    str, Field(max_length=8), _bounded_duration(timedelta(seconds=10), timedelta(days=1))
]
PolicyId = Annotated[str, Field(pattern=POLICY_ID_PATTERN)]


def _rule_pattern(value: str) -> str:
    if not re.fullmatch(RULE_PATTERN, value):
        msg = (
            f"invalid rule pattern {value!r}; use a rule id in capitals such as PRH-PROC-004, "
            "with * for any characters (PRH-PROC-*)"
        )
        raise ValueError(msg)
    return value


def _as_list(value: object) -> object:
    return [value] if isinstance(value, str) else value


RulePattern = Annotated[str, Field(max_length=64), AfterValidator(_rule_pattern)]


def _severity_condition(value: str) -> str:
    text = value.strip()
    level = text.removeprefix(">=").strip()
    if level not in {s.value for s in Severity}:
        msg = f"invalid severity {value!r}; use low, medium, high or critical, or '>=high'"
        raise ValueError(msg)
    return f">={level}" if text.startswith(">=") else level


def _protected_path(value: str) -> str:
    if any(c in value for c in "\0\r\n"):
        msg = "a path cannot contain control characters"
        raise ValueError(msg)
    if not re.match(r"^(%[A-Za-z0-9_()]+%|[A-Za-z]:[\\/]|\\\\|/|~)", value):
        msg = f"{value!r} is not an absolute path; start with a drive (C:\\), %VARIABLE%, ~ or /"
        raise ValueError(msg)
    return value


class WhenDocument(BaseModel):
    """Which alerts a playbook answers: rule patterns and, optionally, a severity."""

    model_config = _CONFIG

    #: One pattern or a list of them; read as a list either way.
    rule: Annotated[
        list[RulePattern], Field(min_length=1, max_length=64), BeforeValidator(_as_list)
    ]
    severity: Annotated[str, Field(max_length=16), AfterValidator(_severity_condition)] | None = (
        None
    )

    @property
    def rules(self) -> tuple[str, ...]:
        return tuple(self.rule)


def _unique_actions(actions: list[Action]) -> list[Action]:
    if len(set(actions)) != len(actions):
        msg = "an action is listed twice"
        raise ValueError(msg)
    return actions


Actions = Annotated[
    list[Action], Field(min_length=1, max_length=MAX_ACTIONS), AfterValidator(_unique_actions)
]


class PlaybookDocument(BaseModel):
    """``playbooks[]``: what to do about matching alerts, at most at ``mode``."""

    model_config = _CONFIG

    id: PolicyId
    when: WhenDocument
    do: Actions
    mode: Mode = Mode.OBSERVE
    ttl: Ttl = "15m"


class QuotaDocument(BaseModel):
    """``quotas[]``: resource limits for processes. Checked now, enforced from step 68."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    id: PolicyId
    process: Annotated[str, Field(min_length=1, max_length=260)]
    cpu_percent: Annotated[int, Field(ge=1, le=100)] | None = None
    memory_mb: Annotated[int, Field(ge=1, le=1_048_576)] | None = None
    window: Window = Field(alias="for")
    do: Actions

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.cpu_percent is None and self.memory_mb is None:
            msg = "set cpu_percent, memory_mb or both"
            raise ValueError(msg)
        refused = [a.value for a in self.do if a not in QUOTA_ACTIONS]
        if refused:
            allowed = ", ".join(sorted(a.value for a in QUOTA_ACTIONS))
            msg = f"a quota cannot {', '.join(refused)}; it may only {allowed}"
            raise ValueError(msg)
        return self


class VelocityDocument(BaseModel):
    """``guard.velocity``: how many changing calls an agent session may make in a window."""

    model_config = _CONFIG

    actions: Annotated[int, Field(ge=5, le=10_000)] = DEFAULT_VELOCITY_ACTIONS
    window: Annotated[
        str, Field(max_length=8), _bounded_duration(timedelta(seconds=10), timedelta(hours=1))
    ] = Field(default="1m", alias="per")


_MB = 1024 * 1024


class SnapshotsDocument(BaseModel):
    """``guard.snapshots``: what is copied before agent changes, and how long it is kept."""

    model_config = _CONFIG

    max_file_mb: Annotated[int, Field(ge=1, le=4096)] = DEFAULT_SNAPSHOT_FILE_BYTES // _MB
    max_action_mb: Annotated[int, Field(ge=1, le=16_384)] = DEFAULT_SNAPSHOT_ACTION_BYTES // _MB
    max_total_mb: Annotated[int, Field(ge=16, le=1_048_576)] = DEFAULT_SNAPSHOT_TOTAL_BYTES // _MB
    keep_days: Annotated[int, Field(ge=1, le=365)] = DEFAULT_SNAPSHOT_KEEP_DAYS


class SecretsDocument(BaseModel):
    """``guard.secrets``: where secrets are expected (test fixtures), so not checked."""

    model_config = _CONFIG

    allow_paths: Annotated[
        tuple[Annotated[str, Field(min_length=1, max_length=400)], ...], Field(max_length=100)
    ] = ()


_Entry = Annotated[str, Field(min_length=1, max_length=400)]


class McpRuleDocument(BaseModel):
    """``guard.mcp[]``: what one MCP tool may reach (step 50b)."""

    model_config = _CONFIG

    server: Annotated[str, Field(min_length=1, max_length=200)]
    tool: Annotated[str, Field(min_length=1, max_length=200)] = "*"
    paths: Annotated[tuple[_Entry, ...], Field(max_length=100)] | None = None
    hosts: Annotated[tuple[_Entry, ...], Field(max_length=100)] | None = None
    deny: bool = False

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.deny and self.paths is None and self.hosts is None:
            msg = "set paths, hosts or deny: true"
            raise ValueError(msg)
        return self


def _host_entry(value: str) -> str:
    entry = value.lower().rstrip(".")
    bare = entry.removeprefix("*.")
    if not bare or "*" in bare or not all(part for part in bare.split(".")):
        msg = "a host name, an IP address or *.example.com"
        raise ValueError(msg)
    if not all(c.isalnum() or c in ".-:" for c in bare):
        msg = "a host name, an IP address or *.example.com"
        raise ValueError(msg)
    return entry


def _agent_name(value: str) -> str:
    if value.lower() not in NETWORK_AGENT_NAMES:
        msg = f"one of {', '.join(sorted(NETWORK_AGENT_NAMES))}"
        raise ValueError(msg)
    return value.lower()


_Host = Annotated[str, Field(min_length=1, max_length=253), AfterValidator(_host_entry)]
NetworkMode = Literal["open", "ask", "allowlist"]


class NetworkAgentDocument(BaseModel):
    """``guard.network.agents[]``: one agent's mode and extra hosts (step 53a)."""

    model_config = _CONFIG

    agent: Annotated[str, Field(min_length=1, max_length=40), AfterValidator(_agent_name)]
    mode: NetworkMode | None = None
    allow: Annotated[tuple[_Host, ...], Field(max_length=500)] = ()


class NetworkDocument(BaseModel):
    """``guard.network``: where agents' commands may connect (step 53a)."""

    model_config = _CONFIG

    mode: NetworkMode = "ask"
    builtin_hosts: bool = True
    allow: Annotated[tuple[_Host, ...], Field(max_length=500)] = ()
    agents: Annotated[tuple[NetworkAgentDocument, ...], Field(max_length=50)] = ()


class BoundaryDocument(BaseModel):
    """``guard.boundary``: writes outside the agent's project folder (step 53b)."""

    model_config = _CONFIG

    # YAML reads a bare ``off`` as false.
    mode: Annotated[
        Literal["off", "ask", "deny"], BeforeValidator(lambda v: "off" if v is False else v)
    ] = "ask"
    allow_paths: Annotated[
        tuple[Annotated[str, Field(min_length=1, max_length=400)], ...], Field(max_length=100)
    ] = ()


_PackageName = Annotated[str, Field(min_length=1, max_length=214)]


class PackagesDocument(BaseModel):
    """``guard.packages``: the names of packages agents install (step 57a)."""

    model_config = _CONFIG

    mode: Annotated[
        Literal["off", "ask"], BeforeValidator(lambda v: "off" if v is False else v)
    ] = "ask"
    allow: Annotated[tuple[_PackageName, ...], Field(max_length=1000)] = ()
    internal: Annotated[tuple[_PackageName, ...], Field(max_length=100)] = ()
    online: bool = False


class LinksDocument(BaseModel):
    """``guard.links``: sites that imitate a known one (step 59b)."""

    model_config = _CONFIG

    mode: Annotated[
        Literal["off", "ask"], BeforeValidator(lambda v: "off" if v is False else v)
    ] = "ask"
    allow: Annotated[tuple[_Host, ...], Field(max_length=500)] = ()


class BudgetDocument(BaseModel):
    """``guard.budget``: what one agent session may use before it is paused (step 81b)."""

    model_config = _CONFIG

    changes: Annotated[int, Field(ge=1, le=1_000_000)] | None = None
    tokens: Annotated[int, Field(ge=1000, le=10_000_000_000)] | None = None


class GuardDocument(BaseModel):
    """``guard``: the AI-agent guard's limits (steps 48 to 50)."""

    model_config = _CONFIG

    bulk_delete_files: Annotated[int, Field(ge=1, le=1_000_000)] = DEFAULT_BULK_DELETE_FILES
    velocity: VelocityDocument = VelocityDocument()
    snapshots: SnapshotsDocument = SnapshotsDocument()
    secrets: SecretsDocument = SecretsDocument()
    mcp: Annotated[tuple[McpRuleDocument, ...], Field(max_length=500)] = ()
    network: NetworkDocument = NetworkDocument()
    boundary: BoundaryDocument = BoundaryDocument()
    packages: PackagesDocument = PackagesDocument()
    links: LinksDocument = LinksDocument()
    budget: BudgetDocument = BudgetDocument()


def _vault_folder(value: str) -> str:
    # The service runs as SYSTEM, so %USERPROFILE% would be its own profile.
    if not re.match(r"^[A-Za-z]:[\\/][^\\/%]", value) or "%" in value:
        msg = f"{value!r}: write a folder's whole path, such as C:\\Users\\me\\Documents"
        raise ValueError(msg)
    return value.rstrip("\\/")


class VaultDocument(BaseModel):
    """``vault``: folders the service keeps protected copies of (step 64c)."""

    model_config = _CONFIG

    folders: Annotated[
        tuple[Annotated[str, Field(max_length=260), AfterValidator(_vault_folder)], ...],
        Field(max_length=50),
    ] = ()
    every: Annotated[
        str, Field(max_length=8), _bounded_duration(timedelta(hours=1), timedelta(days=7))
    ] = "6h"
    keep_days: Annotated[int, Field(ge=1, le=365)] = 14
    max_total_gb: Annotated[int, Field(ge=1, le=1000)] = 5
    max_file_mb: Annotated[int, Field(ge=1, le=10_000)] = 100


def _copy_folder(value: str) -> str:
    if value.startswith("/") and len(value) > 1 and ".." not in value.split("/"):
        return value.rstrip("/")
    return _vault_folder(value)


class AuditDocument(BaseModel):
    """``audit``: a second folder for the signed state of the audit log (step 81b)."""

    model_config = _CONFIG

    copy_to: Annotated[str, Field(max_length=260), AfterValidator(_copy_folder)] | None = None


class MessagesDocument(BaseModel):
    """``messages``: what the service tells the signed-in user on the screen (step 80a)."""

    model_config = _CONFIG

    screen: bool = True
    #: The lowest severity told when nothing was done; what was done or asked is always told.
    alerts: Literal["low", "medium", "high", "critical", "none"] = "critical"
    per_hour: Annotated[int, Field(ge=1, le=60)] = 6
    #: Through the channels an administrator wrote into the service's ``notify.env``.
    send: bool = True
    #: Five lines about the last seven days, once a week.
    weekly: bool = True


@dataclass(frozen=True)
class MessageSettings:
    """``messages`` as the service uses it; ``alerts`` is ``None`` for "none"."""

    screen: bool = True
    alerts: Severity | None = Severity.CRITICAL
    per_hour: int = 6
    send: bool = True
    weekly: bool = True


class AllowDocument(EntryDocument):
    """``allow[]``: a suppression entry, optionally limited to programs signed by ``signer``."""

    signer: Annotated[str, Field(min_length=1, max_length=200)] | None = None


class TopDocument(BaseModel):
    """The top of the file; the lists are checked entry by entry, for precise error paths."""

    model_config = _CONFIG

    version: Literal[1]
    mode: Mode = Mode.OBSERVE
    protected_paths: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=260), AfterValidator(_protected_path)]],
        Field(max_length=MAX_PROTECTED_PATHS),
    ] = []
    allow: Annotated[list[object], Field(max_length=1_000)] = []
    playbooks: Annotated[list[object], Field(max_length=MAX_PLAYBOOKS)] = []
    quotas: Annotated[list[object], Field(max_length=MAX_QUOTAS)] = []
    guard: GuardDocument = GuardDocument()
    vault: VaultDocument = VaultDocument()
    messages: MessagesDocument = MessagesDocument()
    audit: AuditDocument = AuditDocument()
    #: Files and folders any change of which is told (step 88b).
    watch: Annotated[
        tuple[Annotated[str, Field(max_length=260), AfterValidator(_copy_folder)], ...],
        Field(max_length=50),
    ] = ()


# ---------------------------------------------------------------- compiled policy


def _rule_regex(patterns: tuple[str, ...]) -> re.Pattern[str]:
    parts = ("[^\n]*".join(re.escape(p) for p in pattern.split("*")) for pattern in patterns)
    return re.compile("|".join(f"(?:{part})" for part in parts))


@dataclass(frozen=True)
class Playbook:
    id: str
    rules: tuple[str, ...]
    severity: str | None
    actions: tuple[Action, ...]
    mode: Mode
    ttl: timedelta

    def covers_rule(self, detector_id: str) -> bool:
        return _rule_regex(self.rules).fullmatch(detector_id) is not None

    def covers_severity(self, severity: Severity) -> bool:
        if self.severity is None:
            return True
        level = Severity(self.severity.removeprefix(">="))
        if self.severity.startswith(">="):
            return severity.rank >= level.rank
        return severity is level

    def matches(self, detector_id: str, severity: Severity) -> bool:
        return self.covers_rule(detector_id) and self.covers_severity(severity)

    @property
    def condition(self) -> str:
        text = "rule " + " or ".join(self.rules)
        return f"{text}, severity {self.severity}" if self.severity else text


@dataclass(frozen=True)
class Quota:
    id: str
    process: str
    cpu_percent: int | None
    memory_mb: int | None
    window: timedelta
    actions: tuple[Action, ...]


@dataclass(frozen=True)
class AllowEntry:
    """An allow entry: a compiled suppression entry and an optional signer."""

    entry: Entry
    signer: str | None = None

    @property
    def id(self) -> str:
        return self.entry.id

    @property
    def expires(self) -> date:
        return self.entry.expires


@dataclass(frozen=True)
class Policy:
    """A validated policy. The default (``Policy()``) only observes and has no playbooks."""

    version: int = 1
    mode: Mode = Mode.OBSERVE
    extra_protected_paths: tuple[str, ...] = ()
    allow: tuple[AllowEntry, ...] = ()
    playbooks: tuple[Playbook, ...] = ()
    quotas: tuple[Quota, ...] = ()
    guard_bulk_delete_files: int = DEFAULT_BULK_DELETE_FILES
    guard_velocity_actions: int = DEFAULT_VELOCITY_ACTIONS
    guard_velocity_window: timedelta = timedelta(seconds=DEFAULT_VELOCITY_WINDOW_SECONDS)
    guard_snapshot_file_mb: int = DEFAULT_SNAPSHOT_FILE_BYTES // _MB
    guard_snapshot_action_mb: int = DEFAULT_SNAPSHOT_ACTION_BYTES // _MB
    guard_snapshot_total_mb: int = DEFAULT_SNAPSHOT_TOTAL_BYTES // _MB
    guard_snapshot_keep_days: int = DEFAULT_SNAPSHOT_KEEP_DAYS
    guard_secret_allow_paths: tuple[str, ...] = ()
    guard_mcp_rules: tuple[McpRule, ...] = ()
    guard_network_mode: str = "ask"
    guard_network_builtin: bool = True
    guard_network_allow: tuple[str, ...] = ()
    guard_network_agents: tuple[NetworkRule, ...] = ()
    guard_boundary_mode: str = "ask"
    guard_boundary_allow: tuple[str, ...] = ()
    guard_packages_mode: str = "ask"
    guard_packages_allow: tuple[str, ...] = ()
    guard_packages_internal: tuple[str, ...] = ()
    guard_packages_online: bool = False
    guard_links_mode: str = "ask"
    guard_links_allow: tuple[str, ...] = ()
    guard_budget_changes: int | None = None
    guard_budget_tokens: int | None = None
    vault: VaultSettings = field(default_factory=VaultSettings)
    messages: MessageSettings = MessageSettings()
    audit_copy: str | None = None
    watch: tuple[str, ...] = ()

    @property
    def protected_paths(self) -> tuple[str, ...]:
        """The built-in folders, then the policy's own."""
        return BUILTIN_PROTECTED_PATHS + self.extra_protected_paths


DEFAULT_POLICY = Policy()
