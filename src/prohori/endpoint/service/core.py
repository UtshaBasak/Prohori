# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service core: what the Prohori service does, without the Windows service around it.

It owns the response engine, the low-latency path and the audit log, and answers requests from
clients. The Windows service (:mod:`prohori.endpoint.service.winservice`, through
:class:`~prohori.endpoint.service.runner.ServiceRunner`) only starts it, calls
:meth:`ServiceCore.tick` once a second, passes on shutdown and power events, and serves the
named pipe; everything that decides anything is here, so it is tested on ``FakeOS``. Every entry
point takes one lock, because those calls come from different threads.

- **Starting** writes a ``heartbeat`` record (``phase: start``), undoes actions whose outcome was
  never recorded and ends timed actions whose time is up.
- **A heartbeat** is written every ``heartbeat_interval``. At the next start, a last heartbeat
  that is neither a ``stop`` nor a ``sleep`` and lies more than three intervals back means
  Prohori was stopped without notice (killed, or the PC lost power): that gap is recorded and
  shown by ``status``. A shutdown, a restart or sleep writes its own record first, so they are
  never reported as gaps.
- **Permissions.** Who may connect at all is decided by the pipe's access list. Commands that
  weaken protection or change what Prohori did (undo, release, resetting the self-limit,
  reloading the policy, stopping) need an elevated caller; reading the status and the actions
  does not.
- **Security fixes** (step 47b): ``checkup_fix`` (elevated) starts a fix or its undo on a
  thread of its own and answers at once; ``checkup_fixes`` (any user) says how it went and which
  fixes are in effect. The job writes ``hardening`` records under the core's lock, so events go
  on being evaluated while it works.
- **The daily checkup** (step 47c): with a ``checkup`` reader, the checkup runs a few minutes
  after each start and once a day on a thread of its own, alerts when a protection got weaker
  and checks the audit log itself (:mod:`prohori.endpoint.service.checkups`). ``checkup`` (any
  user) shows the last run, read as SYSTEM; ``checkup_run`` (any user) asks for a new one.
- **The AI agent's files** (step 49d): with an ``agent_files`` reader, the service looks at the
  installing user's agent instruction, memory and settings files every half hour, read-only,
  and alerts when Prohori's hook is removed or hidden instructions appear
  (:mod:`prohori.endpoint.service.agentwatch`). ``agent_files`` (any user) shows the last look;
  ``agent_files_run`` (any user) asks for a new one.
- **Browser extensions** (step 58c): the same for the user's extensions, every hour
  (:mod:`prohori.endpoint.service.extensionwatch`; ``extensions``, ``extensions_run``).
- **Downloaded programs** (step 59c): the first run of one without a trusted signature is
  tagged for PRH-WIN-018 (:mod:`prohori.endpoint.service.downloads`; ``downloads``).
- **What the user has Prohori do at once** (step 61b): ``contain`` (elevated) cuts the PC off for an
  hour, or freezes programs or sets them aside (:mod:`prohori.endpoint.service.contain`).
- **The policy file is the only source of truth.** Changing the mode or an allow entry means
  editing the policy file (which only administrators can change) and asking for a reload; an
  invalid file is refused and the policy in force stays.
"""

import contextlib
import functools
import json
import os
import threading
from collections import deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

from prohori.endpoint import stories, tally
from prohori.endpoint.attribution import Attribution, FolderSnapshots
from prohori.endpoint.attribution.firewall import AgentFirewall
from prohori.endpoint.audit import AuditError, AuditLog, AuditRecord, read_records
from prohori.endpoint.audit.fitting import shortened
from prohori.endpoint.audit.log import HEAD, write_atomic
from prohori.endpoint.audit.verify import Report, verify
from prohori.endpoint.bootstate import BootState
from prohori.endpoint.checkup import Facts
from prohori.endpoint.checkup.fixes import Hardener, Journal, Verify
from prohori.endpoint.connections import Row
from prohori.endpoint.decoys import FIX_ID as DECOY_FIX
from prohori.endpoint.decoys import Kind as DecoyKind
from prohori.endpoint.devices import DeviceState
from prohori.endpoint.drivers import Driver
from prohori.endpoint.extensions.block import find_fix
from prohori.endpoint.guard.hook import settings_from_policy
from prohori.endpoint.guard.record import problem as agent_record_problem
from prohori.endpoint.journal import Journal as DriveJournal
from prohori.endpoint.keys import KeySource
from prohori.endpoint.lookback.places import Autostart, Oddity
from prohori.endpoint.mcp.alerts import event as mcp_event
from prohori.endpoint.mcp.alerts import problem as mcp_alert_problem
from prohori.endpoint.netstate import NetState
from prohori.endpoint.os import OperatingSystem, OSActionError
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.pathstyle import join, root
from prohori.endpoint.pipeline import EndpointPath
from prohori.endpoint.policy import (
    DEFAULT_POLICY,
    Action,
    Policy,
    PolicyFileError,
    can_restore,
    load_policy,
)
from prohori.endpoint.policy.model import Quota
from prohori.endpoint.policy.templates import Level, describe, document, level_of
from prohori.endpoint.response import ResponseEngine, Status, UndoReason, UndoResult
from prohori.endpoint.response.engine import Handled, Proposal
from prohori.endpoint.response.startup import item_of as startup_item
from prohori.endpoint.senses import Use
from prohori.endpoint.sensors.firewalllog import BlockedLog
from prohori.endpoint.service import (
    agentwatch,
    bootwatch,
    devicewatch,
    downloads,
    driverwatch,
    extensionwatch,
    filewatch,
    listenwatch,
    netwatch,
    remotewatch,
    selfwatch,
    sensewatch,
    shadowwatch,
    startupwatch,
    trust,
    vaultwatch,
)
from prohori.endpoint.service import checkups as checkup_runs
from prohori.endpoint.service.agentwatch import AgentWatch, Reading
from prohori.endpoint.service.beacons import Beacons
from prohori.endpoint.service.bootwatch import BootWatch
from prohori.endpoint.service.checkups import Checkups
from prohori.endpoint.service.contain import Contain, contain, parse_refs, user_alert
from prohori.endpoint.service.decoywatch import DecoyWatch
from prohori.endpoint.service.devicewatch import DeviceWatch
from prohori.endpoint.service.downloads import Downloads, Programs
from prohori.endpoint.service.driverwatch import DriverWatch
from prohori.endpoint.service.drivewatch import DriveReader, DriveWatch
from prohori.endpoint.service.extensionwatch import ExtensionWatch
from prohori.endpoint.service.filewatch import FileWatch
from prohori.endpoint.service.hardening import BusyError, Hardening
from prohori.endpoint.service.keywatch import KeyWatch
from prohori.endpoint.service.listenwatch import ListenWatch
from prohori.endpoint.service.listwatch import ListWatch
from prohori.endpoint.service.loadwatch import LoadWatch
from prohori.endpoint.service.longnames import full_names
from prohori.endpoint.service.looks import BusyError as LookBusyError
from prohori.endpoint.service.mcpseals import McpSeals, Seal
from prohori.endpoint.service.mcpseals import problem as seal_problem
from prohori.endpoint.service.messages import Show, Teller
from prohori.endpoint.service.netwatch import NetWatch
from prohori.endpoint.service.pastewatch import PasteWatch
from prohori.endpoint.service.protocol import (
    PROTOCOL_VERSION,
    Caller,
    ErrorCode,
    Request,
    Response,
)
from prohori.endpoint.service.quotawatch import QuotaWatch
from prohori.endpoint.service.remote import Remote
from prohori.endpoint.service.remotewatch import RemoteWatch
from prohori.endpoint.service.renamewatch import RenameWatch
from prohori.endpoint.service.scramblewatch import ScrambleWatch
from prohori.endpoint.service.scripthosts import name_script_hosts
from prohori.endpoint.service.sensewatch import SenseWatch
from prohori.endpoint.service.shadowwatch import Reader as ShadowReader
from prohori.endpoint.service.shadowwatch import ShadowWatch
from prohori.endpoint.service.startupwatch import StartupWatch
from prohori.endpoint.service.trust import TrustWatch
from prohori.endpoint.service.vaultwatch import VaultWatch
from prohori.endpoint.vault import HANDED_SECONDS, Settings, Vault
from prohori.rules import CompiledRule
from prohori.schema import Alert, Event
from prohori.version import __version__

DEFAULT_HEARTBEAT = timedelta(minutes=1)
DEFAULT_EXPIRE_EVERY = timedelta(seconds=30)
#: How often the agents' process trees are checked against the process list.
REFRESH_EVERY = timedelta(minutes=5)
#: Agent records written per minute at most (a runaway or hostile sender cannot flood the log).
AGENT_RECORDS_PER_MINUTE = 120
AGENT_RECORDS_PER_HOUR = 2000
#: MCP proxy alerts accepted an hour (any user may send one): a flood is counted, not raised.
RECENT_ALERTS = 200
MCP_ALERTS_PER_HOUR = 20
#: An agent record larger than this (as written, ASCII-escaped) is refused.
MAX_AGENT_RECORD_BYTES = 48 * 1024
#: A gap longer than this many heartbeats, with no stop or sleep record before it, is reported.
GAP_HEARTBEATS = 3
#: Why a policy is not replaced.
OWN_POLICY = "the policy in force was written by hand; say --replace to put it aside"


@dataclass(frozen=True)
class Gap:
    since: datetime
    until: datetime

    def as_dict(self) -> dict[str, Any]:
        return {
            "since": self.since.isoformat(),
            "until": self.until.isoformat(),
            "seconds": int((self.until - self.since).total_seconds()),
        }


def _time(text: object) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


Handler = Callable[["ServiceCore", Request, Caller], Any]

_P = ParamSpec("_P")
_T = TypeVar("_T")


def _serialized(method: Callable[_P, _T]) -> Callable[_P, _T]:
    """Run ``method`` under the core's lock.

    The Windows service calls the core from three kinds of thread: the service control handler
    (stop, shutdown, power), the loop that ticks once a second, and the pipe threads. They all
    write to one audit log, so every entry point takes the same (re-entrant) lock.
    """

    @functools.wraps(method)
    def locked(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        core = args[0]
        assert isinstance(core, ServiceCore)  # noqa: S101 - only used on ServiceCore methods
        with core.lock:
            return method(*args, **kwargs)

    return locked


class CommandError(Exception):
    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code


AnyLooks = (
    Checkups
    | AgentWatch
    | ExtensionWatch
    | StartupWatch
    | VaultWatch
    | QuotaWatch
    | SenseWatch
    | NetWatch
    | ListenWatch
    | FileWatch
    | BootWatch
    | DriverWatch
    | DeviceWatch
    | ShadowWatch
)


#: How often firewall rules are asked for their end while the journal cannot be trusted.
SWEEP_EVERY = timedelta(minutes=5)
#: Off in the unit tests, so that an error there is not only written down.
GUARDED = True


class ServiceCore:
    """Runs on ``machine``, records in ``audit``, follows the policy in ``policy_file``."""

    def __init__(
        self,
        machine: OperatingSystem,
        audit: AuditLog,
        rules: Sequence[CompiledRule],
        *,
        policy_file: Path | None = None,
        heartbeat_interval: timedelta = DEFAULT_HEARTBEAT,
        expire_every: timedelta = DEFAULT_EXPIRE_EVERY,
        engine_options: dict[str, Any] | None = None,
        hardener: Hardener | None = None,
        verify: Verify | None = None,
        checkup: Callable[[], Facts] | None = None,
        checkup_options: dict[str, Any] | None = None,
        agent_files: Callable[[], Reading] | None = None,
        agent_files_options: dict[str, Any] | None = None,
        extensions: Callable[[], extensionwatch.Look] | None = None,
        extensions_options: dict[str, Any] | None = None,
        programs: Programs | None = None,
        vault: Vault | None = None,
        startup: Callable[[], startupwatch.Look] | None = None,
        startup_signature: Callable[[str], Signature] | None = None,
        startup_judge: Callable[[Autostart], Oddity | None] | None = None,
        blocked_log: BlockedLog | None = None,
        senses: Callable[[], list[Use]] | None = None,
        network: Callable[[], NetState | None] | None = None,
        boot: Callable[[], BootState | None] | None = None,
        drivers: Callable[[], list[Driver] | None] | None = None,
        booted: Callable[[], datetime] | None = None,
        devices: Callable[[], DeviceState | None] | None = None,
        attribution: Attribution | None = None,
        screen: Show | None = None,
        notify_file: Path | None = None,
        decoys: Callable[[], Mapping[str, DecoyKind]] | None = None,
        shadows: ShadowReader | None = None,
        pasted: Callable[[], Mapping[str, str]] | None = None,
        windows_names: Callable[[], Collection[str]] | None = None,
        drives: DriveReader | None = None,
        journal: DriveJournal | None = None,
        written: Callable[[], Mapping[str, int]] = dict,
        keyboard: KeySource | None = None,
        blocklists: Callable[[], Path | None] | None = None,
        listeners: Callable[[], list[Row]] | None = None,
        vouch: Callable[[str], Signature] | None = None,
        watched_file: Path | None = None,
        seals_file: Path | None = None,
    ) -> None:
        self.lock = threading.RLock()
        self.machine = machine
        self.audit = audit
        self.policy_file = policy_file
        #: What each user approved for each MCP server (step 90a).
        self.mcp_seals = McpSeals(seals_file)
        self.heartbeat_interval = heartbeat_interval
        self.expire_every = expire_every
        self._last_sweep = machine.now()
        self.policy_problems: tuple[str, ...] = ()
        policy = self._read_policy() or DEFAULT_POLICY
        #: Which processes belong to AI agents (step 52c); ``None`` turns it off.
        self.attribution = attribution
        self.engine = ResponseEngine(
            machine, audit, policy, attribution=attribution, **(engine_options or {})
        )
        self.path = EndpointPath(machine, rules, policy, audit=audit, attribution=attribution)
        #: Firewall rules for agents in the allowlist network mode (step 53d).
        self.agent_firewall: AgentFirewall | None = None
        #: Tells the signed-in user what happened (step 80a); ``None`` turns it off.
        self.messages: Teller | None = None
        if screen is not None:
            self.messages = Teller(
                screen,
                lambda: self.path.policy.messages,
                machine.now,
                open_questions=self.engine.proposals,
            )
        #: Sends the same to a webhook, Slack or by mail (step 80b); ``None`` turns it off.
        self.remote: Remote | None = None
        if notify_file is not None:
            self.remote = Remote(
                notify_file,
                lambda: self.path.policy.messages,
                machine.now,
                self.engine.proposals,
            )
        if attribution is not None:
            self.agent_firewall = AgentFirewall(
                machine,
                settings_from_policy(policy),
                lambda data: self.audit.append("agent_network", data),
            )
        self._set_snapshots(policy)
        audit.second_allowed = lambda folder: (
            not machine.crosses_link(root(str(folder)), str(folder))
        )
        self._set_copy(policy)
        self._last_refresh = machine.now()
        #: Whether somebody vouches for a program: a signature on Windows, its place on Linux.
        if vouch is None and programs is not None:
            vouch = programs.signature
        self._seed_due = False
        self._listing: threading.Thread | None = None
        self.started = machine.now()
        self.raised: list[Alert] = []
        #: The last alerts, for ``prohori drill pc`` (step 75a).
        self.recent: deque[dict[str, Any]] = deque(maxlen=RECENT_ALERTS)
        self._known = {r.id: (r.meta.title, r.meta.severity) for r in rules}
        self.stop_requested = False
        #: What happened in the last weeks (step 80c), counted as it is written down.
        self.tally = tally.Tally()
        self.tally.load(read_records(audit.directory))
        audit.listener = self._count
        #: Parts of the service that fail at the moment, and why.
        self.failures: dict[str, str] = {}
        self.records_lost = 0
        self._audit_problem: str | None = None
        #: The last heartbeat before this start, if no stop, shutdown or sleep followed it.
        self.unclean: datetime | None = None
        self.gap = self._find_gap()
        #: Attacks on Prohori itself (step 75c).
        self.self_watch = selfwatch.SelfWatch(self._record_self, machine.now, booted)
        self.self_watch.load(read_records(audit.directory))
        self._stopped = False
        self._last_beat = self.started
        self._last_expire = self.started
        #: Agent records accepted in the current minute and hour, and those dropped over a limit.
        self._agent_minute = self.started
        self._agent_hour = self.started
        self._agent_count = 0
        self._agent_hour_count = 0
        self._agent_dropped = 0
        self._mcp_hour = self.started
        self._mcp_count = 0
        #: The live sensors' status (set by the runner when it starts them), shown by ``status``.
        self.sensor_status: Callable[[], dict[str, Any]] | None = None
        self.hardening: Hardening | None = None
        if hardener is not None:
            self.hardening = Hardening(
                hardener,
                verify or _no_verify,
                self._record_hardening,
                Journal.replay(read_records(audit.directory)),
                self.lock,
                machine.now,
                after=self._look_again,
            )
        self.checkups: Checkups | None = None
        if checkup is not None:
            self.checkups = Checkups(
                checkup,
                self._verify_audit,
                self._record_checkup,
                self.feed,
                self.lock,
                machine.now,
                **(checkup_options or {}),
            )
            self.checkups.load(read_records(audit.directory))
        self.agent_watch: AgentWatch | None = None
        if agent_files is not None:
            self.agent_watch = AgentWatch(
                agent_files,
                self._record_agent_files,
                self.feed,
                self.lock,
                machine.now,
                **(agent_files_options or {}),
            )
            self.agent_watch.load(read_records(audit.directory))
        self.extension_watch: ExtensionWatch | None = None
        if extensions is not None:
            self.extension_watch = ExtensionWatch(
                extensions,
                self._record_extensions,
                self.feed,
                self.lock,
                machine.now,
                **(extensions_options or {}),
            )
            self.extension_watch.load(read_records(audit.directory))
        #: Which file events are about a decoy (step 83a); ``None`` turns it off.
        self.decoy_watch: DecoyWatch | None = None
        if decoys is not None:
            self.decoy_watch = DecoyWatch(decoys, machine.now, frozenset({os.getpid()}))
        #: Documents replaced by random files, and Windows' shadow copies (step 83b).
        self.scramble_watch = ScrambleWatch(self.feed, self.lock, machine.now)
        self.shadow_watch: ShadowWatch | None = None
        if shadows is not None:
            self.shadow_watch = ShadowWatch(
                shadows, self._record_shadows, self.feed, self.lock, machine.now
            )
            self.shadow_watch.load(read_records(audit.directory))
        #: The first start of a program for remote access, and commands pasted into Windows'
        #: Run window (step 84a).
        self.remote_watch = RemoteWatch(self._record_remote, machine.now, machine.made_as)
        self.remote_watch.load(read_records(audit.directory))
        self.paste_watch: PasteWatch | None = None
        if pasted is not None:
            self.paste_watch = PasteWatch(pasted, machine.now)
        #: Libraries put under honest programs, and readers of a browser's memory (step 85a).
        self.load_watch: LoadWatch | None = None
        if windows_names is not None and programs is not None:
            self.load_watch = LoadWatch(
                windows_names, programs.signature, machine.now, self._parent_of
            )
        #: Sticks and disk images, and documents renamed in great numbers (step 85b).
        self.drive_watch: DriveWatch | None = None
        if drives is not None and programs is not None:
            self.drive_watch = DriveWatch(
                drives.letters, drives.read, programs.signature, machine.now
            )
        #: Who follows the keyboard (step 85c); Windows never says what is typed.
        self.key_watch: KeyWatch | None = None
        if keyboard is not None and programs is not None:
            self.key_watch = KeyWatch(keyboard, machine.process, programs.signature, machine.now)
        #: Files the policy names, watched for any change (step 88b).
        self.file_watch = FileWatch(
            lambda: filewatch.look_at(self.path.policy.watch, self.file_watch.known),
            lambda _data: "",
            self.feed,
            self.lock,
            machine.now,
            paths=lambda: self.path.policy.watch,
            store=watched_file,
        )
        #: The blocklists the user downloaded, and made-up names (step 86a).
        self.list_watch: ListWatch | None = None
        if blocklists is not None and vouch is not None:
            self.list_watch = ListWatch(blocklists, vouch, machine.now)
        self.rename_watch: RenameWatch | None = None
        if journal is not None:
            self.rename_watch = RenameWatch(
                journal, self.feed, self.lock, machine.now, written=written
            )
        #: What Windows Firewall turned away (step 66b); ``None`` turns it off.
        self.blocked_log = blocked_log
        #: Alerts that belong together (step 74a).
        self.stories = stories.Stories()
        self.stories.load(read_records(audit.directory))
        #: What is plugged in (step 73a); ``None`` turns it off.
        self.device_watch: DeviceWatch | None = None
        if devices is not None:
            self.device_watch = DeviceWatch(
                devices, self._record_devices, self.feed, self.lock, machine.now
            )
            self.device_watch.load(read_records(audit.directory))
        #: The drivers and who vouches for them (step 72b); ``None`` turns it off.
        self.driver_watch: DriverWatch | None = None
        if drivers is not None:
            self.driver_watch = DriverWatch(
                drivers, self._record_drivers, self.feed, self.lock, machine.now
            )
            self.driver_watch.load(read_records(audit.directory))
        #: What the PC starts from (step 72a); ``None`` turns it off.
        self.boot_watch: BootWatch | None = None
        if boot is not None:
            self.boot_watch = BootWatch(boot, self._record_boot, self.feed, self.lock, machine.now)
            if startup_signature is not None:
                self.boot_watch.signature = startup_signature
            self.boot_watch.load(read_records(audit.directory))
        #: The local network (step 71); ``None`` turns it off.
        self.net_watch: NetWatch | None = None
        if network is not None:
            self.net_watch = NetWatch(
                network, self._record_network, self.feed, self.lock, machine.now
            )
            self.net_watch.load(read_records(audit.directory))
        #: Programs that begin to wait for calls (step 86b); ``None`` turns it off.
        self.listen_watch: ListenWatch | None = None
        if listeners is not None:
            self.listen_watch = ListenWatch(
                listeners, self._record_listeners, self.feed, self.lock, machine.now
            )
            judge_program = startup_signature or vouch
            if judge_program is not None:
                self.listen_watch.signature = judge_program
            self.listen_watch.load(read_records(audit.directory))
        #: Who uses the camera and microphone (step 70); ``None`` turns it off.
        self.sense_watch: SenseWatch | None = None
        if senses is not None:
            self.sense_watch = SenseWatch(
                senses,
                self._record_senses,
                self.feed,
                self.lock,
                machine.now,
                processes=machine.processes,
            )
            if startup_signature is not None:
                self.sense_watch.signature = startup_signature
            self.sense_watch.load(read_records(audit.directory))
        #: The policy's limits for processor time and memory (step 68).
        self.quota_watch = QuotaWatch(
            machine.resource_use,
            lambda _data: "",
            self.feed,
            self.lock,
            machine.now,
            quotas=self._quotas,
            own_pids=frozenset({os.getpid()}),
        )
        self.startup_watch: StartupWatch | None = None
        if startup is not None:
            self.startup_watch = StartupWatch(
                startup,
                self._record_startup,
                self.feed,
                self.lock,
                machine.now,
            )
            if startup_signature is not None:
                self.startup_watch.signature = startup_signature
            self.startup_watch.judge = startup_judge
            self.startup_watch.load(read_records(audit.directory))
        #: Protected copies of the folders the policy names (step 64c); ``None`` turns it off.
        self.vault = vault
        self.vault_watch: VaultWatch | None = None
        if vault is not None:
            self.vault_watch = VaultWatch(
                vaultwatch.reader(vault, self.vault_settings),
                self._record_vault,
                self.feed,
                self.lock,
                machine.now,
                every=policy.vault.every,
                first_delay=vaultwatch.FIRST_DELAY,
            )
            self.vault_watch.load(read_records(audit.directory))
        #: Downloaded programs without a signature (step 59c); ``None`` turns it off.
        self.downloads: Downloads | None = None
        self.trust: TrustWatch | None = None
        #: Programs that report at regular times (step 67).
        self.beacons: Beacons | None = None
        if programs is not None:
            self.downloads = Downloads(
                programs,
                lambda path: not machine.crosses_link(root(path), path),
                self._record_downloads,
                machine.now,
            )
            self.downloads.load(read_records(audit.directory))
            self.trust = TrustWatch(programs, self.downloads.plain, self._record_programs)
            self.trust.load(read_records(audit.directory))
        if vouch is not None:
            self.beacons = Beacons(vouch, lambda path: not machine.crosses_link(root(path), path))

    def _count(self, record: AuditRecord) -> None:
        self.tally.add(record.kind, record.data, record.time)

    def summary(self, days: int) -> dict[str, Any]:
        latest = self.checkups.status() if self.checkups is not None else {}
        return {
            **self.tally.summary(self.machine.now(), days),
            "in_effect": len(self.engine.in_effect()),
            "waiting": len(self.engine.proposals),
            "attention": latest.get("attention"),
        }

    def _tell_the_week(self) -> None:
        if not self.path.policy.messages.weekly or not tally.due(self.tally, self.machine.now()):
            return
        lines = tally.lines(self.summary(tally.WEEK.days))
        self.audit.append("note", {"event": tally.WEEKLY})
        for teller in self._tellers:
            teller.week(lines)

    def _record(self, kind: str, data: dict[str, Any]) -> str:
        """Write down what a watcher saw. Whatever keeps the record from being written (a full disk)
        must not keep the watcher from raising its alert."""
        try:
            return self.audit.append(kind, shortened(data)).time
        except (OSError, AuditError) as error:
            self.records_lost += 1
            self.failures[f"record {kind}"] = f"{type(error).__name__}: {str(error)[:200]}"
            return self.machine.now().isoformat()

    def _record_hardening(self, data: dict[str, Any]) -> str:
        if self.decoy_watch is not None and data.get("fix") == DECOY_FIX:
            self.decoy_watch.soon()
        if self.checkups is not None and isinstance(data.get("fix"), str):
            self.checkups.note_fix(data["fix"], undone=data.get("phase") == "undo_intent")
        return self._record("hardening", data)

    def _look_again(self) -> None:
        """After a fix or its undo: what the last checkup found is no longer so."""
        if self.checkups is not None:
            self.checkups.again()

    def _record_checkup(self, data: dict[str, Any]) -> str:
        return self._record(checkup_runs.RECORD_KIND, data)

    def _record_agent_files(self, data: dict[str, Any]) -> str:
        return self._record(agentwatch.RECORD_KIND, data)

    def _record_extensions(self, data: dict[str, Any]) -> str:
        return self._record(extensionwatch.RECORD_KIND, data)

    def _quotas(self) -> tuple[Quota, ...]:
        return self.path.policy.quotas

    def vault_settings(self) -> Settings:
        """What the policy in force says now."""
        return self.path.policy.vault

    def _record_startup(self, data: dict[str, Any]) -> str:
        return self._record(startupwatch.RECORD_KIND, data)

    def _record_self(self, data: dict[str, Any]) -> str:
        return self._record(selfwatch.RECORD_KIND, data)

    def _record_listeners(self, data: dict[str, Any]) -> str:
        return self._record(listenwatch.RECORD_KIND, data)

    def _parent_of(self, pid: int) -> int | None:
        try:
            entry = self.machine.process(pid)
        except (OSError, OSActionError):
            return None
        return entry.parent_pid if entry is not None else None

    def _record_remote(self, data: dict[str, Any]) -> str:
        return self._record(remotewatch.RECORD_KIND, data)

    def _record_shadows(self, data: dict[str, Any]) -> str:
        return self._record(shadowwatch.RECORD_KIND, data)

    def _record_devices(self, data: dict[str, Any]) -> str:
        return self._record(devicewatch.RECORD_KIND, data)

    def _record_drivers(self, data: dict[str, Any]) -> str:
        return self._record(driverwatch.RECORD_KIND, data)

    def _record_boot(self, data: dict[str, Any]) -> str:
        return self._record(bootwatch.RECORD_KIND, data)

    def _record_network(self, data: dict[str, Any]) -> str:
        return self._record(netwatch.RECORD_KIND, data)

    def _record_senses(self, data: dict[str, Any]) -> str:
        return self._record(sensewatch.RECORD_KIND, data)

    def _record_vault(self, data: dict[str, Any]) -> str:
        return self._record(vaultwatch.RECORD_KIND, data)

    def _record_programs(self, data: dict[str, Any]) -> str:
        return self._record(trust.RECORD_KIND, data)

    def _record_downloads(self, data: dict[str, Any]) -> str:
        return self._record(downloads.RECORD_KIND, data)

    @property
    def _looks(self) -> tuple[AnyLooks, ...]:
        """Everything the service looks at by itself."""
        every = (
            self.checkups,
            self.agent_watch,
            self.extension_watch,
            self.startup_watch,
            self.vault_watch,
            self.quota_watch,
            self.sense_watch,
            self.net_watch,
            self.listen_watch,
            self.file_watch,
            self.boot_watch,
            self.driver_watch,
            self.device_watch,
            self.shadow_watch,
        )
        return tuple(runs for runs in every if runs is not None)

    def _verify_audit(self) -> Report:
        """Also against the second copy, when its folder is there: who can change the log and the
        first copy may not reach the other disk."""
        audit = self.audit
        report = verify(audit.directory, key=audit.key, copy_dir=audit.copy_dir)
        second = audit.second_copy
        if not report.ok or second is None or not (second / HEAD).is_file():
            return report
        return verify(audit.directory, key=audit.key, copy_dir=second)

    def _set_copy(self, policy: Policy) -> None:
        wanted = Path(policy.audit_copy) if policy.audit_copy else None
        if wanted == self.audit.second_copy:
            return
        self.audit.second_copy = wanted
        self.audit.copy_second()

    def wait_for_fixes(self, timeout: float) -> None:
        """Let a running fix finish before the service stops (not under the core's lock: the
        fix needs it to record its outcome)."""
        if self.hardening is not None:
            self.hardening.wait(timeout)

    def stop_checkups(self, timeout: float) -> None:
        """Let no checkup or look at the agent files record anything any more, and give a
        running one ``timeout`` seconds to see that (not under the core's lock: the run takes it
        to finish)."""
        with self.lock:
            for runs in self._looks:
                runs.stop()
        for runs in self._looks:
            runs.wait(timeout)
        self.wait_for_processes(timeout)

    # ------------------------------------------------------------------ life cycle

    def _find_gap(self) -> Gap | None:
        last: dict[str, Any] | None = None
        for record in read_records(self.audit.directory):
            if record.get("kind") == "heartbeat" and isinstance(record.get("data"), dict):
                last = record
        if last is None:
            return None
        when = _time(last.get("time"))
        phase = last["data"].get("phase")
        if when is None or phase in {"stop", "sleep"}:
            return None
        self.unclean = when
        if self.started - when > self.heartbeat_interval * GAP_HEARTBEATS:
            return Gap(when, self.started)
        return None

    def _set_snapshots(self, policy: Policy) -> None:
        """Copy agents' working folders only while the policy can put files back; watch the
        trees with the policy's guard settings (step 53c)."""
        if self.attribution is None:
            return
        from prohori.endpoint.attribution import TreeWatch

        settings = settings_from_policy(policy)
        if self.agent_firewall is not None:
            self.agent_firewall.use(settings)
        if self.attribution.watch is None:
            self.attribution.watch = TreeWatch(settings)
        else:
            self.attribution.watch.settings = settings
        if not can_restore(policy):
            self.attribution.snapshots = None
        elif self.attribution.snapshots is None:
            directory = join(self.engine.context.snapshot_dir, "agents")
            self.attribution.snapshots = FolderSnapshots(self.machine, directory)

    @_serialized
    def start(self) -> list[UndoResult]:
        """Record the start (and any gap), then settle what the journal left open."""
        data: dict[str, Any] = {"phase": "start", "version": __version__}
        if self.gap is not None:
            data["gap"] = self.gap.as_dict()
        if self.policy_problems:
            data["policy_problems"] = list(self.policy_problems)
        self.audit.append("heartbeat", data)
        # The running agents are found from the first tick, on a thread: listing every process
        # with its command line takes seconds, and neither the pipe nor events may wait.
        self._seed_due = self.attribution is not None
        settled = self.engine.recover() + self.engine.expire()
        self._safely("old firewall rules", self.engine.sweep)
        policy = self.engine.context.policy
        self.feed([*self.self_watch.started(self.unclean), *self.self_watch.policy_read(policy)])
        return settled

    @_serialized
    def tick(self) -> None:
        """Call about once a second: heartbeats and expiry when due."""
        now = self.machine.now()
        for name, part in self._parts(now):
            self._safely(name, part)

    def _safely(self, name: str, part: Callable[[], object]) -> None:
        """One part that fails must neither end the service nor keep the others from their turn."""
        try:
            part()
        except Exception as error:
            if not GUARDED:
                raise
            if name not in self.failures:  # told once, not every second
                with contextlib.suppress(Exception):  # it may be the audit log that fails
                    self.note("a part of the service failed", part=name, error=type(error).__name__)
            self.failures[name] = f"{type(error).__name__}: {str(error)[:200]}"
        else:
            self.failures.pop(name, None)

    def _parts(self, now: datetime) -> Iterator[tuple[str, Callable[[], object]]]:
        """What is due about once a second, each with a name for :attr:`failures`."""
        yield "heartbeat", lambda: self._beat(now)
        yield "expiry", lambda: self._expire(now)
        if self.attribution is not None:
            yield "processes", lambda: self._refresh(now)
        if self.paste_watch is not None:
            yield "pasted commands", partial(self._feed_from, partial(self.paste_watch.poll, now))
        if self.blocked_log is not None:
            yield "firewall log", partial(self._feed_from, self.blocked_log.poll)
        if self.key_watch is not None:
            yield "keyboard", partial(self._feed_from, self.key_watch.poll)
        ticking = (
            self.list_watch,
            self.rename_watch,
            self.decoy_watch,
            self.checkups,
            self.agent_watch,
            self.extension_watch,
            self.quota_watch,
            self.sense_watch,
            self.net_watch,
            self.listen_watch,
            self.file_watch if self.path.policy.watch or self.file_watch.known else None,
            self.boot_watch,
            self.driver_watch,
            self.device_watch,
            self.shadow_watch,
            self.startup_watch,
        )
        for watch in ticking:
            if watch is not None:
                yield type(watch).__name__, partial(watch.tick, now)
        yield "stories", self.save_stories
        yield "own state", lambda: self._look_at_itself(now)
        if self.vault_watch is not None:
            yield "vault", lambda: self._keep_copies(now)
        if self.agent_firewall is not None and self.attribution is not None:
            firewall, roots = self.agent_firewall, self.attribution.roots
            yield "agent firewall", lambda: firewall.tick(now, list(roots.values()))

    def _beat(self, now: datetime) -> None:
        if now - self._last_beat < self.heartbeat_interval:
            return
        self._last_beat = now
        self.audit.append("heartbeat", {"phase": "beat"})
        self._tell_the_week()

    def _expire(self, now: datetime) -> None:
        if now - self._last_expire >= self.expire_every:
            self._last_expire = now
            self.engine.expire()
            if self.engine.journal_problems and now - self._last_sweep >= SWEEP_EVERY:
                self._last_sweep = now  # the journal does not say what is to end
                self.engine.sweep()

    def _refresh(self, now: datetime) -> None:
        if self._seed_due or now - self._last_refresh >= REFRESH_EVERY:
            self._list_processes(first=self._seed_due)
            self._seed_due = False
            self._last_refresh = now

    def _feed_from(self, poll: Callable[[], list[Event]]) -> None:
        if events := poll():
            self.feed(events)

    def _look_at_itself(self, now: datetime) -> None:
        if self.sensor_status is not None and self.self_watch.due(now):
            self.feed(self.self_watch.look(self.sensor_status()))
        problem = self.audit.problem
        if problem is not None and self._audit_problem is None:
            self.note("the audit log could not be kept in order", problem=problem)
        self._audit_problem = problem

    def _keep_copies(self, now: datetime) -> None:
        if self.vault_watch is not None:
            self.vault_watch.every = self.vault_settings().every
            self.vault_watch.tick(now)
        if self.vault is not None:
            self.vault.take_back(HANDED_SECONDS)

    def _list_processes(self, *, first: bool) -> None:
        """List the running processes on a thread of its own (it takes seconds as SYSTEM, and
        events must not wait for it), then update the agents' trees under the lock."""
        if self._listing is not None and self._listing.is_alive():
            return
        attribution = self.attribution
        if attribution is None:
            return

        def work() -> None:
            try:
                running = self.machine.processes()
            except (OSError, OSActionError):
                return  # tried again at the next refresh
            with self.lock:
                if self._stopped:  # the log is being closed: nothing may be written any more
                    return
                self.stories.seed(running)
                self.remote_watch.seed(running)
                if first:
                    attribution.seed(running)
                else:
                    attribution.refresh(running)

        self._listing = threading.Thread(target=work, name="prohori-processes", daemon=True)
        self._listing.start()

    def wait_for_processes(self, timeout: float | None = None) -> None:
        """Let a process listing started by :meth:`tick` finish (tests, and stopping)."""
        if self._listing is not None:
            self._listing.join(timeout)

    @_serialized
    def note(self, event: str, **data: Any) -> None:  # noqa: ANN401 - JSON values
        """Record something worth knowing in the audit log."""
        self.audit.append("note", {"event": event, **data})

    @_serialized
    def on_stop(self, reason: str) -> None:
        """The service is stopping (a user stop, a shutdown or a restart)."""
        self._stopped = True
        if self.rename_watch is not None:
            self.rename_watch.stop()
        if self.key_watch is not None:
            self.key_watch.source.close()
        for runs in self._looks:
            runs.stop()
        if self.agent_firewall is not None:
            with self.lock:
                self.agent_firewall.clear("the service stopped")
        for teller in self._tellers:
            teller.stop()
        self.save_stories(wait=False)
        self.audit.append("heartbeat", {"phase": "stop", "reason": reason[:64]})

    @_serialized
    def on_power(self, state: str) -> None:
        """The PC is going to sleep or waking up (``sleep`` or ``wake``)."""
        if state not in {"sleep", "wake"}:
            msg = f"unknown power state {state!r}"
            raise ValueError(msg)
        self.audit.append("heartbeat", {"phase": state})
        if state == "wake":
            self._last_beat = self.machine.now()
            if self.boot_watch is not None:
                self.boot_watch.soon()

    @_serialized
    def feed(self, events: Iterable[Event]) -> None:
        """Run events through the rules, the policy and the response engine."""
        events = full_names(events)
        if self.checkups is not None:
            self.checkups.note_events(events)
        events = name_script_hosts(self.machine, events)
        if self.decoy_watch is not None:
            events = self.decoy_watch.feed(events)
        if self.downloads is not None:
            events = self.downloads.feed(events)
        if self.trust is not None:  # after the downloads, whose tag it reads
            events = self.trust.feed(events)
        if self.beacons is not None:
            events = self.beacons.feed(events)
        events = self.remote_watch.feed(events)
        if self.load_watch is not None:
            events = self.load_watch.feed(events)
        if self.drive_watch is not None:
            events = self.drive_watch.feed(events)
        if self.list_watch is not None:
            events = self.list_watch.feed(events)
        self.stories.observe(events)
        self.scramble_watch.observe(events)
        self.file_watch.observe(events)
        if self.net_watch is not None:
            self.net_watch.observe(events)
        alerted = False
        first_runs: dict[str, list[Handled]] = {}
        for response in self.path.feed(events):
            self.recent.append(_short(response.alert, self.stories.who(response.alert)))
            alerted = (
                self.stories.alert(response.alert, repeat=response.repeat) is not None or alerted
            )
            handled = self.engine.handle(response)
            self.raised.extend(handled.raised)
            for teller in self._tellers:  # only noted here; told on threads of their own
                teller.alert(response.alert, handled)
            if response.alert.detector_id in {downloads.RULE, *trust.RULES}:
                pid = response.alert.entities.get("process.pid", "")
                first_runs.setdefault(pid, []).append(handled)
        if self.downloads is not None:
            self.downloads.note(first_runs)
        if self.trust is not None:
            self.trust.note(first_runs)
        if self.attribution is not None:
            self.engine.restore_late_deletes()
        # Last: this runs the path once more, and what was done above has to be noted by then.
        if alerted:
            grown = self.stories.grown(self.machine.now())
            self.save_stories(wait=False)
            if grown:
                self.feed(grown)

    @property
    def _tellers(self) -> tuple[Teller, ...]:
        remote = tuple(self.remote.tellers.values()) if self.remote is not None else ()
        return (self.messages, *remote) if self.messages is not None else remote

    def save_stories(self, *, wait: bool = True) -> None:
        for data in self.stories.unsaved(self.machine.now(), wait=wait):
            self._record(stories.RECORD_KIND, data)

    # ------------------------------------------------------------------ MCP proxy alerts

    @_serialized
    def mcp_alert(self, args: dict[str, Any], caller: Caller) -> dict[str, Any]:
        """An MCP server was suspended by the proxy (step 50b): recorded, and raised as
        PRH-WIN-012. Any user may send one; at most :data:`MCP_ALERTS_PER_HOUR` an hour."""
        problem = mcp_alert_problem(args)
        if problem is not None:
            raise CommandError(ErrorCode.BAD_REQUEST, problem)
        now = self.machine.now()
        if now - self._mcp_hour >= timedelta(hours=1):
            self._mcp_hour, self._mcp_count = now, 0
        if self._mcp_count >= MCP_ALERTS_PER_HOUR:
            raise CommandError(ErrorCode.FAILED, "too many MCP alerts; try later")
        self._mcp_count += 1
        data = {**args, "user": caller.user, "pid": caller.pid}
        record = self.audit.append("mcp", data)
        self.feed([mcp_event(args, caller.user, now)])
        return {"seq": record.seq}

    # ------------------------------------------------------------------ policy

    def _read_policy(self) -> Policy | None:
        if self.policy_file is None or not self.policy_file.exists():
            self.policy_problems = ()
            return None
        try:
            policy = load_policy(self.policy_file)
        except PolicyFileError as error:
            self.policy_problems = tuple(e.format(error.file.name) for e in error.errors)
            return None
        self.policy_problems = ()
        return policy

    @_serialized
    def set_level(self, level: Level, *, replace_own: bool) -> dict[str, Any]:
        """Write the policy file of ``level`` and put it into force. The file before it is kept
        beside it. A policy somebody wrote by hand is only replaced on request."""
        file = self.policy_file
        if file is None:
            return {"problems": ["this service has no policy file"]}
        kept = None
        if file.exists():
            before = self._read_policy()
            if (before is None or level_of(before) is None) and not replace_own:
                return {"problems": [OWN_POLICY]}
            kept = file.with_name(f"policy.before-{self.machine.now():%Y%m%d-%H%M%S}.yml")
            file.replace(kept)
        write_atomic(file, document(level).encode("utf-8"), fsync=self.audit.fsync)
        done = self.reload_policy()
        return {**done, "kept": str(kept) if kept is not None else None}

    @_serialized
    def reload_policy(self) -> dict[str, Any]:
        policy = self._read_policy()
        if policy is None and self.policy_problems:
            return {"reloaded": False, "problems": list(self.policy_problems)}
        policy = policy or DEFAULT_POLICY
        self.engine.context = replace(self.engine.context, policy=policy)
        self.path.policy = policy
        self._set_snapshots(policy)
        if self.remote is not None:
            self.remote.load()
        self._set_copy(policy)
        self.audit.append("note", {"event": "policy reloaded", "mode": policy.mode.value})
        self.feed(self.self_watch.policy_read(policy))
        return {"reloaded": True, "mode": policy.mode.value, "problems": []}

    # ------------------------------------------------------------------ agent records

    @_serialized
    def agent_record(self, args: dict[str, Any], caller: Caller) -> dict[str, Any]:
        """Append what an AI agent's tool call did, as the guard's hook reports it (any user
        may send one; the caller is recorded as the transport established it). At most
        :data:`AGENT_RECORDS_PER_MINUTE` a minute and :data:`AGENT_RECORDS_PER_HOUR` an hour are
        written (the audit log keeps every file, so a flood would fill the disk); the rest are
        counted and the count is written with the next accepted record."""
        problem = agent_record_problem(args)
        if problem is None and len(json.dumps(args)) > MAX_AGENT_RECORD_BYTES:
            problem = "the record is too large"
        if problem is not None:
            raise CommandError(ErrorCode.BAD_REQUEST, problem)
        now = self.machine.now()
        if now - self._agent_minute >= timedelta(minutes=1):
            self._agent_minute, self._agent_count = now, 0
        if now - self._agent_hour >= timedelta(hours=1):
            self._agent_hour, self._agent_hour_count = now, 0
        if (
            self._agent_count >= AGENT_RECORDS_PER_MINUTE
            or self._agent_hour_count >= AGENT_RECORDS_PER_HOUR
        ):
            self._agent_dropped += 1
            raise CommandError(ErrorCode.FAILED, "too many agent records; try later")
        self._agent_count += 1
        self._agent_hour_count += 1
        data = {**args, "user": caller.user, "pid": caller.pid}
        if self._agent_dropped:
            data["dropped_before"], self._agent_dropped = self._agent_dropped, 0
        self.audit.append("agent", data)
        return {"seq": self.audit.seq}

    # ------------------------------------------------------------------ requests

    @_serialized
    def handle(self, request: Request, caller: Caller) -> Response:
        """Answer one request. Never raises: every failure becomes an error answer."""
        entry = COMMANDS.get(request.cmd)
        if entry is None:
            return Response.failure(request.id, ErrorCode.UNKNOWN_COMMAND, request.cmd)
        handler, needs_elevation = entry
        if needs_elevation and not caller.elevated:
            message = (
                f"{request.cmd} changes Prohori's protection; run it from an administrator prompt"
            )
            return Response.failure(request.id, ErrorCode.NOT_PERMITTED, message)
        try:
            result = handler(self, request, caller)
        except CommandError as error:
            return Response.failure(request.id, error.code, str(error))
        except Exception as error:
            self.audit.append("note", {"event": "request failed", "cmd": request.cmd})
            return Response.failure(request.id, ErrorCode.FAILED, str(error)[:500])
        if needs_elevation:
            self.audit.append("note", {"event": "request", "cmd": request.cmd, "user": caller.user})
        return Response(request.id, ok=True, result=result)

    @_serialized
    def status(self) -> dict[str, Any]:
        policy = self.engine.context.policy
        counts = self.path.counts
        return {
            "version": __version__,
            "protocol": PROTOCOL_VERSION,
            "started": self.started.isoformat(),
            "mode": policy.mode.value,
            "level": level.value if (level := level_of(policy)) is not None else None,
            "policy_problems": list(self.policy_problems),
            "breaker_tripped": self.engine.breaker.tripped,
            "in_effect": len(self.engine.in_effect()),
            "proposals": len(self.engine.proposals),
            "journal_problems": list(self.engine.journal_problems),
            "last_gap": self.gap.as_dict() if self.gap else None,
            "audit_seq": self.audit.seq,
            "audit_problem": self.audit.problem,
            "failures": dict(self.failures),
            "records_lost": self.records_lost,
            "audit_copy": (
                {"folder": str(self.audit.second_copy), "state": self.audit.second_state}
                if self.audit.second_copy is not None
                else None
            ),
            "events": counts.events,
            "alerts": counts.alerts,
            "events_lost": counts.lost,
            "events_late": counts.late_events,
            "sensors": self.sensor_status() if self.sensor_status is not None else None,
            "checkup": self.checkups.status() if self.checkups is not None else None,
            "agent_files": self.agent_watch.status() if self.agent_watch is not None else None,
            "extensions": (
                self.extension_watch.status() if self.extension_watch is not None else None
            ),
            "agents": self._agents_status(),
            "decoys": self.decoy_watch.status() if self.decoy_watch is not None else None,
            "blocklists": self.list_watch.status() if self.list_watch is not None else None,
            "watched": self.file_watch.status() if self.path.policy.watch else None,
            "keyboard": (
                {"problem": self.key_watch.source.problem} if self.key_watch is not None else None
            ),
            "messages": self.messages.status() if self.messages is not None else None,
            "notify": self.remote.status() if self.remote is not None else None,
            "quotas": self.quota_watch.status(),
            "firewall_log": self.blocked_log.status() if self.blocked_log is not None else None,
        }

    def _agents_status(self) -> dict[str, Any] | None:
        attribution = self.attribution
        if attribution is None:
            return None
        return {
            "trees": [
                {
                    "agent": root.agent.id,
                    "root": root.key,
                    "processes": sum(1 for m in attribution.members.values() if m.root == ref),
                    "deleted": root.deleted_total,
                    "copy": root.snapshot_note,
                }
                for ref, root in attribution.roots.items()
            ],
            "copies_folders": attribution.snapshots is not None,
            "not_tracked": attribution.dropped,
            "firewall": self.agent_firewall.status() if self.agent_firewall else None,
        }


def _no_verify(_fix_id: str) -> None:
    return None


def _undo_results(results: list[UndoResult]) -> list[dict[str, Any]]:
    return [
        {"id": r.record.id, "action": r.record.action, "ok": r.ok, "detail": r.detail}
        for r in results
    ]


def _cmd_ping(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401 - JSON
    return {"version": __version__, "protocol": PROTOCOL_VERSION, "commands": sorted(COMMANDS)}


def _cmd_status(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    return core.status()


def _cmd_actions(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    show_all = request.args.get("all") is True
    actions = core.engine.actions.values() if show_all else core.engine.in_effect()
    return [a.as_dict() for a in actions]


def _cmd_undo(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    action_id = request.args.get("id")
    if not isinstance(action_id, str) or action_id not in core.engine.actions:
        raise CommandError(ErrorCode.NOT_FOUND, f"no action {action_id!r} in the journal")
    result = core.engine.undo(action_id, UndoReason.USER)
    if (
        result.ok
        and core.startup_watch is not None
        and result.record.action == Action.DISABLE_PERSISTENCE.value
    ):
        core.startup_watch.expect(startup_item(result.record.undo or {}))
    if core.downloads is not None and result.ok:
        core.downloads.released(action_id)
    if core.trust is not None and result.ok:
        core.trust.released(action_id)
    return _undo_results([result])


def _cmd_proposals(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    """The questions that wait for an answer, the oldest first."""
    core.engine.expire_proposals()
    return [p.as_dict() for p in core.engine.proposals.values()]


def _asked(core: ServiceCore, request: Request) -> Proposal:
    core.engine.expire_proposals()
    wanted = request.args.get("id")
    found = core.engine.proposals.get(wanted) if isinstance(wanted, str) else None
    if found is None:
        raise CommandError(ErrorCode.NOT_FOUND, f"no question {wanted!r} waits for an answer")
    return found


def _cmd_approve(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    proposal = _asked(core, request)
    result = core.engine.approve(proposal.id)
    done = result.status in {Status.DONE, Status.SKIPPED}
    if done and result.id:
        for watch in (core.downloads, core.trust):
            if watch is not None and result.action is Action.SUSPEND_PROCESS:
                watch.approved(proposal.id, result.id)
    row = {"id": result.id or proposal.id, "action": result.action.value}
    return [{**row, "ok": done, "detail": result.detail}]


def _cmd_decline(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    proposal = _asked(core, request)
    core.engine.decline(proposal.id)
    detail = "declined; nothing was done"
    if proposal.action is Action.SUSPEND_PROCESS:
        for watch in (core.downloads, core.trust):
            if watch is not None and proposal.id in watch.held:
                watch.released(proposal.id)  # "let it run" is an answer too: it is not asked again
                detail = "declined; this program may run from now on without a question"
    row = {"id": proposal.id, "action": proposal.action.value}
    return [{**row, "ok": True, "detail": detail}]


def _cmd_contain(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    try:
        what = Contain(str(request.args.get("what")))
        return contain(core.engine, what, parse_refs(request.args.get("processes", [])))
    except ValueError as error:
        raise CommandError(ErrorCode.BAD_REQUEST, str(error)) from None


def _cmd_release_all(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    only = request.args.get("only")
    if only not in (None, "containment"):
        raise CommandError(ErrorCode.BAD_REQUEST, f"cannot release only {only!r}")
    if core.agent_firewall is not None:
        core.agent_firewall.release()  # paused until the policy is loaded again (step 53d)
    if only == "containment":
        return _undo_results(core.engine.release_containment())
    return _undo_results(core.engine.release_all())


def _cmd_reset_breaker(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    core.engine.reset_breaker()
    return {"breaker_tripped": False}


def _cmd_summary(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    days = request.args.get("days", tally.WEEK.days)
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= tally.KEPT_DAYS:
        raise CommandError(ErrorCode.BAD_REQUEST, f"days must be 1 to {tally.KEPT_DAYS}")
    return core.summary(days)


def _cmd_test_message(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    """One message on every way there is, so that somebody sees whether it arrives."""
    for teller in core._tellers:
        teller.test()
    return {"ways": len(core._tellers)}


def _cmd_policy(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    """The policy in force, in sentences."""
    policy = core.path.policy
    level = level_of(policy)
    return {
        "level": level.value if level is not None else None,
        "mode": policy.mode.value,
        "file": bool(core.policy_file is not None and core.policy_file.exists()),
        "words": describe(policy, core._known),
    }


def _cmd_policy_level(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    try:
        level = Level(str(request.args.get("level")))
    except ValueError:
        raise CommandError(ErrorCode.BAD_REQUEST, "no such level") from None
    return core.set_level(level, replace_own=request.args.get("replace") is True)


def _cmd_reload_policy(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    return core.reload_policy()


def _cmd_agent_record(core: ServiceCore, request: Request, caller: Caller) -> Any:  # noqa: ANN401
    return core.agent_record(request.args, caller)


def _cmd_mcp_alert(core: ServiceCore, request: Request, caller: Caller) -> Any:  # noqa: ANN401
    return core.mcp_alert(request.args, caller)


def _cmd_mcp_seal(core: ServiceCore, request: Request, caller: Caller) -> Any:  # noqa: ANN401
    """The proxy of one user asks for the seal of a server, or sets the part not known yet."""
    problem = seal_problem(request.args)
    if problem is not None or not caller.user:
        raise CommandError(ErrorCode.BAD_REQUEST, problem or "the caller is not known")
    server = request.args["server"]
    given = Seal(request.args["tools"], request.args["instructions"])
    seal, new = core.mcp_seals.ask(caller.user, server, given)
    if new:
        core.audit.append("mcp", {"sealed": server, "user": caller.user, "by": "first use"})
    full = core.mcp_seals.full(caller.user, server)
    return {
        "user": caller.user,
        "tools": seal.tools,
        "instructions": seal.instructions,
        "full": full,
    }


def _cmd_mcp_seal_replace(core: ServiceCore, request: Request, caller: Caller) -> Any:  # noqa: ANN401
    """The user approved a changed server, behind the administrator prompt."""
    args = dict(request.args)
    user = args.pop("user", None)
    problem = seal_problem(args)
    if problem is not None or not isinstance(user, str) or not 0 < len(user) <= 200:
        raise CommandError(ErrorCode.BAD_REQUEST, problem or "no user")
    core.mcp_seals.replace(user, args["server"], Seal(args["tools"], args["instructions"]))
    core.audit.append("mcp", {"sealed": args["server"], "user": user, "by": caller.user})
    return [{"ok": True, "detail": "the approval is kept"}]


def _cmd_stop(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    core.stop_requested = True
    return {"stopping": True}


def _hardening(core: ServiceCore) -> Hardening:
    if core.hardening is None:
        raise CommandError(ErrorCode.FAILED, "this service cannot make security fixes")
    return core.hardening


def _cmd_checkup_fix(core: ServiceCore, request: Request, caller: Caller) -> Any:  # noqa: ANN401
    fix_id = request.args.get("id")
    undo = request.args.get("undo", False)
    if not isinstance(fix_id, str) or find_fix(fix_id) is None:
        raise CommandError(ErrorCode.NOT_FOUND, f"no fix {fix_id!r}")
    if not isinstance(undo, bool):
        raise CommandError(ErrorCode.BAD_REQUEST, "undo must be true or false")
    try:
        job = _hardening(core).start(fix_id, undo=undo, user=caller.user)
    except BusyError as error:
        raise CommandError(ErrorCode.FAILED, str(error)) from None
    return job.as_dict()


def _cmd_checkup_fixes(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    return _hardening(core).status()


def _checkups(core: ServiceCore) -> Checkups:
    if core.checkups is None:
        raise CommandError(ErrorCode.FAILED, "this service does not run the checkup")
    return core.checkups


def _cmd_checkup(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    runs = _checkups(core)
    return {"running": runs.running, "latest": runs.latest, **runs.status()}


def _cmd_checkup_run(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    try:
        return _checkups(core).request()
    except checkup_runs.BusyError as error:
        raise CommandError(ErrorCode.FAILED, str(error)) from None


def _agent_watch(core: ServiceCore) -> AgentWatch:
    if core.agent_watch is None:
        raise CommandError(ErrorCode.FAILED, "this service does not look at the agent files")
    return core.agent_watch


def _cmd_agent_files(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    watch = _agent_watch(core)
    return {"latest": watch.latest, **watch.status()}


def _cmd_agent_files_run(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    try:
        return _agent_watch(core).request()
    except LookBusyError as error:
        raise CommandError(ErrorCode.FAILED, str(error)) from None


def _extension_watch(core: ServiceCore) -> ExtensionWatch:
    if core.extension_watch is None:
        raise CommandError(ErrorCode.FAILED, "this service does not look at the extensions")
    return core.extension_watch


def _cmd_extensions(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    watch = _extension_watch(core)
    return {"latest": watch.latest, **watch.status()}


def _cmd_extensions_run(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    try:
        return _extension_watch(core).request()
    except LookBusyError as error:
        raise CommandError(ErrorCode.FAILED, str(error)) from None


def _cmd_startup_disable(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    """Switch off one entry of ``startup list``. Checked and journaled like every action."""
    if core.startup_watch is None:
        raise CommandError(ErrorCode.FAILED, "this service does not look at what starts by itself")
    wanted = str(request.args.get("id"))
    entry = core.startup_watch.entry(wanted)
    if entry is None:
        raise CommandError(ErrorCode.NOT_FOUND, f"nothing that starts by itself is called {wanted}")
    named = startupwatch.entities_of(entry)
    if named is None:
        raise CommandError(ErrorCode.FAILED, "Prohori cannot switch this one off")
    alert = user_alert(core.engine, named)
    done = core.engine.act_now(alert, Action.DISABLE_PERSISTENCE, timedelta(hours=1))
    ok = done.status is Status.DONE
    return [{"id": done.id, "action": done.action.value, "ok": ok, "detail": done.detail}]


def _switched_off(core: ServiceCore) -> list[dict[str, Any]]:
    kind = Action.DISABLE_PERSISTENCE.value
    return [a.as_dict() for a in core.engine.in_effect() if a.action == kind]


def _cmd_look_now(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    """Take every look that is due by itself later. Each kind at most twice a minute."""
    rows = []
    for runs in core._looks:
        if runs is core.quota_watch or runs is core.vault_watch:
            continue  # the one looks every few seconds, the other copies whole folders
        what = "the security checkup" if isinstance(runs, Checkups) else runs.what
        try:
            runs.request()
        except (LookBusyError, checkup_runs.BusyError) as error:
            rows.append({"what": what, "started": False, "detail": str(error)})
        else:
            rows.append({"what": what, "started": True, "detail": ""})
    return rows


def _cmd_startup(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    if core.startup_watch is None:
        raise CommandError(ErrorCode.FAILED, "this service does not look at what starts by itself")
    return {**core.startup_watch.status(), "switched_off": _switched_off(core)}


#: So many runs of the vault are named in one answer.
MAX_RUNS = 60


def _cmd_vault(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    if core.vault_watch is None:
        raise CommandError(ErrorCode.FAILED, "this service has no vault")
    runs = core.vault.ids()[:MAX_RUNS] if core.vault is not None else []
    folders = len(core.vault_settings().folders)
    return {**core.vault_watch.status(), "folders": folders, "runs": runs}


def _cmd_alerts(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    """The last alerts since the service started, the oldest first."""
    return list(core.recent)


def _short(alert: Alert, who: dict[str, str]) -> dict[str, Any]:
    named = {k: v[:300] for k, v in alert.entities.items() if k in _WHO}
    return {
        "id": alert.id,
        "rule": alert.detector_id,
        "severity": alert.severity.value,
        "time": alert.last_seen.isoformat(),
        "entities": who | named,
    }


_WHO = ("process.pid", "process.executable")


def _cmd_stories(core: ServiceCore, request: Request, _c: Caller) -> Any:  # noqa: ANN401
    """All stories in short, the latest first, or one with what Prohori did about it."""
    wanted = request.args.get("id")
    every = core.stories.stories
    if wanted is None:
        short = ("id", "began", "last_alert", "severity", "program", "families", "alert_count")
        listed = [story.as_dict() for story in reversed(every.values())]
        return [{key: story[key] for key in short} for story in listed]
    story = every.get(wanted) if isinstance(wanted, str) else None
    if story is None:
        raise CommandError(ErrorCode.NOT_FOUND, f"no story {wanted!r}")
    alerts = {alert["id"] for alert in story.alerts}
    done = [a.as_dict() for a in core.engine.actions.values() if a.alert in alerts]
    waiting = [p.as_dict() for p in core.engine.proposals.values() if p.alert.id in alerts]
    return {**story.as_dict(), "actions": done, "proposals": waiting}


def _cmd_downloads(core: ServiceCore, _r: Request, _c: Caller) -> Any:  # noqa: ANN401
    if core.downloads is None:
        raise CommandError(ErrorCode.FAILED, "this service does not look at downloads")
    core.engine.expire_proposals()
    return core.downloads.status(core.engine.proposals)


#: Every command, and whether it needs an elevated caller.
COMMANDS: dict[str, tuple[Handler, bool]] = {
    "ping": (_cmd_ping, False),
    "status": (_cmd_status, False),
    "actions": (_cmd_actions, False),
    "undo": (_cmd_undo, True),
    "proposals": (_cmd_proposals, False),
    "approve": (_cmd_approve, True),
    "decline": (_cmd_decline, True),
    "contain": (_cmd_contain, True),
    "release_all": (_cmd_release_all, True),
    "reset_breaker": (_cmd_reset_breaker, True),
    "policy": (_cmd_policy, False),
    "policy_level": (_cmd_policy_level, True),
    "reload_policy": (_cmd_reload_policy, True),
    "test_message": (_cmd_test_message, True),
    "stop": (_cmd_stop, True),
    "agent_record": (_cmd_agent_record, False),
    "mcp_alert": (_cmd_mcp_alert, False),
    "mcp_seal": (_cmd_mcp_seal, False),
    "mcp_seal_replace": (_cmd_mcp_seal_replace, True),
    "checkup_fix": (_cmd_checkup_fix, True),
    "checkup_fixes": (_cmd_checkup_fixes, False),
    "checkup": (_cmd_checkup, False),
    "checkup_run": (_cmd_checkup_run, False),
    "agent_files": (_cmd_agent_files, False),
    "agent_files_run": (_cmd_agent_files_run, False),
    "extensions": (_cmd_extensions, False),
    "extensions_run": (_cmd_extensions_run, False),
    "downloads": (_cmd_downloads, False),
    "vault": (_cmd_vault, False),
    "startup": (_cmd_startup, False),
    "startup_disable": (_cmd_startup_disable, True),
    "look_now": (_cmd_look_now, False),
    "stories": (_cmd_stories, False),
    "summary": (_cmd_summary, False),
    "alerts": (_cmd_alerts, False),
}
