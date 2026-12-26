# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Fixes for what the checkup finds, each one undoable (step 47b, ADR-0072).

A fix is a list of **settings**, each a value Prohori can read and write: a registry value under
``HKLM``, a Microsoft Defender preference, one attack surface reduction rule, a firewall
profile's property, an audit policy subcategory, an optional Windows feature or an event log's
size. Applying a fix:

1. reads every setting and keeps only those not already as wanted (nothing to do: "already");
2. records an ``intent`` with each setting's **previous** value before anything changes;
3. writes the settings, reads each back, and runs the check again (except for fixes that need a
   restart). If Windows did not take the change (Tamper Protection, a Group Policy, another
   antivirus in charge), everything already written is put back and the outcome says so;
4. records ``done``, ``not_accepted`` or ``failed``.

**Undo** writes the previous values back, newest last-in first-out, and records it the same way.
A registry value that did not exist is deleted again (never set to 0); a key Prohori created is
left, empty. Only fixes whose undo truly restores the PC are offered: LSA protection uses the
value that sets no UEFI variable; optional features are disabled, never removed; ASR rules are
added and removed one ID at a time, so other rules are left alone. Nothing is changed in
``HKCU``: fixes run in the service, as SYSTEM.

Fixes are **hardening, not containment**: they live in ``hardening`` records of the audit log,
which the response engine's journal, ``release`` and the recovery script never read, and
uninstalling Prohori leaves them as they are.

Everything here is plain logic over a :class:`Hardener`, tested with a fake one; the real one is
:class:`prohori.endpoint.checkup.harden_windows.WindowsHardener`.
"""

import contextlib
import uuid
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from prohori.endpoint.checkup import checks as c
from prohori.endpoint.checkup import filtered_dns
from prohori.endpoint.checkup.model import Status, WindowsVersion

RECORD_KIND = "hardening"


class Kind(StrEnum):
    #: ``HKLM\\Key\\Name``; a value is ``{"type": "dword"|"string", "data": ...}`` or ``None``.
    REGISTRY = "registry"
    #: a ``Set-MpPreference`` parameter; a value is an int or a bool.
    DEFENDER = "defender"
    #: one attack surface reduction rule ID; a value is its action (int) or ``None``.
    ASR = "asr"
    #: ``Profile:Property`` of ``Set-NetFirewallProfile``; "True", "False" or "NotConfigured".
    FIREWALL = "firewall"
    #: an audit subcategory GUID; ``{"success": bool, "failure": bool}``.
    AUDIT = "audit"
    #: an optional feature; "Enabled" or "Disabled".
    FEATURE = "feature"
    #: an event log's name; its maximum size in bytes.
    LOG_SIZE = "log_size"
    #: ``HKLM\\Key\\Entry``: whether ``Entry`` is on the list a policy key holds as numbered
    #: values; ``True`` or ``None``.
    LISTED = "listed"
    #: ``HKLM\\Key``: ``True`` when the key exists, else ``None``. Only read, never written.
    KEY = "key"
    #: a file or folder: its own audit entries as text (``""`` for none), ``None`` when it does not
    #: exist. Prohori adds one entry and takes back exactly that.
    WATCHED = "watched"
    #: a folder on Controlled folder access' own list of protected ones; ``True`` or ``None``.
    PROTECTED_FOLDER = "protected_folder"
    #: every decoy file of the user: ``True`` when each has the mark, ``False`` when one lacks it,
    #: ``None`` when there are none.
    DECOYS = "decoys"
    #: the ports the rule against neighbours closes; ``True`` when it is there, else ``None``.
    NEIGHBOURS = "neighbours"
    #: the DNS servers of every network adapter, with whether Windows asks them encrypted. The wish
    #: is :data:`~.filtered_dns.QUAD9`; what was there is put back for each adapter.
    FILTERED_DNS = "filtered_dns"


#: "Record it when anybody reads, writes or deletes this file".
CHANGE_MARK = "(AU;SA;CCDCLCSD;;;WD)"
#: "Record it when anybody reads this", for a file and for everything in a folder.
READ_MARKS = ("(AU;SA;CC;;;WD)", "(AU;OICISA;CC;;;WD)")


def _with_mark(entries: str) -> str:
    """The audit entries with Prohori's mark; the hardener picks the form for a file or folder."""
    if any(mark in entries for mark in READ_MARKS):
        return entries
    return entries + READ_MARKS[0]


@dataclass(frozen=True)
class Setting:
    kind: Kind
    target: str
    desired: Any
    #: What it is, in plain words.
    label: str

    def wanted(self, current: Any) -> Any:  # noqa: ANN401
        """The value to write, given the current one."""
        if self.kind is Kind.AUDIT:
            failure = bool(current.get("failure")) if isinstance(current, dict) else False
            return {"success": True, "failure": failure}
        if self.kind is Kind.WATCHED:
            return _with_mark(str(current or ""))
        if self.kind is Kind.LOG_SIZE and isinstance(current, int):
            return max(current, int(self.desired))
        return self.desired

    def matches(self, current: Any) -> bool:  # noqa: ANN401
        wanted = self.wanted(current)
        if self.kind is Kind.REGISTRY:
            return isinstance(current, dict) and current.get("data") == wanted.get("data")
        if self.kind is Kind.FIREWALL:
            return str(current).casefold() == str(wanted).casefold()
        if self.kind is Kind.WATCHED:  # what does not exist needs no mark
            return current is None or str(current) == wanted
        if self.kind is Kind.FEATURE:
            # Disabled, or disabled with its files removed, or not on this Windows at all.
            return not current or str(current).casefold().startswith("disabled")
        if self.kind is Kind.FILTERED_DNS:
            return filtered_dns.is_on(current)
        return bool(current == wanted)

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind.value, "target": self.target, "label": self.label}


def _always(_windows: WindowsVersion) -> str | None:
    return None


def _not_home(windows: WindowsVersion) -> str | None:
    return "not available on Windows Home" if windows.home else None


def _windows_11(windows: WindowsVersion) -> str | None:
    if windows.build < 22000 and not (windows.server and windows.build >= 20348):
        return "only Windows 11 looks names up encrypted"
    return None


def _windows_11_22h2(windows: WindowsVersion) -> str | None:
    if windows.server or windows.build < 22621:
        return "only offered on Windows 11 22H2 and later, where it can be undone"
    return None


def _not_home_server_ok(windows: WindowsVersion) -> str | None:
    return "Windows Home has no Remote Desktop to turn off" if windows.home else None


@dataclass(frozen=True)
class Fix:
    """What Prohori changes to fix one check (its ID is the check's)."""

    id: str
    summary: str
    settings: tuple[Setting, ...]
    #: Said before asking, when the fix can get in the way of something.
    warning: str = ""
    #: The change takes effect after a restart (so the check is not run again at once).
    restart: bool = False
    #: Why the fix is not offered on this Windows, or ``None``.
    available: Callable[[WindowsVersion], str | None] = _always
    #: Policy values that, when present, control the setting: the fix is refused.
    policies: tuple[str, ...] = ()
    #: Policy lists whose entry would make the change do nothing: the fix is refused.
    exempt: tuple[Setting, ...] = ()
    #: Whether a check of the checkup can say that it worked.
    recheck: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "summary": self.summary,
            "warning": self.warning,
            "restart": self.restart,
            "settings": [s.as_dict() for s in self.settings],
        }


def _dword(path: str, data: int, label: str) -> Setting:
    return Setting(Kind.REGISTRY, path, {"type": "dword", "data": data}, label)


def _defender(name: str, value: object, label: str) -> Setting:
    return Setting(Kind.DEFENDER, name, value, label)


_PROFILES = ("Domain", "Private", "Public")
#: Audit Process Creation (the same GUID in every language of Windows).
PROCESS_CREATION_GUID = "{0CCE922B-69AE-11D9-BED3-505054503030}"
_DEFENDER_NOTE = (
    "Tamper Protection or a Group Policy can stop Windows taking it; Prohori then puts back "
    "what it changed and says so."
)

FIXES: dict[str, Fix] = {
    f.id: f
    for f in (
        Fix(
            "defender-realtime",
            "Turn Microsoft Defender's real-time protection back on.",
            (_defender("DisableRealtimeMonitoring", False, "Real-time protection"),),
            warning=_DEFENDER_NOTE,
        ),
        Fix(
            "defender-cloud",
            "Turn on cloud-delivered protection (advanced).",
            (_defender("MAPSReporting", 2, "Cloud-delivered protection"),),
            warning=_DEFENDER_NOTE,
        ),
        Fix(
            "defender-pua",
            "Block potentially unwanted apps.",
            (_defender("PUAProtection", 1, "Potentially unwanted app blocking"),),
        ),
        Fix(
            "controlled-folder-access",
            "Turn on Controlled folder access.",
            (_defender("EnableControlledFolderAccess", 1, "Controlled folder access"),),
            warning=(
                "Programs Windows does not know may be stopped from saving files in Documents, "
                "Pictures and other protected folders; allow them in Windows Security > "
                "Ransomware protection."
            ),
        ),
        Fix(
            "network-protection",
            "Turn on network protection.",
            (_defender("EnableNetworkProtection", 1, "Network protection"),),
            warning="It can block a website or tool you use; undo it if that happens.",
        ),
        Fix(
            "asr-rules",
            "Turn on Microsoft's three standard attack surface reduction rules (block).",
            tuple(
                Setting(Kind.ASR, rule, 1, f"Attack surface reduction rule {rule}")
                for rule in sorted(c.STANDARD_ASR_RULES)
            ),
            available=_not_home,
        ),
        Fix(
            "smartscreen",
            "Turn SmartScreen for apps and files back on (warn).",
            (
                Setting(
                    Kind.REGISTRY,
                    c.REG_SMARTSCREEN,
                    {"type": "string", "data": "Warn"},
                    "SmartScreen for apps and files",
                ),
            ),
            policies=(c.REG_SMARTSCREEN_POLICY,),
        ),
        Fix(
            "firewall",
            "Turn Windows Firewall on for every profile.",
            tuple(
                Setting(Kind.FIREWALL, f"{p}:Enabled", "True", f"Firewall, {p} profile")
                for p in _PROFILES
            ),
            warning="Programs that wait for connections from other computers may stop working.",
        ),
        Fix(
            "firewall-logging",
            "Log the connections the firewall blocks.",
            tuple(
                Setting(Kind.FIREWALL, f"{p}:LogBlocked", "True", f"Logging, {p} profile")
                for p in _PROFILES
            ),
        ),
        Fix(
            "memory-integrity",
            "Turn on memory integrity.",
            (_dword(c.REG_HVCI_SET, 1, "Memory integrity"),),
            warning=(
                "An old driver can stop it turning on, and a device using that driver may stop "
                "working until it is updated; Windows Security names it."
            ),
            restart=True,
        ),
        Fix(
            "lsa-protection",
            "Turn on Local Security Authority protection (without a firmware lock).",
            (_dword(c.REG_LSA_PPL, 2, "LSA protection"),),
            warning="Some old password managers or smart card drivers may stop working.",
            restart=True,
            available=_windows_11_22h2,
        ),
        Fix(
            "driver-blocklist",
            "Turn on the vulnerable driver blocklist.",
            (_dword(c.REG_DRIVER_BLOCKLIST, 1, "Vulnerable driver blocklist"),),
            restart=True,
        ),
        Fix(
            "uac",
            "Set User Account Control back to Windows' default.",
            (
                _dword(c.REG_UAC_LUA, 1, "User Account Control"),
                _dword(c.REG_UAC_ADMIN_PROMPT, 5, "Ask administrators"),
                _dword(c.REG_UAC_SECURE_DESKTOP, 1, "Prompt on the secure desktop"),
            ),
            restart=True,
        ),
        Fix(
            "encrypted-dns",
            "Look names up encrypted, at a server that knows no names of malware and false sites.",
            (
                Setting(
                    Kind.FILTERED_DNS,
                    "every network adapter",
                    filtered_dns.QUAD9,
                    "DNS servers (Quad9, encrypted)",
                ),
            ),
            warning=(
                "Quad9, a Swiss foundation, then sees which names this PC looks up, instead of "
                "your internet provider. Names that only your router or company knows, such as a "
                "printer or a page of your office, may not be found any more, and some hotel "
                "Wi-Fis do not show their sign-in page. Undo it if that happens."
            ),
            available=_windows_11,
            policies=(c.REG_DOH_POLICY,),
        ),
        Fix(
            "smb1",
            "Turn off SMBv1 file sharing (the feature is disabled, not removed).",
            (Setting(Kind.FEATURE, "SMB1Protocol", "Disabled", "SMB 1.0/CIFS File Sharing"),),
            warning="Very old NAS drives and printers that only speak SMBv1 will stop working.",
            restart=True,
        ),
        Fix(
            "remote-desktop",
            "Turn off Remote Desktop.",
            (_dword(c.REG_RDP_DENY, 1, "Remote Desktop connections"),),
            warning="Nobody can connect to this PC by Remote Desktop until it is turned on again.",
            available=_not_home_server_ok,
        ),
        Fix(
            "remote-registry",
            "Disable the Remote Registry service.",
            (_dword(c.REG_REMOTE_REGISTRY, 4, "Remote Registry service start"),),
            restart=True,
        ),
        Fix(
            "powershell-2",
            "Turn off PowerShell 2.0 (the feature is disabled, not removed).",
            (
                Setting(
                    Kind.FEATURE, "MicrosoftWindowsPowerShellV2Root", "Disabled", "PowerShell 2.0"
                ),
            ),
            warning="Scripts that ask for PowerShell 2.0 by name will stop working.",
        ),
        Fix(
            "script-block-logging",
            "Turn on PowerShell script block logging.",
            (_dword(c.REG_SCRIPT_BLOCK, 1, "Script block logging"),),
        ),
        Fix(
            "command-line-auditing",
            "Log process starts with their command lines.",
            (
                Setting(Kind.AUDIT, PROCESS_CREATION_GUID, None, "Audit Process Creation"),
                _dword(c.REG_CMDLINE, 1, "Command lines in process creation events"),
            ),
            warning="Command lines can hold passwords typed on them; they go in the Security log.",
        ),
        Fix(
            "autorun",
            "Turn off AutoRun for every kind of drive.",
            (_dword(c.REG_AUTORUN_TYPES[0], 0xFF, "AutoRun"),),
        ),
        Fix(
            "security-log-size",
            "Raise the Security log's maximum size to 128 MB.",
            (Setting(Kind.LOG_SIZE, "Security", c.SECURITY_LOG_MIN_BYTES, "Security log size"),),
        ),
    )
}
FIX_IDS = tuple(FIXES)


class Hardener(Protocol):
    """Reads and writes the settings fixes change (as SYSTEM, in the service)."""

    def windows(self) -> WindowsVersion:
        """Which Windows this is."""

    def read(self, setting: Setting) -> Any:  # noqa: ANN401 - JSON values
        """The setting's current value (``None``: not set)."""

    def write(self, setting: Setting, value: Any) -> None:  # noqa: ANN401
        """Set the setting to ``value`` (``None``: delete or remove it)."""


class Outcome(StrEnum):
    DONE = "done"
    ALREADY = "already"
    NOT_ACCEPTED = "not_accepted"
    FAILED = "failed"
    REFUSED = "refused"
    UNDONE = "undone"
    NOTHING_TO_UNDO = "nothing_to_undo"


@dataclass(frozen=True)
class Change:
    setting: Setting
    previous: Any
    desired: Any

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.setting.kind.value,
            "target": self.setting.target,
            "label": self.setting.label,
            "previous": self.previous,
            "desired": self.desired,
        }


@dataclass(frozen=True)
class Result:
    fix: str
    outcome: Outcome
    detail: str = ""
    action: str | None = None
    restart: bool = False
    changes: tuple[Change, ...] = ()

    @property
    def ok(self) -> bool:
        return self.outcome in {Outcome.DONE, Outcome.ALREADY, Outcome.UNDONE}

    def as_dict(self) -> dict[str, Any]:
        return {
            "fix": self.fix,
            "outcome": self.outcome.value,
            "ok": self.ok,
            "detail": self.detail,
            "action": self.action,
            "restart": self.restart,
            "changes": [ch.as_dict() for ch in self.changes],
        }


#: Writes one ``hardening`` record; returns its time.
Record = Callable[[dict[str, Any]], str | None]
#: Runs the fix's check again and returns its status (``None`` if it could not run).
Verify = Callable[[str], Status | None]


class ActionState(StrEnum):
    #: Written, but no outcome recorded: it may be partly in effect.
    PENDING = "pending"
    ACTIVE = "active"
    UNDONE = "undone"
    REPLACED = "replaced"
    NOT_ACCEPTED = "not_accepted"
    FAILED = "failed"


@dataclass
class Action:
    """One applied fix, as the audit log tells it."""

    id: str
    fix: str
    time: str
    changes: list[dict[str, Any]]
    state: ActionState = ActionState.PENDING
    detail: str = ""

    @property
    def in_effect(self) -> bool:
        return self.state in {ActionState.ACTIVE, ActionState.PENDING}

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "fix": self.fix,
            "time": self.time,
            "state": self.state.value,
            "detail": self.detail,
            "changes": self.changes,
        }


@dataclass
class Journal:
    """The fixes Prohori made, replayed from ``hardening`` records of the audit log."""

    actions: dict[str, Action] = field(default_factory=dict)

    @classmethod
    def replay(cls, records: Iterable[dict[str, Any]]) -> "Journal":
        journal = cls()
        for record in records:
            if record.get("kind") == RECORD_KIND and isinstance(record.get("data"), dict):
                journal.apply_record(record["data"], str(record.get("time", "")))
        return journal

    def apply_record(self, data: dict[str, Any], time: str = "") -> None:
        action_id = str(data.get("action", ""))
        phase = data.get("phase")
        if phase == "intent":
            self.actions[action_id] = Action(
                action_id, str(data.get("fix")), time, list(data.get("changes") or [])
            )
            replaced = self.actions.get(str(data.get("replaces")))
            if replaced is not None and replaced.in_effect:
                replaced.state = ActionState.REPLACED
            return
        action = self.actions.get(action_id)
        if action is None:
            return
        states = {
            "done": ActionState.ACTIVE,
            "not_accepted": ActionState.NOT_ACCEPTED,
            "failed": ActionState.FAILED,
            "undone": ActionState.UNDONE,
        }
        if phase in states:
            action.state = states[phase]
            action.detail = str(data.get("detail", ""))[:300]
        elif phase == "undo_failed":
            action.detail = str(data.get("detail", ""))[:300]

    def in_effect(self) -> list[Action]:
        return [a for a in self.actions.values() if a.in_effect]

    def latest(self, fix_id: str) -> Action | None:
        """The newest fix of ``fix_id`` still in effect."""
        found = [a for a in self.actions.values() if a.fix == fix_id and a.in_effect]
        return found[-1] if found else None


def _setting_of(change: dict[str, Any]) -> Setting:
    return Setting(Kind(change["kind"]), str(change["target"]), change.get("desired"), "")


class Fixer:
    """Applies and undoes fixes on a :class:`Hardener`, recording each step through ``record``."""

    def __init__(
        self,
        hardener: Hardener,
        record: Record,
        verify: Verify,
        journal: Journal,
        *,
        lock: AbstractContextManager[Any] | None = None,
    ) -> None:
        self.hardener = hardener
        self.record = record
        self.verify = verify
        self.journal = journal
        self.lock = lock or contextlib.nullcontext()

    def _write(self, data: dict[str, Any]) -> None:
        with self.lock:
            time = self.record(data)
            self.journal.apply_record(data, time or "")

    def plan(self, fix: Fix) -> list[Change]:
        """The settings not already as the fix wants them."""
        changes = []
        for setting in fix.settings:
            current = self.hardener.read(setting)
            if not setting.matches(current):
                changes.append(Change(setting, current, setting.wanted(current)))
        return changes

    def _refusal(self, fix: Fix) -> str | None:
        reason = fix.available(self.hardener.windows())
        if reason is not None:
            return reason
        for policy in fix.policies:
            probe = Setting(Kind.REGISTRY, policy, None, "policy")
            if self.hardener.read(probe) is not None:
                return "a Group Policy controls this setting; change it there instead"
        for setting in fix.exempt:
            if self.hardener.read(setting) is not None:
                return f"a policy ({setting.label}) wins over this change; change it there instead"
        return None

    def _put_back(self, changes: Iterable[Change]) -> list[str]:
        """Write ``previous`` back, newest first; the labels that could not be."""
        failed = []
        for change in reversed(list(changes)):
            try:
                self.hardener.write(change.setting, change.previous)
                if not _same(change.setting, self.hardener.read(change.setting), change.previous):
                    failed.append(change.setting.label)
            except Exception:
                failed.append(change.setting.label)
        return failed

    def apply(self, fix: Fix) -> Result:
        refusal = self._refusal(fix)
        if refusal is not None:
            return Result(fix.id, Outcome.REFUSED, refusal)
        changes = self.plan(fix)
        if not changes:
            return Result(fix.id, Outcome.ALREADY, "already as Prohori would set it")
        action = f"hf-{uuid.uuid4().hex[:12]}"
        older = self.journal.latest(fix.id)
        intent: dict[str, Any] = {
            "phase": "intent",
            "action": action,
            "fix": fix.id,
            "changes": [ch.as_dict() for ch in changes],
        }
        if older is not None:
            intent["replaces"] = older.id
        self._write(intent)
        written: list[Change] = []
        try:
            for change in changes:
                self.hardener.write(change.setting, change.desired)
                written.append(change)
        except Exception as error:
            left = self._put_back(written)
            detail = f"{type(error).__name__}: {str(error)[:200]}"
            if left:
                detail += f"; could not put back: {', '.join(left)}"
            self._write({"phase": "failed", "action": action, "detail": detail})
            return Result(fix.id, Outcome.FAILED, detail, action, changes=tuple(changes))
        refused = [
            ch.setting.label
            for ch in changes
            if not ch.setting.matches(self.hardener.read(ch.setting))
        ]
        if not refused and not fix.restart and fix.recheck:
            status = self.verify(fix.id)
            if status is not None and status is not Status.OK:
                refused = [f"the check still says {status.value}"]
        if refused:
            left = self._put_back(written)
            detail = f"Windows did not take the change ({', '.join(refused)}); it was put back"
            if left:
                detail += f", except: {', '.join(left)}"
            self._write({"phase": "not_accepted", "action": action, "detail": detail})
            return Result(fix.id, Outcome.NOT_ACCEPTED, detail, action, changes=tuple(changes))
        detail = "done; it takes effect after a restart" if fix.restart else "done"
        self._write({"phase": "done", "action": action, "detail": detail})
        return Result(fix.id, Outcome.DONE, detail, action, fix.restart, tuple(changes))

    def undo(self, fix: Fix) -> Result:
        action = self.journal.latest(fix.id)
        if action is None:
            return Result(
                fix.id, Outcome.NOTHING_TO_UNDO, "Prohori has no change of this in effect"
            )
        self._write({"phase": "undo_intent", "action": action.id, "fix": fix.id})
        failed, newer = [], []
        for change in reversed(action.changes):
            setting = _setting_of(change)
            try:
                now, previous = self.hardener.read(setting), change.get("previous")
                if setting.kind is Kind.FILTERED_DNS:  # each adapter by itself
                    previous = filtered_dns.still_ours(now, previous)
                if not _still_ours(setting, now, previous):
                    newer.append(str(change.get("label") or setting.target))
                    continue  # somebody set it since; what was there before Prohori is older
                change = {**change, "previous": previous}
                self.hardener.write(setting, previous)
                now = self.hardener.read(setting)
                if not _same(setting, now, change.get("previous")):
                    failed.append(str(change.get("label") or setting.target))
            except Exception:
                failed.append(str(change.get("label") or setting.target))
        if failed:
            detail = f"could not put back: {', '.join(failed)}"
            self._write({"phase": "undo_failed", "action": action.id, "detail": detail})
            return Result(fix.id, Outcome.FAILED, detail, action.id)
        detail = "put back as it was" + ("; restart to finish" if fix.restart else "")
        if newer:
            detail += f"; changed by somebody since and left alone: {', '.join(newer)}"
        self._write({"phase": "undone", "action": action.id, "detail": detail})
        return Result(fix.id, Outcome.UNDONE, detail, action.id, fix.restart)


def _still_ours(setting: Setting, now: Any, previous: Any) -> bool:  # noqa: ANN401
    """Whether the undo may write: the setting is as Prohori left it, or as it was before."""
    if setting.kind is Kind.FILTERED_DNS:
        return bool(previous)
    if setting.kind is Kind.LOG_SIZE:  # a larger log fits as well, but somebody else made it so
        return bool(now in (setting.desired, previous))
    return setting.matches(now) or _same(setting, now, previous)


def _same(setting: Setting, now: Any, previous: Any) -> bool:  # noqa: ANN401
    if setting.kind is Kind.WATCHED and now is None:
        return True  # the file is gone, and its mark with it
    if previous is None or now is None:
        return previous is None and now is None
    if setting.kind is Kind.REGISTRY:
        return (
            isinstance(now, dict)
            and isinstance(previous, dict)
            and now.get("data") == previous.get("data")
        )
    if setting.kind is Kind.FIREWALL:
        return str(now).casefold() == str(previous).casefold()
    if setting.kind is Kind.FILTERED_DNS:
        return filtered_dns.same(now, previous)
    return bool(now == previous)
