# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The real :class:`~prohori.endpoint.checkup.fixes.Hardener` (Windows only; used by the service).

Every target comes from Prohori's own fix list, never from a request (of a blocked browser
extension, the ID alone does, and only in its fixed form), and every value written is
one of the fix's own or a previous value read back from Windows, checked against the kind's
shape before it is used:

- **Registry values** under ``HKLM`` only (``winreg``, 64-bit view): DWORDs and strings.
- **Policy lists** of browser extensions: one entry is added or removed, the others are left.
- **Defender** preferences and **attack surface reduction rules** with ``Set-MpPreference``,
  ``Add-MpPreference`` and ``Remove-MpPreference`` (one rule ID at a time).
- **Firewall profiles** with ``Set-NetFirewallProfile`` in the local (persistent) store.
- **Audit policy** with ``auditpol.exe`` by subcategory GUID (the same in every language).
- **Optional features** with ``Enable``/``Disable-WindowsOptionalFeature -NoRestart`` (never
  ``-Remove``).
- **Event log size** with ``wevtutil.exe``.

PowerShell and the tools run from System32. Unit tests cannot reach any of this:
:data:`HARDEN_BLOCKED` is set by an autouse fixture (R8).
"""

import contextlib
import itertools
import json
import os
import re
import stat
import subprocess
import sys
import uuid
import winreg
from collections.abc import Callable
from pathlib import Path
from typing import Any

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import win32api
import win32security

from prohori.endpoint.checkup import dns_windows, filtered_dns
from prohori.endpoint.checkup.collect import (
    VERSION_VALUES,
    encoded_command,
    plain_error,
    split_registry_path,
)
from prohori.endpoint.checkup.collect import windows_version as version_from
from prohori.endpoint.checkup.fixes import CHANGE_MARK, READ_MARKS, Kind, Setting
from prohori.endpoint.checkup.folders import valid_folder
from prohori.endpoint.checkup.model import WindowsVersion

#: Set by the tests' autouse fixture: no unit test may change this PC's settings (R8).
HARDEN_BLOCKED = False

_TIMEOUT = 600
_GUID = re.compile(r"^\{[0-9A-Fa-f-]{36}\}$")
_NAME = re.compile(r"^[A-Za-z0-9]+$")
_FIREWALL_VALUES = {"true": "True", "false": "False", "notconfigured": "NotConfigured"}
_PROFILES = {"Domain", "Private", "Public"}
_FIREWALL_PROPERTIES = {"Enabled", "LogBlocked"}
_LIST = re.compile(
    r"SOFTWARE\\Policies\\(?:Google\\Chrome|Microsoft\\Edge|BraveSoftware\\Brave)"
    r"\\ExtensionInstall(?:Block|Allow|Force)list"
)
_EXTENSION = re.compile(r"[a-p]{32}")
NEIGHBOURS_RULE = "Prohori-neighbours"
_SUCCESS = 0x1
_FAILURE = 0x2


class HardenError(Exception):
    """A setting could not be read or written."""


def _guard() -> None:
    if HARDEN_BLOCKED:
        msg = "tests must not change this PC's settings; use a fake Hardener"
        raise AssertionError(msg)


def _system32() -> Path:
    return Path(win32api.GetSystemDirectory())


def _run(args: list[str], timeout: float = _TIMEOUT) -> str:
    done = subprocess.run(  # noqa: S603 - Windows' own tools from System32, fixed arguments
        args,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if done.returncode != 0:
        said = plain_error(done.stderr) or done.stdout or f"exit code {done.returncode}"
        raise HardenError(said.strip()[:300])
    return done.stdout


def _asked(function: Callable[..., Any], *args: object, **more: object) -> Any:  # noqa: ANN401
    """Windows' own answer; its refusal in the way of all fixes."""
    try:
        return function(*args, **more)
    except OSError as error:
        raise HardenError(str(error)) from None


#: PowerShell ends with 1 when the last thing it looked for is not there, even if it was told not to
#: mind. Real errors still stop the script before this ("Stop").
_NOT_THERE_IS_FINE = "; exit 0"


def _powershell(script: str) -> str:
    full = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; " + script
    powershell = _system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return _run(
        [str(powershell), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded_command(full)]
    )


def _ports(text: str) -> str:
    if not re.fullmatch(r"\d{1,5}(,\d{1,5})*", text):
        msg = f"not a list of ports: {text!r}"
        raise HardenError(msg)
    return text


def _name(text: str) -> str:
    if not _NAME.match(text):
        msg = f"not a plain name: {text!r}"
        raise HardenError(msg)
    return text


def _ps_value(value: object) -> str:
    if isinstance(value, bool):
        return "$true" if value else "$false"
    if isinstance(value, int):
        return str(int(value))
    msg = f"not a value Prohori writes: {value!r}"
    raise HardenError(msg)


def _key(path: str) -> tuple[str, str]:
    hive, key, name = split_registry_path(path)
    if hive != "HKLM":
        msg = "fixes change HKLM only"
        raise HardenError(msg)
    return key, name


_TYPES = {winreg.REG_DWORD: "dword", winreg.REG_SZ: "string"}
_WRITE_TYPES = {"dword": winreg.REG_DWORD, "string": winreg.REG_SZ}
_VIEW_64 = winreg.KEY_WOW64_64KEY


def _security_privilege() -> None:
    """Turn on the privilege to read and set audit entries; administrators and SYSTEM have it."""
    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_ADJUST_PRIVILEGES | win32security.TOKEN_QUERY,
    )
    name = win32security.LookupPrivilegeValue(None, "SeSecurityPrivilege")  # type: ignore[arg-type]
    win32security.AdjustTokenPrivileges(token, False, [(name, win32security.SE_PRIVILEGE_ENABLED)])  # type: ignore[arg-type]


def _audit_entries(path: Path) -> str:
    """A file's or folder's own audit entries as text, without those it inherits."""
    found = win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT, win32security.SACL_SECURITY_INFORMATION
    )
    text = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
        found, win32security.SDDL_REVISION_1, win32security.SACL_SECURITY_INFORMATION
    )
    own = [e for e in re.findall(r"\([^()]*\)", str(text)) if "ID" not in e.split(";")[1]]
    return "".join(own)


def _set_audit_entries(path: Path, entries: str) -> None:
    wanted = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f"S:{entries}", win32security.SDDL_REVISION_1
    )
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.SACL_SECURITY_INFORMATION,
        None,
        None,
        None,
        wanted.GetSecurityDescriptorSacl(),
    )


class WindowsHardener:
    """Reads and writes the fixes' settings on this PC (needs SYSTEM or an administrator)."""

    def windows(self) -> WindowsVersion:
        _guard()
        values = {}
        for path in VERSION_VALUES:
            found = self._registry_read(path)
            values[path] = found.get("data") if isinstance(found, dict) else None
        return version_from(values)

    # ------------------------------------------------------------------ registry

    def _registry_read(self, path: str) -> dict[str, Any] | None:
        key, name = _key(path)
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | _VIEW_64) as h:
                data, kind = winreg.QueryValueEx(h, name)
        except FileNotFoundError:
            return None
        if kind not in _TYPES:
            return {"type": "other", "data": None}
        return {"type": _TYPES[kind], "data": data}

    def _registry_write(self, path: str, value: object) -> None:
        key, name = _key(path)
        if value is None:
            # A value (or key) that is already gone is what an undo wants: nothing to do.
            with (
                contextlib.suppress(FileNotFoundError),
                winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE | _VIEW_64
                ) as h,
            ):
                winreg.DeleteValue(h, name)
            return
        if not isinstance(value, dict) or value.get("type") not in _WRITE_TYPES:
            msg = f"not a registry value Prohori writes: {value!r}"
            raise HardenError(msg)
        kind = _WRITE_TYPES[value["type"]]
        data = value.get("data")
        if (kind == winreg.REG_DWORD and not isinstance(data, int)) or (
            kind == winreg.REG_SZ and not isinstance(data, str)
        ):
            msg = f"registry data does not match its type: {value!r}"
            raise HardenError(msg)
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE | _VIEW_64
        ) as h:
            winreg.SetValueEx(h, name, 0, kind, data)

    def _key_read(self, path: str) -> bool | None:
        parent, name = _key(path)
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, rf"{parent}\{name}", 0, winreg.KEY_READ | _VIEW_64
            ):
                return True
        except FileNotFoundError:
            return None

    def _key_write(self, path: str, _value: object) -> None:
        msg = f"Prohori only looks whether this key exists: {path!r}"
        raise HardenError(msg)

    # ------------------------------------------------------------------ policy lists

    def _list(self, path: str) -> tuple[str, str]:
        key, entry = _key(path)
        if not _LIST.fullmatch(key) or not _EXTENSION.fullmatch(entry):
            msg = f"not a list of extensions: {path!r}"
            raise HardenError(msg)
        return key, entry

    def _entries(self, key: str) -> dict[str, str]:
        """The list's numbered values; an entry may be followed by ``;`` and an address."""
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | _VIEW_64) as h:
                count = winreg.QueryInfoKey(h)[1]
                values = [winreg.EnumValue(h, i) for i in range(count)]
        except FileNotFoundError:
            return {}
        return {name: str(data).partition(";")[0].strip() for name, data, _kind in values}

    def _listed_read(self, path: str) -> bool | None:
        key, entry = self._list(path)
        return True if entry in self._entries(key).values() else None

    def _listed_write(self, path: str, value: object) -> None:
        key, entry = self._list(path)
        if not key.endswith("Blocklist") or value not in (True, None):
            msg = f"not a list entry Prohori writes: {path!r} {value!r}"
            raise HardenError(msg)
        entries = self._entries(key)
        names = [name for name, listed in entries.items() if listed == entry]
        if value is None:
            if not names:
                return
            access = winreg.KEY_READ | winreg.KEY_SET_VALUE | _VIEW_64
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, access) as h:
                for name in names:
                    winreg.DeleteValue(h, name)
                empty = winreg.QueryInfoKey(h)[:2] == (0, 0)
            if empty:  # else the browser goes on saying that it is managed
                winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, key, _VIEW_64, 0)
            return
        if names:
            return
        free = next(str(n) for n in itertools.count(1) if str(n) not in entries)
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE | _VIEW_64
        ) as h:
            winreg.SetValueEx(h, free, 0, winreg.REG_SZ, entry)

    # ------------------------------------------------------------------ Defender

    def _defender_read(self, name: str) -> Any:  # noqa: ANN401 - JSON values
        out = _powershell(f"(Get-MpPreference).{_name(name)} | ConvertTo-Json -Compress")
        value = json.loads(out or "null")
        return value if isinstance(value, bool) else int(value) if value is not None else None

    def _defender_write(self, name: str, value: object) -> None:
        if value is None:
            msg = "a Defender preference cannot be deleted"
            raise HardenError(msg)
        _powershell(f"Set-MpPreference -{_name(name)} {_ps_value(value)}")

    def _folder_read(self, folder: str) -> bool | None:
        out = _powershell(
            "$p = Get-MpPreference; "
            '@{ folders = @($p.ControlledFolderAccessProtectedFolders | ForEach-Object { "$_" }) } '
            "| ConvertTo-Json -Compress"
        )
        names = {
            str(name).rstrip("\\").casefold()
            for name in json.loads(out or "{}").get("folders") or []
        }
        return True if folder.casefold() in names else None

    def _folder_write(self, folder: str, value: object) -> None:
        if not valid_folder(folder):
            msg = f"not a folder Prohori protects: {folder!r}"
            raise HardenError(msg)
        verb = "Add" if value is True else "Remove"
        quoted = "'" + folder.replace("'", "''") + "'"
        _powershell(f"{verb}-MpPreference -ControlledFolderAccessProtectedFolders {quoted}")

    def _asr_read(self, rule: str) -> int | None:
        out = _powershell(
            "$p = Get-MpPreference; "
            '@{ ids = @($p.AttackSurfaceReductionRules_Ids | ForEach-Object { "$_" }); '
            "actions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ }) } "
            "| ConvertTo-Json -Compress"
        )
        data = json.loads(out or "{}")
        for found, action in zip(data.get("ids") or [], data.get("actions") or [], strict=False):
            if str(found).casefold() == rule.casefold():
                return int(action)
        return None

    def _asr_write(self, rule: str, value: object) -> None:
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", rule):
            msg = f"not a rule ID: {rule!r}"
            raise HardenError(msg)
        if value is None:
            _powershell(f"Remove-MpPreference -AttackSurfaceReductionRules_Ids {rule}")
        else:
            _powershell(
                f"Add-MpPreference -AttackSurfaceReductionRules_Ids {rule} "
                f"-AttackSurfaceReductionRules_Actions {_ps_value(value)}"
            )

    # ------------------------------------------------------------------ firewall

    def _firewall_target(self, target: str) -> tuple[str, str]:
        profile, _, prop = target.partition(":")
        if profile not in _PROFILES or prop not in _FIREWALL_PROPERTIES:
            msg = f"not a firewall setting: {target!r}"
            raise HardenError(msg)
        return profile, prop

    def _firewall_read(self, target: str) -> str:
        profile, prop = self._firewall_target(target)
        out = _powershell(
            f'"$((Get-NetFirewallProfile -Name {profile} -PolicyStore PersistentStore).{prop})"'
        )
        return _FIREWALL_VALUES.get(out.strip().casefold(), out.strip())

    def _firewall_write(self, target: str, value: object) -> None:
        profile, prop = self._firewall_target(target)
        text = _FIREWALL_VALUES.get(str(value).casefold())
        if text is None:
            msg = f"not a firewall value: {value!r}"
            raise HardenError(msg)
        _powershell(
            f"Set-NetFirewallProfile -Name {profile} -PolicyStore PersistentStore -{prop} {text}"
        )

    # ------------------------------------------------------------------ audit policy

    def _audit_read(self, guid: str) -> dict[str, bool]:
        if not _GUID.match(guid):
            msg = f"not a subcategory GUID: {guid!r}"
            raise HardenError(msg)
        from prohori.endpoint.sensors import winevent

        flags = winevent.audit_flags(uuid.UUID(guid))
        if flags is None:
            msg = "the audit policy could not be read"
            raise HardenError(msg)
        return {"success": bool(flags & _SUCCESS), "failure": bool(flags & _FAILURE)}

    def _audit_write(self, guid: str, value: object) -> None:
        if not _GUID.match(guid) or not isinstance(value, dict):
            msg = f"not an audit setting: {guid!r} {value!r}"
            raise HardenError(msg)
        success = "enable" if value.get("success") else "disable"
        failure = "enable" if value.get("failure") else "disable"
        _run(
            [
                str(_system32() / "auditpol.exe"),
                "/set",
                f"/subcategory:{guid}",
                f"/success:{success}",
                f"/failure:{failure}",
            ]
        )

    # ------------------------------------------------------------------ the rule against neighbours

    def _neighbours_read(self, ports: str) -> bool | None:
        found = _powershell(
            f"$r = Get-NetFirewallRule -Name '{NEIGHBOURS_RULE}' -ErrorAction SilentlyContinue; "
            "if ($r -and $r.Enabled -eq 'True' -and $r.Action -eq 'Block') "
            "{ @(($r | Get-NetFirewallPortFilter).LocalPort) -join ',' }" + _NOT_THERE_IS_FINE
        )
        return True if found.strip() == _ports(ports) else None

    def _neighbours_write(self, ports: str, value: object) -> None:
        listed = _ports(ports)
        # Removed first either way, so that a rule somebody changed does not stay beside it.
        script = (
            f"Get-NetFirewallRule -Name '{NEIGHBOURS_RULE}' -ErrorAction SilentlyContinue | "
            "Remove-NetFirewallRule; "
        )
        if value is True:
            script += (
                f"New-NetFirewallRule -Name '{NEIGHBOURS_RULE}' "
                "-DisplayName 'Prohori: refuse neighbours' -Group 'Prohori settings' "
                "-Direction Inbound -Action Block -Protocol TCP -Profile Any "
                f"-LocalPort {listed} -RemoteAddress LocalSubnet | Out-Null"
            )
        _powershell(script + _NOT_THERE_IS_FINE)

    # ------------------------------------------------------------------ who reads a file

    def _watched_path(self, target: str) -> Path | None:
        """The file or folder in the installing user's profile, if it is there and reached through
        no link: the service must not mark something else for whoever planted one."""
        from prohori.endpoint.service.winservice import installing_profile

        profile = installing_profile()
        if profile is None or not target.startswith("%PROFILE%\\"):
            msg = "no installing user's profile to look at"
            raise HardenError(msg)
        path = Path(profile.home)
        for part in target.split("\\")[1:]:
            path = path / part
            try:
                info = os.lstat(path)
            except (FileNotFoundError, NotADirectoryError):
                return None
            if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                return None
        return path

    def _watched_read(self, target: str) -> str | None:
        """Its own audit entries, without those it inherits; the mark in the form of a file."""
        path = self._watched_path(target)
        if path is None:
            return None
        _security_privilege()
        return _audit_entries(path).replace(READ_MARKS[1], READ_MARKS[0])

    def _watched_write(self, target: str, value: object) -> None:
        path = self._watched_path(target)
        if path is None:
            return  # it went away; so did its entries
        if not isinstance(value, str) or not re.fullmatch(r"(\([^()]*\))*", value):
            msg = f"not a list of audit entries: {value!r}"
            raise HardenError(msg)
        if path.is_dir():
            value = value.replace(READ_MARKS[0], READ_MARKS[1])
        _security_privilege()
        _set_audit_entries(path, value)

    def _decoy_marks(self) -> dict[Path, str]:
        """The user's decoy files with their own audit entries."""
        from prohori.endpoint.service.winservice import find_decoys

        _security_privilege()
        return {Path(path): _audit_entries(Path(path)) for path in find_decoys()}

    def _decoys_read(self, _target: str) -> bool | None:
        marks = self._decoy_marks()
        return all(CHANGE_MARK in entries for entries in marks.values()) if marks else None

    def _decoys_write(self, _target: str, value: object) -> None:
        for path, entries in self._decoy_marks().items():
            without = entries.replace(CHANGE_MARK, "")
            _set_audit_entries(path, without + CHANGE_MARK if value is True else without)

    # ------------------------------------------------------------------ features and logs

    def _feature_read(self, name: str) -> str:
        out = _powershell(
            f'"$((Get-WindowsOptionalFeature -Online -FeatureName {_name(name)}).State)"'
        )
        return out.strip()

    def _feature_write(self, name: str, value: object) -> None:
        verb = {"enabled": "Enable", "disabled": "Disable"}.get(str(value).casefold())
        if verb is None:
            msg = f"not a feature state Prohori sets: {value!r}"
            raise HardenError(msg)
        _powershell(
            f"{verb}-WindowsOptionalFeature -Online -FeatureName {_name(name)} -NoRestart "
            "| Out-Null"
        )

    def _log_size_read(self, log: str) -> int:
        out = _run([str(_system32() / "wevtutil.exe"), "gl", _name(log)])
        match = re.search(r"maxSize:\s*(\d+)", out)
        if match is None:
            msg = "wevtutil did not say the log's size"
            raise HardenError(msg)
        return int(match.group(1))

    def _log_size_write(self, log: str, value: object) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            msg = f"not a log size: {value!r}"
            raise HardenError(msg)
        _run([str(_system32() / "wevtutil.exe"), "sl", _name(log), f"/ms:{value}"])

    # ------------------------------------------------------------------ the Hardener interface

    # ------------------------------------------------------------------ names (DNS)

    def _names_read(self, _target: str) -> dict[str, Any]:
        found = {}
        for guid in filtered_dns.adapters(_powershell(filtered_dns.ADAPTERS)):
            v4 = _asked(dns_windows.read, guid, v6=False)
            # A card that lent itself to a virtual switch has no addresses, so nothing to set.
            if v4 is not None:
                found[guid] = {"v4": v4, "v6": _asked(dns_windows.read, guid, v6=True)}
        return found

    def _names_write(self, _target: str, value: object) -> None:
        before = self._names_read("")
        if value == filtered_dns.QUAD9:
            try:
                self._names_put(filtered_dns.wished(before), before)
                _powershell(filtered_dns.TRY)
            except HardenError:
                # The fixer puts back only what was written; this one was, half or whole.
                self._names_put(before, before)
                raise
            return
        if not isinstance(value, dict):
            msg = f"not a state of the DNS servers: {value!r}"
            raise HardenError(msg)
        self._names_put(value, before)

    def _names_put(self, state: dict[str, Any], before: dict[str, Any]) -> None:
        _asked(filtered_dns.put, state, dns_windows.write, list(before))

    def read(self, setting: Setting) -> Any:  # noqa: ANN401 - JSON values
        _guard()
        readers = {
            Kind.REGISTRY: self._registry_read,
            Kind.DEFENDER: self._defender_read,
            Kind.ASR: self._asr_read,
            Kind.FIREWALL: self._firewall_read,
            Kind.AUDIT: self._audit_read,
            Kind.FEATURE: self._feature_read,
            Kind.LOG_SIZE: self._log_size_read,
            Kind.LISTED: self._listed_read,
            Kind.KEY: self._key_read,
            Kind.WATCHED: self._watched_read,
            Kind.DECOYS: self._decoys_read,
            Kind.PROTECTED_FOLDER: self._folder_read,
            Kind.NEIGHBOURS: self._neighbours_read,
            Kind.FILTERED_DNS: self._names_read,
        }
        return readers[setting.kind](setting.target)

    def write(self, setting: Setting, value: Any) -> None:  # noqa: ANN401
        _guard()
        writers = {
            Kind.REGISTRY: self._registry_write,
            Kind.DEFENDER: self._defender_write,
            Kind.ASR: self._asr_write,
            Kind.FIREWALL: self._firewall_write,
            Kind.AUDIT: self._audit_write,
            Kind.FEATURE: self._feature_write,
            Kind.LOG_SIZE: self._log_size_write,
            Kind.LISTED: self._listed_write,
            Kind.KEY: self._key_write,
            Kind.WATCHED: self._watched_write,
            Kind.DECOYS: self._decoys_write,
            Kind.PROTECTED_FOLDER: self._folder_write,
            Kind.NEIGHBOURS: self._neighbours_write,
            Kind.FILTERED_DNS: self._names_write,
        }
        writers[setting.kind](setting.target, value)
