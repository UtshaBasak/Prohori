# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Parser for the Linux audit log (``/var/log/audit/audit.log``), from 1.3.

auditd writes one **record** per line, and one audit event (one system call, one login) as
several records that share the ``msg=audit(<time>:<serial>)`` stamp: ``SYSCALL``, then
``EXECVE``, ``CWD``, ``PATH`` (one per file), ``PROCTITLE`` and ``EOE``. SigmaHQ's auditd rules
match single records (each selection names its ``type``), so this parser makes **one event per
record**, keeping the record's own fields, and copies the context of the event's ``SYSCALL``
record (program, user, process ids, system call, key) into the records that follow it. A record
that arrives before its ``SYSCALL`` (rare: auditd writes ``SYSCALL`` first) has no context.

Accepted lines: the raw format, the ``ENRICHED`` format (interpreted values such as
``SYSCALL=execve`` and ``AUID="alice"`` after a separator), a ``node=<host>`` prefix (remote
logging) and the same records inside syslog (``... audisp-syslog: type=...``). Kernel console
lines with numeric types (``audit: type=1300 ...``) are not read. ``EOE`` and ``PROCTITLE``
records are skipped: ``EXECVE`` has the arguments.

======================  ==========================================================================
Record field            Event field
======================  ==========================================================================
``type``                ``extra.audit_type``; ``event.action`` is ``audit.<type>`` in lower case,
                        and an ``EXECVE`` record is ``process.created``
``msg=audit(t:n)``      ``timestamp`` (``t``), ``extra.audit_id`` (``n``)
``a0`` ... ``a19``      ``extra.a0`` ...: an ``EXECVE`` record's arguments, decoded from hex when
                        auditd wrote them in hex, and joined in ``process.command_line``; a
                        ``SYSCALL`` record's are the raw hexadecimal register values
``syscall``             ``extra.syscall``: the name (``execve``) from the enriched format or, for
                        x86-64, a table of common calls; otherwise the number
``exe``, ``comm``       ``process.executable``, ``process.name``
``pid``, ``ppid``       ``process.pid``, ``process.parent.pid``
``auid``, ``uid``       ``user.id`` (the login uid, or the uid when unset); the enriched
                        ``AUID``/``UID`` names in ``user.name``; ``acct`` of a user record too
``name`` (``PATH``)     ``file.path``; ``nametype`` in ``extra.nametype``
``cwd`` (``CWD``)       ``extra.cwd``
``key``                 ``extra.audit_key``
``addr``, ``hostname``  ``source.ip`` (user records)
``res``, ``success``    ``event.outcome``
``unit``, ``op``        ``extra.unit``, ``extra.op``
======================  ==========================================================================
"""

import re
from collections import OrderedDict
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from prohori.parsers.base import LineParser, ParseError, ParseStats, RawLine
from prohori.parsers.registry import register
from prohori.parsers.util import normalise_ip
from prohori.schema import Event
from prohori.schema.ids import event_id

#: ``[node=host] type=X msg=audit(seconds.millis:serial): fields``, anywhere in the line.
_RECORD_RE = re.compile(
    r"(?:node=(?P<node>[^\s]+) )?type=(?P<type>[A-Z][A-Z0-9_]{1,40}) "
    r"msg=audit\((?P<sec>\d{1,12})(?:\.(?P<frac>\d{1,9}))?:(?P<serial>\d{1,20})\):\s?(?P<body>.*)"
)
#: ``key=value``, the value quoted ("..." or '...') or bare.
_FIELD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*(?:\[\d{1,4}\])?)=(\"[^\"]*\"|'[^']*'|\S*)")
_HEX_RE = re.compile(r"^(?:[0-9A-F]{2})+$")
_ARG_RE = re.compile(r"^a(\d{1,4})(?:\[(\d{1,4})\])?$")
#: Arguments kept in ``extra`` (``a0`` to ``a19``); the command line has them all, cut at its limit.
MAX_ARGS = 20
MAX_COMMAND = 4096
#: Recent ``SYSCALL`` contexts kept for the records that follow them.
MAX_CONTEXTS = 256
#: Fields auditd writes in hex when the value has a space, a quote or a control character.
_ENCODED = frozenset({"comm", "exe", "name", "cwd", "proctitle", "acct", "cmd", "path", "ocomm"})
_SKIPPED = frozenset({"EOE", "PROCTITLE"})
#: x86-64 system call numbers of the calls rules name (``arch=c000003e``); others stay numbers.
X86_64_SYSCALLS = {
    "0": "read",
    "1": "write",
    "2": "open",
    "41": "socket",
    "42": "connect",
    "43": "accept",
    "49": "bind",
    "50": "listen",
    "56": "clone",
    "57": "fork",
    "58": "vfork",
    "59": "execve",
    "62": "kill",
    "82": "rename",
    "83": "mkdir",
    "84": "rmdir",
    "86": "link",
    "87": "unlink",
    "88": "symlink",
    "90": "chmod",
    "92": "chown",
    "101": "ptrace",
    "103": "syslog",
    "105": "setuid",
    "106": "setgid",
    "133": "mknod",
    "135": "personality",
    "157": "prctl",
    "165": "mount",
    "166": "umount2",
    "175": "init_module",
    "176": "delete_module",
    "257": "openat",
    "263": "unlinkat",
    "264": "renameat",
    "268": "fchmodat",
    "272": "unshare",
    "313": "finit_module",
    "316": "renameat2",
    "319": "memfd_create",
    "322": "execveat",
    "99": "sysinfo",
    "260": "fchownat",
}
_X86_64 = "c000003e"
_AUTH_TYPES = frozenset(
    {
        "USER_AUTH",
        "USER_LOGIN",
        "USER_ACCT",
        "USER_ERR",
        "USER_START",
        "USER_END",
        "CRED_ACQ",
        "CRED_DISP",
        "CRED_REFR",
        "USER_CMD",
    }
)
_ACCOUNT_TYPES = frozenset(
    {
        "ADD_USER",
        "DEL_USER",
        "ADD_GROUP",
        "DEL_GROUP",
        "USER_MGMT",
        "GRP_MGMT",
        "USER_CHAUTHTOK",
        "CHUSER_ID",
        "CHGRP_ID",
        "ACCT_LOCK",
        "ACCT_UNLOCK",
    }
)
_UNSET = frozenset({"4294967295", "-1", "unset", "(null)", "?", ""})


def is_audit_record(line: str) -> bool:
    """Whether ``line`` holds an audit record (raw, after ``node=`` or inside syslog)."""
    return _RECORD_RE.search(line) is not None


def _fields(body: str) -> dict[str, str]:
    """The record's fields, with the ``msg='...'`` of user-space records merged in."""
    found: dict[str, str] = {}
    for key, raw in _FIELD_RE.findall(body):
        if key == "msg" and raw.startswith("'"):
            for inner, value in _FIELD_RE.findall(raw[1:-1]):
                found.setdefault(inner, value)
            continue
        found.setdefault(key, raw)
    return found


def _decoded(key: str, value: str) -> str | None:
    """A value as text: quotes removed, hex decoded where auditd encodes."""
    if value[:1] in {'"', "'"}:
        return value[1:-1]
    if value in {"(null)", "?"}:
        return None
    if (key in _ENCODED or _ARG_RE.match(key)) and _HEX_RE.match(value):
        return bytes.fromhex(value).decode("utf-8", "replace").replace("\x00", " ").strip()
    return value


def _arguments(fields: dict[str, str]) -> list[str]:
    """An ``EXECVE`` record's arguments in order; long ones logged in pieces are joined."""
    pieces: dict[int, dict[int, str]] = {}
    for key, raw in fields.items():
        match = _ARG_RE.match(key)
        if match is None:
            continue
        text = _decoded(key, raw)
        pieces.setdefault(int(match.group(1)), {})[int(match.group(2) or 0)] = text or ""
    return ["".join(p[k] for k in sorted(p)) for _, p in sorted(pieces.items())]


def _number(value: str | None) -> int | None:
    if value is None or not value.isdigit() or len(value) > 10:
        return None
    return int(value)


def _id(value: str | None) -> str | None:
    return None if value is None or value in _UNSET else value[:64]


def _name(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip('"')
    return None if text in _UNSET else text[:128]


def _text(name: str, fields: dict[str, str], limit: int = 1024) -> str | None:
    """A field decoded as text and cut at ``limit``, or ``None``."""
    if name not in fields:
        return None
    value = _decoded(name, fields[name])
    return value[:limit] if value else None


def _outcome(result: str) -> str:
    text = result.strip("'\"").lower()
    if text in {"success", "yes"}:
        return "success"
    if text in {"failed", "no", "failure"}:
        return "failure"
    return "unknown"


@register
class AuditdParser(LineParser):
    """Parse Linux audit records (one per line) into events.

    Args:
        log_source: Value for ``log_source``.
    """

    name = "auditd"

    def __init__(self, *, log_source: str = "linux-auditd") -> None:
        self.log_source = log_source
        self._contexts: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def reset(self) -> None:
        self._contexts.clear()

    def parse_raw(self, raw: RawLine, *, source: str, stats: ParseStats) -> Event | None:
        # The enriched format separates the interpreted fields with a group separator (0x1d),
        # which line sanitising removes; a space keeps the fields apart.
        if "\x1d" in raw.text:
            raw = replace(raw, text=raw.text.replace("\x1d", " "))
        return super().parse_raw(raw, source=source, stats=stats)

    def parse_line(self, line: str, number: int, source: str) -> Event | None:
        match = _RECORD_RE.search(line)
        if match is None:
            raise ParseError("not an audit record: no type=... msg=audit(...)")
        kind = match["type"]
        if kind in _SKIPPED:
            return None
        frac = (match["frac"] or "0")[:6].ljust(6, "0")
        timestamp = datetime.fromtimestamp(int(match["sec"]), UTC).replace(microsecond=int(frac))
        fields = _fields(match["body"])
        key = f"{match['node'] or ''}:{match['sec']}.{match['frac'] or ''}:{match['serial']}"
        if kind == "SYSCALL":
            context = _syscall_context(fields)
            self._contexts[key] = context
            self._contexts.move_to_end(key)
            while len(self._contexts) > MAX_CONTEXTS:
                self._contexts.popitem(last=False)
        else:
            context = self._contexts.get(key, {})
        data = _record(kind, fields, context)
        data["extra"]["audit_id"] = match["serial"]
        data["extra"] = {k: v for k, v in data["extra"].items() if v is not None}
        return Event.model_validate(
            {
                **data,
                "id": event_id(self.log_source, timestamp, line, f"{source}:{number}"),
                "timestamp": timestamp,
                "log_source": self.log_source,
                "host": match["node"],
                "raw": line,
            }
        )


def _syscall_context(fields: dict[str, str]) -> dict[str, Any]:
    """What a ``SYSCALL`` record says about the whole audit event."""
    number = fields.get("syscall")
    name = _name(fields.get("SYSCALL"))
    if name is None and number is not None and fields.get("arch") == _X86_64:
        name = X86_64_SYSCALLS.get(number)
    success = fields.get("success")
    auid, uid = _id(fields.get("auid")), _id(fields.get("uid"))
    return {
        "syscall": name or number,
        "outcome": "unknown" if success is None else _outcome(success),
        "exe": _text("exe", fields),
        "comm": _text("comm", fields, 128),
        "pid": _number(fields.get("pid")),
        "ppid": _number(fields.get("ppid")),
        "user_id": auid or uid,
        "user": _name(fields.get("AUID")) if auid else _name(fields.get("UID")),
        "key": _text("key", fields, 128),
        "tty": _name(fields.get("tty")),
        "ses": _id(fields.get("ses")),
    }


def _record(kind: str, fields: dict[str, str], context: dict[str, Any]) -> dict[str, Any]:
    """The event fields of one record, with its audit event's context."""
    extra: dict[str, object] = {
        "audit_type": kind,
        "syscall": context.get("syscall"),
        "audit_key": context.get("key"),
        "tty": context.get("tty"),
        "ses": context.get("ses"),
    }
    process: dict[str, Any] = {
        "pid": context.get("pid"),
        "executable": context.get("exe"),
        "name": context.get("comm"),
    }
    if context.get("ppid") is not None:
        process["parent"] = {"pid": context["ppid"]}
    user = {"id": context.get("user_id"), "name": context.get("user")}
    action, category = f"audit.{kind.lower()}", "process"
    outcome = context.get("outcome", "unknown")
    data: dict[str, Any] = {}
    if kind == "SYSCALL":
        for index in range(4):  # the raw hexadecimal register values, never decoded
            if f"a{index}" in fields:
                extra[f"a{index}"] = fields[f"a{index}"][:64]
        extra["items"] = _number(fields.get("items"))
        extra["exit"] = fields.get("exit", "")[:32] or None
    elif kind == "EXECVE":
        arguments = _arguments(fields)
        for index, argument in enumerate(arguments[:MAX_ARGS]):
            extra[f"a{index}"] = argument[:1024]
        extra["argc"] = _number(fields.get("argc"))
        process["command_line"] = " ".join(arguments)[:MAX_COMMAND] or None
        action = "process.created"
    elif kind == "PATH":
        data["file"] = {"path": _text("name", fields)}
        extra["nametype"] = _name(fields.get("nametype"))
        extra["item"] = _number(fields.get("item"))
        category = "file"
    elif kind == "CWD":
        extra["cwd"] = _text("cwd", fields)
        category = "file"
    else:  # a user-space record: a login, an account change, a service started or stopped
        for name in ("op", "unit", "terminal"):
            extra[name] = _text(name, fields, 200)
        process["executable"] = _text("exe", fields) or process["executable"]
        process["name"] = _text("comm", fields, 128) or process["name"]
        process["pid"] = process["pid"] or _number(fields.get("pid"))
        user = {
            "id": _id(fields.get("id")) or _id(fields.get("auid")),
            "name": _name(_text("acct", fields, 128))
            or _name(fields.get("AUID"))
            or _name(fields.get("UID")),
        }
        data["source"] = {"ip": normalise_ip(_name(fields.get("addr")))}
        outcome = _outcome(fields.get("res", ""))
        category = (
            "authentication"
            if kind in _AUTH_TYPES
            else "account"
            if kind in _ACCOUNT_TYPES
            else "admin"
        )
    process = {k: v for k, v in process.items() if v is not None}
    if process:
        data["process"] = process
    if data.get("file", {}).get("path") is None:
        data.pop("file", None)
    data["event"] = {"action": action, "category": category, "outcome": outcome}
    data["user"] = {k: v for k, v in user.items() if v is not None}
    data["extra"] = extra
    return data
