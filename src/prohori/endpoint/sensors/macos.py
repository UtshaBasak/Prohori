# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Live events of a Mac (step 93a, ADR-0185), from Apple's own ``eslogger`` (macOS 13 and later).

A program that watches a Mac needs an entitlement from Apple. ``eslogger`` has it, comes with macOS
and prints what the system tells it, one JSON object on each line. It runs as root, and only when
the user allowed "Full Disk Access" to the program that starts it; nothing can allow that but the
user, in System Settings. Without it the service lists the processes every second instead.

Read are: program starts, sign-ins over SSH, uses of ``sudo``, and what Apple's malware scanner
(XProtect) finds. Which of them a Mac offers depends on its version.
"""

import json
import os
import select
import subprocess
from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any

from prohori.endpoint.pathstyle import basename
from prohori.endpoint.sensors.channels import Channel
from prohori.endpoint.sensors.hub import (
    ChannelState,
    RenderedEvent,
    SubscribeError,
    Subscription,
)
from prohori.endpoint.sensors.poller import ProcessInfo, created_event
from prohori.parsers.base import ParseError
from prohori.schema import Event, event_id

ESLOGGER = "/usr/bin/eslogger"
CHANNEL = "Endpoint Security"
CHANNELS = (Channel(CHANNEL, "*", "program starts, sign-ins, sudo and what XProtect finds"),)
LOG_SOURCE = "macos-es"
#: The events that are asked for, where this version of macOS has them.
WANTED = ("exec", "openssh_login", "sudo", "xp_malware_detected")
#: Without this one there is nothing to watch.
NEEDED = "exec"
MAX_LINE = 4 * 1024 * 1024
#: ``eslogger`` ends at once when it is not allowed.
SETTLE_SECONDS = 1.5
NOT_ALLOWED = (
    "macOS does not let Prohori watch yet: open System Settings > Privacy & Security > Full Disk "
    "Access and add {program}, then restart the service. Until then programs are listed every "
    "second"
)
FOUND = "xprotect.malware.detected"


def offered(text: str) -> tuple[str, ...]:
    """Of the events wanted, those that ``eslogger --list-events`` names."""
    names = set(text.split())
    return tuple(name for name in WANTED if name in names)


class Lines:
    """What ``eslogger`` prints, as rendered events."""

    def __init__(self, read: Callable[[float], bytes | None], close: Callable[[], None]) -> None:
        #: Bytes that came within so many seconds; ``b""``: none, ``None``: it has ended.
        self.read = read
        self._close = close
        self._rest = b""
        self._count = 0

    def wait(self, timeout: float) -> list[RenderedEvent]:
        data = self.read(timeout)
        if data is None:
            msg = "eslogger has ended"
            raise OSError(msg)
        *lines, self._rest = (self._rest + data).split(b"\n")
        if len(self._rest) > MAX_LINE:
            self._rest = b""
        found = []
        for line in lines:
            if line.strip():
                self._count += 1
                text = line.decode("utf-8", "replace")
                found.append(RenderedEvent(CHANNEL, self._count, text))
        return found

    def close(self) -> None:
        self._close()


def open_eslogger(program: str) -> Lines:  # pragma: no cover - a Mac as root; live tests
    if not os.path.exists(ESLOGGER):  # noqa: PTH110
        raise SubscribeError(ChannelState.MISSING, "eslogger came with macOS 13; this one is older")
    listed = subprocess.run(  # noqa: S603 - a fixed program
        [ESLOGGER, "--list-events"], capture_output=True, text=True, timeout=30, check=False
    )
    names = offered(listed.stdout)
    if NEEDED not in names:
        raise SubscribeError(ChannelState.MISSING, "eslogger does not offer program starts here")
    process = subprocess.Popen(  # noqa: S603 - a fixed program
        [ESLOGGER, "--format", "json", *names],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdout is not None  # noqa: S101 - asked for above
    assert process.stderr is not None  # noqa: S101
    output, errors = process.stdout, process.stderr
    try:
        process.wait(SETTLE_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    else:
        said = errors.read(4096).decode("utf-8", "replace")
        output.close()
        errors.close()
        raise why_not(said, program)
    fd = output.fileno()

    def read(timeout: float) -> bytes | None:
        ready, _, _ = select.select([fd], [], [], timeout)
        return (os.read(fd, 1 << 20) or None) if ready else b""

    def close() -> None:
        process.kill()
        process.wait(timeout=5)
        output.close()
        errors.close()

    return Lines(read, close)


def why_not(said: str, program: str) -> SubscribeError:
    """What the last words of ``eslogger`` mean."""
    if "NOT_PERMITTED" in said or "ull Disk Access" in said or "TCC" in said:
        return SubscribeError(ChannelState.DENIED, NOT_ALLOWED.format(program=program))
    if "NOT_PRIVILEGED" in said or "root" in said:
        return SubscribeError(ChannelState.DENIED, "eslogger tells root only")
    words = " ".join(said.split())[:200] or "it gave no reason"
    return SubscribeError(ChannelState.FAILED, f"eslogger ended: {words}")


class MacEventSource:
    def __init__(self, program: str, open_: Callable[[str], Subscription] = open_eslogger) -> None:
        #: What the user has to allow: the Python that runs the service.
        self.program = program
        self._open = open_

    def subscribe(self, channel: Channel, after: int | None) -> tuple[Subscription, str | None]:
        return self._open(self.program), None


# ---------------------------------------------------------------------- what they mean


def _pid(process: Any) -> int | None:  # noqa: ANN401 - JSON
    token = process.get("audit_token") if isinstance(process, dict) else None
    pid = token.get("pid") if isinstance(token, dict) else None
    return pid if isinstance(pid, int) else None


def _path(file: Any) -> str | None:  # noqa: ANN401 - JSON
    path = file.get("path") if isinstance(file, dict) else None
    return str(path) if path else None


class MacEventParser:
    """Reads the lines of ``eslogger``. ``user_name`` turns a number into a name."""

    def __init__(self, host: str, user_name: Callable[[int], str]) -> None:
        self.host = host.lower()
        self.user_name = user_name

    def parse_rendered(self, text: str, source: str) -> Event | None:
        try:
            data = json.loads(text)
            seen = datetime.fromisoformat(_shorten(str(data["time"])))
            kinds: Iterable[tuple[str, Any]] = data["event"].items()
            for kind, told in kinds:
                make = {
                    "exec": self._started,
                    "openssh_login": self._signed_in,
                    "sudo": self._sudo,
                    "xp_malware_detected": self._malware,
                }.get(kind)
                if make is not None:
                    return make(seen, told, data.get("process") or {}, text, source)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            msg = f"not an event of eslogger: {type(error).__name__}"
            raise ParseError(msg) from None
        return None

    def _started(
        self,
        seen: datetime,
        told: dict[str, Any],
        before: dict[str, Any],
        _text: str,
        _source: str,
    ) -> Event | None:
        target = told["target"]
        pid, path = _pid(target), _path(target.get("executable"))
        if pid is None:
            return None
        words = told.get("args") or []
        user = target["audit_token"].get("euid")
        # The program that ran in this process before: a shell that replaced itself, mostly.
        earlier = _path(before.get("executable"))
        info = ProcessInfo(
            pid=pid,
            started=seen.timestamp(),
            name=basename(path) if path else None,
            executable=path,
            command_line=" ".join(str(word) for word in words)[:8000] or None,
            parent=target.get("ppid"),
            user=self.user_name(user) if isinstance(user, int) else None,
            parent_name=basename(earlier) if earlier else None,
            parent_executable=earlier,
        )
        return created_event(info, seen, self.host, LOG_SOURCE)

    def _signed_in(
        self,
        seen: datetime,
        told: dict[str, Any],
        _before: dict[str, Any],
        text: str,
        source: str,
    ) -> Event:
        good = bool(told.get("success"))
        return self._event(
            seen,
            text,
            source,
            "ssh.login.success" if good else "ssh.login.failure",
            "authentication",
            good,
            user={"name": told.get("username") or None},
            source_={"ip": told.get("source_address") or None},
        )

    def _sudo(
        self,
        seen: datetime,
        told: dict[str, Any],
        _before: dict[str, Any],
        text: str,
        source: str,
    ) -> Event:
        good = bool(told.get("success"))
        return self._event(
            seen,
            text,
            source,
            "sudo.command" if good else "sudo.denied",
            "admin",
            good,
            user={"name": told.get("from_username") or None},
            extra={"command": str(told.get("command") or "")[:2000]},
        )

    def _malware(
        self,
        seen: datetime,
        told: dict[str, Any],
        _before: dict[str, Any],
        text: str,
        source: str,
    ) -> Event:
        path = str(told.get("detected_path") or "")
        return self._event(
            seen,
            text,
            source,
            FOUND,
            "file",
            True,
            file={"path": path or None, "name": basename(path) if path else None},
            extra={"threat_name": str(told.get("malware_identifier") or "a threat")[:200]},
        )

    def _event(
        self,
        seen: datetime,
        text: str,
        source: str,
        action: str,
        category: str,
        good: bool,
        *,
        source_: dict[str, Any] | None = None,
        **fields: dict[str, Any],
    ) -> Event:
        return Event.model_validate(
            {
                "id": event_id(LOG_SOURCE, seen, text, source),
                "timestamp": seen,
                "log_source": LOG_SOURCE,
                "host": self.host,
                "raw": text[:4000],
                "event": {
                    "action": action,
                    "category": category,
                    "outcome": "success" if good else "failure",
                },
                **({"source": source_} if source_ else {}),
                **fields,
            }
        )


def _shorten(text: str) -> str:
    """macOS writes nine decimals of a second; Python reads six."""
    head, dot, rest = text.partition(".")
    if not dot:
        return text.replace("Z", "+00:00")
    digits = rest.rstrip("Z")
    return f"{head}.{digits[:6]}+00:00"
