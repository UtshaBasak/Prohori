# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori drill pc``: does the running service see these on this PC, and how soon (step 75a)?

Each drill does something harmless that looks like one step of an attack, waits for the service's
alert and takes everything away again. No drill needs an administrator, uses the network, touches a
file of the user's or changes a setting:

- two PowerShell windows get a disguised command that prints one line and ends;
- a note that a program used the microphone is written where Windows writes such notes, for a file
  that is no program, and removed.

Linux has drills of its own (:mod:`prohori.endpoint.pcdrill_linux`).

A drill proves that the way from the sensor to the alert works. It does not prove that a real
attack is caught.
"""

import base64
import contextlib
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: What the disguised commands do: print a line, and stay long enough to be looked at.
LINE = "Write-Output 'Prohori drill: harmless'; Start-Sleep -Seconds 5"
POLL_SECONDS = 0.1
#: Asks the service; the answer to a command, or ``None`` when it refused.
Ask = Callable[..., Any]


@dataclass(frozen=True)
class Trace:
    """What tells a drill's own alert from others."""

    field: str
    value: str


Play = Callable[[], AbstractContextManager[Trace]]


@dataclass(frozen=True)
class Drill:
    id: str
    words: str
    rule: str
    #: How long the alert may take.
    seconds: float
    play: Play


@dataclass(frozen=True)
class Result:
    drill: Drill
    #: Seconds until the alert; ``None`` if none came.
    alerted: float | None = None
    #: What the service did about it, by the user's policy.
    actions: tuple[str, ...] = ()
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.alerted is not None and self.alerted <= self.drill.seconds


# ---------------------------------------------------------------- the drills


def encoded() -> str:
    return base64.b64encode(LINE.encode("utf-16-le")).decode("ascii")


@contextlib.contextmanager
def _powershell(*arguments: str) -> Iterator[Trace]:
    if sys.platform != "win32":
        msg = "needs Windows"
        raise OSError(msg)
    else:
        import win32api

        program = (
            Path(win32api.GetSystemDirectory()) / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        )
        helper = subprocess.Popen(  # noqa: S603 - Windows' own program, fixed arguments
            [str(program), "-NoProfile", *arguments, "-EncodedCommand", encoded()],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            yield Trace("process.pid", str(helper.pid))
        finally:
            # Also when the service froze it: a frozen program can be ended by its owner.
            helper.kill()
            helper.wait(timeout=30)


@contextlib.contextmanager
def _microphone() -> Iterator[Trace]:
    if sys.platform != "win32":
        msg = "needs Windows"
        raise OSError(msg)
    else:
        import winreg

        from prohori.endpoint import senses

        # Letters only: the service takes programs that differ in numbers for the same.
        word = "".join(secrets.choice(string.ascii_lowercase) for _ in range(12))
        folder = Path(tempfile.mkdtemp(prefix=f"prohori-drill-{word}-"))
        program = folder / "listener.exe"
        name = str(program).replace("\\", "#")
        key_path = rf"{senses.STORE}\{senses.KEYS[senses.Sense.MICROPHONE]}\NonPackaged\{name}"
        ticks = int((time.time() + 11_644_473_600) * 10_000_000)
        written = False
        try:
            program.write_bytes(b"MZ, but no program: a Prohori drill")
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                written = True
                winreg.SetValueEx(key, "LastUsedTimeStart", 0, winreg.REG_QWORD, ticks)
                winreg.SetValueEx(key, "LastUsedTimeStop", 0, winreg.REG_QWORD, ticks + 10_000_000)
            yield Trace("process.executable", str(program))
        finally:
            if written:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
            shutil.rmtree(folder, ignore_errors=True)


DRILLS = (
    Drill(
        "encoded",
        "start PowerShell with an encoded command that prints one line",
        "PRH-PROC-001",
        5.0,
        _powershell,
    ),
    Drill(
        "hidden",
        "do the same without a window",
        "PRH-EXEC-006",
        5.0,
        lambda: _powershell("-WindowStyle", "Hidden"),
    ),
    Drill(
        "microphone",
        "note that an unknown program used your microphone",
        "PRH-SPY-003",
        20.0,
        _microphone,
    ),
)


def drills() -> tuple[Drill, ...]:
    """The drills of the system Prohori runs on."""
    if sys.platform == "linux":
        from prohori.endpoint.pcdrill_linux import LINUX_DRILLS

        return LINUX_DRILLS
    else:  # both branches written out, so mypy checks each platform
        return DRILLS


# ---------------------------------------------------------------- playing them


def run(
    drill: Drill,
    ask: Ask,
    *,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    """Play one drill and wait for its alert."""
    # An older alert may name the same process number: Windows gives them out again.
    old = {alert["id"] for alert in ask("alerts") or []}
    began = clock()
    try:
        with drill.play() as trace:
            while clock() - began <= drill.seconds:
                new = [alert for alert in ask("alerts") or [] if alert["id"] not in old]
                found = _own_alert(new, drill.rule, trace)
                if found is not None:
                    taken = clock() - began
                    return Result(drill, taken, _actions(ask, str(found["id"])))
                sleep(POLL_SECONDS)
    except (OSError, subprocess.SubprocessError) as error:
        return Result(drill, error=f"{type(error).__name__}: {str(error)[:200]}")
    return Result(drill)


def _own_alert(alerts: Any, rule: str, trace: Trace) -> dict[str, Any] | None:  # noqa: ANN401
    for alert in reversed(alerts):
        value = str(alert.get("entities", {}).get(trace.field, ""))
        if alert.get("rule") == rule and value.casefold() == trace.value.casefold():
            return dict(alert)
    return None


def _actions(ask: Ask, alert: str) -> tuple[str, ...]:
    done = ask("actions", all=True) or []
    return tuple(
        f"{action.get('action')} ({action.get('state')})"
        for action in done
        if action.get("alert") == alert
    )
