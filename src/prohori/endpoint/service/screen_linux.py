# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A notification on the installing user's desktop, sent by the service (step 80a).

The desktop listens on the user's own message bus, which root may not use. So systemd's
``busctl`` sends it **as that user**, with an empty environment and no rights of root. No desktop,
no bus: then nobody is there. What the user's desktop answers is only looked at for success.
"""

import html
import os
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from prohori.endpoint.service.messages import Show, Shown, Telling

BUSCTL = "/usr/bin/busctl"
RUNTIME = Path("/run/user")
SEND_SECONDS = 10
#: The notification standard's highest urgency: it stays until the user closes it.
CRITICAL = 2

Run = Callable[..., "subprocess.CompletedProcess[bytes]"]


def arguments(title: str, text: str) -> list[str]:
    """``Notify`` of the desktop notification standard. Text may hold markup: escaped."""
    service = "org.freedesktop.Notifications"
    return [
        *(BUSCTL, "--user", f"--timeout={SEND_SECONDS}", "call"),
        *(service, "/org/freedesktop/Notifications", service, "Notify", "susssasa{sv}i"),
        *(title, "0", "dialog-warning", title, html.escape(text, quote=False)),
        *("0", "1", "urgency", "y", str(CRITICAL), "0"),
    ]


def bus_of(user: int, runtime: Path = RUNTIME) -> Path | None:
    """The user's message bus, if they are signed in."""
    bus = runtime / str(user) / "bus"
    try:
        info = bus.lstat()
    except OSError:
        return None
    return bus if stat.S_ISSOCK(info.st_mode) and info.st_uid == user else None


def for_user(user: int | None, *, run: Run = subprocess.run, runtime: Path = RUNTIME) -> Show:
    """Shows messages to ``user`` alone."""

    def show(telling: Telling) -> Shown:
        bus = bus_of(user, runtime) if user is not None else None
        if user is None or bus is None:
            return Shown.NOBODY
        become: dict[str, Any] = {}
        if user != os.getuid():  # type: ignore[attr-defined,unused-ignore]
            become = {"user": user, "group": user_group(user), "extra_groups": []}
        environment = {"DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus}", "LC_ALL": "C"}
        try:
            done = run(
                arguments(telling.title, telling.text),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=min(telling.seconds, SEND_SECONDS + 5),
                check=False,
                env=environment,
                cwd="/",
                **become,
            )
        except (OSError, KeyError, subprocess.SubprocessError):
            return Shown.FAILED
        return Shown.READ if done.returncode == 0 else Shown.FAILED

    return show


def user_group(user: int) -> int:
    import pwd

    return int(pwd.getpwuid(user).pw_gid)  # type: ignore[attr-defined,unused-ignore]
