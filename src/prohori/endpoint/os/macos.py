# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``MacOS``: what Prohori can do on a Mac so far (step 93a, ADR-0185).

It can freeze a program and let it go on, and put a file aside. The firewall, the screen lock and
switching off what starts by itself are refused: they are not built for a Mac yet, and an action
that pretends to work is worse than none.
"""

import re
from typing import Any

from prohori.endpoint.os.base import (
    FIREWALL_GROUP,
    Device,
    FirewallRule,
    NotPermittedError,
)
from prohori.endpoint.os.linux import LinuxOS

#: Only macOS' own updates write there; the rest of the disk may belong to anybody.
_OWN = re.compile(r"^/(?:System|bin|sbin|usr/(?!local/))")


def _not_yet(what: str) -> NotPermittedError:
    return NotPermittedError(f"{what} is not possible on a Mac yet")


class MacOS(LinuxOS):
    """The parts of the Linux backend that are the same on a Mac: processes and files."""

    system = "macOS"

    def _kernel_thread(self, pid: int) -> bool:
        return False

    def firewall_rules(self, group: str = FIREWALL_GROUP) -> list[FirewallRule]:
        return []

    def add_firewall_rule(self, rule: FirewallRule) -> None:
        msg = "blocking the network"
        raise _not_yet(f"{msg} ({rule.name})")

    def remove_firewall_rule(self, name: str) -> None:
        """There is none to remove."""

    def set_execute_denied(self, path: str, denied: bool) -> None:
        """A file that was put aside lies in a folder of root only; that has to be enough."""

    def service_start(self, name: str) -> int | None:
        return None

    def set_service_start(self, name: str, start: int) -> None:
        raise _not_yet(f"switching {name} off")

    def belongs_to_system(self, path: str) -> bool:
        return _OWN.match(path) is not None

    def network_essentials(self) -> frozenset[str]:
        return frozenset()

    def devices(self) -> list[Device]:
        return []

    def lock_screen(self) -> None:
        msg = "locking the screen"
        raise _not_yet(msg)


def make(**parts: Any) -> MacOS:  # noqa: ANN401 - as LinuxOS takes them
    return MacOS(**parts)
