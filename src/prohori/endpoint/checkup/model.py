# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the security checkup reads and what it says (step 47, ADR-0071).

The checkup is split in two, so every check is tested on every OS without reading a real PC:

- **Facts** are raw readings, gathered once: registry values, what a few PowerShell commands
  answer, and a handful of Windows calls (:mod:`prohori.endpoint.checkup.windows`). A fact that
  could not be read says why (:class:`Unreadable`): it needs an administrator, the part of
  Windows is missing, or reading failed. Nothing is guessed.
- **Checks** (:mod:`prohori.endpoint.checkup.checks`) are pure functions from facts to a
  :class:`Result`: a status, a short state ("on", "off for Public"), why it matters, and what to
  do when it is not right.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    """Where one protection stands."""

    OK = "ok"
    #: On, but weaker than it should be (audit only, part of it off, out of date).
    WEAK = "weak"
    #: Off, or set in a way that puts the PC at risk.
    AT_RISK = "at_risk"
    #: Could not be read without an administrator prompt.
    NEEDS_ADMIN = "needs_admin"
    #: Could not be read, or the answer was not understood.
    UNKNOWN = "unknown"
    #: Does not exist on this edition or this kind of PC.
    NOT_APPLICABLE = "not_applicable"


#: What each status is shown as.
STATUS_LABELS = {
    Status.OK: "OK",
    Status.WEAK: "Weak",
    Status.AT_RISK: "At risk",
    Status.NEEDS_ADMIN: "Needs admin",
    Status.UNKNOWN: "Unknown",
    Status.NOT_APPLICABLE: "N/A",
}


class Risk(StrEnum):
    """How much it matters when the protection is not right."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


RISK_ORDER = {Risk.HIGH: 0, Risk.MEDIUM: 1, Risk.LOW: 2}


class Area(StrEnum):
    ANTIVIRUS = "Antivirus"
    APPS = "Apps and browsing"
    FIREWALL = "Firewall and network"
    DEVICE = "Device security"
    UPDATES = "Updates and accounts"
    REMOTE = "Remote access"
    LOGGING = "Logging"


class Reason(StrEnum):
    NEEDS_ADMIN = "needs_admin"
    MISSING = "missing"
    FAILED = "failed"


@dataclass(frozen=True)
class Unreadable:
    """A fact that could not be read, and why."""

    reason: Reason
    detail: str = ""


@dataclass(frozen=True)
class WindowsVersion:
    """Which Windows this is, from ``HKLM\\...\\Windows NT\\CurrentVersion``."""

    edition: str = ""
    build: int = 0
    ubr: int = 0
    server: bool = False
    product: str = ""
    display_version: str = ""

    @property
    def home(self) -> bool:
        """Windows Home ("Core", "CoreSingleLanguage", "CoreCountrySpecific", "CoreN")."""
        return self.edition.casefold().startswith("core")

    @property
    def windows_11(self) -> bool:
        return not self.server and self.build >= 22000

    def describe(self) -> str:
        name = self.product or "Windows"
        if self.windows_11 and name.startswith("Windows 10"):
            name = "Windows 11" + name[len("Windows 10") :]  # ProductName still says 10
        version = f" {self.display_version}" if self.display_version else ""
        return f"{name}{version}, build {self.build}.{self.ubr}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "edition": self.edition,
            "build": self.build,
            "ubr": self.ubr,
            "server": self.server,
            "product": self.product,
            "display_version": self.display_version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WindowsVersion":
        """Read back :meth:`as_dict` (from the service); raises ``ValueError`` if it is not."""
        try:
            return cls(
                str(data["edition"]),
                int(data["build"]),
                int(data["ubr"]),
                bool(data["server"]),
                str(data["product"]),
                str(data["display_version"]),
            )
        except (KeyError, TypeError) as error:
            msg = f"not a Windows version: {error}"
            raise ValueError(msg) from None


class System(StrEnum):
    """Which system was read, and so which checks count."""

    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"


@dataclass(frozen=True)
class Facts:
    """Everything the checks read. ``values`` maps a fact's name to its value, ``None`` when
    it is not set (a registry value that does not exist), or an :class:`Unreadable`."""

    values: Mapping[str, Any] = field(default_factory=dict)
    windows: WindowsVersion = field(default_factory=WindowsVersion)
    elevated: bool = False
    system: System = System.WINDOWS
    #: The name of a system other than Windows, such as "Ubuntu 24.04.3 LTS".
    name: str = ""

    def describe(self) -> str:
        return self.windows.describe() if self.system is System.WINDOWS else self.name

    def get(self, name: str) -> Any:  # noqa: ANN401 - facts are JSON-like values
        return self.values.get(name)

    def reg(self, path: str) -> Any:  # noqa: ANN401
        """A registry value: ``HKLM\\Key\\Name`` (``None`` when it does not exist)."""
        return self.values.get(f"reg:{path}")


@dataclass(frozen=True)
class Result:
    """What one check found."""

    id: str
    area: Area
    title: str
    status: Status
    state: str
    risk: Risk
    why: str
    advice: str = ""

    @property
    def needs_attention(self) -> bool:
        return self.status in {Status.WEAK, Status.AT_RISK}

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "area": self.area.value,
            "title": self.title,
            "status": self.status.value,
            "state": self.state,
            "risk": self.risk.value,
            "why": self.why,
            "advice": self.advice,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Result":
        """Read back :meth:`as_dict` (from the service); raises ``ValueError`` if it is not."""
        try:
            return cls(
                str(data["id"]),
                Area(data["area"]),
                str(data["title"]),
                Status(data["status"]),
                str(data["state"]),
                Risk(data["risk"]),
                str(data["why"]),
                str(data.get("advice", "")),
            )
        except (KeyError, TypeError) as error:
            msg = f"not a checkup result: {error}"
            raise ValueError(msg) from None


def attention_order(results: list[Result]) -> list[Result]:
    """What needs attention, most important first (at risk before weak, then by risk)."""
    flagged = [r for r in results if r.needs_attention]
    return sorted(flagged, key=lambda r: (r.status is not Status.AT_RISK, RISK_ORDER[r.risk]))
