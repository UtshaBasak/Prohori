# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Turning what Windows answers into :class:`~.model.Facts` (plain logic, tested on every OS).

The Windows side (:mod:`prohori.endpoint.checkup.windows`) reads registry values, runs the
read-only PowerShell probe (``probe.ps1``) and makes a few Windows calls; everything that
interprets those answers is here.
"""

import base64
import html
import json
import re
from collections.abc import Mapping
from datetime import datetime
from importlib import resources
from typing import Any

from prohori.endpoint.checkup.model import Reason, Unreadable, WindowsVersion

_VERSION_KEY = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
REG_EDITION = _VERSION_KEY + "EditionID"
REG_BUILD = _VERSION_KEY + "CurrentBuild"
REG_UBR = _VERSION_KEY + "UBR"
REG_INSTALLATION = _VERSION_KEY + "InstallationType"
REG_PRODUCT = _VERSION_KEY + "ProductName"
REG_DISPLAY_VERSION = _VERSION_KEY + "DisplayVersion"
VERSION_VALUES = (
    REG_EDITION,
    REG_BUILD,
    REG_UBR,
    REG_INSTALLATION,
    REG_PRODUCT,
    REG_DISPLAY_VERSION,
)
HIVES = ("HKLM", "HKCU")
#: The PowerShell probe's sections, and the fact each one becomes.
SECTIONS = (
    "defender.status",
    "defender.prefs",
    "defender.folders",
    "av.products",
    "firewall",
    "deviceguard",
    "tpm",
    "bitlocker",
    "update",
)
FEATURES = ("SMB1Protocol", "MicrosoftWindowsPowerShellV2Root")


def probe_script() -> str:
    """The PowerShell probe, from the installed package."""
    return (resources.files("prohori.endpoint.checkup") / "probe.ps1").read_text(encoding="utf-8")


def plain_error(error: str) -> str:
    """PowerShell writes its errors as XML when another program reads them: the words of it."""
    if not error.startswith("#< CLIXML"):
        return error
    words = "".join(re.findall(r'<S S="Error">([^<]*)</S>', error))
    return html.unescape(words.replace("_x000D_", "").replace("_x000A_", "\n"))


def encoded_command(script: str) -> str:
    """``script`` for ``powershell.exe -EncodedCommand`` (UTF-16LE, base64)."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def split_registry_path(path: str) -> tuple[str, str, str]:
    """``HKLM\\Key\\Sub\\Name`` as (hive, key, value name)."""
    hive, _, rest = path.partition("\\")
    key, _, name = rest.rpartition("\\")
    if hive not in HIVES or not key or not name:
        msg = f"not a registry value path: {path!r}"
        raise ValueError(msg)
    return hive, key, name


def _number(value: object) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return 0


def windows_version(values: Mapping[str, Any]) -> WindowsVersion:
    """Which Windows this is, from the ``CurrentVersion`` registry values."""

    def text(path: str) -> str:
        value = values.get(path)
        return value if isinstance(value, str) else ""

    return WindowsVersion(
        edition=text(REG_EDITION),
        build=_number(values.get(REG_BUILD)),
        ubr=_number(values.get(REG_UBR)),
        server=text(REG_INSTALLATION).casefold().startswith("server"),
        product=text(REG_PRODUCT),
        display_version=text(REG_DISPLAY_VERSION),
    )


def _unreadable(section: Mapping[str, Any]) -> Unreadable:
    try:
        reason = Reason(str(section.get("__error")))
    except ValueError:
        reason = Reason.FAILED
    return Unreadable(reason, str(section.get("detail") or "")[:200])


def parse_probe_output(text: str) -> dict[str, Any] | None:
    """The probe's JSON object, or ``None`` if it printed something else."""
    start = text.find("{")
    if start < 0:
        return None
    try:
        data = json.loads(text[start:])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def facts_from_probe(
    data: Mapping[str, Any] | None, now: datetime, detail: str = ""
) -> dict[str, Any]:
    """The facts the probe's answer gives. With no answer, every one of them is unreadable."""
    if data is None:
        gone = Unreadable(Reason.FAILED, detail or "PowerShell did not answer")
        return dict.fromkeys(SECTIONS, gone)
    facts: dict[str, Any] = {}
    for name in SECTIONS:
        section = data.get(name)
        if isinstance(section, dict) and "__error" in section:
            facts[name] = _unreadable(section)
        elif name in {"av.products", "firewall"}:
            key = "names" if name == "av.products" else "profiles"
            items = section.get(key) if isinstance(section, dict) else None
            facts[name] = list(items) if isinstance(items, list) else None
        elif name == "update":
            facts[name] = _update(section, now)
        else:
            facts[name] = dict(section) if isinstance(section, dict) else None
    features = data.get("features")
    if isinstance(features, dict) and "__error" not in features:
        for feature in FEATURES:
            if isinstance(features.get(feature), str):
                facts[f"feature.{feature}"] = features[feature]
    return facts


def _update(section: object, now: datetime) -> dict[str, Any] | None:
    if not isinstance(section, dict):
        return None
    last = section.get("last")
    if not isinstance(last, str):
        return {"days": None}
    try:
        when = datetime.fromisoformat(last.replace("Z", "+00:00"))
    except ValueError:
        return {"days": None}
    return {"days": max(0, (now - when).days), "last": when.isoformat()}


def parse_wslconfig(text: str) -> dict[str, str]:
    """``memory`` and ``processors`` of the ``[wsl2]`` part; what is not a size or a number is left
    out, since WSL then takes its own default as well."""
    found: dict[str, str] = {}
    section = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().casefold()
            continue
        name, _, value = (part.strip() for part in line.partition("="))
        if section != "wsl2":
            continue
        good = {"memory": r"[1-9]\d{0,9}\s*[KMGT]?B?", "processors": r"[1-9]\d{0,3}"}
        pattern = good.get(name.casefold())
        if pattern is not None and re.fullmatch(pattern, value, re.IGNORECASE):
            found[name.casefold()] = value
    return found


def days_since(ticks: int, now: datetime) -> int | None:
    """Whole days since a time Windows wrote as 100-nanosecond steps from 1601."""
    seconds = ticks / 10_000_000 - 11_644_473_600
    if seconds <= 0:
        return None
    return max(0, int((now.timestamp() - seconds) // 86400))
