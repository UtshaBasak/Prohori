# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the public registry knows about a package (step 56a). Only with ``--online``.

One request per package goes to pypi.org or registry.npmjs.org, with nothing in it but the package's
name. Answers are size-capped and redirects are not followed; everything in them was written by
strangers and is only compared and counted here.
"""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from prohori.supply.findings import Finding, Level
from prohori.supply.names import REGISTRY_NAMES, Ecosystem, normalise
from prohori.version import __version__

MAX_ANSWER = 64 * 1024 * 1024
#: Attacks on packages are mostly found within days, and made-up names are registered lately.
NEW_PACKAGE_DAYS = 30
NEW_RELEASE_DAYS = 3
#: npm runs these on its own when a package is installed.
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
_PYPI_JSON = "application/vnd.pypi.simple.v1+json"


class RegistryError(Exception):
    """The registry could not be asked. The message is safe to show."""


@dataclass(frozen=True)
class PackageInfo:
    exists: bool
    first_release: datetime | None = None
    latest_release: datetime | None = None
    latest: str = ""
    releases: int = 0
    #: npm: scripts that run at install. PyPI: the newest release has no ready-made file, so
    #: installing it runs its build code.
    runs_code: str = ""
    #: What the registry itself says is wrong (quarantined, deprecated).
    warning: str = ""


def make_client(timeout: float = 20.0) -> httpx.Client:
    return httpx.Client(
        timeout=httpx.Timeout(timeout, connect=min(timeout, 5.0)),
        follow_redirects=False,
        headers={"User-Agent": f"prohori/{__version__}"},
    )


def look_up(name: str, ecosystem: Ecosystem, client: httpx.Client) -> PackageInfo:
    """Ask the registry about ``name``.

    Raises:
        RegistryError: when it does not answer, or not with what is expected.
    """
    key = normalise(name, ecosystem)
    if ecosystem is Ecosystem.PYPI:
        data = _get(client, f"https://pypi.org/simple/{quote(key, safe='')}/", _PYPI_JSON)
        return PackageInfo(False) if data is None else _pypi(data)
    data = _get(client, f"https://registry.npmjs.org/{quote(key, safe='@')}", "application/json")
    return PackageInfo(False) if data is None else _npm(data)


def _get(client: httpx.Client, url: str, accept: str) -> dict[str, Any] | None:
    host = httpx.URL(url).host
    try:
        with client.stream("GET", url, headers={"Accept": accept}) as answer:
            if answer.status_code == 404:
                return None
            if answer.status_code != 200:
                raise RegistryError(f"{host} answered with HTTP {answer.status_code}")
            parts, size = [], 0
            for part in answer.iter_bytes():
                size += len(part)
                if size > MAX_ANSWER:
                    raise RegistryError(f"{host} sent more than {MAX_ANSWER:,} bytes")
                parts.append(part)
    except httpx.HTTPError as error:
        raise RegistryError(f"{host}: {type(error).__name__}") from None
    try:
        data = json.loads(b"".join(parts))
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        raise RegistryError(f"{host} sent an answer that cannot be read")
    return data


def _time(text: object) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _dict(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _times(values: Iterable[object]) -> list[datetime]:
    return sorted(t for t in map(_time, values) if t is not None)


def _pypi(data: Mapping[str, Any]) -> PackageInfo:
    files = [f for f in data.get("files") or [] if isinstance(f, dict)]
    dated = [(t, f) for f in files if (t := _time(f.get("upload-time"))) is not None]
    dated.sort(key=lambda d: d[0])
    versions = [str(v) for v in data.get("versions") or []]
    status = _dict(data.get("project-status"))
    warning = ""
    if status.get("status") in ("quarantined", "deprecated", "archived"):
        warning = f"PyPI marks it as {status['status']}"
    runs = ""
    if dated:
        newest = str(dated[-1][1].get("filename", ""))
        stem = newest.removesuffix(".tar.gz").removesuffix(".zip")
        version = stem.rpartition("-")[2] if not newest.endswith(".whl") else newest.split("-")[1]
        same = [
            str(f.get("filename", "")) for f in files if f"-{version}" in str(f.get("filename"))
        ]
        if not any(n.endswith(".whl") for n in same):
            runs = "it has no ready-made file (wheel), so installing it runs its build code"
    return PackageInfo(
        exists=True,
        first_release=dated[0][0] if dated else None,
        latest_release=dated[-1][0] if dated else None,
        latest=versions[-1] if versions else "",
        releases=len(versions),
        runs_code=runs,
        warning=warning,
    )


def _npm(data: Mapping[str, Any]) -> PackageInfo:
    times = {k: v for k, v in _dict(data.get("time")).items() if k not in ("created", "modified")}
    versions = _dict(data.get("versions"))
    latest = str(_dict(data.get("dist-tags")).get("latest", ""))
    release = _dict(versions.get(latest))
    scripts = _dict(release.get("scripts"))
    hooks = [s for s in INSTALL_SCRIPTS if s in scripts]
    dated = _times(times.values())
    return PackageInfo(
        exists=bool(versions),
        first_release=dated[0] if dated else None,
        latest_release=_time(times.get(latest)) or (dated[-1] if dated else None),
        latest=latest,
        releases=len(versions),
        runs_code=f"it runs its own script when installed ({', '.join(hooks)})" if hooks else "",
        warning="its author marked it as deprecated" if release.get("deprecated") else "",
    )


def judge(name: str, ecosystem: Ecosystem, info: PackageInfo, now: datetime) -> list[Finding]:
    """What the registry's answer says about using the package."""
    registry = REGISTRY_NAMES[ecosystem]
    if not info.exists:
        reason = (
            f"{registry} has no such package. AI assistants make names up, and anyone could "
            "register this one"
        )
        return [Finding(Level.HIGH, "not-found", reason, name)]
    found = []
    if info.warning:
        level = Level.HIGH if "quarantined" in info.warning else Level.MEDIUM
        found.append(Finding(level, "registry-warning", info.warning, name))
    if info.first_release is not None:
        age = (now - info.first_release).days
        if age < NEW_PACKAGE_DAYS:
            found.append(
                Finding(Level.MEDIUM, "new-package", f"it first appeared {_ago(age)}", name)
            )
        elif info.latest_release and (now - info.latest_release).days < NEW_RELEASE_DAYS:
            fresh = _ago((now - info.latest_release).days)
            reason = (
                f"its newest version, {info.latest}, came out {fresh}; bad versions of good "
                "packages are mostly found within days"
            )
            found.append(Finding(Level.INFO, "new-release", reason, name))
    if info.runs_code:
        found.append(Finding(Level.INFO, "runs-code", info.runs_code, name))
    return found


def _ago(days: int) -> str:
    return "today" if days < 1 else f"{days} day{'s' * (days != 1)} ago"
