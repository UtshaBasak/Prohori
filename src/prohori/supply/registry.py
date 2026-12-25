# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the public registry knows about a package (step 56a). Only with ``--online``.

A request per package goes to pypi.org (two), registry.npmjs.org, crates.io or proxy.golang.org (a
few, since a path does not say where the module ends), with nothing in it but the package's name.
Answers are size-capped and redirects are not followed; everything in them was written by strangers
and is only compared and counted here.

**Who published it** (step 89a): most bad versions of good packages were put up with a stolen
account. Two things show then: the newest version came from somebody who never published it before,
or it was put up by hand although the versions before were built in public from the project's own
source. Both happen honestly too, so they are a reason to wait, and only while the version is new.
PyPI does not say who published a version, only who may; those names are compared with the last time
(:mod:`prohori.supply.remembered`). Go has no accounts.
"""

import json
import re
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
#: So long a change of hands is told. Later somebody would have noticed.
CHANGE_DAYS = 30
#: Fewer earlier versions than this say nothing about what is usual.
MIN_EARLIER = 3
#: No path of a Go module is asked about more often than this.
MAX_GO_PATHS = 4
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
    #: Who published the newest version, when that person never published one before.
    newcomer: str = ""
    #: The newest version was put up by hand, those before were built in public.
    by_hand: bool = False
    #: PyPI: who may publish it.
    owners: tuple[str, ...] = ()
    #: Those of them who could not when Prohori asked last (:mod:`prohori.supply.remembered`).
    new_owners: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Release:
    version: str
    time: datetime
    #: The account that published it; empty for a public build, or when it is not known.
    by: str = ""
    #: Built in public from the project's source, with a proof of it.
    built: bool = False


def _change(releases: list[_Release], latest: str) -> tuple[str, bool]:
    """Whether the version ``latest`` came from somebody new, and whether by hand for once."""
    newest = next((r for r in releases if r.version == latest), None)
    if newest is None or newest.built:
        return "", False
    before = sorted((r for r in releases if r.time < newest.time), key=lambda r: r.time)
    named = {r.by.lower() for r in before if r.by}
    enough = sum(1 for r in before if r.by) >= MIN_EARLIER
    new = newest.by if enough and newest.by and newest.by.lower() not in named else ""
    last = before[-MIN_EARLIER:]
    return new, len(last) == MIN_EARLIER and all(r.built for r in last)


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
        return PackageInfo(False) if data is None else _pypi(data, _owners(key, client))
    if ecosystem is Ecosystem.CRATES:
        url = f"https://crates.io/api/v1/crates/{quote(key, safe='')}"
        data = _get(client, url, "application/json")
        return PackageInfo(False) if data is None else _crates(data)
    if ecosystem is Ecosystem.GO:
        return _go(name.strip().rstrip("/"), client)
    data = _get(client, f"https://registry.npmjs.org/{quote(key, safe='@')}", "application/json")
    return PackageInfo(False) if data is None else _npm(data)


def _get(client: httpx.Client, url: str, accept: str) -> dict[str, Any] | None:
    content = _fetch(client, url, accept)
    if content is None:
        return None
    try:
        data = json.loads(content)
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        raise RegistryError(f"{httpx.URL(url).host} sent an answer that cannot be read")
    return data


def _fetch(client: httpx.Client, url: str, accept: str) -> bytes | None:
    host = httpx.URL(url).host
    try:
        with client.stream("GET", url, headers={"Accept": accept}) as answer:
            if answer.status_code in (404, 410):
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
    return b"".join(parts)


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


def _version_of(filename: str) -> str:
    """The version in the name of a file on PyPI."""
    if filename.endswith(".whl"):
        return [*filename.split("-"), ""][1]
    return re.sub(r"\.(?:tar\.\w+|zip|tgz|egg|exe)$", "", filename).rpartition("-")[2]


def _pypi(data: Mapping[str, Any], owners: tuple[str, ...] = ()) -> PackageInfo:
    versions: dict[str, list[tuple[datetime, Mapping[str, Any]]]] = {}
    for file in data.get("files") or []:
        moment = _time(file.get("upload-time")) if isinstance(file, dict) else None
        if moment is not None:
            versions.setdefault(_version_of(str(file.get("filename", ""))), []).append(
                (moment, file)
            )
    releases = sorted(
        (
            _Release(v, min(t for t, _ in files), built=all(f.get("provenance") for _, f in files))
            for v, files in versions.items()
        ),
        key=lambda r: r.time,
    )
    names = [str(v) for v in data.get("versions") or []]
    status = _dict(data.get("project-status"))
    warning = ""
    if status.get("status") in ("quarantined", "deprecated", "archived"):
        warning = f"PyPI marks it as {status['status']}"
    runs, newest = "", releases[-1].version if releases else ""
    files = [str(f.get("filename", "")) for _, f in versions.get(newest, [])]
    if files and not any(n.endswith(".whl") for n in files):
        runs = "it has no ready-made file (wheel), so installing it runs its build code"
    return PackageInfo(
        exists=True,
        first_release=releases[0].time if releases else None,
        latest_release=max(t for t, _ in versions[newest]) if releases else None,
        latest=names[-1] if names else "",
        releases=len(names),
        runs_code=runs,
        warning=warning,
        by_hand=_change(releases, newest)[1],
        owners=owners,
    )


def _owners(key: str, client: httpx.Client) -> tuple[str, ...]:
    """Who may publish the package on PyPI; nobody when it does not say."""
    try:
        data = _get(client, f"https://pypi.org/pypi/{quote(key, safe='')}/json", "application/json")
    except RegistryError:
        return ()
    ownership = _dict((data or {}).get("ownership"))
    people = [str(_dict(r).get("user") or "") for r in ownership.get("roles") or []]
    group = str(ownership.get("organization") or "")
    return tuple(sorted({p.lower() for p in [*people, group] if p}))


def _npm(data: Mapping[str, Any]) -> PackageInfo:
    times = {k: v for k, v in _dict(data.get("time")).items() if k not in ("created", "modified")}
    versions = _dict(data.get("versions"))
    latest = str(_dict(data.get("dist-tags")).get("latest", ""))
    release = _dict(versions.get(latest))
    scripts = _dict(release.get("scripts"))
    hooks = [s for s in INSTALL_SCRIPTS if s in scripts]
    dated = _times(times.values())
    newcomer, by_hand = _change(list(_npm_releases(versions, times)), latest)
    return PackageInfo(
        exists=bool(versions),
        first_release=dated[0] if dated else None,
        latest_release=_time(times.get(latest)) or (dated[-1] if dated else None),
        latest=latest,
        releases=len(versions),
        runs_code=f"it runs its own script when installed ({', '.join(hooks)})" if hooks else "",
        warning="its author marked it as deprecated" if release.get("deprecated") else "",
        newcomer=newcomer,
        by_hand=by_hand,
    )


def _npm_releases(versions: Mapping[str, Any], times: Mapping[str, Any]) -> Iterable[_Release]:
    for version, release in versions.items():
        moment, by = _time(times.get(version)), _dict(_dict(release).get("_npmUser"))
        if moment is None:
            continue
        proof = _dict(_dict(release).get("dist")).get("attestations")
        built = bool(proof or by.get("trustedPublisher"))
        yield _Release(version, moment, "" if built else str(by.get("name") or ""), built)


def _crates(data: Mapping[str, Any]) -> PackageInfo:
    crate = _dict(data.get("crate"))
    rows = [v for v in data.get("versions") or [] if isinstance(v, dict)]
    releases = []
    for row in rows:
        moment, by = _time(row.get("created_at")), _dict(row.get("published_by"))
        if moment is not None:
            built = bool(row.get("trustpub_data"))
            releases.append(
                _Release(str(row.get("num")), moment, str(by.get("login") or ""), built)
            )
    releases.sort(key=lambda r: r.time)
    latest = str(crate.get("max_stable_version") or crate.get("newest_version") or "")
    newest = next((r for r in rows if r.get("num") == latest), {})
    build = _dict(newest.get("notable_files")).get("build")
    withdrawn = bool(rows) and all(r.get("yanked") for r in rows)
    newcomer, by_hand = _change(releases, latest)
    return PackageInfo(
        exists=bool(crate),
        first_release=_time(crate.get("created_at")),
        latest_release=_time(newest.get("created_at")),
        latest=latest,
        releases=len(rows),
        runs_code="it runs its own code while it is built (build.rs)" if build else "",
        warning="its author withdrew all its versions" if withdrawn else "",
        newcomer=newcomer,
        by_hand=by_hand,
    )


def _go(path: str, client: httpx.Client) -> PackageInfo:
    """What Go's module proxy knows. The times are those of the source, which its author can set."""
    parts = path.split("/")
    # The path may lead into a module: the longest one that exists is it.
    for length in range(len(parts), max(len(parts) - MAX_GO_PATHS, 0), -1):
        place = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), "/".join(parts[:length]))
        base = f"https://proxy.golang.org/{quote(place, safe='/!~')}"
        newest = _get(client, f"{base}/@latest", "application/json")
        if newest is None:
            continue
        versions = (_fetch(client, f"{base}/@v/list", "text/plain") or b"").decode(
            "ascii", "replace"
        )
        listed = sorted((v for v in versions.split() if _SEMVER.match(v)), key=_order)
        first = None
        if listed:
            oldest = quote(re.sub("[A-Z]", lambda m: "!" + m[0].lower(), listed[0]), safe="!+")
            first = _time(
                (_get(client, f"{base}/@v/{oldest}.info", "application/json") or {}).get("Time")
            )
        return PackageInfo(
            exists=True,
            first_release=first,
            latest_release=_time(newest.get("Time")),
            latest=str(newest.get("Version") or ""),
            releases=len(listed),
        )
    return PackageInfo(False)


_SEMVER = re.compile(r"v(\d{1,9})\.(\d{1,9})\.(\d{1,9})")


def _order(version: str) -> tuple[int, ...]:
    found = _SEMVER.match(version)
    return tuple(map(int, found.groups())) if found else ()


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
    changed = info.latest_release and (now - info.latest_release).days < CHANGE_DAYS
    if changed and info.by_hand:
        reason = (
            f"its newest version, {info.latest}, was put up by hand, while those before were "
            "built in public from its source; so it looks when an account was stolen. Take the "
            "version before"
        )
        found.append(Finding(Level.MEDIUM, "by-hand", reason, name))
    if changed and info.newcomer:
        reason = (
            f"its newest version, {info.latest}, was published by {info.newcomer[:80]}, who never "
            "published it before"
        )
        found.append(Finding(Level.MEDIUM, "new-publisher", reason, name))
    if info.new_owners:
        people = ", ".join(info.new_owners[:3])[:120]
        reason = f"somebody new may publish it since you last asked: {people}"
        found.append(Finding(Level.MEDIUM, "new-owner", reason, name))
    if info.runs_code:
        found.append(Finding(Level.INFO, "runs-code", info.runs_code, name))
    return found


def _ago(days: int) -> str:
    return "today" if days < 1 else f"{days} day{'s' * (days != 1)} ago"
