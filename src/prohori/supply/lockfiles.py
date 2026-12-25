# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Can a lockfile be trusted to install the same files again (step 56a)? Offline.

A lockfile protects only when every package in it has a hash and comes from where it should. Read
here: ``uv.lock``, ``requirements*.txt`` (with ``--require-hashes`` style hashes), npm's
``package-lock.json`` or ``npm-shrinkwrap.json``, Rust's ``Cargo.lock`` and Go's ``go.sum``. The
files are only read; nothing is installed.

Found: packages without a hash, plain ``http`` addresses, files from a host other than the public
registry, packages that run code when they are installed, names that look like popular ones, and
packages on the downloaded list of malicious ones (:mod:`prohori.supply.malicious`).
"""

import json
import re
import tomllib
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from prohori.supply import malicious
from prohori.supply.findings import Finding, Level
from prohori.supply.names import Ecosystem, check_name

MAX_BYTES = 64 * 1024 * 1024
#: Where each registry's files come from.
HOSTS = {
    Ecosystem.PYPI: frozenset({"files.pythonhosted.org", "pypi.org"}),
    Ecosystem.NPM: frozenset({"registry.npmjs.org", "registry.yarnpkg.com"}),
    Ecosystem.CRATES: frozenset({"index.crates.io"}),
    Ecosystem.GO: frozenset(),
}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


class LockfileError(Exception):
    """The file is not a lockfile Prohori reads, or is broken."""


def check_lockfile(
    path: Path, internal: Iterable[str] = (), known: malicious.MaliciousList | None = None
) -> list[Finding]:
    """What is wrong with the lockfile at ``path``.

    Raises:
        LockfileError: if it cannot be read as one.
    """
    try:
        if path.stat().st_size > MAX_BYTES:
            raise LockfileError(f"{path.name} is larger than {MAX_BYTES // 2**20} MB")
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise LockfileError(f"cannot read {path.name} ({type(error).__name__})") from None
    name = path.name.lower()
    try:
        if name == "uv.lock":
            ecosystem, found = Ecosystem.PYPI, _uv(tomllib.loads(text))
        elif name in ("package-lock.json", "npm-shrinkwrap.json"):
            ecosystem, found = Ecosystem.NPM, _npm(json.loads(text))
        elif name == "cargo.lock":
            ecosystem, found = Ecosystem.CRATES, _cargo(tomllib.loads(text))
        elif name == "go.sum":
            ecosystem, found = Ecosystem.GO, _go(text)
        elif name.endswith(".txt"):
            ecosystem, found = Ecosystem.PYPI, _requirements(text)
        else:
            raise LockfileError(
                f"{path.name} is not a lockfile Prohori reads (uv.lock, package-lock.json, "
                "npm-shrinkwrap.json, requirements*.txt, Cargo.lock, go.sum)"
            )
        findings: list[Finding] = []
        packages: set[Package] = set()
        for entry in found:
            if isinstance(entry, Package):
                packages.add(entry)
            else:
                findings.append(entry)
    except (ValueError, RecursionError, AttributeError, TypeError):
        raise LockfileError(f"{path.name} is broken") from None
    prefixes = tuple(internal)
    listed = known or malicious.MaliciousList()
    for package in packages:
        findings += malicious.check(listed, package.name, ecosystem, package.version)
    for name in {p.name for p in packages}:
        findings += check_name(name, ecosystem, prefixes)
    order = list(Level)
    return sorted(findings, key=lambda f: (order.index(f.level), f.kind, f.subject.lower()))


@dataclass(frozen=True)
class Package:
    name: str
    version: str = ""


Entry = Package | Finding


def _source(package: str, url: str, ecosystem: Ecosystem) -> Iterator[Entry]:
    """What the address a package is fetched from says."""
    parts = urlsplit(url)
    if parts.scheme == "http":
        reason = f"it is fetched without encryption, from {parts.hostname}"
        yield Finding(Level.HIGH, "plain-http", reason, package)
    elif parts.scheme.startswith("git") or parts.hostname in ("github.com", "gitlab.com"):
        yield Finding(Level.INFO, "from-git", f"it comes from {parts.hostname}", package)
    elif parts.hostname and parts.hostname not in HOSTS[ecosystem]:
        reason = f"it comes from {parts.hostname} and not from the public registry"
        yield Finding(Level.MEDIUM, "other-registry", reason, package)


def _no_hash(package: str) -> Entry:
    reason = "it has no hash, so a changed file would be installed without notice"
    return Finding(Level.HIGH, "no-hash", reason, package)


def _uv(data: Mapping[str, Any]) -> Iterator[Entry]:
    for package in data.get("package") or []:
        name, source = str(package["name"]), package.get("source") or {}
        if any(k in source for k in ("editable", "virtual", "directory", "path")):
            continue  # the project itself, or a folder of the user's
        yield Package(name, str(package.get("version") or ""))
        address = source.get("registry") or source.get("git") or source.get("url")
        told = list(_source(name, str(address or ""), _PYPI))
        if "git" in source:
            yield from told
            continue  # pinned by its commit
        files = [*(package.get("wheels") or []), package.get("sdist") or {}]
        files = [f for f in files if f]
        for file in files:  # each may come from somewhere else than its registry
            told += _source(name, str(file.get("url") or ""), _PYPI)
        yield from dict.fromkeys(told)
        if not files or any(not f.get("hash") for f in files):
            yield _no_hash(name)
        if files and not package.get("wheels"):
            reason = "it has no ready-made file (wheel), so installing it runs its build code"
            yield Finding(Level.INFO, "runs-code", reason, name)


_PYPI = Ecosystem.PYPI


#: What Cargo writes for crates.io, instead of its present address.
_CRATES_IO = "https://github.com/rust-lang/crates.io-index"


def _cargo(data: Mapping[str, Any]) -> Iterator[Entry]:
    for package in data.get("package") or []:
        name, source = str(package["name"]), str(package.get("source") or "")
        if not source:
            continue  # the project itself, or a folder of the user's
        kind, _, url = source.partition("+")
        if kind == "git":
            yield from _source(name, f"git+{url}", Ecosystem.CRATES)
            continue  # pinned by its commit
        yield Package(name, str(package.get("version") or ""))
        if url != _CRATES_IO:
            yield from _source(name, url, Ecosystem.CRATES)
        if not package.get("checksum"):
            yield _no_hash(name)


def _go(text: str) -> Iterator[Entry]:
    """``go.sum``: a line for each module and one for its ``go.mod``, both with a hash. Go checks
    the hash against a public log, so only the names are looked at."""
    for line in text.splitlines():
        if not line.strip():
            continue
        path, version, digest = line.split()
        if not digest.startswith("h1:"):
            yield _no_hash(path)
        if not version.endswith("/go.mod"):
            yield Package(path, version)


def _requirements(text: str) -> Iterator[Entry]:
    for raw in text.replace("\\\r\n", " ").replace("\\\n", " ").splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        if line.startswith("-"):
            option, _, value = line.replace("=", " ", 1).partition(" ")
            if option in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links"):
                yield from _index(option, value.strip())
            elif option in ("-r", "--requirement", "-c", "--constraint"):
                reason = "the file it names was not looked at: check that one too"
                yield Finding(Level.INFO, "other-file", reason, value.strip())
            continue
        match = _NAME.match(line)
        if match is None:
            continue
        name, rest = match.group(), line[match.end() :].lstrip()
        if rest.startswith("[") and "]" in rest:  # extras, as in "name[extra]==1.0"
            rest = rest.partition("]")[2].lstrip()
        exact = re.match(r"===?\s*([^\s;,]+)", rest)
        yield Package(name, exact.group(1) if exact else "")
        address = re.match(r"@\s*(\S+)", rest)
        if address:
            yield from _source(name, address.group(1), _PYPI)
        if "--hash=" not in rest and "--hash " not in rest:
            yield _no_hash(name)


def _index(option: str, url: str) -> Iterator[Entry]:
    host = urlsplit(url).hostname or url
    if url.startswith("http://"):
        finding = Finding(
            Level.HIGH, "plain-http", f"{option} uses {host} without encryption", host
        )
        yield finding
    elif option == "--extra-index-url":
        reason = (
            f"--extra-index-url adds {host}: pip takes the highest version from any index, so a "
            "stranger's package on one can replace yours on the other"
        )
        yield Finding(Level.MEDIUM, "mixed-registries", reason, host)


def _npm(data: Mapping[str, Any]) -> Iterator[Entry]:
    listed = data.get("packages")
    if not isinstance(listed, dict):
        raise ValueError("lockfileVersion 1")  # npm 6 and older
    for place, package in listed.items():
        if not place or package.get("link") or "node_modules/" not in place:
            continue  # the project itself, or a workspace
        name = str(package.get("name") or place.rpartition("node_modules/")[2])
        yield Package(name, str(package.get("version") or ""))
        resolved = str(package.get("resolved") or "")
        yield from _source(name, resolved, Ecosystem.NPM)
        from_git = resolved.startswith("git")
        if not package.get("integrity") and not from_git and not package.get("inBundle"):
            yield _no_hash(name)
        if package.get("hasInstallScript"):
            reason = "it runs its own script when installed"
            yield Finding(Level.INFO, "runs-code", reason, name)
