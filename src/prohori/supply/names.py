# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is this package name what it seems (step 56a)? Offline.

A name that is not itself popular is compared with the popular names of its registry:

- **confusable:** the same once separators are dropped and characters that look alike are made the
  same (``0`` and ``o``, ``1`` and ``l``, ``rn`` and ``m``), or with letters of another script;
- **look-alike:** one typing slip away (a letter added, left out, changed, or two swapped), or two
  for long names. Short names are too close to each other for that and are not compared.

An npm scope (``@babel/``) belongs to one owner, so a package in the scope of a popular one is not
compared, and a package in another scope is compared by its scope. The same holds for the owner in
a Go module's path (``github.com/spf13/``); there a popular project under an owner whose name only
builds on the real one (``boltdb-go/bolt``) is a look-alike as well.

A look-alike is a reason to look, not proof: many honest packages have names close to others.
"""

import functools
import re
import unicodedata
from collections.abc import Iterable
from enum import StrEnum
from importlib import resources

from prohori.supply.findings import Finding, Level


class Ecosystem(StrEnum):
    PYPI = "pypi"
    NPM = "npm"
    CRATES = "crates"
    GO = "go"


REGISTRY_NAMES = {
    Ecosystem.PYPI: "PyPI",
    Ecosystem.NPM: "npm",
    Ecosystem.CRATES: "crates.io",
    Ecosystem.GO: "Go",
}
_VALID = {
    Ecosystem.PYPI: re.compile(r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?", re.IGNORECASE),
    Ecosystem.NPM: re.compile(r"(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~_-][a-z0-9._~-]*", re.I),
    Ecosystem.CRATES: re.compile(r"[a-z0-9][a-z0-9_-]*", re.IGNORECASE),
    Ecosystem.GO: re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+(/[a-z0-9._~!+-]+)*", re.IGNORECASE),
}
#: Where the first part of a path is only the host, and the second says who owns it.
_CODE_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "gopkg.in"})
_GO_VERSION = re.compile(r"/v\d+$|\.v\d+$")
MAX_NAME = 214
#: Names shorter than this are not compared by distance; longer than the second, two slips count.
MIN_COMPARED = 5
MIN_TWO_SLIPS = 12
MIN_OWNER = 4


@functools.lru_cache(maxsize=4)
def popular(ecosystem: Ecosystem) -> tuple[str, ...]:
    """The popular names of a registry, normalised."""
    text = (resources.files("prohori.supply.data") / f"popular-{ecosystem}.txt").read_text("utf-8")
    lines = (line for line in text.splitlines() if not line.startswith("#"))
    return tuple(dict.fromkeys(normalise(n, ecosystem) for line in lines for n in line.split()))


def normalise(name: str, ecosystem: Ecosystem) -> str:
    """The name as the registry compares it: PyPI and crates.io ignore case and the kind of
    separator. A Go path is taken without its major version (``/v2``)."""
    name = name.strip().lower()
    if ecosystem is Ecosystem.PYPI:
        return re.sub(r"[-_.]+", "-", name)
    if ecosystem is Ecosystem.CRATES:
        return name.replace("_", "-")
    return _GO_VERSION.sub("", name.rstrip("/")) if ecosystem is Ecosystem.GO else name


def skeleton(name: str) -> str:
    """The name without separators and with characters that look alike made the same."""
    text = unicodedata.normalize("NFKC", name).lower()
    text = re.sub(r"[-_.@/~]", "", text).translate(str.maketrans("015", "ols"))
    return text.replace("rn", "m").replace("vv", "w")


@functools.lru_cache(maxsize=4)
def _skeletons(ecosystem: Ecosystem) -> dict[str, str]:
    found: dict[str, str] = {}
    for name in popular(ecosystem):
        found.setdefault(skeleton(name), name)
    return found


@functools.lru_cache(maxsize=4)
def _by_length(ecosystem: Ecosystem) -> dict[int, tuple[str, ...]]:
    lengths: dict[int, list[str]] = {}
    for name in popular(ecosystem):
        lengths.setdefault(len(name), []).append(name)
    return {k: tuple(v) for k, v in lengths.items()}


def distance(one: str, two: str, limit: int) -> int:
    """How many slips (add, drop, change, swap neighbours) apart; more than ``limit`` is cut
    short to ``limit + 1``."""
    if abs(len(one) - len(two)) > limit:
        return limit + 1
    before: list[int] = []
    row = list(range(len(two) + 1))
    for i, a in enumerate(one, 1):
        new = [i]
        for j, b in enumerate(two, 1):
            cost = min(row[j] + 1, new[j - 1] + 1, row[j - 1] + (a != b))
            if i > 1 and j > 1 and a == two[j - 2] and one[i - 2] == b:
                cost = min(cost, before[j - 2] + 1)
            new.append(cost)
        if min(new) > limit and min(row) > limit:  # a swap still counts from the row before
            return limit + 1
        before, row = row, new
    return min(row[-1], limit + 1)


@functools.lru_cache(maxsize=4)
def _scopes(ecosystem: Ecosystem) -> tuple[str, ...]:
    if ecosystem is Ecosystem.GO:
        return tuple(dict.fromkeys(_go_owner(n) for n in popular(ecosystem)))
    names = (n.split("/")[0] for n in popular(ecosystem) if n.startswith("@"))
    return tuple(dict.fromkeys(names))


def _go_owner(path: str) -> str:
    """Who can put modules there: ``github.com/spf13``, or the host when it is somebody's own."""
    parts = path.split("/")
    return "/".join(parts[:2]) if parts[0] in _CODE_HOSTS else parts[0]


def _go_copy(path: str) -> str | None:
    """The popular module whose project name this path has, under an owner whose name builds on
    the real one's: ``github.com/boltdb-go/bolt``. Ordinary forks have unlike owners. Or one with
    the same path on a host of the same name in another country."""
    host, _, rest = path.partition("/")
    for known in popular(Ecosystem.GO):  # golang.com/x/net
        there, _, what = known.partition("/")
        if what and what == rest and there != host and there.split(".")[0] == host.split(".")[0]:
            return known
    owner, _, project = rest.partition("/")
    project = project.partition("/")[0]
    if host not in _CODE_HOSTS or not project:
        return None
    for known in popular(Ecosystem.GO):
        parts = known.split("/")
        if len(parts) != 3 or parts[0] not in _CODE_HOSTS or parts[2] != project:
            continue
        real, this = skeleton(parts[1]), skeleton(owner)
        if (
            len(real) >= MIN_OWNER
            and this != real
            and (this.startswith(real) or this.endswith(real))
        ):
            return known
    return None


def _nearest(name: str, others: Iterable[str]) -> str | None:
    """The first of the closest ``others`` a slip or two away."""
    limit = 2 if len(name) >= MIN_TWO_SLIPS else 1
    best: tuple[int, str] | None = None
    for other in others:
        apart = distance(name, other, limit)
        if apart <= limit and (best is None or apart < best[0]):
            best = (apart, other)
    return best[1] if best else None


def closest(name: str, ecosystem: Ecosystem) -> str | None:
    """The popular name ``name`` is a slip or two away from, the more popular one first."""
    if len(name) < MIN_COMPARED:
        return None
    if name.startswith("@"):
        return _nearest(name.split("/")[0], _scopes(ecosystem))
    if ecosystem is Ecosystem.GO:
        # Only the owner counts: "x/text" and "x/test" are neighbours of one owner, no slip.
        parts = name.split("/")
        project = "/".join(parts[: 3 if parts[0] in _CODE_HOSTS else 2])
        return _nearest(project, popular(ecosystem)) or _go_copy(name)
    lengths = _by_length(ecosystem)
    near = range(max(len(name) - 2, MIN_COMPARED), len(name) + 3)
    names = (n for length in near for n in lengths.get(length, ()) if not n.startswith("@"))
    return _nearest(name, names)


def check_name(name: str, ecosystem: Ecosystem, internal: Iterable[str] = ()) -> list[Finding]:
    """What the name alone tells; ``internal`` are prefixes of your own private packages."""
    registry = REGISTRY_NAMES[ecosystem]
    if not name.isascii():
        reason = "the name has letters that are not plain Latin ones, which can look the same"
        return [Finding(Level.HIGH, "confusable", reason, name)]
    if len(name) > MAX_NAME or not _VALID[ecosystem].fullmatch(name):
        return [Finding(Level.HIGH, "invalid-name", f"not a name {registry} accepts", name)]
    key = normalise(name, ecosystem)
    for prefix in internal:
        if prefix and key.startswith(normalise(prefix, ecosystem)):
            reason = (
                f"the name starts like your private packages ({prefix}): make sure it comes from "
                f"your own registry and not from {registry}"
            )
            return [Finding(Level.HIGH, "internal-name", reason, name)]
    owner = _go_owner(key) if ecosystem is Ecosystem.GO else key.split("/")[0]
    if key in popular(ecosystem) or owner in _scopes(ecosystem):
        return []
    twin = _skeletons(ecosystem).get(skeleton(key))
    if twin is not None:
        plain = [re.sub(r"[-_.@/~]", "", n) for n in (key, twin)]
        level = Level.MEDIUM if plain[0] == plain[1] else Level.HIGH
        reason = f"the name looks the same as {twin}, a popular package, and is not it"
        return [Finding(level, "confusable", reason, name)]
    near = closest(key, ecosystem)
    if near is not None:
        reason = f"the name is a typing slip away from {near}, a popular package"
        return [Finding(Level.MEDIUM, "look-alike", reason, name)]
    return []
