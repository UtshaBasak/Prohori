# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Whether npm and pip install packages with care (step 89b). Only reads; runs neither.

A package can run its own code the moment it is installed, and a bad version of a good package is
mostly found within days. Both are settings:

- npm before version 12 runs a package's install scripts unless ``ignore-scripts`` is set. From
  11.10 on, ``min-release-age`` keeps versions out that are younger than so many days.
- pip builds a package that has no ready-made file (wheel) by running its code, unless
  ``only-binary`` is set.

pip 26.1 and uv know a least age as well. They get no finding: an older pip fails at the setting,
and uv would write it into the lock file of every project.
"""

# ruff: noqa: PTH118, PTH120
import json
import os
import re

from prohori.endpoint.agents import read
from prohori.endpoint.agents.context import Places
from prohori.endpoint.agents.model import Finding, Kind, Risk

AGENT = "packages"
AGE_DAYS = 7
_FIRST_WITH_AGE = (11, 10)
_FIRST_WITHOUT_SCRIPTS = 12
_ON = frozenset({"true", "1", "yes", ""})


def check(places: Places) -> list[Finding]:
    return [*_npm(places), *_pip(places)]


def _settings(path: str) -> dict[str, dict[str, str]]:
    """The settings of a ``name=value`` file by section; nothing when it cannot be read."""
    try:
        text = read.read_text(path)
    except (FileNotFoundError, read.Unreadable):
        return {}
    found: dict[str, dict[str, str]] = {"": {}}
    here = ""
    for raw in text.splitlines():
        line = raw.strip()
        header = re.fullmatch(r"\[([^\]]+)\]", line)
        if header:
            here = header.group(1).strip()
        elif line and line[0] not in "#;":
            name, _, value = line.partition("=")
            found.setdefault(here, {})[name.strip().lower()] = value.strip().strip("\"'")
    return found


# ---------------------------------------------------------------- npm


def _npm_version(program: str) -> tuple[int, ...]:
    """From the package that lies beside the program."""
    folder = os.path.dirname(os.path.realpath(program))
    for place in (
        os.path.join(folder, "node_modules", "npm", "package.json"),
        os.path.join(folder, "..", "package.json"),
        os.path.join(folder, "..", "lib", "node_modules", "npm", "package.json"),
    ):
        try:
            data = json.loads(read.read_text(os.path.normpath(place)))
            if data.get("name") == "npm":
                return tuple(int(p) for p in re.findall(r"\d+", str(data["version"]))[:3])
        except (FileNotFoundError, read.Unreadable, ValueError, KeyError, AttributeError):
            continue
    return ()


def _npm(places: Places) -> list[Finding]:
    program = places.which("npm")
    if not program:
        return []
    mine = os.path.join(places.home, ".npmrc")
    env = {k.lower().replace("-", "_"): v for k, v in places.env.items()}
    known: dict[str, str] = {}
    for path in (os.path.join(places.appdata, "npm", "etc", "npmrc"), mine):
        known.update(_settings(path).get("", {}))
    for name in ("ignore-scripts", "min-release-age"):
        given = env.get("npm_config_" + name.replace("-", "_"))
        if given is not None:
            known[name] = given
    version, found = _npm_version(program), []
    shown = ".".join(map(str, version)) or "of unknown version"
    scripts = known.get("ignore-scripts")
    if (version or (0,))[0] < _FIRST_WITHOUT_SCRIPTS and (scripts or "false").lower() not in _ON:
        found.append(
            Finding(
                Kind.CARELESS_INSTALL,
                AGENT,
                Risk.LOW,
                "npm lets packages run their own scripts when they are installed",
                mine,
                "ignore-scripts",
                f"npm {shown}",
                "A malicious package needs nothing more than to be installed, by you or by an "
                "agent. npm 12 no longer does this by itself.",
                "Set ignore-scripts=true, or update npm to version 12. A few packages need their "
                "script, such as Electron: run `npm rebuild NAME --ignore-scripts=false` for them.",
                fix_kind="install",
                target=("ignore-scripts", "true", ""),
            )
        )
    if not (known.get("min-release-age") or "").strip("0") and "before" not in known:
        can = version >= _FIRST_WITH_AGE
        first = "" if can else "Update npm to 11.10 or later (npm install -g npm@latest), then set "
        found.append(
            Finding(
                Kind.CARELESS_INSTALL,
                AGENT,
                Risk.LOW,
                "npm installs versions that were published only just now",
                mine,
                "min-release-age",
                f"npm {shown}",
                "A bad version of a well-known package, put up with a stolen account, is mostly "
                "found and removed within days. Whoever waits a week never gets it.",
                f"{first or 'Set '}min-release-age={AGE_DAYS}. For an urgent update: "
                "npm install NAME --min-release-age=0.",
                fix_kind="install" if can else "",
                target=("min-release-age", str(AGE_DAYS), "") if can else (),
            )
        )
    return found


# ---------------------------------------------------------------- pip


def _pip(places: Places) -> list[Finding]:
    if not (places.which("pip") or places.which("pip3")):
        return []
    if os.name == "nt":
        mine = os.path.join(places.appdata, "pip", "pip.ini")
        files = [
            os.path.join(places.programdata, "pip", "pip.ini"),
            os.path.join(places.home, "pip", "pip.ini"),
            mine,
        ]
    else:
        mine = os.path.join(places.home, ".config", "pip", "pip.conf")
        files = ["/etc/pip.conf", os.path.join(places.home, ".pip", "pip.conf"), mine]
    if places.env.get("PIP_ONLY_BINARY"):
        return []
    for path in files:
        settings = _settings(path)
        if any(settings.get(s, {}).get("only-binary") for s in ("global", "install")):
            return []
    return [
        Finding(
            Kind.CARELESS_INSTALL,
            AGENT,
            Risk.LOW,
            "pip runs a package's own code to build it when there is no ready-made file",
            mine,
            "only-binary",
            "not set",
            "A malicious package needs nothing more than to be installed, by you or by an agent.",
            "Set only-binary = :all: under [global]. A package without a ready-made file (wheel) "
            "is then refused; if you trust it: pip install NAME --only-binary=:none:. pip 26.1 "
            "can also wait some days: uploaded-prior-to = P7D.",
            fix_kind="install",
            target=("only-binary", ":all:", "global"),
        )
    ]
