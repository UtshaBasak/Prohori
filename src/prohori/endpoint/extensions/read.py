# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Read the installed extensions from the browsers' own files (step 58a).

- **Chrome, Edge, Brave** keep each extension's files in the profile (``Extensions/ID/VERSION``) and
  its state in ``Preferences`` or ``Secure Preferences`` (``extensions.settings``). Checked against
  Chromium 142 to 145.
- **Firefox** lists them in the profile's ``extensions.json``. Checked against Firefox 145.

Those files are read and nothing else: no browsing data, no passwords, no cookies. They are read as
they are, also while the browser runs; a file that cannot be read is reported and the rest goes
on. The formats are the browsers' own business and change, so everything is taken as optional.
"""

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from prohori.endpoint.extensions.model import Extension, Source, sites, split, store_address

MAX_BYTES = 64 * 1024 * 1024
#: Chromium's own numbers for where an extension came from (``ManifestLocation``).
_LOCATIONS = {
    1: Source.STORE,
    2: Source.PROGRAM,
    3: Source.PROGRAM,
    4: Source.FOLDER,
    6: Source.PROGRAM,
    7: Source.POLICY,
    8: Source.FOLDER,
    9: Source.POLICY,
}
#: Parts of the browser itself.
_BUILT_IN = (5, 10)


@dataclass
class Inventory:
    extensions: list[Extension] = field(default_factory=list)
    #: Files that are there and could not be read, with why.
    not_read: list[str] = field(default_factory=list)
    #: Browser profiles looked at.
    profiles: int = 0


def chromium_folders(environ: Mapping[str, str]) -> dict[str, Path]:
    local = environ.get("LOCALAPPDATA")
    if not local:
        return {}
    root = Path(local)
    return {
        "Chrome": root / "Google" / "Chrome" / "User Data",
        "Edge": root / "Microsoft" / "Edge" / "User Data",
        "Brave": root / "BraveSoftware" / "Brave-Browser" / "User Data",
    }


def firefox_folder(environ: Mapping[str, str]) -> Path | None:
    roaming = environ.get("APPDATA")
    return Path(roaming) / "Mozilla" / "Firefox" / "Profiles" if roaming else None


def read_all(environ: Mapping[str, str]) -> Inventory:
    """Every extension of this user's Chrome, Edge, Brave and Firefox profiles."""
    found = Inventory()
    for browser, folder in chromium_folders(environ).items():
        for profile in _profiles(folder):
            found.profiles += 1
            found.extensions += _chromium(browser, profile, found)
    firefox = firefox_folder(environ)
    for profile in _folders(firefox) if firefox else ():
        if (profile / "extensions.json").is_file():
            found.profiles += 1
            found.extensions += _firefox(profile, found)
    found.extensions.sort(key=lambda e: (-e.risk.rank, e.browser, e.name.lower()))
    return found


def _folders(folder: Path) -> list[Path]:
    try:
        return sorted(p for p in folder.iterdir() if p.is_dir())
    except OSError:
        return []


def _profiles(folder: Path) -> Iterator[Path]:
    for profile in _folders(folder):
        if re.fullmatch(r"Default|Profile \d+|Guest Profile", profile.name):
            yield profile


def _load(file: Path, found: Inventory) -> dict[str, Any]:
    """A JSON object, or an empty one."""
    if not file.is_file():
        return {}
    try:
        if file.stat().st_size > MAX_BYTES:
            raise ValueError("too large")
        data = json.loads(file.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as error:
        found.not_read.append(f"{file} ({type(error).__name__})")
        return {}
    return data if isinstance(data, dict) else {}


def _dict(value: object, *path: str) -> dict[str, Any]:
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _chromium(browser: str, profile: Path, found: Inventory) -> Iterator[Extension]:
    states: dict[str, Any] = {}
    for name in ("Preferences", "Secure Preferences"):
        for key, state in _dict(_load(profile / name, found), "extensions", "settings").items():
            states[key] = {**_dict(states.get(key)), **_dict(state)}
    on_disk = {p.name for p in _folders(profile / "Extensions")}
    for key in sorted(on_disk | set(states)):
        if not re.fullmatch(r"[a-p]{32}", key):
            continue
        state = _dict(states.get(key))
        location = state.get("location")
        if location in _BUILT_IN:
            continue
        place, manifest = _manifest(profile, key, state, found)
        if manifest and "theme" not in manifest:
            yield _chromium_extension(browser, profile.name, key, state, place, manifest)


def _manifest(
    profile: Path, key: str, state: dict[str, Any], found: Inventory
) -> tuple[Path, dict[str, Any]]:
    """The newest version's folder and manifest."""
    stated = state.get("path")
    if isinstance(stated, str) and stated:
        place = profile / "Extensions" / stated  # an absolute path replaces what is before it
        manifest = _load(place / "manifest.json", found)
        if manifest:
            return place, manifest
    versions = sorted(_folders(profile / "Extensions" / key), key=lambda p: _version(p.name))
    if versions:
        return versions[-1], _load(versions[-1] / "manifest.json", found)
    return profile, _dict(state.get("manifest"))


def _version(name: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", name)]


def _chromium_extension(
    browser: str,
    profile: str,
    key: str,
    state: dict[str, Any],
    place: Path,
    manifest: dict[str, Any],
) -> Extension:
    names, hosts = split(manifest.get("permissions"))
    hosts += split(manifest.get("host_permissions"))[1]
    for script in manifest.get("content_scripts") or []:
        hosts += split(_dict(script).get("matches"))[1]
    # What the user granted later (optional permissions) is only in the state.
    granted = _dict(state.get("active_permissions"))
    names += [n for n in granted.get("api") or [] if isinstance(n, str)]
    for kind in ("explicit_host", "scriptable_host"):
        hosts += split(granted.get(kind))[1]
    source = _LOCATIONS.get(state.get("location", 0), Source.UNKNOWN)
    update_url = str(manifest.get("update_url") or "")
    if state.get("was_installed_by_default") and store_address(update_url):
        source = Source.STORE  # it came with the browser
    if (
        source is Source.STORE
        and state.get("from_webstore") is False
        and not store_address(update_url)
    ):
        source = Source.PROGRAM
    if source is Source.UNKNOWN and store_address(update_url):
        source = Source.STORE
    reasons = state.get("disable_reasons")
    return Extension(
        browser=browser,
        profile=profile,
        id=key,
        name=_name(manifest, place),
        version=str(manifest.get("version") or ""),
        enabled=state.get("state", 1) != 0 and not reasons,
        source=source,
        permissions=frozenset(names),
        sites=sites(hosts),
        update_url=update_url,
    )


def _name(manifest: dict[str, Any], place: Path) -> str:
    """The name, looked up in the extension's texts when it is only a reference to them."""
    name = str(manifest.get("name") or "")
    match = re.fullmatch(r"__MSG_(\w+)__", name)
    if match is None:
        return name[:200]
    for language in (str(manifest.get("default_locale") or "en"), "en", "en_US"):
        if not re.fullmatch(r"[\w-]{2,20}", language):
            continue
        texts = _load(place / "_locales" / language / "messages.json", Inventory())
        for key, text in texts.items():
            message = _dict(text).get("message")
            if key.lower() == match.group(1).lower() and isinstance(message, str):
                return message[:200]
    return name[:200]


def _firefox(profile: Path, found: Inventory) -> Iterator[Extension]:
    listed = _load(profile / "extensions.json", found).get("addons")
    for addon in listed if isinstance(listed, list) else []:
        if not isinstance(addon, dict) or addon.get("type") != "extension":
            continue
        location = str(addon.get("location") or "")
        if location.startswith("app-builtin") or location.startswith("app-system"):
            continue
        granted = [_dict(addon.get(k)) for k in ("userPermissions", "optionalPermissions")]
        names = [p for p in granted[0].get("permissions") or [] if isinstance(p, str)]
        hosts = [o for o in granted[0].get("origins") or [] if isinstance(o, str)]
        origin = str(addon.get("sourceURI") or "")
        installed = _dict(addon.get("installTelemetryInfo")).get("source")
        if installed == "enterprise-policy":
            source = Source.POLICY
        elif addon.get("foreignInstall"):
            source = Source.PROGRAM
        elif location == "app-temporary":
            source = Source.FOLDER
        elif store_address(origin):
            source = Source.STORE
        else:
            source = Source.UNKNOWN
        yield Extension(
            browser="Firefox",
            profile=profile.name,
            id=str(addon.get("id") or ""),
            name=str(_dict(addon.get("defaultLocale")).get("name") or addon.get("id") or "")[:200],
            version=str(addon.get("version") or ""),
            enabled=addon.get("active") is not False,
            source=source,
            permissions=frozenset(names),
            sites=sites(hosts),
            update_url=str(addon.get("updateURL") or ""),
        )
