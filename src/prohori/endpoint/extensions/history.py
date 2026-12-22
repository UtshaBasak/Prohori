# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What changed since the last look (step 58a): an extension that suddenly asks for more.

Extensions are sold, and accounts are stolen. The new owner publishes an update that asks for more,
and the browser installs it by itself. Each look is kept in ``~/.prohori/extensions.json`` (names,
versions and permissions, nothing about browsing), and the next one is compared with it.
"""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from prohori.endpoint import moving
from prohori.endpoint.extensions.model import ALL_SITES, PERMISSIONS, Extension, Risk

FORMAT = "prohori.extensions/1"
#: Earlier versions kept for each extension.
MAX_VERSIONS = 20


@dataclass(frozen=True)
class Change:
    extension: Extension
    #: ``new``, ``more`` (asks for more than before), ``source`` (now comes from elsewhere).
    kind: str
    words: str
    #: The version seen before.
    before: str = ""

    @property
    def serious(self) -> bool:
        """Worth an alert: a known extension that can do clearly more, or comes from elsewhere."""
        return self.kind != "new" or self.extension.risk is Risk.HIGH


def default_file() -> Path:
    return Path.home() / ".prohori" / "extensions.json"


class History:
    def __init__(self, file: Path | None = None) -> None:
        self.file = file or default_file()

    def _load(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self.file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        known = data.get("extensions") if isinstance(data, dict) else None
        return known if isinstance(known, dict) else None

    def compare(self, extensions: Iterable[Extension]) -> list[Change] | None:
        """What changed since the last look; ``None`` when there was none."""
        known = self._load()
        if known is None:
            return None
        last = {
            key: versions[-1]
            for key, versions in known.items()
            if isinstance(versions, list) and versions and isinstance(versions[-1], dict)
        }
        return differences(extensions, last)

    def remember(self, extensions: Iterable[Extension], now: datetime) -> None:
        """Keep this look for the next one. Extensions that are gone are kept too, so that one
        that comes back changed is noticed."""
        known = self._load() or {}
        for extension in extensions:
            versions = [v for v in known.get(extension.key) or [] if isinstance(v, dict)]
            look = {
                "version": extension.version,
                "permissions": sorted(extension.permissions),
                "sites": sorted(extension.sites),
                "source": extension.source.value,
            }
            if not versions or {k: versions[-1].get(k) for k in look} != look:
                versions.append({**look, "seen": now.isoformat(timespec="seconds")})
            known[extension.key] = versions[-MAX_VERSIONS:]
        self.file.parent.mkdir(parents=True, exist_ok=True)
        fresh = self.file.with_name(f"{self.file.name}.new")
        text = json.dumps({"format": FORMAT, "extensions": known}, indent=1, ensure_ascii=False)
        fresh.write_text(text, encoding="utf-8")
        moving.replace(fresh, self.file)


def differences(extensions: Iterable[Extension], last: Mapping[str, Any]) -> list[Change]:
    """What changed between ``last`` (what was known, by extension key) and now."""
    found = []
    for extension in extensions:
        known = last.get(extension.key)
        if known is None:
            found.append(Change(extension, "new", "it was not there at the last look"))
            continue
        before = str(known.get("version", ""))
        more = _more(extension, known)
        if more:
            found.append(Change(extension, "more", f"it can now {'; '.join(more)}", before))
        if known.get("source") not in (None, extension.source.value):
            words = f"it came from {known['source']} before, now from {extension.source.value}"
            found.append(Change(extension, "source", words, before))
    return found


def _more(extension: Extension, last: dict[str, Any]) -> list[str]:
    """Abilities it did not have before, in plain words; small ones are left out."""
    before = set(last.get("permissions") or [])
    found = [
        PERMISSIONS[p][1]
        for p in sorted(extension.permissions - before)
        if p in PERMISSIONS and PERMISSIONS[p][0] is not Risk.LOW
    ]
    if extension.all_sites and ALL_SITES not in (last.get("sites") or []):
        found.append("read and change everything on every site you visit")
    return found
