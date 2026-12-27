# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Stored blocklists: one entries file and one metadata file per list, read offline.

``<dir>/<name>.txt`` holds the normalised entries, one per line; ``<dir>/<name>.json`` holds
where they came from, when they were retrieved and the SHA-256 of the entries file. Both are
written to temporary files and moved into place, the metadata last, and a reader checks the
hash, so a list being replaced is never read half old and half new. Lists are loaded on first
use and reloaded when their metadata file changes, so a long-running stage sees a daily update.
"""

import bisect
import hashlib
import ipaddress
import os
import re
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from prohori.endpoint import moving
from prohori.intel.formats import (
    ListType,
    ParsedList,
    normalise_domain,
    normalise_ip,
    normalise_url,
)
from prohori.schema.types import UtcDatetime

#: List names: lower case, digits and dashes.
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
META_VERSION: Literal[1] = 1
#: Largest metadata file read.
MAX_META_BYTES = 64 * 1024
#: How often, at most, a store checks whether its lists changed on disk.
RELOAD_CHECK_SECONDS = 60.0

ShortStr = Annotated[str, Field(max_length=300)]


class IntelStoreError(ValueError):
    """A stored list cannot be read or written."""


class ListMeta(BaseModel):
    """What is known about a stored list."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    format_version: Literal[1] = META_VERSION
    name: Annotated[str, Field(pattern=NAME_RE.pattern)]
    type: ListType
    origin: Literal["download", "import"]
    title: ShortStr
    category: ShortStr
    #: The URLs downloaded, or the imported file's name.
    sources: tuple[ShortStr, ...]
    terms_url: ShortStr | None = None
    licence: ShortStr | None = None
    attribution: ShortStr | None = None
    copyright: ShortStr | None = None
    retrieved_at: UtcDatetime
    published_at: UtcDatetime | None = None
    entries: Annotated[int, Field(ge=0)]
    skipped: Annotated[int, Field(ge=0)] = 0
    match_subdomains: bool = False
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]

    @property
    def as_of(self) -> datetime:
        """The time the data describes: the publication time if known, else the retrieval."""
        return self.published_at or self.retrieved_at


@dataclass(frozen=True)
class Match:
    """An indicator found on a list."""

    meta: ListMeta
    #: The list entry that matched (a network, a parent domain, the URL).
    entry: str


class _IpMatcher:
    """Single addresses in sets of integers; networks as sorted, merged integer ranges."""

    def __init__(self, entries: list[str]) -> None:
        self._single: dict[int, set[int]] = {4: set(), 6: set()}
        ranges: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        for entry in entries:
            network = ipaddress.ip_network(entry, strict=False)
            start = int(network.network_address)
            if network.num_addresses == 1:
                self._single[network.version].add(start)
            else:
                ranges[network.version].append((start, int(network.broadcast_address), entry))
        self._starts: dict[int, list[int]] = {}
        self._ranges: dict[int, list[tuple[int, int, str]]] = {}
        for version, items in ranges.items():
            merged: list[tuple[int, int, str]] = []
            for start, end, label in sorted(items):
                if merged and start <= merged[-1][1] + 1:
                    first, last, kept = merged[-1]
                    if end > last:
                        merged[-1] = (first, end, f"{kept} and adjacent networks")
                    continue
                merged.append((start, end, label))
            self._ranges[version] = merged
            self._starts[version] = [start for start, _, _ in merged]

    def find(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        value = int(address)
        if value in self._single[address.version]:
            return str(address)
        starts = self._starts[address.version]
        index = bisect.bisect_right(starts, value) - 1
        if index >= 0:
            start, end, label = self._ranges[address.version][index]
            if start <= value <= end:
                return label
        return None


@dataclass
class _Loaded:
    meta: ListMeta
    stamp: tuple[int, int]
    entries: list[str]
    _ips: _IpMatcher | None = None
    _names: frozenset[str] | None = None

    def find(self, value: str, kind: ListType) -> str | None:
        if kind is ListType.IP:
            if self._ips is None:
                self._ips = _IpMatcher(self.entries)
                self.entries = []  # the matcher holds them; keep one copy only
            return self._ips.find(ipaddress.ip_address(value))
        if self._names is None:
            self._names = frozenset(self.entries)
            self.entries = []
        if value in self._names:
            return value
        if kind is ListType.DOMAIN and self.meta.match_subdomains:
            parts = value.split(".")
            for i in range(1, len(parts) - 1):
                parent = ".".join(parts[i:])
                if parent in self._names:
                    return parent
        return None


def _stamp(path: Path) -> tuple[int, int] | None:
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_mtime_ns, info.st_size


def _atomic_write(path: Path, data: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        # mkstemp creates the file for its owner only; lists are not secret, and in the Docker
        # stack the job that downloads them and the stage that reads them share a volume.
        Path(temporary).chmod(0o644)
        moving.replace(temporary, path)
    except BaseException:
        with suppress(OSError):
            Path(temporary).unlink()
        raise


@dataclass
class IntelStore:
    """The directory of stored lists."""

    directory: Path
    monotonic: Callable[[], float] = time.monotonic
    _loaded: dict[str, _Loaded] = field(default_factory=dict)
    _checked: dict[ListType, float] = field(default_factory=dict)

    def _paths(self, name: str) -> tuple[Path, Path]:
        if not NAME_RE.match(name):
            raise IntelStoreError(f"invalid list name: {name!r}")
        return self.directory / f"{name}.txt", self.directory / f"{name}.json"

    # ------------------------------------------------------------------ writing

    def save(
        self,
        name: str,
        parsed: ParsedList,
        *,
        list_type: ListType,
        origin: Literal["download", "import"],
        title: str,
        category: str,
        sources: tuple[str, ...],
        retrieved_at: datetime,
        terms_url: str | None = None,
        licence: str | None = None,
        attribution: str | None = None,
        match_subdomains: bool = False,
    ) -> ListMeta:
        """Store a list, replacing the stored list of that name."""
        entries_path, meta_path = self._paths(name)
        body = "".join(f"{entry}\n" for entry in parsed.entries).encode("ascii")
        meta = ListMeta(
            name=name,
            type=list_type,
            origin=origin,
            title=title,
            category=category,
            sources=sources,
            terms_url=terms_url,
            licence=licence,
            attribution=attribution,
            copyright=parsed.copyright,
            retrieved_at=retrieved_at,
            published_at=parsed.published_at,
            entries=len(parsed.entries),
            skipped=parsed.skipped,
            match_subdomains=match_subdomains,
            sha256=hashlib.sha256(body).hexdigest(),
        )
        self.directory.mkdir(parents=True, exist_ok=True)
        _atomic_write(entries_path, body)
        _atomic_write(meta_path, (meta.model_dump_json(indent=2) + "\n").encode("utf-8"))
        self._loaded.pop(name, None)
        return meta

    def remove(self, name: str) -> bool:
        """Delete a stored list; ``False`` if there was none."""
        entries_path, meta_path = self._paths(name)
        found = meta_path.exists()
        for path in (meta_path, entries_path):  # the metadata first: the list stops existing
            with suppress(FileNotFoundError):
                path.unlink()
        self._loaded.pop(name, None)
        return found

    # ------------------------------------------------------------------ reading

    def names(self) -> list[str]:
        """Names of the stored lists."""
        if not self.directory.is_dir():
            return []
        return sorted(
            p.stem for p in self.directory.glob("*.json") if NAME_RE.match(p.stem) is not None
        )

    def meta(self, name: str) -> ListMeta | None:
        """A stored list's metadata, or ``None`` if there is no such list.

        Raises:
            IntelStoreError: if the metadata file is not valid.
        """
        _, meta_path = self._paths(name)
        try:
            if meta_path.stat().st_size > MAX_META_BYTES:
                raise IntelStoreError(f"{meta_path.name}: metadata file too large")
            raw = meta_path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise IntelStoreError(f"{meta_path.name}: {exc.strerror or exc}") from None
        try:
            meta = ListMeta.model_validate_json(raw)
        except ValidationError:
            raise IntelStoreError(f"{meta_path.name}: not valid list metadata") from None
        if meta.name != name:
            raise IntelStoreError(f"{meta_path.name}: metadata for another list ({meta.name})")
        return meta

    def metas(self) -> Iterator[ListMeta | IntelStoreError]:
        """Every stored list's metadata, or the error that keeps it from being read."""
        for name in self.names():
            try:
                meta = self.meta(name)
            except IntelStoreError as exc:
                yield exc
                continue
            if meta is not None:
                yield meta

    def _load(self, name: str) -> _Loaded:
        entries_path, meta_path = self._paths(name)
        for _ in range(3):  # a list replaced while it is read is read again
            stamp = _stamp(meta_path)
            meta = self.meta(name)
            if meta is None or stamp is None:
                raise IntelStoreError(f"{name}: no such list")
            try:
                body = entries_path.read_bytes()
            except OSError as exc:
                raise IntelStoreError(f"{name}: {exc.strerror or exc}") from None
            if hashlib.sha256(body).hexdigest() == meta.sha256 and _stamp(meta_path) == stamp:
                entries = body.decode("ascii", errors="replace").splitlines()
                return _Loaded(meta=meta, stamp=stamp, entries=entries)
        raise IntelStoreError(f"{name}: the entries do not match the metadata; update the list")

    def _current(self, kind: ListType) -> list[_Loaded]:
        """The lists of ``kind``, loaded on first use and reloaded when they change.

        The directory is checked at most once a minute per kind; only lists of ``kind`` are read,
        so IP lookups never load a large domain list.
        """
        now = self.monotonic()
        checked = self._checked.get(kind)
        if checked is None or now - checked >= RELOAD_CHECK_SECONDS:
            self._checked[kind] = now
            self._refresh(kind)
        return [loaded for _, loaded in sorted(self._loaded.items()) if loaded.meta.type is kind]

    def _refresh(self, kind: ListType) -> None:
        names = set(self.names())
        for name in list(self._loaded):
            if name not in names:
                del self._loaded[name]
        for name in sorted(names):
            loaded = self._loaded.get(name)
            if loaded is not None and loaded.stamp == _stamp(self._paths(name)[1]):
                continue
            try:
                meta = self.meta(name)
                if meta is None or meta.type is not kind:
                    continue
                self._loaded[name] = self._load(name)
            except IntelStoreError:
                self._loaded.pop(name, None)  # an unreadable list matches nothing

    def errors(self) -> list[str]:
        """Why stored lists could not be read (empty when all are fine)."""
        problems = [str(m) for m in self.metas() if isinstance(m, IntelStoreError)]
        for name in self.names():
            try:
                if self.meta(name) is not None:
                    self._load(name)
            except IntelStoreError as exc:
                if str(exc) not in problems:
                    problems.append(str(exc))
        return problems

    def has(self, list_type: ListType) -> bool:
        """Whether any stored list holds indicators of ``list_type`` (reads only metadata)."""
        return any(isinstance(m, ListMeta) and m.type is list_type for m in self.metas())

    def _lookup(self, value: str, kind: ListType) -> list[Match]:
        matches: list[Match] = []
        for loaded in self._current(kind):
            entry = loaded.find(value, kind)
            if entry is not None:
                matches.append(Match(meta=loaded.meta, entry=entry))
        return matches

    def lookup_ip(self, value: str) -> list[Match]:
        """The IP lists that list ``value`` (an address); empty if it is not an address."""
        address = normalise_ip(value)
        if address is None or "/" in address:
            return []
        return self._lookup(address, ListType.IP)

    def lookup_domain(self, value: str) -> list[Match]:
        """The domain lists that list ``value`` (or a parent, where the list says so)."""
        domain = normalise_domain(value)
        return [] if domain is None else self._lookup(domain, ListType.DOMAIN)

    def lookup_url(self, value: str) -> list[Match]:
        """The URL lists that list ``value``, compared in normalised form."""
        url = normalise_url(value)
        return [] if url is None else self._lookup(url, ListType.URL)
