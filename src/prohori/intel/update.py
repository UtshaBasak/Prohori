# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Download lists (``prohori intel update``) and import local ones (``prohori intel import``).

Downloads are the only network access in this package. URLs come from the catalogue, redirects
are refused, every file is size-capped (after decompression), a list is not downloaded again
before its publisher's minimum interval, and a download that fails or does not parse leaves the
stored list as it was.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx

from prohori.intel.catalogue import BUILTIN, ListSource
from prohori.intel.formats import ListFormatError, ListType, merge, parse_lines
from prohori.intel.store import NAME_RE, IntelStore, IntelStoreError, ListMeta
from prohori.parsers import sanitize

#: Largest local file ``prohori intel import`` reads.
MAX_IMPORT_BYTES = 256 * 1024 * 1024

Clock = Callable[[], datetime]
Status = Literal["updated", "skipped", "failed"]


def _utc_now() -> datetime:
    return datetime.now(UTC)


class DownloadError(Exception):
    """A list file could not be downloaded. The message is safe to show."""


@dataclass(frozen=True)
class UpdateResult:
    """What happened to one list."""

    name: str
    status: Status
    message: str
    meta: ListMeta | None = None

    def as_dict(self) -> dict[str, object]:
        data: dict[str, object] = {"list": self.name, "status": self.status}
        data["message"] = self.message
        if self.meta is not None:
            data["entries"] = self.meta.entries
            data["retrieved_at"] = self.meta.retrieved_at.isoformat()
            data["published_at"] = (
                self.meta.published_at.isoformat() if self.meta.published_at else None
            )
        return data


def fetch(
    client: httpx.Client, url: str, max_bytes: int, headers: dict[str, str] | None = None
) -> bytes:
    """GET ``url``: 200 only, no redirects, at most ``max_bytes`` after decompression.

    Raises:
        DownloadError: on any other status, a transport error or an oversized body.
    """
    host = urlsplit(url).hostname or url
    try:
        with client.stream("GET", url, follow_redirects=False, headers=headers) as response:
            status = response.status_code
            if 300 <= status < 400:
                raise DownloadError(f"{host}: HTTP {status} redirect, not followed")
            if status in (401, 403) and headers and "Auth-Key" in headers:
                raise DownloadError(f"{host}: HTTP {status}, the Auth-Key was refused")
            if status != 200:
                raise DownloadError(f"{host}: HTTP {status}")
            declared = response.headers.get("Content-Length", "").strip()
            if declared.isdigit() and int(declared) > max_bytes:
                raise DownloadError(f"{host}: larger than {max_bytes:,} bytes")
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > max_bytes:
                    raise DownloadError(f"{host}: larger than {max_bytes:,} bytes")
                chunks.append(chunk)
    except httpx.HTTPError as exc:
        raise DownloadError(f"{host}: {type(exc).__name__}") from None
    return b"".join(chunks)


def _wait(source: ListSource, meta: ListMeta, now: datetime) -> str | None:
    """Why ``source`` must not be downloaded yet, or ``None``."""
    elapsed = now - meta.retrieved_at
    if elapsed >= source.min_interval:
        return None
    return (
        f"retrieved {_duration(elapsed.total_seconds())} ago; the publisher asks for at least "
        f"{_duration(source.min_interval.total_seconds())} between downloads"
    )


def _duration(seconds: float) -> str:
    seconds = max(seconds, 0)
    if seconds < 3600:
        return f"{int(seconds // 60)} min"
    return f"{seconds / 3600:.1f} h"


def _headers(source: ListSource, url: str, auth_key: str | None) -> dict[str, str] | None:
    """The ``Auth-Key`` header for ``url`` if its host may receive the key, else ``None``."""
    host = (urlsplit(url).hostname or "").lower()
    if auth_key and url.startswith("https://") and host in source.auth_hosts:
        return {"Auth-Key": auth_key}
    return None


def update_list(
    store: IntelStore,
    source: ListSource,
    client: httpx.Client,
    *,
    clock: Clock = _utc_now,
    auth_key: str | None = None,
) -> UpdateResult:
    """Download one list unless it was downloaded too recently; never raises for a bad list."""
    try:
        meta = store.meta(source.name)
    except IntelStoreError:
        meta = None  # an unreadable list is replaced
    now = clock()
    if meta is not None and meta.origin == "download":
        reason = _wait(source, meta, now)
        if reason is not None:
            return UpdateResult(source.name, "skipped", reason, meta)
    try:
        parts = [
            source.parse(fetch(client, url, source.max_bytes, _headers(source, url, auth_key)))
            for url in source.urls
        ]
        parsed = merge(parts)
    except (DownloadError, ListFormatError) as exc:
        kept = "; the stored list is kept" if meta is not None else ""
        return UpdateResult(source.name, "failed", sanitize(str(exc)) + kept, meta)
    saved = store.save(
        source.name,
        parsed,
        list_type=source.type,
        origin="download",
        title=source.title,
        category=source.category,
        sources=source.urls,
        retrieved_at=now,
        terms_url=source.terms_url,
        licence=source.licence,
        attribution=source.attribution,
        match_subdomains=source.match_subdomains,
    )
    skipped = (
        f", {parsed.skipped:,} lines left out (not {source.type.value} entries)"
        if parsed.skipped
        else ""
    )
    message = f"{saved.entries:,} {'entry' if saved.entries == 1 else 'entries'}{skipped}"
    if not saved.entries:
        message += " (the publisher's list is empty)"
    return UpdateResult(source.name, "updated", message, saved)


def update_lists(
    store: IntelStore,
    names: Iterable[str],
    client: httpx.Client,
    *,
    clock: Clock = _utc_now,
    auth_key: str | None = None,
) -> list[UpdateResult]:
    """Update the named built-in lists, in order. ``auth_key`` is the abuse.ch Auth-Key."""
    return [
        update_list(store, BUILTIN[name], client, clock=clock, auth_key=auth_key) for name in names
    ]


def import_list(
    store: IntelStore,
    path: Path,
    *,
    name: str,
    list_type: ListType,
    category: str,
    match_subdomains: bool = False,
    clock: Clock = _utc_now,
) -> ListMeta:
    """Store a local list file (one entry per line) under ``name``.

    Raises:
        IntelStoreError: if the name is taken by a built-in list or invalid, or the file is
            missing or too large.
        ListFormatError: if the file is not a list of ``list_type``.
    """
    if name in BUILTIN:
        raise IntelStoreError(f"{name!r} is a built-in list; choose another name")
    if not NAME_RE.match(name):
        raise IntelStoreError(
            f"invalid list name {name!r}: lower-case letters, digits and dashes, at most 40"
        )
    try:
        size = path.stat().st_size
        if size > MAX_IMPORT_BYTES:
            raise IntelStoreError(f"{path.name}: larger than {MAX_IMPORT_BYTES:,} bytes")
        data = path.read_bytes()
    except OSError as exc:
        raise IntelStoreError(f"{path.name}: {exc.strerror or exc}") from None
    parsed = parse_lines(data, list_type)
    return store.save(
        name,
        parsed,
        list_type=list_type,
        origin="import",
        title=f"Imported from {sanitize(path.name)[:200]}",
        category=sanitize(category)[:200],
        sources=(sanitize(path.name)[:200],),
        retrieved_at=clock(),
        match_subdomains=match_subdomains,
    )
