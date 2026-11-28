# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Turn blocklist files into normalised entries, refusing files that are not what they claim.

A downloaded list is untrusted input: an error page, a truncated transfer or a changed format
must never replace a good list. Each parser checks what its format allows it to check (abuse.ch's
``# END N entries`` trailer, Spamhaus's record count) and every format refuses a file in which
more than a small share of the lines are not valid entries.
"""

import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from urllib.parse import urlsplit

#: Most entries one list may hold.
MAX_ENTRIES = 2_000_000
#: Longest URL kept; longer lines are not valid entries.
MAX_URL_LENGTH = 2048
#: Invalid lines tolerated: this many, or this share of the entry lines if that is more.
MIN_INVALID_ALLOWED = 5
MAX_INVALID_SHARE = 0.01

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}$)(?:{_LABEL}\.)+[a-z0-9-]{{2,63}}$")
_FEODO_UPDATED_RE = re.compile(r"^#\s*Last updated:\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
_FEODO_END_RE = re.compile(r"^#\s*END\s+(\d+)\s+entr(?:y|ies)\b", re.IGNORECASE)
#: Hosts-file prefixes accepted in domain lists (``0.0.0.0 example.test``).
_HOSTS_PREFIXES = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1"})  # noqa: S104 - text, not a bind


class ListType(StrEnum):
    """What a list's entries are."""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"


class ListFormatError(ValueError):
    """A list file is not valid: the stored list, if any, is kept."""


@dataclass(frozen=True)
class ParsedList:
    """A parsed list: unique normalised entries, sorted, and what the file said about itself."""

    entries: tuple[str, ...]
    #: Lines that were not valid entries of the list's type and were left out.
    skipped: int = 0
    #: When the publisher says the list was last updated, if the file says.
    published_at: datetime | None = None
    #: The publisher's copyright line, kept with the data where the terms ask for it.
    copyright: str | None = None


def normalise_ip(value: str) -> str | None:
    """Return an address or network in canonical form (``None`` if it is neither)."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address)
    return str(network)


def normalise_domain(value: str) -> str | None:
    """Return a lower-case host name without the trailing dot (``None`` if it is not one).

    IP addresses are not domains. Internationalised names must be in their ``xn--`` form.
    """
    text = value.strip().lower().rstrip(".")
    if not text.isascii() or not _DOMAIN_RE.match(text):
        return None
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return text
    return None


def normalise_url(value: str) -> str | None:
    """Return an http(s) URL with the scheme and host in lower case, without the fragment.

    Default ports are dropped and an empty path becomes ``/``; the path and query are kept as
    they are. ``None`` if ``value`` is not such a URL.
    """
    text = value.strip()
    if len(text) > MAX_URL_LENGTH or not text.isascii() or any(c.isspace() for c in text):
        return None
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = parts.hostname
    if scheme not in ("http", "https") or not host:
        return None
    name = normalise_domain(host) or _bracketed_ip(host)
    if name is None:
        return None
    netloc = name if port in (None, 80 if scheme == "http" else 443) else f"{name}:{port}"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{netloc}{parts.path or '/'}{query}"


def _bracketed_ip(host: str) -> str | None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    return f"[{address}]" if address.version == 6 else str(address)


def normalise(value: str, list_type: ListType) -> str | None:
    """Normalise one entry of a list of ``list_type`` (``None`` if it is not valid)."""
    if list_type is ListType.IP:
        return normalise_ip(value)
    if list_type is ListType.DOMAIN:
        return normalise_domain(value)
    return normalise_url(value)


def _decode(data: bytes) -> list[str]:
    return data.decode("utf-8", errors="replace").removeprefix("﻿").splitlines()


def _entry_text(line: str, list_type: ListType) -> str:
    """The entry on a line, without an inline comment or a hosts-file address."""
    text = line.split(" #", 1)[0].split("\t#", 1)[0].strip()
    if list_type is ListType.DOMAIN:
        fields = text.split()
        if len(fields) == 2 and fields[0] in _HOSTS_PREFIXES:
            return fields[1]
    return text


def _collect(values: Iterable[str], list_type: ListType) -> tuple[set[str], int, int, int]:
    """Normalise ``values``: (entries, invalid lines, lines counted, addresses left out).

    IP addresses in a domain list are left out but not counted as invalid: they are indicators
    of another type (phishing lists name sites by address too), not a sign of a broken file.
    """
    entries: set[str] = set()
    invalid = 0
    lines = 0
    other = 0
    for value in values:
        entry = normalise(value, list_type)
        if entry is None:
            if list_type is ListType.DOMAIN and _is_address(value):
                other += 1
                continue
            lines += 1
            invalid += 1
            continue
        lines += 1
        entries.add(entry)
        if len(entries) > MAX_ENTRIES:
            raise ListFormatError(f"more than {MAX_ENTRIES:,} entries")
    return entries, invalid, lines, other


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return False
    return True


def _check_invalid(invalid: int, lines: int, list_type: ListType) -> None:
    allowed = max(MIN_INVALID_ALLOWED, int(lines * MAX_INVALID_SHARE))
    if invalid > allowed or (invalid and invalid == lines):
        raise ListFormatError(
            f"{invalid:,} of {lines:,} lines are not valid {list_type.value} entries: "
            "not a list of this type, or an error page"
        )


def parse_lines(data: bytes, list_type: ListType) -> ParsedList:
    """One entry per line; blank lines and lines starting with ``#`` or ``;`` are ignored."""
    values = [
        _entry_text(line, list_type)
        for line in _decode(data)
        if line.strip() and not line.lstrip().startswith(("#", ";"))
    ]
    entries, invalid, lines, other = _collect(values, list_type)
    _check_invalid(invalid, lines, list_type)
    return ParsedList(entries=tuple(sorted(entries)), skipped=invalid + other)


def parse_feodo(data: bytes) -> ParsedList:
    """An abuse.ch Feodo Tracker IP blocklist (text).

    The ``# END N entries`` trailer must be present and match the number of entry lines, so a
    truncated download is refused; ``# Last updated:`` gives the publication time. A list with
    no entries is valid (abuse.ch has published empty lists after botnet takedowns).
    """
    published: datetime | None = None
    declared: int | None = None
    values: list[str] = []
    for line in _decode(data):
        text = line.strip()
        if not text:
            continue
        if text.startswith("#"):
            if (match := _FEODO_UPDATED_RE.match(text)) is not None:
                published = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=UTC
                )
            elif (match := _FEODO_END_RE.match(text)) is not None:
                declared = int(match.group(1))
            continue
        values.append(text)
    if declared is None:
        raise ListFormatError("no '# END N entries' line: the download is incomplete")
    if declared != len(values):
        raise ListFormatError(f"the file declares {declared:,} entries but has {len(values):,}")
    entries, invalid, lines, other = _collect(values, ListType.IP)
    _check_invalid(invalid, lines, ListType.IP)
    return ParsedList(
        entries=tuple(sorted(entries)), skipped=invalid + other, published_at=published
    )


def parse_spamhaus_drop(data: bytes) -> ParsedList:
    """A Spamhaus DROP file in its JSON Lines form (``drop_v4.json``, ``drop_v6.json``).

    Each line is ``{"cidr": ...}``; the last is ``{"type": "metadata", "timestamp": ...,
    "records": N, "copyright": ...}``. The metadata line must be there and ``records`` must
    match, so a truncated download is refused.
    """
    values: list[str] = []
    metadata: dict[str, object] | None = None
    for number, line in enumerate(_decode(data), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            raise ListFormatError(f"line {number} is not JSON") from None
        if not isinstance(record, dict):
            raise ListFormatError(f"line {number} is not a JSON object")
        if record.get("type") == "metadata":
            metadata = record
        elif isinstance(cidr := record.get("cidr"), str):
            values.append(cidr)
        else:
            raise ListFormatError(f"line {number} has no 'cidr'")
    if metadata is None:
        raise ListFormatError("no metadata line: the download is incomplete")
    records = metadata.get("records")
    if not isinstance(records, int) or isinstance(records, bool) or records != len(values):
        raise ListFormatError(
            f"the metadata declares {records!r} records but there are {len(values):,}"
        )
    entries, invalid, lines, other = _collect(values, ListType.IP)
    _check_invalid(invalid, lines, ListType.IP)
    timestamp = metadata.get("timestamp")
    published = (
        datetime.fromtimestamp(timestamp, UTC)
        if isinstance(timestamp, int) and not isinstance(timestamp, bool) and timestamp > 0
        else None
    )
    copyright_line = metadata.get("copyright")
    return ParsedList(
        entries=tuple(sorted(entries)),
        skipped=invalid + other,
        published_at=published,
        copyright=copyright_line[:200] if isinstance(copyright_line, str) else None,
    )


def merge(parts: Iterable[ParsedList]) -> ParsedList:
    """Combine the files of one list (Spamhaus publishes IPv4 and IPv6 separately).

    The publication time is the oldest of the parts, so the list is never presented as newer
    than any of its files.
    """
    items = list(parts)
    entries = sorted({e for p in items for e in p.entries})
    if len(entries) > MAX_ENTRIES:
        raise ListFormatError(f"more than {MAX_ENTRIES:,} entries")
    published = [p.published_at for p in items if p.published_at is not None]
    return ParsedList(
        entries=tuple(entries),
        skipped=sum(p.skipped for p in items),
        published_at=min(published) if len(published) == len(items) and items else None,
        copyright=next((p.copyright for p in items if p.copyright), None),
    )
