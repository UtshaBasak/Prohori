# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The lists ``prohori intel update`` can download, with their terms.

Sources are fixed in code: a URL is never read from configuration. A list is here only if its
terms allow this use, a download to the user's own machine, used there and not passed on;
``docs/LICENSES.md`` records each list's terms and the date they were checked, and ADR-0049
records the lists left out and why.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

from prohori.intel.formats import (
    ListType,
    ParsedList,
    parse_feodo,
    parse_lines,
    parse_spamhaus_drop,
)

MIB = 1024 * 1024


@dataclass(frozen=True)
class ListSource:
    """A downloadable list."""

    name: str
    type: ListType
    #: Every file of the list, downloaded and merged.
    urls: tuple[str, ...]
    parse: Callable[[bytes], ParsedList]
    title: str
    #: What a listed indicator is, in a few words, shown in reasons.
    category: str
    terms_url: str
    licence: str
    #: Shortest time between two downloads, from the publisher's terms or guidance.
    min_interval: timedelta
    #: Largest file accepted (after decompression).
    max_bytes: int
    #: Whether an entry ``example.test`` also lists ``a.example.test``.
    match_subdomains: bool = False
    #: Downloaded by ``prohori intel update`` without names.
    default: bool = True
    #: Credit the terms ask to keep with the data.
    attribution: str | None = None
    #: Hosts that may receive the user's abuse.ch Auth-Key (``ABUSECH_AUTH_KEY``) as the
    #: ``Auth-Key`` header; the key is never sent to any other host.
    auth_hosts: tuple[str, ...] = ()


def _domains(data: bytes) -> ParsedList:
    return parse_lines(data, ListType.DOMAIN)


BUILTIN: dict[str, ListSource] = {
    source.name: source
    for source in (
        ListSource(
            name="feodo",
            type=ListType.IP,
            urls=("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",),
            parse=parse_feodo,
            title="abuse.ch Feodo Tracker botnet C2 IP blocklist (recommended)",
            category="botnet command-and-control server",
            terms_url="https://abuse.ch/terms-of-use/",
            licence="CC0 (abuse.ch terms of use, section 3.4)",
            # abuse.ch regenerates the list every 5 minutes and recommends fetching it often.
            min_interval=timedelta(minutes=5),
            max_bytes=1 * MIB,
            attribution="abuse.ch Feodo Tracker",
            # abuse.ch's terms speak of authenticated users (section 2.1); with a free account's
            # key set, downloads are made as one.
            auth_hosts=("feodotracker.abuse.ch",),
        ),
        ListSource(
            name="spamhaus-drop",
            type=ListType.IP,
            urls=(
                "https://www.spamhaus.org/drop/drop_v4.json",
                "https://www.spamhaus.org/drop/drop_v6.json",
            ),
            parse=parse_spamhaus_drop,
            title="Spamhaus DROP (Don't Route Or Peer), IPv4 and IPv6",
            category="network hijacked or run by criminals (do not route or peer)",
            terms_url="https://www.spamhaus.org/drop/terms/",
            licence="free of charge under the DROP terms; no licence to redistribute",
            # Spamhaus's FAQ asks for at most one download a day (and at least an hour apart);
            # 23 hours lets a daily job run with some jitter.
            min_interval=timedelta(hours=23),
            max_bytes=4 * MIB,
            attribution="The Spamhaus Project",
        ),
        ListSource(
            name="phishing-database",
            type=ListType.DOMAIN,
            urls=(
                "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
                "master/phishing-domains-ACTIVE.txt",
            ),
            parse=_domains,
            title="Phishing.Database active phishing domains",
            category="phishing domain",
            terms_url="https://github.com/Phishing-Database/Phishing.Database",
            licence="MIT",
            min_interval=timedelta(hours=1),
            max_bytes=64 * MIB,
            # The list names shared hosting platforms (sites.google.com) as well as single
            # sites: only exact names match.
            match_subdomains=False,
            default=False,  # about 11 MB; download it by name
            attribution="Phishing.Database (Mitchell Krog, Nissar Chababy and contributors)",
        ),
    )
}
