# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is this link what it seems (step 59a, ADR-0108)? Offline: the address alone is judged.

Nothing is opened or looked up on the network, so a link can be checked without telling anyone
that you have it. What is looked at:

- **the kind of address:** one that runs a script or starts a program is not a web page;
- **who it really belongs to:** a name before an ``@``, an address written as a number, letters of
  another script that look like Latin ones, a well-known name used as part of another one, or a
  typing slip away from it;
- **what hides the goal:** link shorteners, addresses that pass you on, pages anyone can publish;
- **the lists on this PC** (``prohori intel``), when a store is given.

The address is first read the way a browser reads it (backslashes, line breaks, percent signs and
wide letters in the name), so that Prohori judges the site the browser would open.

A finding is a reason to look, not proof, and no finding does not mean that a link is safe.
"""

import functools
import ipaddress
import re
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, unquote

from prohori.endpoint.content.knownsites import (
    CHEAP_ENDINGS,
    CUES,
    FILE_ENDINGS,
    HONEST,
    KNOWN,
    PUBLISHED,
    SECOND_LEVEL,
    SHARED,
    SHORTENERS,
)
from prohori.supply.findings import Finding, Level
from prohori.supply.names import distance, skeleton

if TYPE_CHECKING:
    from prohori.intel.store import IntelStore

MAX_LENGTH = 16_000
#: Known names shorter than this are not compared by typing slips; from the second on, two count.
MIN_SLIP = 6
MIN_TWO_SLIPS = 12
#: Names shorter than this are ordinary words or letters, and are not compared at all.
MIN_NAME = 4
#: On a throw-away ending, a known name of this length counts wherever it stands in a word.
MIN_ANYWHERE = 7

_WEB = re.compile(r"(https?):[/\\]*", re.IGNORECASE)
_SCHEME = re.compile(r"([a-z][a-z0-9+.-]*):", re.IGNORECASE)
_PORT = re.compile(r"[^/?#]*:\d+(?:[/?#]|$)")
_LABEL = re.compile(r"[^\s/?#@:%<>\[\]\\^|\"'`{}]+")
_NUMBER = re.compile(r"0x[0-9a-f]*|\d+", re.IGNORECASE)
_SCRIPT = frozenset({"javascript", "vbscript", "data", "blob"})
_HARMLESS = frozenset({"mailto", "tel", "sms", "about"})
#: Letters of other scripts that look like a Latin one.
_TWINS = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u051b\u051d"
    "\u043a\u043c\u0442\u043d\u0432\u0433\u0432\u044c\u04cf"
    "\u03bf\u03b1\u03bd\u03c1\u03c4\u03c5\u03b9\u03ba\u03b5\u03b7\u03c7\u03c9"
    "\u0131\u0142\u0261\u0251\u0111\u00f8\u0127\u0585\u057d\u0578",
    "aeopcyxijsdhqwkmthbrbbloavptuikenxwilgadohoun",
)
#: Scripts whose letters are easily mistaken for each other.
_ALIKE = frozenset({"LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"})
_PROGRAMS = "exe msi msix appx scr bat cmd ps1 vbs vbe jse wsf hta lnk pif cpl jar reg dll apk dmg"
_DISKS = "iso img vhd vhdx"
_FILE = re.compile(rf"\.({'|'.join(f'{_PROGRAMS} {_DISKS}'.split())})$", re.IGNORECASE)
_DISGUISED = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv|mp[34]|html?)[\s._-]*$", re.IGNORECASE
)


@dataclass(frozen=True)
class Link:
    """A web address as the browser would read it."""

    scheme: str
    #: What stands before an ``@``.
    user: str
    #: Lower case, with letters of other scripts decoded.
    host: str
    port: str
    path: str
    query: str

    @property
    def ascii_host(self) -> str:
        return ".".join(_encoded(label) for label in self.host.split("."))


@dataclass
class Report:
    """What was found about one link."""

    #: The host the browser would go to, or an empty string when it is no web address.
    host: str
    #: The part of the host somebody registered.
    site: str
    findings: list[Finding] = field(default_factory=list)
    #: The host in plain letters, as the network knows it (``xn--...``).
    ascii_host: str = ""

    @property
    def serious(self) -> bool:
        return any(f.serious for f in self.findings)


class LinkError(ValueError):
    """This is not an address a browser would open."""


class TooLongError(LinkError):
    """Longer than an honest address is; it is not looked at."""


#: What the names of computers may be long, in all and between two dots.
MAX_HOST, MAX_LABEL = 253, 63


def _encoded(label: str) -> str:
    return label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")


def _decoded(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        return unicodedata.normalize("NFC", label[4:].encode("ascii").decode("punycode")).lower()
    except (UnicodeError, ValueError):
        return label


def _number_address(host: str) -> str | None:
    """The IP address behind a host of numbers (``2130706433``, ``0x7f.1``, ``0177.0.0.1``)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(_NUMBER.fullmatch(p) for p in parts):
        return None
    values = []
    for part in parts:
        base = 16 if part[:2].lower() == "0x" else 8 if len(part) > 1 and part[0] == "0" else 10
        digits = part[2:] if base == 16 else part
        try:
            values.append(int(digits or "0", base))
        except ValueError:
            return None
    *first, last = values
    if any(v > 255 for v in first) or last >= 256 ** (5 - len(values)):
        return None
    total = last + sum(v << (8 * (3 - i)) for i, v in enumerate(first))
    return str(ipaddress.IPv4Address(total))


def read(address: str) -> Link:
    """Read a web address as a browser does. Raises :class:`LinkError`."""
    text = re.sub(r"[\t\r\n]", "", address).strip()
    if len(text) > MAX_LENGTH:
        msg = "the address is too long"
        raise TooLongError(msg)
    web = _WEB.match(text)
    scheme = web.group(1).lower() if web else "https"
    rest = text[web.end() :] if web else text.lstrip("/\\")
    rest, _, _fragment = rest.partition("#")
    rest, _, query = rest.partition("?")
    authority, slash, path = rest.replace("\\", "/").partition("/")
    user, _, place = authority.rpartition("@")
    port = ""
    if not place.startswith("["):
        place, _, port = place.partition(":")
    if len(place) > 12 * MAX_HOST:  # every sign of a name may be written as four %XX
        msg = "the name of the site is too long"
        raise TooLongError(msg)
    host = unicodedata.normalize("NFKC", unquote(place)).lower()
    host = re.sub("[\u3002\uff0e\uff61\u00ad\u200b-\u200d\u2060\ufeff]", _dot, host).rstrip(".")
    if len(host) > MAX_HOST or any(len(label) > MAX_LABEL for label in host.split(".")):
        msg = "the name of the site is too long"
        raise TooLongError(msg)
    if host.startswith("["):
        inside = host.partition("]")[0][1:]
        try:
            host = str(ipaddress.IPv6Address(inside.partition("%")[0]))
        except ValueError:
            msg = "the address names no site"
            raise LinkError(msg) from None
    elif not host or not all(_LABEL.fullmatch(label) for label in host.split(".")):
        msg = "the address names no site"
        raise LinkError(msg)
    else:
        host = ".".join(_decoded(label) for label in host.split("."))
    return Link(scheme, unquote(user), host, port, slash + path, query)


def _dot(match: re.Match[str]) -> str:
    return "." if match.group() in "\u3002\uff0e\uff61" else ""


def site_of(host: str) -> str:
    """The part of a host somebody registered: ``a.b.example.co.uk`` is ``example.co.uk``'s."""
    if _is_address(host) or _number_address(host):
        return host
    labels = host.split(".")
    for size in (4, 3, 2):
        ending = ".".join(labels[-size:])
        if len(labels) > size and (ending in SHARED or ending in SECOND_LEVEL):
            return ".".join(labels[-size - 1 :])
    return ".".join(labels[-2:])


def _name(site: str) -> str:
    return site.split(".")[0]


def _plain(text: str) -> str:
    """The text with marks dropped and look-alike letters made Latin."""
    marks = unicodedata.normalize("NFKD", text.translate(_TWINS))
    return "".join(c for c in marks if not unicodedata.combining(c)).translate(_TWINS)


@functools.lru_cache(maxsize=1)
def known_names() -> dict[str, str]:
    """The names of the known sites, each with its site."""
    found: dict[str, str] = {}
    for site in sorted(KNOWN, key=lambda s: (not s.endswith(".com"), s)):
        if len(_name(site)) >= MIN_NAME:
            found.setdefault(_name(site), site)
    return found


@functools.lru_cache(maxsize=1)
def _shapes() -> dict[str, str]:
    return {skeleton(name): site for name, site in known_names().items()}


def _shape(host: str) -> str:
    """How a host looks, part by part: ``paypa1.com`` has the shape of ``paypal.com``."""
    return ".".join(skeleton(_plain(label)) for label in host.split("."))


@functools.lru_cache(maxsize=1)
def _site_shapes() -> dict[str, str]:
    """The shapes of the known sites with their endings, each with its site."""
    return {_shape(site): site for site in sorted(KNOWN)}


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def check(address: str, store: "IntelStore | None" = None) -> Report:
    """What is odd about a link. Raises :class:`LinkError` when it is no address at all."""
    text = address.strip()
    hidden = [c for c in text if unicodedata.category(c) == "Cf"]
    first = []
    if hidden:
        reason = "it holds invisible characters, which hide what the address really says"
        first.append(Finding(Level.HIGH, "hidden-characters", reason, address[:200]))
    scheme = _SCHEME.match(text)
    if scheme and not _WEB.match(text) and not _PORT.match(text):
        return Report("", "", first + _other_kind(scheme.group(1).lower()))
    if text.startswith("\\\\"):
        reason = "it opens a folder on another computer, which also sends that computer a sign-in"
        return Report("", "", [*first, Finding(Level.HIGH, "other-computer", reason)])
    link = read(text)
    report = Report(link.host, site_of(link.host), first, link.ascii_host)
    if "\\" in re.split("[?#]", text)[0]:
        reason = "it is written with backslashes, which programs read differently than browsers do"
        report.findings.append(Finding(Level.MEDIUM, "backslash", reason, link.host))
    report.findings += _belongs_to(link)
    report.findings += _goal(link)
    if store is not None:
        report.findings += _listed(link, store)
    for goal in _passed_on(link):
        report.findings.append(
            Finding(Level.INFO, "passes-on", f"it passes you on to {goal.host}", goal.host)
        )
        behind = [*_belongs_to(goal), *(_listed(goal, store) if store is not None else ())]
        report.findings += [
            Finding(f.level, f.kind, f"where it passes you on to: {f.reason}", goal.host)
            for f in behind
            if f.serious
        ]
    return report


def _other_kind(scheme: str) -> list[Finding]:
    if scheme in _HARMLESS:
        return []
    if scheme in _SCRIPT:
        reason = f"it is not a page's address but content or code of its own ({scheme}:)"
        return [Finding(Level.HIGH, "script", reason)]
    if scheme in {"file", "smb"}:
        reason = "it opens a file, on this or another computer, and not a web page"
        return [Finding(Level.HIGH, "other-computer", reason)]
    reason = f"it starts a program on this PC that is set up for {scheme}: addresses"
    return [Finding(Level.MEDIUM, "starts-program", reason)]


def _belongs_to(link: Link) -> Iterator[Finding]:
    """Who the address belongs to, against what it looks like."""
    host = link.host
    if link.user:
        shown = re.split(r"[:/]", link.user)[0]
        looks = "." in shown
        reason = f"what stands before the @ is not the site; the link goes to {host}"
        yield Finding(Level.HIGH if looks else Level.MEDIUM, "before-at", reason, host)
    number = _number_address(host)
    if number is not None and number != host:
        reason = f"the site is written as a number to hide the address {number}"
        yield Finding(Level.HIGH, "number", reason, host)
        return
    if _is_address(host):
        if not ipaddress.ip_address(host).is_loopback:
            reason = "it names a computer by its number and not a site by its name"
            yield Finding(Level.MEDIUM, "ip-address", reason, host)
        return
    site = site_of(host)
    if site in KNOWN or site in HONEST:
        return
    yield from _letters(host)
    twin = _twin(site)
    if twin is not None:
        yield twin
        # Another ending is often honest, so only a whole known site in front counts there.
        front = _in_front(host, site) if twin.level is Level.INFO else None
        if front is not None:
            yield front
        return
    used = _in_front(host, site) or _name_inside(host, site)
    if used is not None:
        yield used


def _letters(host: str) -> Iterator[Finding]:
    """Letters of other scripts in the name."""
    if host.isascii():
        if any(label.startswith("xn--") for label in host.split(".")):
            reason = "part of the name is written in a code that stands for no letters"
            yield Finding(Level.MEDIUM, "letters", reason, host)
        return
    for label in host.split("."):
        scripts = {unicodedata.name(c, "?").split()[0] for c in label if c.isalpha()} & _ALIKE
        if len(scripts) > 1:
            names = " and ".join(sorted(s.capitalize() for s in scripts))
            reason = f"one word of the name mixes {names} letters, which look alike"
            yield Finding(Level.HIGH, "mixed-letters", reason, host)
            return
    reason = "the name has letters outside plain Latin; make sure it is the site you mean"
    yield Finding(Level.INFO, "letters", reason, host)


def _twin(site: str) -> Finding | None:
    """A site whose own name imitates a known one."""
    name = _name(site)
    plain = _plain(name)
    known = known_names()
    if len(plain) < MIN_NAME:
        return None
    if name in known:
        ending = site.rpartition(".")[2]
        reason = f"it has the name of {known[name]} with another ending"
        odd = ending in CHEAP_ENDINGS | FILE_ENDINGS or site.partition(".")[2] in SHARED
        level = Level.MEDIUM if odd else Level.INFO
        return Finding(level, "other-ending", reason, site)
    same = _shapes().get(skeleton(plain))
    if same is not None:
        reason = f"the name looks the same as {same} and is not it"
        only_dashes = name.replace("-", "") == _name(same).replace("-", "")
        level = Level.MEDIUM if only_dashes else Level.HIGH
        return Finding(level, "look-alike", reason, site)
    if len(plain) < MIN_SLIP - 1:  # a letter may be left out
        return None
    limit = 2 if len(plain) >= MIN_TWO_SLIPS else 1
    near = min(
        ((distance(plain, k, limit), k) for k in known if len(k) >= MIN_SLIP),
        default=(limit + 1, ""),
    )
    if near[0] > limit:
        return None
    reason = f"the name is a typing slip away from {known[near[1]]}"
    return Finding(Level.MEDIUM, "look-alike", reason, site)


def _parts_before(host: str, site: str) -> list[str]:
    before = host[: -len(site)].rstrip(".")
    return before.split(".") if before else []


def _in_front(host: str, site: str) -> Finding | None:
    """A known site with its ending at the front of somebody else's address."""
    parts = _parts_before(host, site)
    shapes = [_shape(part) for part in parts]
    for start in range(len(parts)):
        for size in (2, 3):
            known = _site_shapes().get(".".join(shapes[start : start + size]))
            if known is not None:
                reason = f"it starts like {known}, but the site is {site}"
                return Finding(Level.HIGH, "name-inside", reason, site)
        # paypal.co.uk: the name with an ending of a country that the list of sites does not have
        named = _shapes().get(shapes[start]) if len(parts[start]) >= MIN_NAME else None
        if named is not None and ".".join(parts[start + 1 : start + 3]) in SECOND_LEVEL:
            shown = ".".join(parts[start : start + 3])
            reason = f"it starts like a site of {named} ({shown}), but the site is {site}"
            return Finding(Level.HIGH, "name-inside", reason, site)
    return None


def _name_inside(host: str, site: str) -> Finding | None:
    """The name of a known site used as a word of somebody else's address."""
    parts = [*_parts_before(host, site), _name(site)]
    words = [w for part in parts for w in _plain(part).split("-") if w]
    for word in words:
        same = _shapes().get(skeleton(word)) if len(word) >= MIN_NAME else None
        if same is not None and word != _name(same):  # nobody writes paypa1 by chance
            reason = f"the word {word} is made to look like {same}, but the site is {site}"
            return Finding(Level.HIGH, "name-inside", reason, site)
    cue = any(w in CUES for w in words)
    names = known_names()
    if site.partition(".")[2] in SHARED or site.rpartition(".")[2] in CHEAP_ENDINGS:
        for name, known in names.items():
            if name in words or (len(name) >= MIN_ANYWHERE and any(name in w for w in words)):
                reason = f"it uses the name of {known} where names cost little or nothing"
                return Finding(Level.MEDIUM, "name-inside", reason, site)
    for word in words:
        for name in (word, *_without_cue(word)):
            if name in names and (cue or name != word):
                reason = (
                    f"it uses the name of {names[name]} with a word like login or support, "
                    f"but the site is {site}"
                )
                return Finding(Level.MEDIUM, "name-inside", reason, site)
    return None


def _without_cue(word: str) -> Iterator[str]:
    """``paypallogin`` and ``loginpaypal`` without the word added to the name."""
    for cue in CUES:
        if word.endswith(cue) and len(word) - len(cue) >= MIN_SLIP:
            yield word[: -len(cue)]
        if word.startswith(cue) and len(word) - len(cue) >= MIN_SLIP:
            yield word[len(cue) :]


def _goal(link: Link) -> Iterator[Finding]:
    """What the link leads to, and what hides it."""
    site = site_of(link.host)
    ending = site.rpartition(".")[2]
    if link.host in SHORTENERS or site in SHORTENERS:
        reason = "it is a short link: only the service that made it knows where it goes"
        yield Finding(Level.INFO, "short-link", reason, link.host)
    elif link.host in PUBLISHED or site.partition(".")[2] in SHARED:
        reason = "anyone can publish here, so the well-known service says nothing about the author"
        yield Finding(Level.INFO, "anyone", reason, link.host)
    if ending in FILE_ENDINGS:
        reason = f"it is a site whose name ends like a file (.{ending})"
        yield Finding(Level.MEDIUM, "file-ending", reason, site)
    elif ending in CHEAP_ENDINGS:
        reason = f"names ending in .{ending} are cheap and often used for throw-away sites"
        yield Finding(Level.INFO, "cheap-ending", reason, site)
    if link.scheme == "http" and not _private(link.host):
        reason = "it is not encrypted (http): others on the way can read and change it"
        yield Finding(Level.INFO, "not-encrypted", reason, link.host)
    found = file_finding(unquote(link.path).rpartition("/")[2])
    if found is not None:
        yield Finding(found.level, found.kind, f"it leads to a file: {found.reason}", link.host)


def file_finding(name: str) -> Finding | None:
    """What a file's name says about it: a program, one that looks like a document, a disk image."""
    kind = _FILE.search(name)
    if kind is None:
        return None
    ending = kind.group(1).lower()
    if _DISGUISED.search(name[: kind.start()]):
        reason = f"it looks like a document but is a program (.{ending})"
        return Finding(Level.HIGH, "disguised-file", reason, name[:200])
    if ending in _DISKS.split():
        reason = "a disk image, a common way to bring programs past warnings"
        return Finding(Level.MEDIUM, "disk-image", reason, name[:200])
    return Finding(Level.INFO, "program", f"a program (.{ending})", name[:200])


def _private(host: str) -> bool:
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return True
    return _is_address(host) and ipaddress.ip_address(host).is_private


def _passed_on(link: Link) -> list[Link]:
    """Other sites named in the address, which it may send you on to."""
    found: dict[str, Link] = {}
    try:
        values: Iterable[str] = [v for _k, v in parse_qsl(link.query, max_num_fields=200)]
    except ValueError:
        return []
    for value in values:
        if not _WEB.match(value):
            continue
        try:
            goal = read(value)
        except LinkError:
            continue
        if site_of(goal.host) != site_of(link.host):
            found.setdefault(goal.host, goal)
    return list(found.values())[:3]


def _listed(link: Link, store: "IntelStore") -> Iterator[Finding]:
    host = _number_address(link.host) or link.ascii_host
    address = f"[{host}]" if ":" in host else host
    port = f":{link.port}" if link.port else ""
    query = f"?{link.query}" if link.query else ""
    url = f"{link.scheme}://{address}{port}{link.path}{query}"
    for match in [*store.lookup_url(url), *store.lookup_domain(host), *store.lookup_ip(host)]:
        when = match.meta.as_of.strftime("%Y-%m-%d")
        reason = f"it is on the list {match.meta.name} ({match.meta.category}), as of {when}"
        yield Finding(Level.HIGH, "listed", reason, link.host)
