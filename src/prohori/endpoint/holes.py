# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which installed programs have a hole that attackers use now (step 88a, ADR-0172).

CISA, the American agency for this, keeps a list of the holes that are used in real attacks. It
does not say which versions have them; NIST's free database of holes does, and gives out exactly
the entries on CISA's list in one answer. ``prohori outdated --update`` fetches that answer, keeps
what concerns the programs Prohori knows, and everything else happens on the PC: **no name of an
installed program is ever sent**.

Programs are recognised by the name they show in Windows' list (:data:`KNOWN`). Only holes in use
are told, not every old version; and programs whose maker gives out no updates any more
(:data:`ENDED`), whether a hole is known or not.
"""

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

SOURCE = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000"
CREDIT = (
    "This product uses the NVD API but is not endorsed or certified by the NVD. The list of holes "
    "in use is CISA's."
)
#: The answer had 20 MB for 1,869 holes on 2026-12-25.
MAX_ANSWER = 120 * 1024 * 1024
FORMAT = 1
#: Older than this and the answer says so.
STALE_DAYS = 14
#: Systems in an entry that are not this one.
_ELSEWHERE = re.compile(r"android|iphone|ipad|macos|mac_os|linux|chrome_os|tvos|watchos", re.I)


@dataclass(frozen=True)
class Known:
    """A common program: how it calls itself, and its names in the database."""

    name: str
    pattern: str
    products: tuple[str, ...]
    #: Its name for ``winget upgrade``, when Windows' own tool can update it.
    winget: str = ""


KNOWN: tuple[Known, ...] = (
    Known("Google Chrome", r"^Google Chrome$", ("google:chrome",), "Google.Chrome"),
    Known(
        "Microsoft Edge",
        r"^Microsoft Edge$",
        ("microsoft:edge_chromium", "google:chrome"),
        "Microsoft.Edge",
    ),
    Known("Brave", r"^Brave$", ("google:chrome",), "Brave.Brave"),
    Known("Opera", r"^Opera (?:Stable|GX)", ("opera:opera_browser",), "Opera.Opera"),
    Known(
        "Firefox ESR",
        r"^Mozilla Firefox .*ESR",
        ("mozilla:firefox@esr", "mozilla:firefox_esr"),
        "Mozilla.Firefox.ESR",
    ),
    Known("Firefox", r"^Mozilla Firefox\b(?!.*ESR)", ("mozilla:firefox",), "Mozilla.Firefox"),
    Known(
        "Thunderbird", r"^Mozilla Thunderbird\b", ("mozilla:thunderbird",), "Mozilla.Thunderbird"
    ),
    Known("7-Zip", r"^7-Zip\b", ("7-zip:7-zip",), "7zip.7zip"),
    Known("WinRAR", r"^WinRAR\b", ("rarlab:winrar",), "RARLab.WinRAR"),
    Known("WinZip", r"^WinZip\b", ("winzip:winzip",), "Corel.WinZip"),
    Known("VLC", r"^VLC media player", ("videolan:vlc_media_player",), "VideoLAN.VLC"),
    Known(
        "Adobe Acrobat Reader",
        r"^Adobe Acrobat(?: Reader)?(?: DC)?(?: \(64-bit\))?(?: - .*)?$",
        ("adobe:acrobat_reader_dc", "adobe:acrobat_dc"),
        "Adobe.Acrobat.Reader.64-bit",
    ),
    Known(
        "Foxit PDF Reader",
        r"^Foxit (?:PDF )?Reader",
        ("foxit:pdf_reader", "foxitsoftware:foxit_reader"),
        "Foxit.FoxitReader",
    ),
    Known(
        "Zoom",
        r"^Zoom(?: Workplace)?(?: \(.*\))?$",
        ("zoom:zoom", "zoom:meetings", "zoom:workplace_desktop"),
        "Zoom.Zoom",
    ),
    Known(
        "TeamViewer",
        r"^TeamViewer\b",
        ("teamviewer:teamviewer", "teamviewer:remote"),
        "TeamViewer.TeamViewer",
    ),
    Known("AnyDesk", r"^AnyDesk\b", ("anydesk:anydesk",), "AnyDesk.AnyDesk"),
    Known("ScreenConnect", r"^ScreenConnect\b", ("connectwise:screenconnect",)),
    Known(
        "Notepad++", r"^Notepad\+\+", ("notepad-plus-plus:notepad\\+\\+",), "Notepad++.Notepad++"
    ),
    Known("PuTTY", r"^PuTTY\b", ("putty:putty",), "PuTTY.PuTTY"),
    Known("WinSCP", r"^WinSCP\b", ("winscp:winscp",), "WinSCP.WinSCP"),
    Known("FileZilla", r"^FileZilla\b", ("filezilla-project:filezilla_client",)),
    Known("Git", r"^Git(?: version .*)?$", ("git-scm:git", "git:git"), "Git.Git"),
    Known("Node.js", r"^Node\.js\b", ("nodejs:node.js",), "OpenJS.NodeJS.LTS"),
    Known("OpenVPN", r"^OpenVPN\b", ("openvpn:openvpn",), "OpenVPNTechnologies.OpenVPN"),
    Known(
        "LibreOffice",
        r"^LibreOffice\b",
        ("libreoffice:libreoffice",),
        "TheDocumentFoundation.LibreOffice",
    ),
    Known("WPS Office", r"^WPS Office\b", ("kingsoft:wps_office",), "Kingsoft.WPSOffice"),
    Known(
        "VMware Workstation",
        r"^VMware Workstation\b",
        ("vmware:workstation", "vmware:workstation_pro"),
    ),
    Known(
        "VirtualBox",
        r"^Oracle (?:VM )?VirtualBox\b",
        ("oracle:vm_virtualbox", "oracle:virtualbox"),
        "Oracle.VirtualBox",
    ),
    Known(
        "Docker Desktop",
        r"^Docker Desktop$",
        ("docker:desktop", "docker:docker_desktop"),
        "Docker.DockerDesktop",
    ),
    Known(
        "Citrix Workspace",
        r"^Citrix Workspace\b",
        ("citrix:workspace", "citrix:workspace_app"),
        "Citrix.Workspace",
    ),
    Known(
        "Cisco AnyConnect",
        r"^Cisco (?:AnyConnect|Secure Client)\b",
        ("cisco:anyconnect_secure_mobility_client", "cisco:secure_client"),
    ),
    Known("Fortinet FortiClient", r"^FortiClient\b", ("fortinet:forticlient",)),
    Known("iTunes", r"^iTunes$", ("apple:itunes",), "Apple.iTunes"),
    Known("KeePass", r"^KeePass\b", ("keepass:keepass",), "DominikReichl.KeePass"),
    Known("GIMP", r"^GIMP\b", ("gimp:gimp",), "GIMP.GIMP"),
    Known("Wireshark", r"^Wireshark\b", ("wireshark:wireshark",), "WiresharkFoundation.Wireshark"),
    Known(
        "Visual Studio Code",
        r"^Microsoft Visual Studio Code\b",
        ("microsoft:visual_studio_code",),
        "Microsoft.VisualStudioCode",
    ),
    Known(
        "PowerShell 7",
        r"^PowerShell 7\b",
        ("microsoft:powershell", "microsoft:powershell_core"),
        "Microsoft.PowerShell",
    ),
    Known(
        "Telegram",
        r"^Telegram Desktop\b",
        ("telegram:telegram_desktop",),
        "Telegram.TelegramDesktop",
    ),
    Known("WhatsApp", r"^WhatsApp\b", ("whatsapp:whatsapp", "whatsapp:whatsapp_desktop")),
    Known("Gigabyte App Center", r"^(?:APP Center|GIGABYTE .*Center)\b", ("gigabyte:app_center",)),
    Known(
        "Java 8",
        r"^Java 8 Update \d+",
        ("oracle:jre", "oracle:jdk"),
        "Oracle.JavaRuntimeEnvironment",
    ),
)


@dataclass(frozen=True)
class Ended:
    """A program that gets no updates any more."""

    pattern: str
    since: date
    instead: str


ENDED: tuple[Ended, ...] = (
    Ended(r"^Adobe Flash Player\b", date(2020, 12, 31), "remove it; no page needs it any more"),
    Ended(r"^Microsoft Silverlight\b", date(2021, 10, 12), "remove it; no page needs it any more"),
    Ended(r"^QuickTime\b", date(2016, 4, 14), "remove it; VLC plays the same films"),
    Ended(
        r"^Java(?:\(TM\))? (?:SE )?[67]\b",
        date(2022, 7, 31),
        "remove it, or install Java 8 or newer",
    ),
    Ended(
        r"^Adobe (?:Acrobat|Reader) (?:X|XI|9|8)\b",
        date(2017, 10, 15),
        "install Adobe Acrobat Reader of today",
    ),
    Ended(
        r"^Adobe Acrobat(?: Reader)? 2017\b",
        date(2022, 6, 6),
        "install Adobe Acrobat Reader of today",
    ),
    Ended(
        r"^Adobe Acrobat(?: Reader)? 2020\b",
        date(2025, 11, 30),
        "install Adobe Acrobat Reader of today",
    ),
    Ended(r"^Microsoft Office\b.*\b2010\b", date(2020, 10, 13), "a newer Office, or LibreOffice"),
    Ended(r"^Microsoft Office\b.*\b2013\b", date(2023, 4, 11), "a newer Office, or LibreOffice"),
    Ended(
        r"^Microsoft Office\b.*\b(?:2016|2019)\b",
        date(2025, 10, 14),
        "a newer Office, or LibreOffice",
    ),
    Ended(r"^Microsoft Office\b.*\b2021\b", date(2026, 10, 13), "a newer Office, or LibreOffice"),
    Ended(r"^Python 2\.", date(2020, 1, 1), "Python of today, from python.org"),
    Ended(r"^Python 3\.[0-9]\.", date(2025, 10, 31), "Python of today, from python.org"),
)


@dataclass(frozen=True)
class Installed:
    """A program in Windows' list."""

    name: str
    version: str
    publisher: str = ""


@dataclass(frozen=True)
class Hole:
    """One hole in use, and the versions of one product that have it."""

    cve: str
    title: str
    added: str
    product: str
    low: str = ""
    low_included: bool = True
    high: str = ""
    high_included: bool = False
    exact: str = ""
    edition: str = ""

    def hits(self, version: str) -> bool:
        have = parts(version)
        if not have:
            return False
        if self.exact:
            return compare(have, parts(self.exact)) == 0
        if not self.high:  # "all versions": the entry does not know one without the hole
            return not self.low or compare(have, parts(self.low)) >= 0
        below = compare(have, parts(self.high))
        if below > 0 or (below == 0 and not self.high_included):
            return False
        if not self.low:
            return True
        above = compare(have, parts(self.low))
        return above > 0 or (above == 0 and self.low_included)


@dataclass(frozen=True)
class Found:
    """What is told about one installed program."""

    program: Installed
    holes: tuple[Hole, ...] = ()
    #: The first version without all these holes, as far as the database knows it.
    update_to: str = ""
    winget: str = ""
    ended: Ended | None = None


def parts(version: str) -> tuple[int, ...]:
    """The numbers of a version: ``7.2.5 (51704)`` is 7, 2, 5, 51704."""
    return tuple(int(n[:9]) for n in re.findall(r"\d+", version))[:8]


def compare(one: tuple[int, ...], other: tuple[int, ...]) -> int:
    """-1, 0 or 1. Missing numbers count as 0, so that 6.23 and 6.23.0 are the same."""
    size = max(len(one), len(other))
    left, right = one + (0,) * (size - len(one)), other + (0,) * (size - len(other))
    return (left > right) - (left < right)


# ---------------------------------------------------------------------- the list


def trim(answer: dict[str, Any], now: datetime) -> dict[str, Any]:
    """What is kept of the database's answer: the holes of :data:`KNOWN` programs."""
    wanted = {p.partition("@")[0] for known in KNOWN for p in known.products}
    rows: list[dict[str, Any]] = []
    entries = answer.get("vulnerabilities")
    if not isinstance(entries, list) or not entries:
        msg = "the answer holds no list of holes"
        raise ValueError(msg)
    total = answer.get("totalResults")
    if isinstance(total, int) and total > len(entries):
        msg = f"the answer holds {len(entries)} of {total} holes, so some would be missed"
        raise ValueError(msg)
    for entry in entries:
        hole = entry.get("cve") or {}
        for match in _matches(hole.get("configurations") or []):
            row = _row(hole, match)
            if row is not None and row["product"] in wanted and row not in rows[-50:]:
                rows.append(row)
    return {"format": FORMAT, "retrieved": now.isoformat(), "all": len(entries), "holes": rows}


def _matches(configurations: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    for configuration in configurations:
        nodes = configuration.get("nodes") or []
        everything = [m for node in nodes for m in node.get("cpeMatch") or []]
        # "This program on that system": left out when that system is not Windows.
        systems = [m["criteria"] for m in everything if not m.get("vulnerable")]
        if systems and all(_ELSEWHERE.search(s) for s in systems):
            continue
        yield from (m for m in everything if m.get("vulnerable"))


def _row(hole: dict[str, Any], match: dict[str, Any]) -> dict[str, Any] | None:
    fields = re.split(r"(?<!\\):", str(match.get("criteria", "")))
    if len(fields) < 13 or fields[2] != "a" or _ELSEWHERE.search(fields[10]):
        return None
    low = match.get("versionStartIncluding") or match.get("versionStartExcluding") or ""
    high = match.get("versionEndExcluding") or match.get("versionEndIncluding") or ""
    exact = "" if low or high or fields[5] in {"*", "-"} else fields[5].replace("\\", "")
    if exact and fields[6] not in {"*", "-"}:
        exact += f" {fields[6]}"  # "1.8.0" and "update_51"
    return {
        "cve": str(hole.get("id", ""))[:20],
        "title": str(hole.get("cisaVulnerabilityName", ""))[:200],
        "added": str(hole.get("cisaExploitAdd", ""))[:10],
        "product": f"{fields[3]}:{fields[4]}",
        "edition": "esr" if "esr" in {fields[7], fields[9]} else "",
        "low": str(low)[:60],
        "low_included": "versionStartIncluding" in match,
        "high": str(high)[:60],
        "high_included": "versionEndIncluding" in match,
        "exact": exact[:60],
    }


class ListError(ValueError):
    """The stored list cannot be read."""


def load(path: Path) -> tuple[list[Hole], datetime] | None:
    """The stored list and when it was fetched, ``None`` when there is none."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["format"] != FORMAT:
            raise ListError("the stored list has another form; fetch it again")
        rows = [Hole(**row) for row in data["holes"]]
        return rows, datetime.fromisoformat(data["retrieved"]).astimezone(UTC)
    except FileNotFoundError:
        return None
    except ListError:
        raise
    except (OSError, ValueError, KeyError, TypeError) as error:
        msg = f"the stored list cannot be read ({type(error).__name__}); fetch it again"
        raise ListError(msg) from None


# ---------------------------------------------------------------------- judging


def judge(programs: Iterable[Installed], holes: Iterable[Hole], today: date) -> list[Found]:
    """The programs worth telling, those with holes in use first."""
    by_product: dict[str, list[Hole]] = {}
    for hole in holes:
        by_product.setdefault(hole.product, []).append(hole)
    found = []
    for program in dict.fromkeys(programs):
        ended = next((e for e in ENDED if _is(e.pattern, program) and e.since <= today), None)
        known = next((k for k in KNOWN if _is(k.pattern, program)), None)
        hits: list[Hole] = []
        if known is not None:
            hits = list(_hits(program, known, by_product))
        if hits or ended:
            to = _update_to(hits)
            winget = known.winget if known is not None else ""
            found.append(Found(program, tuple(hits), to, winget, ended))
    return sorted(found, key=lambda f: (not f.holes, f.program.name.casefold()))


def _is(pattern: str, program: Installed) -> bool:
    return re.search(pattern, program.name) is not None


def _hits(program: Installed, known: Known, by_product: dict[str, list[Hole]]) -> Iterator[Hole]:
    version, seen = version_of(program), set[str]()
    for name in known.products:
        product, _, edition = name.partition("@")
        borrowed = product == "google:chrome" and known.name != "Google Chrome"
        for hole in by_product.get(product, []):
            if hole.edition != edition or hole.cve in seen:
                continue
            if borrowed:
                # Edge and Brave are built on Chrome and share its main number, not the rest.
                main = str(parts(hole.high)[0]) if hole.high else ""
                hole = replace(hole, low="", high=main, high_included=False, exact="")
                if not main:
                    continue
            if hole.hits(version):
                seen.add(hole.cve)
                yield hole


def version_of(program: Installed) -> str:
    """The version as the database writes it. Java shows 8.0.4310.10 for 1.8.0, update 431, and
    Citrix 23.9.0.99 for 2309."""
    java = re.search(r"^Java 8 Update (\d+)", program.name)
    if java:
        return f"1.8.0 update_{java.group(1)}"
    have = parts(program.version)
    if program.name.startswith("Citrix Workspace") and len(have) > 1 and have[0] < 100:
        return f"{have[0]}{have[1]:02d}"
    return program.version


def _update_to(found: list[Hole]) -> str:
    """The first version without any of these holes; empty when the database does not say."""

    def order(text: str) -> tuple[int, ...]:
        return (*parts(text), *(0,) * (8 - len(parts(text))))

    free = [h.high for h in found if h.high and not h.high_included]
    still = [h.high for h in found if h.high and h.high_included]
    if not free or len(free) + len(still) != len(found):
        return ""
    best = max(free, key=order)
    return best if all(order(text) < order(best) for text in still) else ""
