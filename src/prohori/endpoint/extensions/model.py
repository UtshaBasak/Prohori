# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A browser extension as Prohori sees it, and what its permissions mean in plain words."""

from dataclasses import dataclass, field
from enum import StrEnum


class Risk(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return (Risk.LOW, Risk.MEDIUM, Risk.HIGH).index(self)


class Source(StrEnum):
    STORE = "store"
    #: Put there by a policy: an employer's, or a program with administrator rights.
    POLICY = "policy"
    #: Put there by another program on the PC.
    PROGRAM = "program"
    #: Loaded from a folder in developer mode.
    FOLDER = "folder"
    UNKNOWN = "unknown"


SOURCE_WORDS = {
    Source.STORE: "from the browser's store",
    Source.POLICY: "installed by a policy",
    Source.PROGRAM: "installed by another program",
    Source.FOLDER: "loaded from a folder (developer mode)",
    Source.UNKNOWN: "from an unknown place",
}

#: Permissions worth telling: the risk, and what the extension can do with it. The service keeps
#: only the ones listed here that are not low (``extensionwatch.seen``): after an addition, it has
#: to learn them for the extensions it knows before it alerts on them.
PERMISSIONS: dict[str, tuple[Risk, str]] = {
    "debugger": (Risk.HIGH, "control every tab like a developer tool, passwords included"),
    "nativeMessaging": (Risk.HIGH, "talk to programs on this PC"),
    "proxy": (Risk.HIGH, "send all your web traffic through another computer"),
    "cookies": (Risk.HIGH, "read sign-in cookies, which can let someone into your accounts"),
    "webRequest": (Risk.MEDIUM, "watch the addresses and forms you send"),
    "webRequestBlocking": (Risk.MEDIUM, "change or stop what pages load"),
    "declarativeNetRequest": (Risk.LOW, "block or redirect page requests by fixed rules"),
    "management": (Risk.MEDIUM, "switch other extensions on and off"),
    "history": (Risk.MEDIUM, "read the list of pages you visited"),
    "browsingData": (Risk.MEDIUM, "delete your browsing data"),
    "clipboardRead": (Risk.MEDIUM, "read what you copy"),
    "desktopCapture": (Risk.MEDIUM, "record your screen after asking"),
    "tabCapture": (Risk.MEDIUM, "record a tab's picture and sound"),
    "pageCapture": (Risk.MEDIUM, "save whole pages"),
    "privacy": (Risk.MEDIUM, "change the browser's privacy settings"),
    "contentSettings": (Risk.MEDIUM, "change which sites may use scripts, camera and the like"),
    "downloads": (Risk.MEDIUM, "start and open downloads"),
    "bookmarks": (Risk.LOW, "read and change your bookmarks"),
    "geolocation": (Risk.LOW, "know where you are"),
    "tabs": (Risk.LOW, "see the address and title of every tab"),
    "scripting": (Risk.LOW, "run its code in the sites it may access"),
}
_ALL_SITES = frozenset(
    {"<all_urls>", "file:///*"}
    | {f"{scheme}://*/{path}" for scheme in ("*", "http", "https") for path in ("", "*")}
)
ALL_SITES = "all sites"


@dataclass(frozen=True)
class Extension:
    browser: str
    profile: str
    id: str
    name: str
    version: str
    enabled: bool = True
    source: Source = Source.UNKNOWN
    permissions: frozenset[str] = field(default_factory=frozenset)
    #: Sites it may read and change, as patterns; :data:`ALL_SITES` when that is every one.
    sites: frozenset[str] = field(default_factory=frozenset)
    update_url: str = ""

    @property
    def key(self) -> str:
        return f"{self.browser}/{self.profile}/{self.id}"

    @property
    def updates_from_store(self) -> bool:
        return store_address(self.update_url)

    @property
    def origin(self) -> str:
        """Where it came from, in words."""
        words = SOURCE_WORDS[self.source]
        added = self.source in (Source.PROGRAM, Source.POLICY)
        return (
            f"{words}, through the browser's store" if added and self.updates_from_store else words
        )

    @property
    def all_sites(self) -> bool:
        return ALL_SITES in self.sites

    @property
    def abilities(self) -> list[tuple[Risk, str]]:
        """What it can do, in plain words, the most serious first."""
        found = [PERMISSIONS[p] for p in self.permissions if p in PERMISSIONS]
        if self.all_sites:
            found.append((Risk.MEDIUM, "read and change everything on every site you visit"))
        elif self.sites:
            count = len(self.sites)
            words = f"read and change pages on {count} site{'s' * (count != 1)}"
            found.append((Risk.LOW, words))
        return sorted(set(found), key=lambda f: (-f[0].rank, f[1]))

    @property
    def risk(self) -> Risk:
        """How much harm it could do if it, or an update of it, were malicious."""
        outside = self.source is not Source.STORE and not self.updates_from_store
        if outside and (self.all_sites or self._serious):
            return Risk.HIGH
        # Reading cookies matters where it may also reach the sites.
        serious = self._serious - ({"cookies"} if not self.sites else set())
        if serious and (self.all_sites or serious - {"cookies"}):
            return Risk.HIGH
        if self.all_sites or any(r is Risk.MEDIUM for r, _ in self.abilities) or self._serious:
            return Risk.MEDIUM
        return Risk.LOW

    @property
    def _serious(self) -> set[str]:
        return {p for p in self.permissions if p in PERMISSIONS and PERMISSIONS[p][0] is Risk.HIGH}


_STORES = ("clients2.google.com", "edge.microsoft.com", "addons.mozilla.org")


def store_address(url: str) -> bool:
    return any(f"//{host}/" in f"{url}/" for host in _STORES)


def sites(patterns: list[str]) -> frozenset[str]:
    """Host patterns, with every way to say "all sites" made one."""
    if any(p in _ALL_SITES for p in patterns):
        return frozenset({ALL_SITES})
    return frozenset(patterns)


def split(entries: object) -> tuple[list[str], list[str]]:
    """A manifest's permissions, told apart from the host patterns old manifests mix in."""
    names: list[str] = []
    hosts: list[str] = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, str):
            (hosts if "://" in entry or entry == "<all_urls>" else names).append(entry)
    return names, hosts
