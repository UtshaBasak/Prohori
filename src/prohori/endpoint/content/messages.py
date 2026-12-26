# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is this message what it seems (step 59b, ADR-0109)? Offline, from its text alone.

Reads a saved e-mail (``.eml``), a web page or plain text, and looks at:

- **who sent it:** a well-known name shown next to an address that is not its own, an answer that
  would go elsewhere, and what the mail service noted about the sender;
- **its links:** each by its address (:mod:`.links`), and a link whose text names another site than
  the one it goes to;
- **its attachments** by their names: programs, also ones that look like documents;
- **its words:** haste, threats, prizes, secrecy, and asking for passwords or money. English only.

Words alone prove nothing: a real bank also writes "urgent". They are told so that you can judge.
"""

import email
import email.policy
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any

from prohori.endpoint.content import links
from prohori.endpoint.content.knownsites import HONEST, KNOWN
from prohori.endpoint.content.links import Report
from prohori.supply.findings import Finding, Level

if TYPE_CHECKING:
    from prohori.intel.store import IntelStore

MAX_CHARACTERS = 2_000_000
MAX_LINKS = 200
#: No honest line at the head of a mail is longer, but for a long list of receivers.
MAX_HEADER = 4000
#: Stands for the name of an attachment whose lines nobody can read, so that it is still seen.
UNREADABLE = "an attachment without a readable name"
_STAND_INS = {
    "content-type": f'application/octet-stream; name="{UNREADABLE}"',
    "content-disposition": f'attachment; filename="{UNREADABLE}"',
}
_ADDRESS = re.compile(r"(?:https?://|www\.)[^\s<>\"'\u201c\u201d]+", re.IGNORECASE)
_MARKDOWN = re.compile(r"\[([^\]\n]{1,300})\]\(\s*<?([^\s)>]+)")
_SITE = re.compile(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,24})(?=[/:?#\s]|$)", re.IGNORECASE)
_HEADERS = frozenset({"from", "received", "return-path", "delivered-to", "date", "subject", "to"})
PAGE_NAME = re.compile(r"\.(?:html?|shtml|svg|xhtml)$", re.IGNORECASE)
#: Tags whose text is not shown.
_UNSHOWN = frozenset({"script", "style", "head", "title", "template"})

#: What a message does to its reader, and words that do it.
_PRESSURE = {
    "haste": (
        r"urgent(?:ly)?|immediately|right away|act now|within (?:\d+|a few) (?:hours?|minutes?)",
        (
            r"(?:expires?|expiring) (?:today|soon|in \d+)|last (?:chance|warning"
            r"|reminder)|final notice"
        ),
    ),
    "a threat": (
        (
            r"(?:account|card|access|mailbox)[^.\n]{0,40}(?:suspended|blocked"
            r"|locked|closed|restricted)"
        ),
        r"(?:account|card|access|mailbox)[^.\n]{0,40}(?:terminated|disabled)|legal action|arrested",
        r"unusual (?:activity|sign-?in)|unauthori[sz]ed (?:access|transaction|payment)",
    ),
    "asking for sign-in details": (
        (
            r"(?:verify|confirm|update|validate) your (?:account|identity|password"
            r"|details|information)"
        ),
        r"(?:verify|confirm|update) your (?:payment|billing)|one-time (?:code|password)",
        r"(?:enter|send|reply with) your (?:password|pin|code|card)|(?:recovery|seed) phrase",
    ),
    "asking for money": (
        r"gift cards?|wire transfer|bitcoin|usdt|western union|processing fee|customs fee",
        r"overdue invoice|pay (?:now|immediately)",
    ),
    "a prize": (
        r"you(?:'ve| have) (?:won|been selected)|claim your (?:prize|reward|refund)",
        r"congratulations|lottery|unclaimed",
    ),
    "secrecy": (
        r"do not (?:tell|share this|discuss)|keep this (?:confidential|between us|secret)",
    ),
}
_PATTERNS = {
    kind: re.compile(rf"\b(?:{'|'.join(words)})\b", re.IGNORECASE)
    for kind, words in _PRESSURE.items()
}


@dataclass(frozen=True)
class Shown:
    """A link as the message shows it."""

    address: str
    text: str = ""


@dataclass
class MessageReport:
    """What was found in one message."""

    #: About the sender, the attachments and the words.
    findings: list[Finding] = field(default_factory=list)
    #: The links worth telling, each with its report.
    links: list[tuple[str, Report]] = field(default_factory=list)
    #: How many different links there are.
    count: int = 0

    @property
    def serious(self) -> bool:
        return any(f.serious for f in self.findings) or any(r.serious for _a, r in self.links)


class _Page(HTMLParser):
    """The links and the shown text of a page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: list[Shown] = []
        self.shown: list[str] = []
        self._unshown = 0
        self._open: list[tuple[str, list[str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: v or "" for k, v in attrs}
        if tag in _UNSHOWN:
            self._unshown += 1
        elif tag == "a" and values.get("href"):
            self._open.append((values["href"], []))
        elif tag == "area" and values.get("href"):
            self.found.append(Shown(values["href"], values.get("alt", "")))
        elif tag == "form" and values.get("action"):
            self.found.append(Shown(values["action"]))
        elif tag in {"br", "p", "div", "tr", "li"}:
            self.shown.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _UNSHOWN:
            self._unshown = max(0, self._unshown - 1)
        elif tag == "a":
            self._close()

    def handle_data(self, data: str) -> None:
        if self._unshown:
            return
        self.shown.append(data)
        if self._open:
            self._open[-1][1].append(data)

    def _close(self) -> None:
        if self._open:
            address, text = self._open.pop()
            self.found.append(Shown(address, " ".join("".join(text).split())))

    def close(self) -> None:
        super().close()
        while self._open:
            self._close()


def check(data: bytes, store: "IntelStore | None" = None) -> MessageReport:
    """What is odd about a message."""
    report = MessageReport()
    mail = _mail(data)
    if mail is None:
        texts = [data[:MAX_CHARACTERS].decode("utf-8", errors="replace")]
    else:
        report.findings += _sender(mail)
        report.findings += _attachments(mail)
        texts = [str(mail.get("Subject", "")), *_bodies(mail)]
    shown: list[Shown] = []
    words: list[str] = []
    for text in texts:
        found, plain = _read(text)
        shown += found
        words.append(plain)
    _judge_links(report, shown, store)
    report.findings += _pressure("\n".join(words))
    return report


class _Careful(email.policy.EmailPolicy):
    """Reads the lines at the head of a mail as usual, but not those made to stop the reader:
    Python needs minutes for a very long one, and gives up at one full of brackets."""

    def header_fetch_parse(self, name: str, value: str) -> Any:  # noqa: ANN401 - as in Python
        stand_in = _STAND_INS.get(name.lower())
        if stand_in is not None and len(value) > MAX_HEADER:
            return super().header_fetch_parse(name, stand_in)  # its name may stand at the end
        value = str(value)[:MAX_HEADER]
        try:
            return super().header_fetch_parse(name, value)
        except (RecursionError, ValueError, IndexError, AttributeError, TypeError):
            if stand_in is not None:
                return super().header_fetch_parse(name, stand_in)
            return super().header_fetch_parse("Subject", value)


def read_mail(data: bytes) -> EmailMessage | None:
    """A saved mail, whatever its author did to its lines."""
    message = email.message_from_bytes(data, policy=_Careful())
    return message if isinstance(message, EmailMessage) else None


def address_of(line: object) -> tuple[str, str]:
    """The shown name and the address in a line such as ``From``. Older Pythons give up at one
    full of brackets; then the line itself is the name."""
    text = " ".join(str(line).split())
    try:
        return parseaddr(text)
    except RecursionError:
        return text, ""


def _mail(data: bytes) -> EmailMessage | None:
    """The message, when the data is a saved e-mail."""
    start = data[:4096].decode("latin-1").lstrip("\ufeff\u00ef\u00bb\u00bf\r\n")
    names = {n.lower() for n in re.findall(r"^([\w-]+):", start, re.MULTILINE)}
    if len(names & _HEADERS) < 2:
        return None
    if not re.match(r"[\w-]+:|From ", start):
        return None
    return read_mail(data)  # in full: a large attachment may stand before the text


def _bodies(mail: EmailMessage) -> Iterator[str]:
    for part in mail.walk():
        if part.get_content_maintype() != "text" or part.is_attachment():
            continue
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            try:
                text = payload.decode(part.get_content_charset("utf-8"), errors="replace")
            except LookupError:  # a character set that does not exist
                text = payload.decode("utf-8", errors="replace")
            yield text[:MAX_CHARACTERS]


def _read(text: str) -> tuple[list[Shown], str]:
    """The links of a text or page, and its shown words."""
    if re.search(r"<(?:a|html|body|table|div|form)\b", text, re.IGNORECASE):
        page = _Page()
        page.feed(text)
        page.close()
        found, plain = page.found, "".join(page.shown)
    else:
        found = [Shown(a, t.strip()) for t, a in _MARKDOWN.findall(text)]
        plain = _MARKDOWN.sub(r"\1 ", text)
    found += [Shown(a.rstrip(".,;:!?)]}>*_")) for a in _ADDRESS.findall(plain)]
    return found, plain


def _judge_links(report: MessageReport, shown: list[Shown], store: "IntelStore | None") -> None:
    unique: dict[str, list[str]] = {}
    for link in shown:
        address = link.address.strip()
        if address and not address.startswith("#"):
            unique.setdefault(address, []).append(link.text)
    report.count = len(unique)
    too_long = 0
    for address, texts in list(unique.items())[:MAX_LINKS]:
        try:
            judged = links.check(address, store)
        except links.TooLongError:
            too_long += 1
            continue
        except links.LinkError:
            continue
        for text in dict.fromkeys(texts):
            other = _names_other(text, judged)
            if other is not None:
                judged.findings.insert(0, other)
                break
        if judged.findings:
            report.links.append((address, judged))
    report.links.sort(key=lambda entry: not entry[1].serious)
    if too_long:
        reason = "a link in it is longer than any honest one, and was not looked at"
        report.findings.append(Finding(Level.MEDIUM, "long-link", reason))
    if len(unique) > MAX_LINKS:
        reason = f"only the first {MAX_LINKS} of its {len(unique)} links were looked at"
        report.findings.append(Finding(Level.INFO, "many-links", reason))


def _names_other(text: str, judged: Report) -> Finding | None:
    """A link whose text names another site than the one it goes to."""
    named = _SITE.match(text.strip())
    if named is None or not judged.host:
        return None
    try:
        shown = links.check(named.group(1)).site
    except links.LinkError:
        return None
    if shown == judged.site:
        return None
    known = shown in KNOWN and judged.site not in KNOWN
    reason = f"its text says {shown}, but it goes to {judged.site}"
    if not known:
        reason += " (newsletters do this too, to count clicks)"
    return Finding(Level.HIGH if known else Level.INFO, "shows-other", reason, judged.host)


def _sender(mail: EmailMessage) -> Iterator[Finding]:
    name, address = address_of(mail.get("From", ""))
    domain = address.rpartition("@")[2].lower()
    if not domain:
        return
    try:
        judged = links.check(f"https://{domain}")
    except links.LinkError:
        yield Finding(Level.MEDIUM, "sender", "its sender's address cannot be read", address[:200])
        return
    for finding in judged.findings:
        if finding.serious:
            reason = f"its sender's address ({judged.host}): {finding.reason}"
            yield Finding(finding.level, "sender", reason, address[:200])
    yield from _shown_name(name, judged)
    answer = address_of(mail.get("Reply-To", ""))[1].rpartition("@")[2].lower()
    if answer and links.site_of(answer) != judged.site:
        reason = f"it came from {judged.site}, but an answer goes to {links.site_of(answer)}"
        yield Finding(Level.INFO, "reply-to", reason, answer[:200])
    noted = str(mail.get("Authentication-Results", ""))
    failed = re.search(r"\b(dmarc|spf|dkim)=(?:fail|permerror)\b", noted, re.IGNORECASE)
    if failed:
        level = Level.HIGH if failed.group(1).lower() == "dmarc" else Level.MEDIUM
        reason = f"your mail service could not confirm its sender ({failed.group().lower()})"
        yield Finding(level, "not-confirmed", reason, address[:200])


def _shown_name(name: str, judged: Report) -> Iterator[Finding]:
    """A well-known name, or another address, shown in place of the sender's own."""
    if judged.site in KNOWN or judged.site in HONEST:
        return
    other = re.search(r"@((?:[\w-]+\.)+[a-z]{2,24})\b", name, re.IGNORECASE)
    if other and links.site_of(other.group(1).lower()) != judged.site:
        reason = f"it shows an address at {other.group(1)}, but came from {judged.site}"
        yield Finding(Level.HIGH, "sender", reason, judged.host)
        return
    words = [w.lower() for w in re.findall(r"[^\W_]+", name)]
    own = judged.site.split(".")[0]
    for known, site in links.known_names().items():
        if known in words and known != own:
            reason = f"it calls itself {name[:80]}, but came from {judged.site} and not {site}"
            yield Finding(Level.MEDIUM, "sender", reason, judged.host)
            return


def _attachments(mail: EmailMessage) -> Iterator[Finding]:
    for part in mail.walk():
        name = part.get_filename()
        if not name:
            continue
        found = links.file_finding(name)
        if found is not None:
            level = Level.HIGH if found.kind != "disk-image" else Level.MEDIUM
            reason = f"its attachment {name[:120]}: {found.reason}"
            yield Finding(level, "attachment", reason, name[:200])
        elif PAGE_NAME.search(name):
            reason = f"its attachment {name[:120]} is a web page, which can copy a sign-in page"
            yield Finding(Level.MEDIUM, "attachment", reason, name[:200])


def _pressure(text: str) -> Iterator[Finding]:
    found = []
    for kind, pattern in _PATTERNS.items():
        match = pattern.search(text)
        if match:
            found.append((kind, " ".join(match.group().split())[:80]))
    level = Level.MEDIUM if len(found) > 1 else Level.INFO
    for kind, words in found:
        yield Finding(level, "pressure", f'its words: {kind} ("{words}")')
