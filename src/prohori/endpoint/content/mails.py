# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Who really sent this mail, and what hangs on it (step 87b, ADR-0171)? Offline.

:mod:`.messages` judges the sender's name, the links and the words. A saved mail says more: which
server handed it to your mail service, and whether that service could confirm the sender. And its
attachments are looked into like any file (:mod:`.files`). Nothing is opened, saved or sent.

The lines a mail carries about its way can be made up, except those your own mail service wrote:
they stand on top. So only the topmost of each kind counts.
"""

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from email.message import Message
from typing import TYPE_CHECKING

from prohori.endpoint.content import files, links, messages
from prohori.endpoint.content.files import FileError
from prohori.endpoint.content.messages import MessageReport
from prohori.supply.findings import Finding, Level

if TYPE_CHECKING:
    from prohori.intel.store import IntelStore

OUTLOOK = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAX_ATTACHMENTS = 50
#: Of so many more the names are judged.
MAX_NAMES = 2000
_FROM = re.compile(r"\bfrom\s+(\S{1,255})(?:\s+\((.{0,300}?)\))?", re.IGNORECASE | re.DOTALL)
_ADDRESS = re.compile(r"\[(?:IPv6:)?([0-9a-f.:]{3,45})\]", re.IGNORECASE)
_NOTED = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", re.IGNORECASE)
_SIGNER = re.compile(r"\bheader\.(?:d|i)=@?([\w.-]+)", re.IGNORECASE)


class MailError(ValueError):
    """This is no mail Prohori can read, in words for the user."""


@dataclass(frozen=True)
class Attachment:
    name: str
    size: int
    findings: tuple[Finding, ...]
    inside: tuple[str, ...] = ()


@dataclass
class MailReport:
    shown: str = ""
    address: str = ""
    subject: str = ""
    #: The server that handed the mail to your mail service, and its address.
    came_from: str = ""
    came_address: str = ""
    #: What your mail service noted: ``spf``, ``dkim`` and ``dmarc``.
    noted: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    message: MessageReport = field(default_factory=MessageReport)
    attachments: list[Attachment] = field(default_factory=list)

    @property
    def serious(self) -> bool:
        hung = any(f.serious for a in self.attachments for f in a.findings)
        return hung or self.message.serious or any(f.serious for f in self.findings)


def check(data: bytes, store: "IntelStore | None" = None) -> MailReport:
    """What is known about a saved mail. Raises :class:`MailError`."""
    if data.startswith(OUTLOOK):
        msg = "this is Outlook's own format; in Outlook choose Save as and the type .eml or text"
        raise MailError(msg)
    try:
        return _checked(data, store)
    except RecursionError:
        msg = "its parts lie in each other deeper than any mail program puts them"
        raise MailError(msg) from None


def _checked(data: bytes, store: "IntelStore | None") -> MailReport:
    mail = messages.read_mail(data)
    if mail is None or not (_header(mail, "From") or mail.get("Received")):
        msg = "this is no saved mail (.eml)"
        raise MailError(msg)
    name, address = messages.address_of(_header(mail, "From"))
    report = MailReport(name[:200], address[:200], _header(mail, "Subject")[:300])
    report.came_from, report.came_address = _way(mail)
    report.noted = _notes(mail)
    report.findings += _judge_sender(mail, report)
    report.message = messages.check(data, store)
    # The attachments are looked into below, which says more than their names.
    report.message.findings = [f for f in report.message.findings if f.kind != "attachment"]
    report.attachments = list(_attachments(mail))
    return report


def _header(mail: Message, name: str) -> str:
    return " ".join(str(mail.get(name, "")).split())


def _way(mail: Message) -> tuple[str, str]:
    """The last server outside your mail service: the topmost line that names a public address."""
    for line in mail.get_all("Received") or []:
        found = _FROM.search(str(line))
        if found is None:
            continue
        for text in _ADDRESS.findall(found.group(2) or "") + _ADDRESS.findall(found.group(1)):
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                continue
            if address.is_global:
                return found.group(1).strip("[]()").lower()[:200], str(address)
    return "", ""


def _notes(mail: Message) -> dict[str, str]:
    top = str(mail.get("Authentication-Results", ""))
    noted: dict[str, str] = {}
    for kind, result in _NOTED.findall(top):
        noted.setdefault(kind.lower(), result.lower())
    signer = _SIGNER.search(top)
    if signer and noted.get("dkim") == "pass":
        noted["signed_by"] = signer.group(1).lower()
    return noted


def _judge_sender(mail: Message, report: MailReport) -> Iterator[Finding]:
    several = len(mail.get_all("From") or [])
    if several > 1:
        yield Finding(
            Level.HIGH, "sender", f"it names {several} senders; mail services show only one"
        )
    domain = report.address.rpartition("@")[2].lower()
    noted = report.noted
    if not noted:
        reason = (
            "it holds no note of your mail service about who sent it; the sender is only claimed"
        )
        yield Finding(Level.INFO, "not-confirmed", reason, domain)
    elif "pass" not in {noted.get("dmarc"), noted.get("dkim"), noted.get("spf")}:
        reason = "your mail service could confirm nothing about its sender"
        yield Finding(Level.MEDIUM, "not-confirmed", reason, domain)
    signer = noted.get("signed_by", "")
    other = bool(signer and domain) and links.site_of(signer) != links.site_of(domain)
    if other and noted.get("dmarc") != "pass":
        reason = f"it is signed by {signer}, not by {domain}"
        yield Finding(Level.INFO, "other-signer", reason, signer)


def _attachments(mail: Message) -> Iterator[Attachment]:
    count = 0
    for part in mail.walk():
        name = _filename(part)
        inner = part.get_content_type() == "message/rfc822" and part is not mail
        if part.is_multipart() and not inner:
            continue
        if not name and not inner:
            continue
        count += 1
        if count == MAX_ATTACHMENTS + 1:
            reason = f"after the first {MAX_ATTACHMENTS} only the names were looked at"
            yield Attachment("more attachments", 0, (Finding(Level.MEDIUM, "many", reason),))
        if count > MAX_ATTACHMENTS + MAX_NAMES:
            return
        if count > MAX_ATTACHMENTS:
            judged = links.file_finding(name)
            if judged is not None:
                yield Attachment(name[:200], 0, (judged,))
            continue
        if inner:
            note = Finding(Level.INFO, "mail-inside", "another mail; save it and check it as well")
            yield Attachment(name or "a mail", 0, (note,))
            continue
        payload = part.get_payload(decode=True)
        data = payload if isinstance(payload, bytes) else b""
        try:
            found = files.look(name, data)
        except FileError as error:
            note = Finding(Level.MEDIUM, "too-large", str(error))
            yield Attachment(name[:200], len(data), (note,))
            continue
        told = list(found.findings)
        if name == messages.UNREADABLE:
            reason = "its name is written so that it cannot be read; honest mail programs do not"
            told.append(Finding(Level.MEDIUM, "unreadable-name", reason))
        if messages.PAGE_NAME.search(name) and not found.serious:
            reason = "a web page as an attachment, which can copy a sign-in page"
            told.append(Finding(Level.MEDIUM, "page", reason))
        yield Attachment(name[:200], len(data), tuple(told), tuple(found.inside[:200]))


def _filename(part: Message) -> str:
    try:
        return str(part.get_filename() or "")
    except (ValueError, IndexError, AttributeError, TypeError, LookupError):
        return messages.UNREADABLE
