# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Made-up mails for ``prohori mail check`` (step 87b), built in memory. Example names only."""

from dataclasses import dataclass
from email.message import EmailMessage

from tests.unit.endpoint.file_samples import JPG, TEXT, office, pdf, program, zipped

#: The line the receiver's own mail service puts on top.
OURS = "from mail.sender.example (mail.sender.example [8.8.8.8]) by mx.example.net; Fri, 25 Dec"
GOOD = "mx.example.net; spf=pass smtp.mailfrom=x; dkim=pass header.d={0}; dmarc=pass"


@dataclass(frozen=True)
class MailSample:
    name: str
    data: bytes
    bad: bool


def mail(
    sender: str = "Amina <amina@example.org>",
    subject: str = "Minutes of our meeting",
    text: str = "Dear all, please find the minutes below. Best regards, Amina",
    *,
    noted: str | None = None,
    html: str = "",
    files: tuple[tuple[str, bytes], ...] = (),
    more: tuple[tuple[str, str], ...] = (),
) -> bytes:
    made = EmailMessage()
    domain = sender.rpartition("@")[2].strip(">")
    made["Received"] = OURS
    if noted is None:
        noted = GOOD.format(domain)
    if noted:
        made["Authentication-Results"] = noted
    made["From"], made["To"], made["Subject"] = sender, "me@example.net", subject
    for name, value in more:
        made[name] = value
    made.set_content(text)
    if html:
        made.add_alternative(html, subtype="html")
    for name, data in files:
        made.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return made.as_bytes()


def _bad() -> list[MailSample]:
    press = "Your account will be suspended within 24 hours. Verify your account immediately."
    link = '<html><a href="https://login.files.example/a">https://www.paypal.com</a></html>'
    failed = "mx.example.net; spf=fail smtp.mailfrom=x; dkim=none; dmarc=fail"
    nothing = "mx.example.net; spf=softfail smtp.mailfrom=x; dkim=none"
    run = program()
    made = {
        "a program": mail(files=(("invoice.pdf.exe", run),)),
        "a program in an archive": mail(files=(("scan.zip", zipped({"scan.scr": run})),)),
        "a locked archive": mail(files=(("scan.zip", zipped({"a.exe": run}, locked=True)),)),
        "macros": mail(files=(("letter.docm", office(macros=b"x")),)),
        "a page as attachment": mail(files=(("voice.html", b"<html><body>Hi</body></html>"),)),
        "a pdf that starts something": mail(files=(("a.pdf", pdf("/S /Laun" + "ch")),)),
        "another picture": mail(files=(("photo.jpg", run),)),
        "sender not confirmed": mail(noted=failed),
        "nothing confirmed": mail(noted=nothing),
        "a name not its own": mail("PayPal Service <help@files.example>"),
        "an address as name": mail('"boss@example.org" <x@files.example>'),
        "a link that lies": mail(html=link),
        "pressure": mail("Bank <a@files.example>", "Last warning", press),
        "two senders": mail().replace(b"To: me", b"From: Boss <boss@example.org>\nTo: me"),
    }
    return [MailSample(name, data, bad=True) for name, data in made.items()]


def _good() -> list[MailSample]:
    page = '<html><body><p>Hello</p><a href="https://www.example.org/news">News</a></body></html>'
    signed = "mx.example.net; spf=pass; dkim=pass header.d=sender.example; dmarc=pass"
    made = {
        "a plain mail": mail(),
        "with a picture": mail(files=(("photo.jpg", JPG),)),
        "with papers": mail(files=(("plan.docx", office()), ("plan.pdf", pdf("/Pages 2 0 R")))),
        "with an archive": mail(files=(("papers.zip", zipped({"a.txt": TEXT, "b.jpg": JPG})),)),
        "a newsletter": mail("News <news@example.org>", html=page),
        "sent by a service": mail(noted=signed),
        "without notes": mail(noted=""),
        "one word that presses": mail(text="This is urgent, please answer today. Thanks, Amina"),
        "an answer elsewhere": mail(more=(("Reply-To", "team@example.com"),)),
        "in another language": mail(subject="Protokoll", text="Liebe Gruesse und bis bald, Amina"),
    }
    return [MailSample(name, data, bad=False) for name, data in made.items()]


def mail_samples() -> list[MailSample]:
    return [*_bad(), *_good()]
