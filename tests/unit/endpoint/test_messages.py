# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is this message what it seems (step 59b): made-up messages, their sender, links, attachments
and words; and the command. Nothing is opened or sent."""

import json
from email.message import EmailMessage
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.content import messages

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def mail(
    sender: str, text: str = "Hello", page: str = "", files: tuple[str, ...] = (), **more: str
) -> bytes:
    made = EmailMessage()
    made["From"] = sender
    made["To"] = "you@example.com"
    made["Subject"] = "Hello"
    for name, value in more.items():
        made[name.replace("_", "-")] = value
    made.set_content(text)
    if page:
        made.add_alternative(page, subtype="html")
    for name in files:
        made.add_attachment(b"x", maintype="application", subtype="octet-stream", filename=name)
    return made.as_bytes()


def kinds(data: bytes) -> set[tuple[str, str]]:
    report = messages.check(data)
    found = [*report.findings, *(f for _a, r in report.links for f in r.findings)]
    return {(f.kind, f.level.value) for f in found}


def test_a_message_that_imitates_a_known_site() -> None:
    page = (
        "<html><body><p>Your account will be suspended within 24 hours.</p>"
        "<a href='https://paypal.com.secure-login.example/x'>https://www.paypal.com/signin</a>"
        "</body></html>"
    )
    found = kinds(mail("PayPal Service <service@secure-login.example>", page=page))
    assert ("sender", "medium") in found
    assert ("shows-other", "high") in found
    assert ("name-inside", "high") in found
    assert ("pressure", "medium") in found


def test_ordinary_mail_is_left_alone() -> None:
    page = (
        "<html><head><title>x</title><style>a{}</style></head><body>"
        "<a href='https://www.paypal.com/activity'>paypal.com</a> <a href='#top'>Top</a>"
        "<a href='mailto:help@example.com'>Write to us</a></body></html>"
    )
    report = messages.check(mail("PayPal <service@paypal.com>", page=page))
    assert (report.findings, report.links) == ([], [])
    assert report.count == 2
    assert not report.serious
    assert messages.check(mail("Rahim <rahim@example.com>")).findings == []


@pytest.mark.parametrize(
    ("sender", "level", "words"),
    [
        ("service@paypa1.com", "high", "looks the same as paypal.com"),
        ("service@paypa1.com.secure-login.example", "high", "starts like paypal.com"),
        ('"service@paypal.com" <x@other.example>', "high", "shows an address at paypal.com"),
        ("Microsoft account team <x@other.example>", "medium", "and not microsoft.com"),
    ],
)
def test_senders(sender: str, level: str, words: str) -> None:
    raw = f"From: {sender}\r\nTo: you@example.com\r\nSubject: x\r\n\r\nHello\r\n".encode()
    found = [f for f in messages.check(raw).findings if f.kind == "sender"]
    assert any(f.level.value == level and words in f.reason for f in found), found


def test_answers_and_the_mail_services_note() -> None:
    data = mail(
        "Shop <news@shop.example>",
        Reply_To="other@elsewhere.example",
        Authentication_Results="mx.example.com; spf=pass; dmarc=fail header.from=shop.example",
    )
    assert {("reply-to", "info"), ("not-confirmed", "high")} <= kinds(data)
    assert kinds(mail("Shop <a@mail.shop.example>", Reply_To="b@shop.example")) == set()


def test_attachments_by_name() -> None:
    names = ("Invoice.pdf.exe", "setup.msi", "disk.iso", "page.html", "photo.jpg")
    report = messages.check(mail("a@example.com", files=names))
    found = {f.subject: f.level.value for f in report.findings if f.kind == "attachment"}
    assert found == {
        "Invoice.pdf.exe": "high",
        "setup.msi": "high",
        "disk.iso": "medium",
        "page.html": "medium",
    }


def one(address: str, text: str) -> set[tuple[str, str]]:
    return kinds(f"<html><a href='{address}'>{text}</a></html>".encode())


def test_link_texts() -> None:
    assert one("https://click.mailer.example/1", "www.shop.example") == {("shows-other", "info")}
    assert one("https://other.example/", "github.com/o/r") == {("shows-other", "high")}
    assert one("https://github.com/o/r", "www.github.com") == set()
    assert one("https://other.example/", "Read more") == set()


def test_plain_text_and_markdown() -> None:
    text = "See https://paypa1.com/x, or [github.com](https://other.example/a) (www.example.com)."
    report = messages.check(text.encode())
    assert report.count == 3
    assert {r.host for _a, r in report.links} == {"paypa1.com", "other.example"}
    unclosed = "<html><form action='https://paypa1.com/post'><a href='https://goggle.com'>x"
    found = messages.check(unclosed.encode()).links
    assert {r.host for _a, r in found} == {"paypa1.com", "goggle.com"}


def test_an_imitated_site_in_front_of_another() -> None:
    """Told of the link itself, also where no text beside it names the real site."""
    address = "http://paypa1.com.secure-login.example/confirm"
    page = f"<html><body><a href='{address}'>Confirm</a></body></html>"
    for data in (f"See {address}".encode(), mail("Rahim <rahim@example.com>", page=page)):
        ((_address, judged),) = messages.check(data).links
        assert judged.serious
        reason = "it starts like paypal.com, but the site is secure-login.example"
        assert reason in [f.reason for f in judged.findings]


def test_words_alone_are_only_told() -> None:
    assert kinds(b"This is urgent, please call me.") == {("pressure", "info")}
    both = b"Congratulations! Please pay now."
    assert kinds(both) == {("pressure", "medium")}
    assert kinds(b"The build failed again; I will look at it tomorrow.") == set()


def test_many_links_are_said() -> None:
    text = " ".join(f"https://example.com/{n}" for n in range(messages.MAX_LINKS + 5))
    report = messages.check(text.encode())
    assert report.count == messages.MAX_LINKS + 5
    assert [f.kind for f in report.findings] == ["many-links"]


def test_odd_mails_are_read() -> None:
    odd = (
        b"From: a@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/plain; charset=no-such-set\r\n\r\nhttps://paypa1.com\r\n"
    )
    assert ("look-alike", "high") in kinds(odd)
    assert kinds(b"Note: no mail\nFrom: here on\n") == set()


@given(st.binary(max_size=400))
def test_no_bytes_break_the_check(data: bytes) -> None:
    messages.check(data)
    messages.check(b"From: a@example.com\r\nSubject: x\r\n\r\n" + data)
    messages.check(b"From: " + data + b"\r\nSubject: x\r\nDate: x\r\n\r\nx")
    messages.check(b"<html><a href='" + data + b"'>x</a>")


def test_the_command(tmp_path: Path) -> None:
    empty = ["--dir", str(tmp_path / "none")]
    bad = tmp_path / "bad.eml"
    bad.write_bytes(mail("a@example.com", "https://paypa1.com https://bit.ly/x"))
    done = runner.invoke(app, ["url", "message", str(bad), *empty])
    assert done.exit_code == ExitCode.ALERTS_FOUND
    assert "bad.eml: 2 links" in done.output
    assert "goes to paypa1.com" in done.output
    assert "1 link with a small remark" in done.output
    fine = runner.invoke(app, ["url", "message", "-", *empty], input="Hello")
    assert fine.exit_code == 0
    assert "does not mean that it is safe" in fine.output
    shown = runner.invoke(app, ["url", "message", str(bad), "-f", "json", *empty])
    assert len(json.loads(shown.stdout)["messages"][0]["odd_links"]) == 2
    missing = runner.invoke(app, ["url", "message", str(tmp_path / "no.eml"), *empty])
    assert missing.exit_code == ExitCode.USAGE


def test_an_address_no_reader_can_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """Python 3.11 gives up at a line full of brackets."""

    def give_up(_line: str) -> tuple[str, str]:
        raise RecursionError

    monkeypatch.setattr(messages, "parseaddr", give_up)
    assert messages.address_of("((\n (") == ("(( (", "")
