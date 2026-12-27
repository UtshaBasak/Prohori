# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori mail check`` and ``prohori secrets scan`` on made-up mails and keys (step 87b)."""

import json
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.endpoint.content import lying, mails
from prohori.endpoint.content.lying import is_synced, scan
from prohori.endpoint.content.mails import MailError, check
from prohori.endpoint.content.messages import UNREADABLE
from prohori.endpoint.guard import dlp
from prohori.supply.findings import Level
from tests.unit.endpoint.file_samples import office, program, zipped
from tests.unit.endpoint.mail_samples import MailSample, mail, mail_samples
from tests.unit.endpoint.test_guard_dlp import FAKES

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
SAMPLES = mail_samples()

# ---------------------------------------------------------------------- mails


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s.name)
def test_each_mail(sample: MailSample) -> None:
    report = check(sample.data)
    assert report.serious is sample.bad, (report.findings, report.message, report.attachments)


@pytest.mark.parametrize("name", ["From", "Subject", "Content-Type", "Authentication-Results"])
@pytest.mark.parametrize("piece", [b"((", b"a.", b"[a](", b"<", b"a@"])
def test_a_line_made_to_stop_the_reader(name: str, piece: bytes) -> None:
    """Python's reader took minutes for such a line, or gave up."""
    began = time.monotonic()
    first = b"" if name == "From" else b"From: a@example.org\n"
    line = name.encode() + b": " + piece * (200_000 // len(piece))
    check(b"Received: by mx.example.org\n" + first + line + b"\n\nHello")
    assert time.monotonic() - began < 15


@pytest.mark.parametrize("line", [b"attachment; x=" + b"a" * 5000, b"((" * 2000])
def test_an_attachment_cannot_hide_behind_its_line(line: bytes) -> None:
    raw = (
        b"From: a@example.org\nTo: b@example.org\nSubject: x\nMIME-Version: 1.0\n"
        b"Content-Type: multipart/mixed; boundary=zz\n\n--zz\n"
        b"Content-Disposition: " + line + b'; filename="a.bin"\n\n' + program() + b"\n--zz--\n"
    )
    (found,) = check(raw).attachments
    assert found.name == UNREADABLE
    assert "unreadable-name" in {f.kind for f in found.findings}


def test_where_a_mail_came_from() -> None:
    made = mail(more=(("Received", "from evil (made.up [1.1.1.1]) by nobody"),))
    report = check(made)
    assert (report.came_from, report.came_address) == ("mail.sender.example", "8.8.8.8")
    assert (report.shown, report.address) == ("Amina", "amina@example.org")
    assert report.noted == {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass",
        "signed_by": "example.org",
    }
    inner = mail().replace(b"8.8.8.8", b"10.0.0.7")
    assert check(inner).came_address == ""
    other = "mx.example.net; spf=pass; dkim=pass header.d=elsewhere.example; dmarc=none"
    assert [f.kind for f in check(mail(noted=other)).findings] == ["other-signer"]


def test_a_link_with_an_imitated_site_in_front(tmp_path: Path) -> None:
    saved = tmp_path / "parcel.eml"
    head = b"From: a@example.org\nTo: b@example.org\nSubject: x\n\n"
    saved.write_bytes(head + b"See http://paypa1.com.secure-login.example/confirm\n")
    done = runner.invoke(app, ["mail", "check", str(saved), "--dir", str(tmp_path / "none")])
    assert "it starts like paypal.com, but the site is secure-login.example" in done.output
    assert check(saved.read_bytes()).serious


def test_attachments_are_looked_into() -> None:
    files = (("scan.zip", zipped({"letter.scr": program()})), ("a.txt", b"hello"))
    first, second = check(mail(files=files)).attachments
    assert first.inside == ("letter.scr",)
    assert {f.subject for f in first.findings} == {"letter.scr"}
    assert (second.name, second.size, second.findings) == ("a.txt", 5, ())


def test_a_mail_in_a_mail_and_very_many_attachments(monkeypatch: pytest.MonkeyPatch) -> None:
    from email.message import EmailMessage

    outer = EmailMessage()
    outer["From"], outer["Subject"] = "Amina <amina@example.org>", "Fwd"
    outer.set_content("see below")
    outer.add_attachment(EmailMessage())
    (inside,) = check(outer.as_bytes()).attachments
    assert [f.kind for f in inside.findings] == ["mail-inside"]
    monkeypatch.setattr(mails, "MAX_ATTACHMENTS", 2)
    many = check(mail(files=tuple((f"{n}.txt", b"x") for n in range(5)))).attachments
    assert [a.name for a in many] == ["0.txt", "1.txt", "more attachments"]


@pytest.mark.parametrize(
    ("data", "words"),
    [
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600, "Outlook's own format"),
        (b"Hello, how are you?", "no saved mail"),
        (b"", "no saved mail"),
    ],
)
def test_what_is_no_mail(data: bytes, words: str) -> None:
    with pytest.raises(MailError, match=words):
        check(data)


def test_broken_mails_never_raise() -> None:
    whole = mail(files=(("a.zip", zipped({"a.txt": b"x"})),))
    for cut in range(60, len(whole), 97):
        check(whole[:cut])
    check(b"From: \xff\xfe<@@>\r\nReceived: from [::::] ([999.1.1.1])\r\nTo: ;;;\r\n\r\n\xff")
    odd = b'From: a@example.org\nContent-Type: a/b; name="=?x?q?=ff?="\n'
    check(odd + b"Content-Disposition: attachment; filename*=bad''%ZZ\n\nx")


def test_the_mail_command(tmp_path: Path) -> None:
    good, bad = tmp_path / "good.eml", tmp_path / "bad.eml"
    good.write_bytes(mail())
    bad.write_bytes(mail(files=(("scan.zip", zipped({"scan.scr": b"nothing"})),)))
    result = runner.invoke(app, ["mail", "check", str(good)])
    assert result.exit_code == 0, result.output
    assert "came from  mail.sender.example [8.8.8.8]" in result.output
    assert "spf confirmed, dkim confirmed, dmarc confirmed" in result.output
    assert "does not mean that it is honest" in result.output
    result = runner.invoke(app, ["mail", "check", str(bad)])
    assert result.exit_code == 3
    assert "attachment scan.zip" in result.output
    assert "scan.scr: a program (.scr)" in result.output
    data = json.loads(runner.invoke(app, ["mail", "check", str(bad), "-f", "json"]).stdout)
    assert data["mails"][0]["attachments"][0]["inside"] == ["scan.scr"]
    assert runner.invoke(app, ["mail", "check", "-"], input=mail()).exit_code == 0
    assert runner.invoke(app, ["mail", "check", str(tmp_path)]).exit_code == 2


# ---------------------------------------------------------------------- keys lying in files


def test_keys_are_found_with_their_place(tmp_path: Path) -> None:
    key, not_one = FAKES["github-token"]
    (tmp_path / "notes.txt").write_text(f"first\nmy key: {key}\n", encoding="utf-8")
    (tmp_path / "wide.txt").write_text(f"{key}\n", encoding="utf-16")
    (tmp_path / "fine.txt").write_text(f"{not_one}\n", encoding="utf-8")
    (tmp_path / "letter.docx").write_bytes(office(text=f"<w:t>{key}</w:t>".encode()))
    (tmp_path / "photo.jpg").write_text(key, encoding="utf-8")
    skipped = tmp_path / "node_modules"
    skipped.mkdir()
    (skipped / "a.txt").write_text(key, encoding="utf-8")
    report = scan([tmp_path])
    found = {(Path(f.path).name, f.line, f.kind) for f in report.found}
    assert found == {
        ("notes.txt", 2, "github-token"),
        ("wide.txt", 1, "github-token"),
        ("letter.docx", 0, "github-token"),
    }
    assert report.files == 5
    assert all(key not in str(f) for f in report.found)


@pytest.mark.parametrize("kind", sorted(dlp.READ_KINDS))
def test_no_kind_is_lost_by_looking_for_hints_first(kind: str) -> None:
    text = f"x {FAKES[kind][0]}\n"
    assert lying._HINT.search(text)
    assert kind in {f.kind for f in lying._judge("a", text, everything=False)}


def test_password_lists_and_names(tmp_path: Path) -> None:
    rows = "\n".join(f"https://a{n}.example,me,x{n}" for n in range(3))
    (tmp_path / "Chrome.csv").write_text(f"name,url,username,password\n{rows}\n", encoding="utf-8")
    (tmp_path / "fox.csv").write_text('"url","username","password","guid"\nx,y,z,1\n', "utf-8")
    (tmp_path / "prices.csv").write_text("name,price\nx,1\n", encoding="utf-8")
    (tmp_path / "My passwords.docx").write_bytes(office())
    (tmp_path / "bypassword.txt").write_text("x", encoding="utf-8")
    (tmp_path / "passwords.py").write_text("x = 1", encoding="utf-8")
    report = scan([tmp_path])
    assert {(Path(f.path).name, f.kind) for f in report.found} == {
        ("Chrome.csv", "password-list"),
        ("fox.csv", "password-list"),
        ("My passwords.docx", "named"),
    }
    assert "about 3 of them" in next(f.words for f in report.found if "Chrome" in f.path)


def test_a_key_with_a_passphrase_is_only_a_remark(tmp_path: Path) -> None:
    text = FAKES["private-key"][0]
    (tmp_path / "id").write_text(text, encoding="utf-8")
    head, _, rest = text.partition("\n")
    locked = f"{head}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES\n\n{rest}"
    (tmp_path / "locked").write_text(locked, encoding="utf-8")
    levels = {Path(f.path).name: f.level for f in scan([tmp_path]).found}
    assert levels == {"id": Level.HIGH, "locked": Level.INFO}


def test_weaker_signs_only_on_request(tmp_path: Path) -> None:
    file = tmp_path / "settings.ini"
    file.write_text("password = Zq8" + "vT2mXw9LpR4sKd7\n", encoding="utf-8")
    assert scan([file]).found == []
    (one,) = scan([file], everything=True).found
    assert one.level is Level.MEDIUM


def test_what_cannot_be_read_is_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "broken.docx").write_bytes(b"PK\x03\x04 broken")
    (tmp_path / "a.txt").write_text("x", encoding="utf-8")
    report = scan([tmp_path])
    assert (report.files, report.not_read, report.cut) == (2, 1, False)
    monkeypatch.setattr(lying, "MAX_FILES", 1)
    assert scan([tmp_path]).cut


def test_which_folders_are_synced() -> None:
    assert is_synced("C:\\Users\\me\\OneDrive - Company\\a.txt")
    assert is_synced("/home/me/Dropbox/a.txt")
    assert not is_synced("C:\\Users\\me\\Documents\\OneDrive.txt")


def test_the_secrets_command(tmp_path: Path) -> None:
    key = FAKES["github-token"][0]
    assert "No key or password" in runner.invoke(app, ["secrets", "scan", str(tmp_path)]).output
    folder = tmp_path / "Dropbox"
    folder.mkdir()
    for number in range(120):
        (folder / f"{number}.txt").write_text(key, encoding="utf-8")
    result = runner.invoke(app, ["secrets", "scan", str(tmp_path)])
    assert result.exit_code == 3
    assert "a GitHub token  (in a synced folder)" in result.output
    assert "and 20 more" in result.output
    assert key not in result.output
    result = runner.invoke(app, ["secrets", "scan", str(tmp_path), "-f", "json"])
    data = json.loads(result.stdout)
    assert (data["files"], len(data["found"]), data["found"][0]["synced"]) == (120, 120, True)
    assert key not in result.stdout
    assert runner.invoke(app, ["secrets", "scan", str(tmp_path / "no")]).exit_code == 2
