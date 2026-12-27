# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is this link what it seems (step 59a): a made-up corpus of imitations and ordinary links, how
an address is read, the lists on this PC, and the command. Nothing is opened or looked up."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.content import knownsites, links
from prohori.intel.formats import ListType
from prohori.intel.store import IntelStore
from prohori.intel.update import import_list

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
CYRILLIC_A = "\u0430"

ODD = [
    # another script, or characters that look alike
    (f"https://p{CYRILLIC_A}ypal.com/signin", "mixed-letters", "high"),
    (f"https://p{CYRILLIC_A}ypal.com/signin", "look-alike", "high"),
    ("https://xn--pypal-4ve.com", "look-alike", "high"),
    ("https://paypa1.com", "look-alike", "high"),
    ("https://rnicrosoft.com/login", "look-alike", "high"),
    ("https://g\u00f6ogle.com", "look-alike", "high"),
    ("https://face-book.com", "look-alike", "medium"),
    ("https://xn--99999999999.com", "letters", "medium"),
    # typing slips
    ("https://gogle.com", "look-alike", "medium"),
    ("https://githbu.com/o/r", "look-alike", "medium"),
    # a known name in somebody else's address
    ("https://paypal.com.secure-login.example/a", "name-inside", "high"),
    ("https://login.nagad.com.bd.verify.example/", "name-inside", "high"),
    ("https://paypal-support.example", "name-inside", "medium"),
    ("https://paypa1-login.example", "name-inside", "high"),
    ("https://paypa1.account-check.example/verify", "name-inside", "high"),
    ("https://my-arnazon.example", "name-inside", "high"),
    ("https://paypal.com.target.example/x", "name-inside", "high"),
    ("https://paypal.co.uk.evil.example/x", "name-inside", "high"),
    ("https://www.paypa1.co.uk.evil.example/x", "name-inside", "high"),
    ("https://paypallogin.example", "name-inside", "medium"),
    ("https://loginpaypal.example", "name-inside", "medium"),
    ("https://paypal.account-check.example/verify", "name-inside", "medium"),
    ("https://mymetamaskx.weebly.com", "name-inside", "medium"),
    ("https://amazon-gifts.top", "name-inside", "medium"),
    ("https://paypal.web.app", "other-ending", "medium"),
    # who it belongs to is hidden
    ("https://paypal.com@evil.example/", "before-at", "high"),
    ("https://someone:word@evil.example/", "before-at", "medium"),
    ("http://3221225985/", "number", "high"),
    ("http://0xC0.0.0x0201/", "number", "high"),
    ("http://0300.0.2.1/", "number", "high"),
    ("http://192.0.2.1/x", "ip-address", "medium"),
    ("http://[2001:db8::1]/x", "ip-address", "medium"),
    ("https:\\\\evil.example\\@paypal.com", "backslash", "medium"),
    ("https://exa\u200bmple.com", "hidden-characters", "high"),
    ("https://example.com/\u202efdp.exe", "hidden-characters", "high"),
    # not a web page
    ("javascript:alert(1)", "script", "high"),
    ("data:text/html,hello", "script", "high"),
    ("file://192.0.2.1/share/x", "other-computer", "high"),
    ("\\\\192.0.2.1\\share\\x", "other-computer", "high"),
    ("ms-example:open?x=1", "starts-program", "medium"),
    # what it leads to
    ("https://bit.ly/abc", "short-link", "info"),
    ("https://sites.google.com/view/x", "anyone", "info"),
    ("https://someone.github.io/", "anyone", "info"),
    ("https://example.top", "cheap-ending", "info"),
    ("https://report.zip", "file-ending", "medium"),
    ("http://example.com/", "not-encrypted", "info"),
    ("https://example.com/Invoice.pdf.exe", "disguised-file", "high"),
    ("https://example.com/Invoice.pdf%20%20%20.scr?x=1", "disguised-file", "high"),
    ("https://example.com/setup.iso", "disk-image", "medium"),
    ("https://example.com/setup.msi", "program", "info"),
    ("https://www.google.com/url?q=https://example.org/x&sa=D", "passes-on", "info"),
    ("https://www.google.com/url?q=https://paypa1.com/x", "look-alike", "high"),
]


@pytest.mark.parametrize(("address", "kind", "level"), ODD)
def test_odd_links(address: str, kind: str, level: str) -> None:
    found = {(f.kind, f.level.value) for f in links.check(address).findings}
    assert (kind, level) in found


@pytest.mark.parametrize(
    ("front", "known"),
    [
        ("paypal.com", "paypal.com"),
        ("paypa1.com", "paypal.com"),
        ("www.paypa1.com", "paypal.com"),
        ("paypa1.com.account", "paypal.com"),
        ("g00gle.com", "google.com"),
        ("rnicrosoft.com", "microsoft.com"),
        ("vvellsfargo.com", "wellsfargo.com"),
        ("face-book.com", "facebook.com"),
        ("paypal.c0m", "paypal.com"),
        ("dh1.com", "dhl.com"),
        ("g\u00f6ogle.com", "google.com"),
        (f"p{CYRILLIC_A}ypal.com", "paypal.com"),
        ("xn--pypal-4ve.com", "paypal.com"),
        (f"login.n{CYRILLIC_A}gad.com.bd", "nagad.com.bd"),
    ],
)
def test_an_imitated_site_in_front_of_another(front: str, known: str) -> None:
    findings = links.check(f"http://{front}.secure-login.example/confirm").findings
    (inside,) = [f for f in findings if f.kind == "name-inside"]
    assert inside.level.value == "high"
    assert inside.reason == f"it starts like {known}, but the site is secure-login.example"


def test_another_ending_is_not_made_worse() -> None:
    """A brand has sites of its own that are not in the list."""
    for address in ("https://login.apple.example/", "https://support.target.example/"):
        assert {f.level.value for f in links.check(address).findings} <= {"info"}


def test_no_two_known_sites_look_the_same() -> None:
    assert len(links._site_shapes()) == len(knownsites.KNOWN)


@pytest.mark.parametrize(
    "address",
    [
        "https://www.paypal.com/signin?country=BD",
        "https://mail.google.com/mail/u/0/#inbox",
        "https://github.com/UtshaBasak/Prohori/pull/1",
        "https://github.company.example/login",
        "https://github.internal.company.example/login",
        "https://login.eu-1.company.example/",
        "https://web01.shop.company.example/",
        "https://www.company.com.cdn.example/",
        "https://pay-1.com-services.company.example/",
        "https://wikimedia.org.proxy.example/",
        "https://support.example.co.uk/account",
        "https://amazon-river.example",
        "https://room-101.example/",
        "https://log1n.example/",
        "https://pineapple.example/support",
        "https://wikimedia.org",
        "example.com/path",
        "example.com:8080/path",
        "http://localhost:8000/x",
        "http://127.0.0.1:8000/x",
        "http://printer.local/",
        "mailto:someone@example.com",
        "https://example.com/login?next=/home",
        "https://example.com/login?next=https://www.example.com/home",
        "https://example.com/report.pdf",
        "https://example.com/app.js",
        *(f"https://{site}/" for site in sorted(knownsites.KNOWN)),
    ],
)
def test_ordinary_links_are_left_alone(address: str) -> None:
    assert links.check(address).findings == []


def test_other_letters_are_only_mentioned() -> None:
    (only,) = links.check("https://b\u00fccher.example").findings
    assert (only.kind, only.level.value) == ("letters", "info")
    japanese = links.check("https://\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8jp.example")
    assert not japanese.serious


@pytest.mark.parametrize(
    ("address", "host", "site"),
    [
        ("HTTPS://WWW.Example.COM:443/x", "www.example.com", "example.com"),
        ("https:example.com", "example.com", "example.com"),
        ("https:/\\example.com/x", "example.com", "example.com"),
        ("https://exam\nple.com/", "example.com", "example.com"),
        ("https://ex%61mple.com/", "example.com", "example.com"),
        ("https://\uff45xample\u3002com/", "example.com", "example.com"),
        ("https://a@b@example.com/", "example.com", "example.com"),
        ("https://evil.example\\@paypal.com/", "evil.example", "evil.example"),
        ("https://example.com?x=@paypal.com/", "example.com", "example.com"),
        ("https://a.b.example.co.uk/", "a.b.example.co.uk", "example.co.uk"),
        ("https://co.uk/", "co.uk", "co.uk"),
        ("https://x.y.github.io/", "x.y.github.io", "y.github.io"),
        ("https://x.web.core.windows.net/", "x.web.core.windows.net", "x.web.core.windows.net"),
        ("http://192.0.2.7/", "192.0.2.7", "192.0.2.7"),
        ("http://[2001:DB8::1%25eth0]:80/", "2001:db8::1", "2001:db8::1"),
    ],
)
def test_an_address_is_read_as_a_browser_reads_it(address: str, host: str, site: str) -> None:
    report = links.check(address)
    assert (report.host, report.site) == (host, site)


@pytest.mark.parametrize(
    "address",
    ["", "https://", "https:///", "https://a..b/", "http://[x]/", "https://a b/", "x" * 20_000],
)
def test_what_is_no_address(address: str) -> None:
    with pytest.raises(links.LinkError):
        links.check(address)


@given(st.text(max_size=200))
def test_no_text_breaks_the_check(text: str) -> None:
    for address in (text, f"https://{text}", f"https://example.com/{text}"):
        try:
            report = links.check(address)
        except links.LinkError:
            continue
        assert report.host == report.host.lower()
        json.dumps([f.reason for f in report.findings]).encode("ascii")


def _store(folder: Path) -> IntelStore:
    store = IntelStore(folder / "intel")
    for name, kind, line in (
        ("sites", ListType.DOMAIN, "bad.example\nxn--bd-via.example"),
        ("pages", ListType.URL, "https://shared.example/bad?x=1"),
        ("hosts", ListType.IP, "192.0.2.66"),
    ):
        file = folder / f"{name}.txt"
        file.write_text(line + "\n", encoding="utf-8")
        import_list(store, file, name=name, list_type=kind, category="phishing", clock=lambda: NOW)
    return store


NOW = datetime(2026, 12, 23, tzinfo=UTC)


def test_the_lists_on_this_pc(tmp_path: Path) -> None:
    store = _store(tmp_path)
    for address in (
        "https://bad.example/x",
        "https://b\u00e4d.example/",
        "https://shared.example/bad?x=1#top",
        "http://192.0.2.66/",
        "http://3221226050/",
        "https://www.google.com/url?q=https://bad.example/",
    ):
        found = [f for f in links.check(address, store).findings if f.kind == "listed"]
        assert len(found) == 1, address
        assert "as of 2026-12-23" in found[0].reason
    assert links.check("https://shared.example/good", store).findings == []


def test_the_command(tmp_path: Path) -> None:
    empty = ["--dir", str(tmp_path / "none")]
    fine = runner.invoke(app, ["url", "check", "https://example.com/x", *empty])
    assert fine.exit_code == 0, fine.output
    assert "goes to example.com" in fine.output
    assert "does not mean that it is safe" in fine.output
    assert "prohori intel update phishing-database" in fine.output
    odd = runner.invoke(app, ["url", "check", f"https://www.p{CYRILLIC_A}ypal.com", *empty])
    assert odd.exit_code == ExitCode.ALERTS_FOUND
    goes = f"  goes to www.p{CYRILLIC_A}ypal.com (www.xn--pypal-4ve.com, of p{CYRILLIC_A}ypal.com)"
    assert goes in odd.output.splitlines()
    both = ["https://", "https://paypa1.com", "-f", "json"]
    done = runner.invoke(app, ["url", "check", *both, *empty])
    assert done.exit_code == ExitCode.USAGE
    first, second = json.loads(done.stdout)["links"]
    assert first["error"] == "the address names no site"
    assert second["findings"][0]["kind"] == "look-alike"
    unread = runner.invoke(app, ["url", "check", "https://", "x" * 200 + ".example", *empty])
    assert "cannot be read" in unread.output
    assert "..." in unread.output
    listed = _store(tmp_path)
    assert listed.has(ListType.DOMAIN)
    known = runner.invoke(
        app, ["url", "check", "https://bad.example", "--dir", str(tmp_path / "intel")]
    )
    assert "on the list sites (phishing)" in known.output
    assert "note:" not in known.output
