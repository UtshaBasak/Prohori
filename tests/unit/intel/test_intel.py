# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Offline blocklists: parsing, storage, downloads (with a fake transport) and lookups."""

import gzip
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from prohori.intel import BUILTIN, IntelStore, IntelStoreError, ListFormatError, ListType
from prohori.intel.catalogue import ListSource
from prohori.intel.formats import (
    merge,
    normalise_domain,
    normalise_ip,
    normalise_url,
    parse_feodo,
    parse_lines,
    parse_spamhaus_drop,
)
from prohori.intel.store import RELOAD_CHECK_SECONDS
from prohori.intel.update import fetch, import_list, update_list, update_lists

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "intel"
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
FEODO_URL = BUILTIN["feodo"].urls[0]
DROP_V4, DROP_V6 = BUILTIN["spamhaus-drop"].urls


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def _serve(files: dict[str, bytes]) -> tuple[httpx.Client, list[str]]:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if url in files:
            return httpx.Response(200, content=files[url])
        return httpx.Response(404)

    return _client(handler), requested


def _clock(at: datetime = NOW) -> Callable[[], datetime]:
    return lambda: at


# ---------------------------------------------------------------------- normalisation


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.0.2.1", "192.0.2.1"),
        (" 192.0.2.1/32 ", "192.0.2.1"),
        ("198.51.100.7/24", "198.51.100.0/24"),
        ("2001:DB8::1", "2001:db8::1"),
        ("not an ip", None),
    ],
)
def test_normalise_ip(value: str, expected: str | None) -> None:
    assert normalise_ip(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Login.Example.", "login.example"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("bücher.example", None),
        ("192.0.2.1", None),
        ("localhost", None),
        ("bad domain.example", None),
    ],
)
def test_normalise_domain(value: str, expected: str | None) -> None:
    assert normalise_domain(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("HTTP://Phish.Example:80/a?b=1#x", "http://phish.example/a?b=1"),
        ("https://phish.example", "https://phish.example/"),
        ("https://phish.example:8443/x", "https://phish.example:8443/x"),
        ("http://[2001:db8::1]/x", "http://[2001:db8::1]/x"),
        ("ftp://phish.example/x", None),
        ("https://phish.example/a b", None),
        ("https://phish.example:99999/", None),
    ],
)
def test_normalise_url(value: str, expected: str | None) -> None:
    assert normalise_url(value) == expected


# ---------------------------------------------------------------------- formats


class TestFeodo:
    def test_parses_entries_and_date(self) -> None:
        parsed = parse_feodo(_fixture("feodo.txt"))
        assert parsed.entries == ("192.0.2.10", "198.51.100.23", "203.0.113.7")
        assert parsed.published_at == datetime(2026, 11, 20, 8, tzinfo=UTC)

    def test_empty_list_is_valid(self) -> None:
        parsed = parse_feodo(b"# Last updated: 2026-11-20 08:00:00 UTC\n# DstIP\n# END 0 entries\n")
        assert parsed.entries == ()

    def test_missing_trailer_is_a_truncated_download(self) -> None:
        text = _fixture("feodo.txt").decode().replace("# END 3 entries\n", "")
        with pytest.raises(ListFormatError, match="incomplete"):
            parse_feodo(text.encode())

    def test_count_must_match(self) -> None:
        text = _fixture("feodo.txt").decode().replace("203.0.113.7\n", "")
        with pytest.raises(ListFormatError, match="declares 3"):
            parse_feodo(text.encode())

    def test_error_page_is_refused(self) -> None:
        with pytest.raises(ListFormatError):
            parse_feodo(b"<html><body>Service unavailable</body></html>\n")


class TestSpamhaus:
    def test_parses_networks_metadata_and_merges(self) -> None:
        v4 = parse_spamhaus_drop(_fixture("drop_v4.json"))
        v6 = parse_spamhaus_drop(_fixture("drop_v6.json"))
        assert v4.entries == ("198.51.100.0/24", "203.0.113.128/25")
        assert v4.copyright == "(c) 2026 The Spamhaus Project SLU"
        merged = merge([v4, v6])
        assert len(merged.entries) == 3
        # The older file dates the list.
        assert merged.published_at == datetime.fromtimestamp(1795500000, UTC)

    def test_missing_metadata_is_refused(self) -> None:
        lines = _fixture("drop_v4.json").decode().splitlines()[:-1]
        with pytest.raises(ListFormatError, match="metadata"):
            parse_spamhaus_drop("\n".join(lines).encode())

    def test_record_count_must_match(self) -> None:
        lines = _fixture("drop_v4.json").decode().splitlines()
        with pytest.raises(ListFormatError, match="declares 2"):
            parse_spamhaus_drop("\n".join(lines[1:]).encode())

    def test_not_json_is_refused(self) -> None:
        with pytest.raises(ListFormatError, match="not JSON"):
            parse_spamhaus_drop(b"<html>\n")


class TestLines:
    def test_domains_hosts_format_and_addresses(self) -> None:
        parsed = parse_lines(_fixture("domains.txt"), ListType.DOMAIN)
        assert parsed.entries == (
            "hosts-style.example",
            "login-bank.example",
            "pay.example.test",
            "sites.example.org",
        )
        assert parsed.skipped == 1  # the address is not a domain, and not an error

    def test_urls(self) -> None:
        parsed = parse_lines(_fixture("urls.txt"), ListType.URL)
        assert parsed.entries == (
            "http://phish.example/login?next=1",
            "https://drop.example.test/payload.bin",
        )

    def test_a_few_invalid_lines_are_left_out(self) -> None:
        body = "\n".join([*(f"192.0.2.{i}" for i in range(1, 200)), "junk", "more junk"])
        parsed = parse_lines(body.encode(), ListType.IP)
        assert len(parsed.entries) == 199
        assert parsed.skipped == 2

    def test_many_invalid_lines_refuse_the_file(self) -> None:
        body = "\n".join(["192.0.2.1", *(f"junk {i}" for i in range(10))])
        with pytest.raises(ListFormatError, match="not valid ip entries"):
            parse_lines(body.encode(), ListType.IP)


# ---------------------------------------------------------------------- store


def _store(tmp_path: Path) -> IntelStore:
    clock = iter(range(0, 10_000_000, int(RELOAD_CHECK_SECONDS) + 1))
    return IntelStore(tmp_path / "intel", monotonic=lambda: float(next(clock)))


def _save(store: IntelStore, name: str, kind: ListType, body: bytes, **kwargs: object) -> None:
    store.save(
        name,
        parse_lines(body, kind),
        list_type=kind,
        origin="import",
        title=name,
        category=f"{name} category",
        sources=(name,),
        retrieved_at=NOW,
        **kwargs,  # type: ignore[arg-type]
    )


class TestStore:
    def test_ip_lookups(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        body = b"192.0.2.10\n198.51.100.0/24\n198.51.101.0/24\n2001:db8:bad::/48\n"
        _save(store, "mixed", ListType.IP, body)
        assert [m.entry for m in store.lookup_ip("192.0.2.10")] == ["192.0.2.10"]
        assert store.lookup_ip("192.0.2.11") == []
        # Adjacent networks are merged; the match still names one of them.
        assert store.lookup_ip("198.51.101.200")[0].entry.startswith("198.51.100.0/24")
        assert [m.entry for m in store.lookup_ip("2001:db8:bad::5")] == ["2001:db8:bad::/48"]
        assert store.lookup_ip("not-an-ip") == []
        assert store.lookup_ip("198.51.100.0/24") == []  # networks are not looked up

    def test_domains_exact_and_subdomains(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        _save(store, "exact", ListType.DOMAIN, b"sites.example.org\n")
        _save(store, "wide", ListType.DOMAIN, b"evil.example\n", match_subdomains=True)
        assert [m.meta.name for m in store.lookup_domain("SITES.example.org.")] == ["exact"]
        assert store.lookup_domain("a.sites.example.org") == []
        assert [m.entry for m in store.lookup_domain("a.b.evil.example")] == ["evil.example"]

    def test_urls(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        _save(store, "urls", ListType.URL, _fixture("urls.txt"))
        assert store.lookup_url("http://PHISH.example/login?next=1#top")
        assert store.lookup_url("http://phish.example/login") == []

    def test_reloads_when_a_list_changes(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        _save(store, "c2", ListType.IP, b"192.0.2.1\n")
        assert store.lookup_ip("192.0.2.1")
        other = IntelStore(store.directory)  # another process updates the list
        _save(other, "c2", ListType.IP, b"192.0.2.2\n")
        assert store.lookup_ip("192.0.2.1") == []
        assert store.lookup_ip("192.0.2.2")
        removed = other.remove("c2")
        assert removed is True
        assert store.lookup_ip("192.0.2.2") == []

    def test_entries_not_matching_the_metadata_match_nothing(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        _save(store, "c2", ListType.IP, b"192.0.2.1\n")
        (store.directory / "c2.txt").write_text("192.0.2.1\n192.0.2.9\n", encoding="ascii")
        assert store.lookup_ip("192.0.2.9") == []
        assert any("do not match" in e for e in store.errors())

    def test_invalid_metadata_is_reported(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        store.directory.mkdir(parents=True)
        (store.directory / "broken.json").write_text("{}", encoding="utf-8")
        assert [str(e) for e in store.metas()] == ["broken.json: not valid list metadata"]
        assert store.lookup_ip("192.0.2.1") == []

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
    def test_lists_are_readable_by_other_users(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        _save(store, "c2", ListType.IP, b"192.0.2.1\n")
        for path in store.directory.iterdir():
            assert path.stat().st_mode & 0o777 == 0o644, path.name

    def test_names_are_checked(self, tmp_path: Path) -> None:
        with pytest.raises(IntelStoreError, match="invalid list name"):
            _store(tmp_path).meta("../escape")

    def test_ip_lookups_do_not_load_domain_lists(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        _save(store, "c2", ListType.IP, b"192.0.2.1\n")
        _save(store, "phish", ListType.DOMAIN, b"login-bank.example\n")
        store.lookup_ip("192.0.2.1")
        assert sorted(store._loaded) == ["c2"]


# ---------------------------------------------------------------------- downloads


class TestUpdate:
    def test_downloads_and_stores_with_dates(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        client, requested = _serve(
            {DROP_V4: _fixture("drop_v4.json"), DROP_V6: _fixture("drop_v6.json")}
        )
        [result] = update_lists(store, ["spamhaus-drop"], client, clock=_clock())
        assert result.status == "updated", result.message
        assert requested == [DROP_V4, DROP_V6]
        meta = store.meta("spamhaus-drop")
        assert meta is not None
        assert meta.retrieved_at == NOW
        assert meta.published_at == datetime.fromtimestamp(1795500000, UTC)
        assert meta.copyright == "(c) 2026 The Spamhaus Project SLU"
        assert meta.origin == "download"
        assert meta.entries == 3
        assert store.lookup_ip("203.0.113.200")

    def test_minimum_interval_skips_without_a_request(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        files = {DROP_V4: _fixture("drop_v4.json"), DROP_V6: _fixture("drop_v6.json")}
        client, requested = _serve(files)
        source = BUILTIN["spamhaus-drop"]
        update_list(store, source, client, clock=_clock())
        later = update_list(store, source, client, clock=_clock(NOW + timedelta(hours=22)))
        assert later.status == "skipped"
        assert "at least 23.0 h" in later.message
        assert len(requested) == 2
        again = update_list(store, source, client, clock=_clock(NOW + timedelta(hours=23)))
        assert again.status == "updated"

    def test_redirects_are_refused(self, tmp_path: Path) -> None:
        client = _client(
            lambda r: httpx.Response(302, headers={"Location": "https://elsewhere.example/"})
        )
        result = update_list(_store(tmp_path), BUILTIN["feodo"], client, clock=_clock())
        assert result.status == "failed"
        assert "redirect, not followed" in result.message

    def test_http_errors_keep_the_stored_list(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        good, _ = _serve({FEODO_URL: _fixture("feodo.txt")})
        update_list(store, BUILTIN["feodo"], good, clock=_clock())
        failing = _client(lambda r: httpx.Response(503))
        result = update_list(
            store, BUILTIN["feodo"], failing, clock=_clock(NOW + timedelta(hours=1))
        )
        assert result.status == "failed"
        assert result.message == "feodotracker.abuse.ch: HTTP 503; the stored list is kept"
        assert store.lookup_ip("203.0.113.7")

    def test_a_list_that_does_not_parse_keeps_the_stored_list(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        good, _ = _serve({FEODO_URL: _fixture("feodo.txt")})
        update_list(store, BUILTIN["feodo"], good, clock=_clock())
        bad, _ = _serve({FEODO_URL: b"<html>maintenance</html>\n"})
        result = update_list(store, BUILTIN["feodo"], bad, clock=_clock(NOW + timedelta(hours=1)))
        assert result.status == "failed"
        meta = store.meta("feodo")
        assert meta is not None
        assert meta.retrieved_at == NOW

    def test_transport_errors_are_reported(self, tmp_path: Path) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        result = update_list(_store(tmp_path), BUILTIN["feodo"], _client(handler))
        assert result.status == "failed"
        assert result.message == "feodotracker.abuse.ch: ConnectError"

    def test_declared_size_over_the_cap(self) -> None:
        client = _client(
            lambda r: httpx.Response(200, headers={"Content-Length": "999999"}, content=b"x")
        )
        with pytest.raises(Exception, match="larger than 1,000 bytes"):
            fetch(client, FEODO_URL, 1000)

    def test_size_cap_applies_after_decompression(self) -> None:
        body = gzip.compress(b"192.0.2.1\n" * 1000)
        client = _client(
            lambda r: httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=body)
        )
        assert len(body) < 1000
        with pytest.raises(Exception, match="larger than 1,000 bytes"):
            fetch(client, FEODO_URL, 1000)

    def test_empty_publisher_list_is_stored(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        client, _ = _serve(
            {FEODO_URL: b"# Last updated: 2026-03-04 14:28:39 UTC\n# END 0 entries\n"}
        )
        result = update_list(store, BUILTIN["feodo"], client, clock=_clock())
        assert result.status == "updated"
        assert "the publisher's list is empty" in result.message

    def test_catalogue_urls_are_fixed_https(self) -> None:
        for source in BUILTIN.values():
            assert isinstance(source, ListSource)
            assert all(url.startswith("https://") for url in source.urls)
            assert source.min_interval >= timedelta(minutes=5)
        assert BUILTIN["spamhaus-drop"].min_interval >= timedelta(hours=23)
        assert [n for n, s in BUILTIN.items() if s.default] == ["feodo", "spamhaus-drop"]


class TestImport:
    def test_imports_a_url_list(self, tmp_path: Path) -> None:
        store = _store(tmp_path)
        meta = import_list(
            store, FIXTURES / "urls.txt", name="my-urls", list_type=ListType.URL, category="c"
        )
        assert meta.entries == 2
        assert meta.origin == "import"
        assert meta.sources == ("urls.txt",)  # the file name, not the path

    def test_builtin_names_are_reserved(self, tmp_path: Path) -> None:
        with pytest.raises(IntelStoreError, match="built-in"):
            import_list(
                _store(tmp_path),
                FIXTURES / "feodo.txt",
                name="feodo",
                list_type=ListType.IP,
                category="c",
            )

    def test_wrong_type_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ListFormatError):
            import_list(
                _store(tmp_path),
                FIXTURES / "drop_v4.json",
                name="x",
                list_type=ListType.IP,
                category="c",
            )


def test_update_result_json() -> None:
    from prohori.intel.update import UpdateResult

    data = UpdateResult("feodo", "failed", "HTTP 503").as_dict()
    assert json.loads(json.dumps(data)) == {
        "list": "feodo",
        "status": "failed",
        "message": "HTTP 503",
    }


class TestAuthKey:
    def _capture(self) -> tuple[httpx.Client, list[tuple[str, str | None]]]:
        seen: list[tuple[str, str | None]] = []
        files = {
            FEODO_URL: _fixture("feodo.txt"),
            DROP_V4: _fixture("drop_v4.json"),
            DROP_V6: _fixture("drop_v6.json"),
        }

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.url.host, request.headers.get("Auth-Key")))
            return httpx.Response(200, content=files[str(request.url)])

        return _client(handler), seen

    def test_key_goes_only_to_abuse_ch(self, tmp_path: Path) -> None:
        client, seen = self._capture()
        results = update_lists(
            _store(tmp_path), ["feodo", "spamhaus-drop"], client, auth_key="k-test"
        )
        assert [r.status for r in results] == ["updated", "updated"]
        assert seen == [
            ("feodotracker.abuse.ch", "k-test"),
            ("www.spamhaus.org", None),
            ("www.spamhaus.org", None),
        ]
        meta = _store(tmp_path).meta("feodo")
        assert meta is not None
        assert "k-test" not in meta.model_dump_json()

    def test_without_a_key_no_header(self, tmp_path: Path) -> None:
        client, seen = self._capture()
        update_lists(_store(tmp_path), ["feodo"], client)
        assert seen == [("feodotracker.abuse.ch", None)]

    def test_a_refused_key_is_reported(self, tmp_path: Path) -> None:
        client = _client(lambda r: httpx.Response(401))
        result = update_list(_store(tmp_path), BUILTIN["feodo"], client, auth_key="bad")
        assert result.status == "failed"
        assert result.message == "feodotracker.abuse.ch: HTTP 401, the Auth-Key was refused"
        assert "bad" not in result.message
