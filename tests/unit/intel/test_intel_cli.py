# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori intel``, the ``intel`` provider and blocklist scoring, with no network."""

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.exit_codes import ExitCode
from prohori.enrich import EnrichSettings, build_enricher
from prohori.enrich.intel import IntelProvider
from prohori.incidents.scoring import (
    BLOCKLIST_POINTS,
    BLOCKLIST_STALE_POINTS,
    reputation,
)
from prohori.intel import BUILTIN, IntelStore
from prohori.schema import EnrichmentResult

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "intel"
SAMPLES = Path(__file__).resolve().parents[3] / "samples" / "logs"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def run(*args: str) -> tuple[int, str, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, _ANSI.sub("", result.stdout), _ANSI.sub("", result.stderr)


@pytest.fixture
def intel_dir(_no_stored_blocklists: Path) -> Path:
    """The empty blocklist directory every test gets (tests/conftest.py)."""
    return _no_stored_blocklists


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Serve the fixture lists at the catalogue URLs; return the URLs requested."""
    files = {
        BUILTIN["feodo"].urls[0]: (FIXTURES / "feodo.txt").read_bytes(),
        BUILTIN["spamhaus-drop"].urls[0]: (FIXTURES / "drop_v4.json").read_bytes(),
        BUILTIN["spamhaus-drop"].urls[1]: (FIXTURES / "drop_v6.json").read_bytes(),
    }
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        body = files.get(str(request.url))
        return httpx.Response(200, content=body) if body is not None else httpx.Response(404)

    def make_client(timeout: float | None = None) -> httpx.Client:
        del timeout
        return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)

    monkeypatch.setattr("prohori.cli.intel.make_client", make_client)
    return requested


def _import(name: str, fixture: str, kind: str, *extra: str) -> None:
    code, out, err = run(
        "intel", "import", str(FIXTURES / fixture), "--name", name, "--type", kind, *extra
    )
    assert code == ExitCode.OK, (out, err)


class TestCommands:
    def test_update_list_lookup_and_skip(self, served: list[str], intel_dir: Path) -> None:
        code, out, _ = run("intel", "update")
        assert code == ExitCode.OK, out
        assert "UPDATED  feodo: 3 entries" in out
        assert "UPDATED  spamhaus-drop: 3 entries" in out
        assert len(served) == 3  # the opt-in domain list is not downloaded
        assert (intel_dir / "feodo.json").is_file()

        code, out, _ = run("intel", "update", "spamhaus-drop")
        assert code == ExitCode.OK
        assert out.startswith("SKIPPED  spamhaus-drop: retrieved 0 min ago")
        assert len(served) == 3

        code, out, _ = run("intel", "list")
        assert code == ExitCode.OK
        assert "(c) 2026 The Spamhaus Project SLU" in out
        assert "phishing-database" in out
        assert "not stored" in out

        code, out, _ = run("intel", "lookup", "203.0.113.7", "203.0.113.200", "192.0.2.99")
        assert code == ExitCode.ALERTS_FOUND
        assert "203.0.113.7 (ip): LISTED on feodo" in out
        assert "203.0.113.200 (ip): LISTED on spamhaus-drop" in out
        assert "192.0.2.99 (ip): not listed" in out

    def test_update_json_and_failure_exit(self, served: list[str]) -> None:
        code, out, _ = run("intel", "update", "phishing-database", "-f", "json")
        assert code == 1  # 404 from the fake server
        [result] = json.loads(out)
        assert result["status"] == "failed"
        assert result["message"] == "raw.githubusercontent.com: HTTP 404"

    def test_unknown_list_is_a_usage_error(self, served: list[str]) -> None:
        code, _, err = run("intel", "update", "openphish")
        assert code == ExitCode.USAGE
        assert "unknown list(s): openphish" in err
        assert served == []

    def test_import_lookup_domains_urls_and_remove(self) -> None:
        _import("phish", "domains.txt", "domain")
        _import("bad-urls", "urls.txt", "url")
        code, out, _ = run(
            "intel",
            "lookup",
            "login-bank.example",
            "x.login-bank.example",
            "HTTP://phish.example/login?next=1",
            "-f",
            "json",
        )
        assert code == ExitCode.ALERTS_FOUND
        rows = [json.loads(line) for line in out.splitlines()]
        assert [(r["type"], len(r["listed"])) for r in rows] == [
            ("domain", 1),
            ("domain", 0),
            ("url", 1),
        ]
        codes = [
            run("intel", "remove", "phish")[0],
            run("intel", "remove", "phish")[0],
            run("intel", "lookup", "login-bank.example")[0],
        ]
        assert codes == [ExitCode.OK, 1, ExitCode.OK]

    def test_import_errors(self) -> None:
        code, _, err = run(
            "intel", "import", str(FIXTURES / "drop_v4.json"), "--name", "x", "--type", "ip"
        )
        assert code == ExitCode.USAGE
        assert "not valid ip entries" in err
        code, _, err = run(
            "intel", "import", str(FIXTURES / "feodo.txt"), "--name", "Bad Name", "--type", "ip"
        )
        assert code == ExitCode.USAGE
        assert "invalid list name" in err

    def test_lookup_without_lists_says_so(self) -> None:
        code, out, err = run("intel", "lookup", "192.0.2.1")
        assert code == ExitCode.OK
        assert "run 'prohori intel update' first" in err
        assert "not listed" in out


class TestEnrichment:
    def test_offline_enrich_reads_stored_lists(self, served: list[str]) -> None:
        run("intel", "update", "feodo")
        code, out, _ = run("enrich", "203.0.113.7", "--offline", "-f", "json")
        assert code == ExitCode.OK
        results = json.loads(out)["indicator"]["enrichment"]
        intel = next(r for r in results if r["provider"] == "intel")
        assert intel["data"]["listed_in"] == "feodo"
        assert intel["data"]["list_category"] == "feodo: botnet command-and-control server"
        assert intel["data"]["list_as_of"] == "2026-11-20T08:00:00+00:00"
        assert intel["data"]["list_credit"] == "feodo: abuse.ch Feodo Tracker"
        assert "evidence, not proof" in intel["note"]

    def test_no_lists_no_provider_output(self) -> None:
        code, out, err = run("enrich", "8.8.8.8", "-f", "json")
        assert code == ExitCode.OK
        assert json.loads(out)["indicator"]["enrichment"] == []
        assert "prohori intel update" in err  # the no-providers note names it

    def test_lists_downloaded_after_start_are_found(self, tmp_path: Path) -> None:
        settings = EnrichSettings.load(
            environ={"PROHORI_CACHE_PATH": str(tmp_path / "c.sqlite3")}, env_file=None
        )
        with build_enricher(settings) as enricher:
            assert not enricher.enrich_ip("192.0.2.10").indicator.enrichment
            intel = next(p for p in enricher.providers if isinstance(p, IntelProvider))
            available = [intel.available]
            store = IntelStore(settings.intel_directory)
            assert store.directory == tmp_path / "intel"
            _save_feodo(store)
            intel.store._checked.clear()
            available.append(intel.available)
            assert available == [False, True]
            assert enricher.enrich_ip("192.0.2.10").indicator.enrichment

    def test_incident_reason_and_limitation(self) -> None:
        _import("c2", "feodo.txt", "ip", "--category", "test C2 list")
        code, out, _ = run("incidents", str(SAMPLES / "auth.log"), "-f", "json")
        assert code in (ExitCode.OK, ExitCode.ALERTS_FOUND), out
        incident = next(
            json.loads(line)
            for line in out.splitlines()
            if any(i["value"] == "203.0.113.7" for i in json.loads(line)["indicators"])
        )
        reasons = [c["reason"] for c in incident["score_breakdown"]]
        assert any("on blocklist c2" in r and "days newer than the activity" in r for r in reasons)
        assert any(
            n.startswith("Blocklist data for 203.0.113.7 (c2) dates from")
            and "days after this activity" in n
            for n in incident["limitations"]
        )
        assert any("stored blocklists" in n for n in incident["limitations"])


def _save_feodo(store: IntelStore) -> None:
    from prohori.intel.formats import ListType, parse_feodo

    store.save(
        "feodo",
        parse_feodo((FIXTURES / "feodo.txt").read_bytes()),
        list_type=ListType.IP,
        origin="download",
        title="t",
        category="botnet command-and-control server",
        sources=("x",),
        retrieved_at=datetime.now(UTC),
    )


def _result(as_of: datetime, **data: str) -> EnrichmentResult:
    return EnrichmentResult(
        provider="intel",
        retrieved_at=as_of,
        data={"listed_in": "feodo", "list_as_of": as_of.isoformat(), **data},
    )


AT = datetime(2026, 11, 28, tzinfo=UTC)
Clock = Callable[[], datetime]


class TestScoring:
    def test_current_listing(self) -> None:
        points, reason = reputation("192.0.2.1", [_result(AT - timedelta(days=2))], AT)
        assert points == BLOCKLIST_POINTS
        assert reason == "Reputation of 192.0.2.1: on blocklist feodo (from stored blocklists)"

    @pytest.mark.parametrize(("days", "when"), [(30, "older"), (-30, "newer")])
    def test_stale_listing_earns_fewer_points(self, days: int, when: str) -> None:
        points, reason = reputation("192.0.2.1", [_result(AT - timedelta(days=days))], AT)
        assert points == BLOCKLIST_STALE_POINTS
        assert f"(list data 30 days {when} than the activity)" in reason

    def test_credit_stays_with_the_data(self) -> None:
        credit = "spamhaus-drop: (c) 2026 The Spamhaus Project SLU"
        _, reason = reputation("192.0.2.1", [_result(AT, list_credit=credit)], AT)
        assert f"[{credit}]" in reason

    def test_other_providers_are_not_dated(self) -> None:
        result = EnrichmentResult(provider="offline", retrieved_at=AT, data={"listed_in": "x"})
        assert reputation("192.0.2.1", [result], AT) == (0, "")


def test_update_sends_the_key_from_the_settings(
    served: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str | None] = []
    original = httpx.Client.stream

    def spy(self: httpx.Client, method: str, url: str, **kwargs: object):  # type: ignore[no-untyped-def]
        headers = kwargs.get("headers") or {}
        seen.append(headers.get("Auth-Key") if isinstance(headers, dict) else None)
        return original(self, method, url, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(httpx.Client, "stream", spy)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k-cli")
    code, out, _ = run("intel", "update")
    assert code == ExitCode.OK, out
    assert seen == ["k-cli", None, None]  # abuse.ch, then Spamhaus twice
    assert "k-cli" not in out
