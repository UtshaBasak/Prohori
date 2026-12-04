# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Redaction: no account name, id, email or (optionally) IP survives in any format."""

import html
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from prohori.enrich import EnrichSettings, build_enricher
from prohori.incidents import EventContext, IncidentSettings, build_incidents
from prohori.parsers import detect_format, get_parser, iter_text_lines
from prohori.reports import Redactor, ReportFormat, find_leaks, render
from prohori.reports.redact import is_pseudonym
from prohori.rules import RuleEngine, builtin_rules_dir, load_rules
from prohori.schema import Event, Incident
from tests.unit.enrich.conftest import isolated_settings, no_network
from tests.unit.incidents.factories import alert, at, event
from tests.unit.reports.conftest import ROOT, shown

__all__ = ["isolated_settings", "no_network"]  # autouse: no network, no real cache

KEY = b"test-key-for-redaction-0123456789"
SAMPLES = ["auth.log", "access.log", "app-security.jsonl", "account-takeover.jsonl"]


def _pipeline(name: str) -> tuple[list[Incident], list[Event]]:
    lines = (ROOT / "samples" / "logs" / name).read_text(encoding="utf-8").splitlines()
    fmt = detect_format(list(iter_text_lines(lines)))
    assert fmt is not None
    options = {"year": 2026} if fmt == "auth_log" else {}
    events = list(get_parser(fmt, **options).parse(iter_text_lines(lines), source=name))
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    context = EventContext()
    engine = RuleEngine(rules, reference_time=datetime(2026, 10, 27, tzinfo=UTC))
    alerts = list(engine.run(context.observe(events)))
    with build_enricher(EnrichSettings.load(env_file=None), offline=True) as enricher:
        return build_incidents(alerts, rules, context=context, enricher=enricher), events


@pytest.mark.parametrize("sample", SAMPLES)
@pytest.mark.parametrize("fmt", list(ReportFormat))
def test_no_personal_value_from_the_source_events_survives(sample: str, fmt: ReportFormat) -> None:
    """Checked against the parsed events, not the incident, so nothing it hides is missed."""
    incidents, events = _pipeline(sample)
    assert incidents
    personal = {
        value
        for e in events
        for value in (e.user.name, e.user.id, e.user.email_hash, e.source.ip and str(e.source.ip))
        if value
    }
    for incident in incidents:
        redacted = Redactor(KEY, ips=True).redact(incident)
        text = shown(redacted, fmt)
        if fmt is ReportFormat.HTML:  # check the shown text, not the page's CSS and tags
            text = html.unescape(
                re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<style>.*?</style>", "", text))
            )
        text += redacted.model_dump_json()
        assert find_leaks(text, personal) == [], (sample, fmt)


def test_auth_log_usernames_from_the_timeline_are_redacted() -> None:
    incidents, events = _pipeline("auth.log")
    names = {e.user.name for e in events if e.user.name}
    timeline_accounts = {t.account for i in incidents for t in i.timeline if t.account}
    assert timeline_accounts & names  # the case that entities alone would miss
    for incident in incidents:
        redacted = Redactor(KEY).redact(incident)
        assert find_leaks(redacted.model_dump_json(), names) == []
        # Without --redact-ips the addresses stay.
        assert "203.0.113.7" in redacted.model_dump_json()


def test_action_names_and_rule_ids_are_not_corrupted() -> None:
    granted = event(at(0), "admin.role.granted", user_name="admin")
    incident = build_incidents(
        [alert("PRH-ADMIN-001", [granted], entities={"user.name": "admin"}, title="admin changed")],
        context=_context(granted),
    )[0]
    redacted = Redactor(KEY).redact(incident)
    text = redacted.model_dump_json()
    assert "admin.role.granted" in text
    assert "PRH-ADMIN-001" in text
    pseudonym = Redactor(KEY).pseudonym("user", "admin")
    assert f"account {pseudonym}" in redacted.timeline[0].description
    assert redacted.title.startswith(pseudonym)  # prose may change; identifiers may not


def _context(*events: Event) -> EventContext:
    context = EventContext()
    for e in events:
        context.add(e)
    return context


def test_pseudonyms_are_stable_keyed_and_never_leak_the_key() -> None:
    a = Redactor(KEY)
    assert a.pseudonym("user", "u-1") == Redactor(KEY).pseudonym("user", "u-1")
    assert a.pseudonym("user", "u-1") != Redactor(b"another-key-0123456789").pseudonym(
        "user", "u-1"
    )
    assert a.pseudonym("user", "u-1") != a.pseudonym("ip", "u-1")
    assert is_pseudonym(a.pseudonym("email", "x@example.com"))
    incident = build_incidents([alert("R-A", entities={"user.id": "u-1"})])[0]
    assert KEY.decode() not in render(a.redact(incident), ReportFormat.JSON)


def test_short_keys_are_rejected() -> None:
    with pytest.raises(ValueError, match="16 bytes"):
        Redactor(b"short")


def test_emails_in_free_text_are_redacted() -> None:
    incident = build_incidents(
        [alert("R-A", title="Reset for alice@example.com requested", entities={"user.id": "u-1"})]
    )[0]
    redacted = Redactor(KEY).redact(incident)
    assert "alice@example.com" not in redacted.model_dump_json()
    assert Redactor(KEY).pseudonym("email", "alice@example.com") in redacted.title


def test_a_value_inside_a_pseudonym_is_not_replaced_again() -> None:
    incident = build_incidents([alert("R-A", entities={"user.name": "user", "user.id": "ip"})])[0]
    redactor = Redactor(KEY)
    text = redactor.redact(incident).model_dump_json()
    assert find_leaks(text, redactor.replaced) == []
    for pseudonym in redactor.replaced.values():
        assert pseudonym in text


def test_ips_in_free_text_and_networks() -> None:
    incident = build_incidents(
        [
            alert(
                "R-A",
                title="Seen from 198.51.100.9 and 2001:db8::5 in 203.0.113.0/24",
                entities={"source.ip": "203.0.113.7"},
            )
        ]
    )[0]
    redacted = Redactor(KEY, ips=True).redact(incident).model_dump_json()
    for ip in ("198.51.100.9", "2001:db8::5", "203.0.113.0", "203.0.113.7"):
        assert ip not in redacted
    assert "1.2.3" not in Redactor(KEY, ips=True).redact(incident).title  # version-like text kept


def test_nothing_to_redact_returns_the_incident() -> None:
    incident = build_incidents([alert("R-A")])[0]
    assert Redactor(KEY).redact(incident) is incident


def test_find_leaks() -> None:
    assert find_leaks("account root.", ["root"]) == ["root"]
    assert find_leaks("rootkit admin.role.granted", ["root", "admin"]) == []
    assert find_leaks("[user:0123456789] ok", ["user"]) == []
    assert find_leaks("anything", []) == []


def test_sample_directory_has_one_incident() -> None:
    assert len(list(Path(ROOT / "samples" / "incidents").glob("INC-*.json"))) == 1


def test_account_named_only_in_novelty_text_is_redacted() -> None:
    """A success cut from a long timeline is still named in limitations; it must be redacted."""
    before = [event(at(0, seconds=n), "ssh.login.failure", user_name=f"guess{n}") for n in range(6)]
    success = event(at(1), "ssh.login.success", user_name="deploy")
    after = [event(at(2, seconds=n), "ssh.login.failure", user_name=f"late{n}") for n in range(6)]
    events = [*before, success, *after]
    incident = build_incidents(
        [alert("PRH-AUTH-003", events, entities={"source.ip": "203.0.113.7"})],
        context=_context(*events),
        settings=IncidentSettings(max_timeline_events=2),
    )[0]
    assert "deploy" not in {t.account for t in incident.timeline}
    assert any("deploy" in x for x in incident.limitations)  # named by the novelty check
    redacted = Redactor(KEY).redact(incident)
    assert "deploy" not in redacted.model_dump_json()


def test_account_values_in_any_case_and_next_to_at_signs_are_redacted() -> None:
    title = "Alice and ALICE as alice@bastion, mentioned as @alice; alice.role.granted kept"
    incident = build_incidents([alert("R-A", title=title, entities={"user.name": "alice"})])[0]
    redactor = Redactor(KEY)
    redacted = redactor.redact(incident).title
    pseudonym = redactor.pseudonym("user", "alice")
    assert redacted.count(pseudonym) == 4
    assert "alice.role.granted" in redacted  # a dotted name is not an account
    assert find_leaks(redacted.replace("alice.role", ""), redactor.replaced) == []
    assert find_leaks("ALICE signed in", ["alice"]) == ["ALICE"]


def test_unicode_emails_in_free_text_are_redacted() -> None:
    title = "Contact josé@example.com or bob@münchen.de"
    incident = build_incidents([alert("R-A", title=title, entities={"user.id": "u-1"})])[0]
    redacted = Redactor(KEY).redact(incident).title
    assert "josé" not in redacted
    assert "bob@" not in redacted


def test_enrichment_data_is_redacted_and_checked() -> None:
    sample = next(Path(ROOT / "samples" / "incidents").glob("INC-*.json"))
    incident = Incident.model_validate_json(sample.read_text(encoding="utf-8"))
    redactor = Redactor(KEY, ips=True)
    text = render(redactor.redact(incident), ReportFormat.JSON)
    assert "203.0.113.0/24" not in text  # the network reported by AbuseIPDB
    assert "203.0.113.0" in redactor.replaced
    assert find_leaks(text, redactor.replaced) == []
    assert '"enrichment": "offline"' in text.replace('":"', '": "')  # the run's mode is kept


def test_host_names_logged_instead_of_addresses_are_redacted_with_ips() -> None:
    """Reverse-DNS names often contain the address, so --redact-ips must cover them too."""
    host = "203-0-113-9.dyn.isp.example"
    lines = [
        f"Oct 24 13:50:{s:02d} web01 sshd[9]: Failed password for root from {host} port {s} ssh2"
        for s in range(0, 40, 2)
    ]
    events = list(get_parser("auth_log", year=2026).parse(iter_text_lines(lines), source="a"))
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    context = EventContext()
    engine = RuleEngine(rules, reference_time=datetime(2026, 10, 27, tzinfo=UTC))
    alerts = list(engine.run(context.observe(events)))
    (incident,) = build_incidents(alerts, rules, context=context)
    assert incident.entities["source.host"] == (host,)
    kept = Redactor(KEY).redact(incident)  # addresses and hosts are kept without --redact-ips
    assert host in kept.model_dump_json()
    redactor = Redactor(KEY, ips=True)
    redacted = redactor.redact(incident)
    for fmt in ReportFormat:
        text = shown(redacted, fmt)
        assert host not in text
        assert "203-0-113-9" not in text
        if fmt is ReportFormat.HTML:  # the shown text, not the page's CSS (":root")
            text = html.unescape(
                re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<style>.*?</style>", "", text))
            )
        assert find_leaks(text, redactor.replaced) == []
    assert any(v.startswith("[host:") for v in redactor.replaced.values())


def test_host_names_that_are_not_entities_never_reach_report_text() -> None:
    """A lockout alert grouped by log source, from two hosts: neither host is an entity."""
    hosts = ["198-51-100-7.dyn.isp.example", "203-0-113-8.dyn.isp.example"]
    lines = [
        json.dumps(
            {
                "time": f"2026-10-24T13:50:0{n}Z",
                "event": {"action": "auth.lockout", "category": "authentication"},
                "source": {"ip": hosts[n % 2]},
                "user": {"id": f"u-{n}"},
            }
        )
        for n in range(3)
    ]
    events = list(get_parser("app_json").parse(iter_text_lines(lines), source="app"))
    assert {e.source.host for e in events} == set(hosts)
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    context = EventContext()
    engine = RuleEngine(rules, reference_time=datetime(2026, 10, 27, tzinfo=UTC))
    alerts = list(engine.run(context.observe(events)))
    assert "PRH-AUTH-004" in {a.detector_id for a in alerts}
    for incident in build_incidents(alerts, rules, context=context):
        redacted = Redactor(KEY, ips=True).redact(incident)
        for fmt in ReportFormat:
            text = shown(redacted, fmt) + redacted.model_dump_json()
            for host in hosts:
                assert host not in text
                assert host.split(".")[0] not in text


@pytest.mark.parametrize(
    ("network", "address"),
    [("203.0.113.0/24", "203.0.113.7"), ("2001:db8:5::/48", "2001:db8:5::7")],
)
def test_networks_named_by_per_network_rules_are_redacted_with_ips(
    network: str, address: str
) -> None:
    incident = build_incidents(
        [
            alert(
                "PRH-AUTH-007",
                title=f"Failed sign-ins for many accounts from {network}",
                entities={"source.ip_prefix": network},
            ),
            alert("PRH-AUTH-001", start=at(1), entities={"source.ip": address}),
        ]
    )[0]
    assert network in incident.entities["source.ip_prefix"]
    redactor = Redactor(KEY, ips=True)
    redacted = redactor.redact(incident)
    for fmt in ReportFormat:
        text = shown(redacted, fmt)
        if fmt is ReportFormat.HTML:
            text = html.unescape(
                re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<style>.*?</style>", "", text))
            )
        assert network not in text
        assert network.split("/")[0] not in text
        assert find_leaks(text, redactor.replaced) == []
