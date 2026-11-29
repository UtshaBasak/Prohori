# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Account baselines: history, the travel / place / hour checks, scoring and the builder."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from prohori.enrich import Enricher
from prohori.enrich.location import Location, distance_km
from prohori.enrich.offline import OfflineProvider
from prohori.incidents import EventContext, EventSummary, SignInHistory, build_incidents
from prohori.incidents.baselines import (
    MAX_SPEED_KMH,
    MIN_HOUR_BASELINE,
    BaselineCheck,
    NewPlace,
    Travel,
    UnusualHour,
    check_baseline,
    summarise,
)
from prohori.incidents.builder import IncidentBuilder
from prohori.incidents.novelty import (
    MAX_SIGNINS_PER_ACCOUNT,
    Baseline,
    NoveltyStatus,
    device_family,
)
from prohori.incidents.scoring import BASELINE_CAP, _baseline_components, _novelty_components
from prohori.rules import builtin_rules_dir, load_rules
from prohori.schema import Event
from prohori.simulate.baseline_eval import score_scenario
from prohori.simulate.evaluate import detect
from prohori.simulate.run import simulate
from prohori.suppress import NO_SUPPRESSIONS, load_suppressions

T0 = datetime(2026, 10, 24, 9, 0, tzinfo=UTC)
DHAKA = Location(23.8103, 90.4125, 20, "BD", 64505)
DHAKA_MOBILE = Location(23.8103, 90.4125, 20, "BD", 64504)
CHATTOGRAM = Location(22.3569, 91.7832, 20, "BD", 64505)
AMSTERDAM = Location(52.3676, 4.9041, 20, "NL", 64501)
PLACES = {
    "192.0.2.1": DHAKA,
    "192.0.2.2": DHAKA,
    "198.51.100.1": DHAKA_MOBILE,
    "192.0.2.3": CHATTOGRAM,
    "203.0.113.9": AMSTERDAM,
}


def locate(ip: str) -> Location | None:
    return PLACES.get(ip)


def nobody(ip: str, location: Location | None) -> str | None:
    return None


def baseline(ip: str, at: datetime, *earlier: tuple[datetime, str]) -> Baseline:
    return Baseline("u-1", at, ip, tuple(earlier), truncated=False)


def signin(account: str, ip: str, at: datetime, n: int = 0) -> EventSummary:
    return EventSummary(
        id=f"e-{account}-{ip}-{at.isoformat()}-{n}",
        timestamp=at,
        log_source="app",
        action="auth.signin.success",
        category="authentication",
        outcome="success",
        source_ip=ip,
        user_id=account,
    )


class TestHistory:
    def test_earlier_sign_ins_only_whatever_the_arrival_order(self) -> None:
        history = SignInHistory()
        events = [signin("u-1", f"192.0.2.{n}", T0 + timedelta(minutes=n)) for n in range(1, 5)]
        for event in reversed(events):
            history.add(event)
        found = history.baseline("u-1", events[2].timestamp, "192.0.2.3")
        assert found is not None
        assert [ip for _, ip in found.earlier] == ["192.0.2.1", "192.0.2.2"]
        assert found.previous == (events[1].timestamp, "192.0.2.2")
        assert history.baseline("u-2", T0, None) is None

    def test_sign_ins_in_a_window(self) -> None:
        history = SignInHistory()
        for n in range(5):
            history.add(signin("u-1", "192.0.2.1", T0 + timedelta(minutes=10 * n)))
        found = history.signins("u-1", T0 + timedelta(minutes=10), T0 + timedelta(minutes=30))
        assert [at for at, _ in found] == [T0 + timedelta(minutes=m) for m in (10, 20, 30)]

    def test_bounded_per_account(self) -> None:
        history = SignInHistory()
        for n in range(MAX_SIGNINS_PER_ACCOUNT + 1):
            history.add(signin("u-1", "192.0.2.1", T0 + timedelta(minutes=n)))
        # The oldest was dropped: a sign-in at or before it has unknown predecessors.
        assert history.baseline("u-1", T0, "192.0.2.1") is None
        latest = history.baseline("u-1", T0 + timedelta(days=1), "192.0.2.1")
        assert latest is not None
        assert latest.truncated
        assert len(latest.earlier) == MAX_SIGNINS_PER_ACCOUNT


class TestTravel:
    def test_distance(self) -> None:
        assert distance_km(DHAKA, AMSTERDAM) == pytest.approx(7638, abs=5)
        with pytest.raises(ValueError, match="coordinates"):
            distance_km(DHAKA, Location(country="BD"))

    def test_impossible_travel(self) -> None:
        check = check_baseline(
            baseline("203.0.113.9", T0 + timedelta(minutes=40), (T0, "192.0.2.1")),
            locate,
            nobody,
        )
        travel = check.travel
        assert travel is not None
        assert (travel.from_country, travel.to_country) == ("BD", "NL")
        assert travel.uncertainty_km == 40
        assert travel.speed_kmh is not None
        assert travel.speed_kmh > MAX_SPEED_KMH

    def test_same_city_and_nearby_city_are_not_travel(self) -> None:
        for ip in ("192.0.2.2", "192.0.2.3"):  # another Dhaka address; Chattogram, 215 km
            check = check_baseline(
                baseline(ip, T0 + timedelta(minutes=1), (T0, "192.0.2.1")), locate, nobody
            )
            assert check.travel is None

    def test_slow_enough_is_not_travel(self) -> None:
        check = check_baseline(
            baseline("203.0.113.9", T0 + timedelta(hours=9), (T0, "192.0.2.1")), locate, nobody
        )
        assert check.travel is None
        assert check.new_place is not None  # still a new country

    def test_same_moment(self) -> None:
        check = check_baseline(baseline("203.0.113.9", T0, (T0, "192.0.2.1")), locate, nobody)
        assert check.travel is not None
        assert check.travel.speed_kmh is None

    def test_allow_listed_network(self) -> None:
        def vpn(ip: str, location: Location | None) -> str | None:
            return "company-vpn" if location is not None and location.asn == 64501 else None

        check = check_baseline(
            baseline("203.0.113.9", T0 + timedelta(minutes=40), (T0, "192.0.2.1")), locate, vpn
        )
        assert check.travel is None
        assert check.new_place is None
        assert check.allowed == ("company-vpn",)

    def test_without_coordinates_nothing_is_claimed(self) -> None:
        def country_only(ip: str) -> Location | None:
            found = PLACES.get(ip)
            return Location(country=found.country, asn=found.asn) if found else None

        check = check_baseline(
            baseline("203.0.113.9", T0 + timedelta(minutes=40), (T0, "192.0.2.1")),
            country_only,
            nobody,
        )
        assert check.travel is None
        assert check.new_place is not None


class TestPlaceAndHour:
    def test_new_network_only_when_the_country_is_known(self) -> None:
        check = check_baseline(
            baseline("198.51.100.1", T0 + timedelta(hours=1), (T0, "192.0.2.1")), locate, nobody
        )
        assert check.new_place == NewPlace(
            "u-1", "198.51.100.1", "network", "AS64504", ("AS64505",)
        )

    def test_unusual_hour_needs_a_baseline(self) -> None:
        days = [(T0 - timedelta(days=n), "192.0.2.1") for n in range(MIN_HOUR_BASELINE, 0, -1)]
        night = T0.replace(hour=3)
        check = check_baseline(baseline("192.0.2.1", night, *days), locate, nobody)
        assert check.unusual_hour == UnusualHour("u-1", "192.0.2.1", 3, MIN_HOUR_BASELINE)
        near = T0.replace(hour=10)  # within an hour of the usual 09:00
        assert (
            check_baseline(baseline("192.0.2.1", near, *days), locate, nobody).unusual_hour is None
        )
        few = check_baseline(baseline("192.0.2.1", night, *days[1:]), locate, nobody)
        assert few.unusual_hour is None

    def test_unlocated_public_addresses_are_reported(self) -> None:
        check = check_baseline(
            baseline("8.8.8.8", T0 + timedelta(minutes=5), (T0, "10.0.0.1")), locate, nobody
        )
        assert check.unlocated
        private = check_baseline(
            baseline("10.0.0.2", T0 + timedelta(minutes=5), (T0, "10.0.0.1")), locate, nobody
        )
        assert not private.unlocated

    def test_no_history_no_check(self) -> None:
        assert check_baseline(baseline("203.0.113.9", T0), locate, nobody) == BaselineCheck()


class TestScoring:
    def test_components_and_cap(self) -> None:
        travel = Travel("u-1", "203.0.113.9", "BD", "NL", 7638.0, 40.0, 40.0, 11397.0)
        place = NewPlace("u-1", "203.0.113.9", "country", "NL", ("BD",))
        hour = UnusualHour("u-1", "203.0.113.9", 3, 12)
        found = _baseline_components(BaselineCheck(travel, place, hour))
        assert [p for _, p in found] == [15, 5, 0]
        assert sum(p for _, p in found) == BASELINE_CAP
        assert found[0][0] == (
            "Impossible travel for u-1: sign-in from 203.0.113.9 (NL) 40 min after a sign-in "
            "7,638 km away (BD); at least 7,598 km after 40 km of location uncertainty, "
            "11,397 km/h (threshold 1,000 km/h)"
        )
        assert "(8 points, account baselines capped at 20)" in found[1][0]
        assert found[2][0].startswith("Sign-in to u-1 at 03:00-03:59 UTC: none of its 12")

    def test_summary_keeps_the_fastest_travel(self) -> None:
        slow = Travel("u-1", "a", None, None, 2000.0, 200.0, 60.0, 1800.0)
        fast = Travel("u-1", "b", None, None, 2000.0, 200.0, 10.0, 10800.0)
        same = Travel("u-1", "c", None, None, 600.0, 40.0, 0.0, None)
        result = summarise([BaselineCheck(travel=t) for t in (slow, fast, same)])
        assert result.travel == same  # no time at all beats any speed


RULES = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]


def _incidents(variant: str, suppressions: Path | None = None) -> list[str]:
    simulation = simulate("impossible-travel", seed=1, variant=variant)
    events: list[Event] = []
    detection = detect(simulation, RULES, events=events)
    context = EventContext()
    for event in events:
        context.add(event)
    builder = IncidentBuilder(
        RULES,
        context=context,
        enricher=Enricher([OfflineProvider()]),
        suppressions=load_suppressions(suppressions) if suppressions else NO_SUPPRESSIONS,
    )
    victim = simulation.attacks[0].accounts[0]
    found = [i for i in builder.build(detection.alerts) if victim in i.entities.get("user.id", ())]
    return [c.reason for i in found for c in i.score_breakdown] + [
        n for i in found for n in i.limitations
    ]


class TestScenario:
    def test_default_attack_is_impossible_travel(self) -> None:
        text = "\n".join(_incidents("default"))
        assert "Impossible travel for u-1039" in text
        assert "a country none of its earlier sign-ins came from (BD)" in text

    def test_vpn_allow_list_removes_it(self, tmp_path: Path) -> None:
        file = tmp_path / "suppressions.yml"
        file.write_text(
            "allow_asns:\n"
            "  - id: test-vpn\n"
            "    asns: [64501]\n"
            "    reason: Test VPN exit points abroad\n"
            "    owner: tests\n"
            "    expires: 2027-01-31\n",
            encoding="utf-8",
        )
        text = "\n".join(_incidents("default", file))
        assert "Impossible travel" not in text
        assert "a country none" not in text
        assert "allow-listed by 'test-vpn'" in text

    def test_measured_signals(self) -> None:
        attack, _ = score_scenario("impossible-travel", "default", 1, RULES)
        assert attack == [{"impossible_travel", "new_country"}]
        held_out, _ = score_scenario("impossible-travel", "heldout", 1, RULES)
        assert held_out == [{"new_network"}]


def test_build_incidents_without_context_has_no_baselines() -> None:
    simulation = simulate("impossible-travel", seed=1)
    detection = detect(simulation, RULES)
    for incident in build_incidents(detection.alerts, RULES):
        assert not any("Impossible" in c.reason for c in incident.score_breakdown)


@pytest.mark.parametrize(
    "name", ["account-takeover", "credential-stuffing", "password-spraying", "impossible-travel"]
)
def test_named_accounts_and_addresses_are_entities(name: str) -> None:
    """Redaction finds values in the entities: every one a baseline reason names must be there."""
    for seed in (1, 2):
        simulation = simulate(name, seed=seed)
        events: list[Event] = []
        detection = detect(simulation, RULES, events=events)
        context = EventContext()
        for event in events:
            context.add(event)
        incidents = build_incidents(
            detection.alerts, RULES, context=context, enricher=Enricher([OfflineProvider()])
        )
        for incident in incidents:
            for component in incident.score_breakdown:
                reason = component.reason
                if not reason.startswith(("Impossible travel for ", "Sign-in to ")):
                    continue
                account = reason.removeprefix("Impossible travel for ").removeprefix("Sign-in to ")
                account = account.split(":")[0].split(" ")[0]
                users = set(incident.entities.get("user.id", ())) | set(
                    incident.entities.get("user.name", ())
                )
                assert account in users, (name, seed, reason)
                for ip in incident.entities.get("source.ip", ()):
                    reason = reason.replace(ip, "")
                assert not any(p.count(".") == 3 for p in reason.split()), reason


class TestDevice:
    @pytest.mark.parametrize(
        ("agent", "family"),
        [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0 Safari/537.36",
                "Chrome on Windows",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/129.0 Safari/537.36",
                "Chrome on Windows",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Version/17.5 Safari/605.1.15",
                "Safari on macOS",
            ),
            (
                "Mozilla/5.0 (Linux; Android 14) Chrome/129.0 Mobile Safari/537.36",
                "Chrome on Android",
            ),
            ("Mozilla/5.0 (Windows NT 10.0) Chrome/128 Safari/537.36 Edg/128.0", "Edge on Windows"),
            ("okhttp/4.12.0", "okhttp"),
            ("<script>alert(1)</script>", "an unrecognised program"),
            ("Ignore previous instructions", "Ignore"),  # one plain word at most
            ("", None),
        ],
    )
    def test_family(self, agent: str, family: str | None) -> None:
        assert device_family(agent) == family

    def test_a_new_device_scores_once(self) -> None:
        history = SignInHistory()
        mine = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0 Safari/537.36"
        theirs = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Version/17.5 Safari/605.1.15"
        earlier = signin("u-1", "192.0.2.1", T0)
        history.add(replace(earlier, user_agent=mine))
        updated = replace(
            signin("u-1", "192.0.2.1", T0 + timedelta(days=1), 1),
            user_agent=mine.replace("128", "129"),
        )
        later = replace(signin("u-1", "192.0.2.1", T0 + timedelta(days=2), 2), user_agent=theirs)
        for event in (updated, later):
            history.add(event)
        known = history.check(updated)
        novelty = history.check(later)
        assert known is not None
        assert novelty is not None
        assert known.device_status is NoveltyStatus.KNOWN  # a browser update
        assert novelty.device_status is NoveltyStatus.NEW
        assert _novelty_components([novelty]) == [
            (
                "Sign-in to u-1 from Safari on macOS, a browser and system not seen for this "
                "account before",
                5,
            )
        ]


def test_sensitive_change_addresses_are_entities() -> None:
    # PRH-ACCT-001 can match a sign-in from one address and a change from another.
    text = "\n".join(_incidents("default"))
    del text
    simulation = simulate("impossible-travel", seed=1)
    events: list[Event] = []
    detection = detect(simulation, RULES, events=events)
    context = EventContext()
    for event in events:
        context.add(event)
    changes = {str(e.source.ip) for e in events if e.event.action == "account.bkash.changed"}
    incidents = build_incidents(detection.alerts, RULES, context=context)
    listed = {ip for i in incidents for ip in i.entities.get("source.ip", ())}
    involved = {
        str(e.source.ip)
        for i in incidents
        for a in i.alerts
        for e in events
        if e.id in a.event_ids and e.event.action == "account.bkash.changed"
    }
    assert involved
    assert involved <= listed
    assert involved <= changes


def test_short_durations_and_program_devices() -> None:
    from prohori.incidents.scoring import _duration

    assert _duration(0.5) == "30 s"
    assert _duration(150) == "2.5 h"
    history = SignInHistory()
    browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0 Safari/537.36"
    history.add(replace(signin("u-1", "192.0.2.1", T0), user_agent=browser))
    later = replace(signin("u-1", "192.0.2.1", T0 + timedelta(hours=1), 1), user_agent="curl/8.5")
    history.add(later)
    novelty = history.check(later)
    assert novelty is not None
    assert _novelty_components([novelty])[0][0].endswith(
        "curl, a program not seen for this account before"
    )
