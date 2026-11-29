# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure the account-baseline signals (impossible travel, a new country or network, an
unusual hour) on the simulated scenarios.

Rules are scored in :mod:`prohori.simulate.evaluate`; this module scores what the incident
builder adds. Each scenario, variant and seed is simulated, detected with the built-in rules,
and grouped into incidents with the bundled offline location data, as ``prohori incidents``
does by default. An incident is an **attack incident** when at least half of its alerts' events
come from attack lines, otherwise a **benign incident**. For each signal the results count the
attack incidents that carry it (the scenario's attack was "seen" by the signal) and the benign
incidents that carry it (false signals in the background).
"""

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field

from prohori.enrich import Enricher
from prohori.enrich.addresses import IPAddress
from prohori.enrich.location import Location
from prohori.enrich.offline import OfflineProvider
from prohori.incidents import EventContext, build_incidents
from prohori.rules import CompiledRule
from prohori.schema import Event, Incident
from prohori.simulate.evaluate import DEFAULT_SEEDS, detect
from prohori.simulate.run import simulate
from prohori.simulate.scenarios import SCENARIOS, VARIANTS

RESULTS_FORMAT = "prohori.baselines-eval/2"
#: Where :class:`MislocatingProvider` puts the addresses it moves (Singapore).
GATEWAY = Location(1.3521, 103.8198, 100.0, "SG")
#: The shares of mislocated addresses measured on the default variants.
LOCATION_ERRORS = (0.05, 0.1, 0.2)
#: Score reasons that show each signal (incidents/scoring.py).
SIGNALS = {
    "impossible_travel": "Impossible travel for ",
    "new_country": ", a country none of its earlier sign-ins came from",
    "new_network": ", new for the account (earlier: AS",
    "unusual_hour": " earlier sign-ins were within an hour of that time",
}
CAVEAT = (
    "Synthetic results with synthetic locations: the bundled offline data places the "
    "customers' networks in Bangladesh and the attackers' provider in the Netherlands. They "
    "show that the checks work as specified and where they cannot see an attack (a proxy in "
    "the victim's country or network), not how often real geolocation is wrong."
)


@dataclass
class SignalScore:
    runs: int = 0
    attack_incidents: int = 0
    benign_incidents: int = 0
    attack: dict[str, int] = field(default_factory=lambda: dict.fromkeys(SIGNALS, 0))
    benign: dict[str, int] = field(default_factory=lambda: dict.fromkeys(SIGNALS, 0))

    def as_dict(self) -> dict[str, object]:
        return {
            "runs": self.runs,
            "attack_incidents": self.attack_incidents,
            "benign_incidents": self.benign_incidents,
            "attack_incidents_with": dict(self.attack),
            "benign_incidents_with": dict(self.benign),
        }


def _signals(incident: Incident) -> set[str]:
    reasons = [c.reason for c in incident.score_breakdown]
    return {name for name, text in SIGNALS.items() if any(text in r for r in reasons)}


class MislocatingProvider(OfflineProvider):
    """The bundled offline data, with a share of addresses placed at a distant gateway.

    Evaluation only: real geolocation often puts mobile and carrier addresses at the carrier's
    gateway, hundreds or thousands of km away. ``share`` of the documentation addresses (chosen
    by a hash of the address and ``seed``, so runs repeat) are placed in Singapore, about
    2,900 km from the simulated customers in Dhaka.
    """

    def __init__(self, share: float, seed: int) -> None:
        super().__init__()
        self.share = share
        self.seed = seed

    def _moved(self, address: str) -> bool:
        digest = hashlib.sha256(f"{self.seed}:{address}".encode()).digest()
        return int.from_bytes(digest[:4], "big") / 2**32 < self.share

    def locate(self, address: IPAddress) -> Location | None:
        found = super().locate(address)
        if found is None or not self._moved(str(address)):
            return found
        return Location(GATEWAY.latitude, GATEWAY.longitude, GATEWAY.accuracy_km, "SG", found.asn)


def score_scenario(
    name: str,
    variant: str,
    seed: int,
    rules: Sequence[CompiledRule],
    *,
    location_error: float = 0.0,
) -> tuple[list[set[str]], list[set[str]]]:
    """The signals of each attack incident and each benign incident of one run.

    ``location_error`` places that share of addresses at a distant gateway
    (:class:`MislocatingProvider`).
    """
    simulation = simulate(name, seed=seed, variant=variant)
    events: list[Event] = []
    detection = detect(simulation, rules, events=events)
    context = EventContext()
    for event in events:
        context.add(event)
    labels = [attack for _, attack in simulation.lines]
    provider = (
        MislocatingProvider(location_error, seed) if location_error > 0 else OfflineProvider()
    )
    incidents = build_incidents(
        detection.alerts, rules, context=context, enricher=Enricher([provider])
    )
    attack: list[set[str]] = []
    benign: list[set[str]] = []
    for incident in incidents:
        lines = [
            detection.line_of[e]
            for a in incident.alerts
            for e in a.event_ids
            if e in detection.line_of
        ]
        hostile = sum(1 for n in lines if labels[n - 1] is not None)
        (attack if lines and hostile * 2 >= len(lines) else benign).append(_signals(incident))
    return attack, benign


def evaluate_baselines(
    rules: Sequence[CompiledRule],
    *,
    seeds: Sequence[int] = DEFAULT_SEEDS,
    scenarios: Sequence[str] | None = None,
) -> dict[str, object]:
    """Count the signals on attack and benign incidents, per variant and scenario."""
    names = sorted(scenarios or SCENARIOS)
    variants: dict[str, object] = {}
    for variant in VARIANTS:
        scores: dict[str, SignalScore] = {}
        for name in names:
            score = scores.setdefault(name, SignalScore())
            for seed in seeds:
                attack, benign = score_scenario(name, variant, seed, rules)
                score.runs += 1
                score.attack_incidents += len(attack)
                score.benign_incidents += len(benign)
                for found, counts in ((attack, score.attack), (benign, score.benign)):
                    for signals in found:
                        for signal in signals:
                            counts[signal] += 1
        variants[variant] = {n: s.as_dict() for n, s in sorted(scores.items())}
    errors: dict[str, object] = {}
    for share in LOCATION_ERRORS:
        total = SignalScore()
        for name in names:
            for seed in seeds:
                attack, benign = score_scenario(name, "default", seed, rules, location_error=share)
                total.runs += 1
                total.attack_incidents += len(attack)
                total.benign_incidents += len(benign)
                for found, counts in ((attack, total.attack), (benign, total.benign)):
                    for signals in found:
                        for signal in signals:
                            counts[signal] += 1
        errors[f"{share:g}"] = total.as_dict()
    return {
        "format": RESULTS_FORMAT,
        "seeds": list(seeds),
        "scenarios": names,
        "signals": sorted(SIGNALS),
        "variants": variants,
        "location_error": {"variant": "default", "gateway": "Singapore", "shares": errors},
        "caveat": CAVEAT,
    }
