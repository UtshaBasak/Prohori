# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The attack scenarios. Each declares, before any evaluation is run, which rules should detect it.

Every scenario has a ``default`` variant and two held-out variants. ``heldout`` changes the
attacker's behaviour in ways a real attacker would (slower, spread over more addresses,
obfuscated, outside a time window) and exists to show where the rules stop working.
``heldout2`` was added after the evasion-resistant rules were fixed (ADR-0036) and is derived
from ``heldout`` by a fixed rule: rates halved, sources doubled, and a distributed attack's
sources spread over every documentation network (:meth:`AddressPool.take_spread`). The expected
rules are the same for every variant: a miss in a held-out variant is a real miss.

Where attackers come from (address model 2, fixed before any rule was scored on it):

* every default attack: one address, or two for credential stuffing, in one provider network
  (``203.0.113.0/24``, which holds no benign address);
* held-out SSH guessing (3 addresses) and password spraying (4 addresses): inside that one
  provider network, as a careful attacker renting a few servers from one host would be;
* held-out credential stuffing (30 addresses), described as spread out: spread over every
  network, like the whole of ``heldout2``;
* token reuse: one address (IPv6 in the held-out variants); account takeover, admin misuse, web
  scanning and injection: one address.
"""

import ipaddress
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from prohori.simulate import formats
from prohori.simulate.addresses import CUSTOMER_NETWORKS, HOSTILE, IPV6, AddressPool
from prohori.simulate.background import (
    BROWSERS,
    RequestIds,
    admin_background,
    app_background,
    population,
    ssh_background,
    user_fields,
    web_background,
)
from prohori.simulate.cloudtrail import (
    ADMIN,
    ENUMERATION,
    HIDDEN,
    REPORTS,
    SDK,
    TRAIL,
    account_background,
    iam_user,
    ingress,
)
from prohori.simulate.model import Attack, Recorder
from prohori.simulate.sysmon import (
    DOCUMENTS,
    EXPLORER,
    OFFICE,
    POWERSHELL,
    USER,
    WINDOWS,
    encoded,
    workstation_background,
)
from prohori.simulate.windows import COMMON_NAMES, STAFF, windows_background

Params = Mapping[str, float]
Generator = Callable[[Recorder, AddressPool, Params, str], None]

VARIANTS: Final = ("default", "heldout", "heldout2")


@dataclass(frozen=True)
class Scenario:
    """A named attack scenario and how to write it."""

    name: str
    description: str
    parser: str  # the Prohori parser that reads the output
    extension: str
    defaults: Mapping[str, Mapping[str, float]]  # variant -> parameter defaults
    starts: Mapping[str, str]  # variant -> ISO start time
    generate: Generator

    @property
    def filename(self) -> str:
        return f"{self.name}{self.extension}"


def _int(params: Params, name: str) -> int:
    return int(params[name])


def _sources(pool: AddressPool, network: str, count: int, variant: str) -> list[str]:
    """An attack's sources: from one range, or spread over every network in ``heldout2``."""
    return pool.take_spread(count) if variant == "heldout2" else pool.take_many(network, count)


# --------------------------------------------------------------------------- SSH


def ssh_bruteforce(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    ssh_background(rec, pool, _int(p, "duration"), p["noise"])
    sources = _sources(pool, HOSTILE, _int(p, "sources"), variant)
    names: tuple[str, ...] = ("root", "admin", "ubuntu", "test", "oracle", "postgres")
    if variant != "default":
        names = ("root",)  # only a real account: no "Invalid user" lines
    attack = rec.attack(
        Attack(
            id="ssh-bruteforce-1",
            kind="ssh-bruteforce",
            description="Password guessing against SSH accounts",
            expected_rules=("PRH-AUTH-001", "PRH-SSH-001", "PRH-AUTH-005", "PRH-AUTH-006"),
            sources=tuple(sources),
            accounts=names,
        )
    )
    rng = rec.rng
    gap = 1 / (p["rate"] * len(sources))  # each source sends `rate` attempts per minute
    pid = 9000
    for n in range(_int(p, "attempts")):
        minute = p["attack_at"] + n * gap + rng.uniform(0, gap / 4)
        ip = sources[n % len(sources)]
        name = names[n % len(names)]
        pid += 1
        port = rng.randrange(30000, 60000)
        when = rec.at(minute)
        if name == "root":
            rec.add(
                when,
                formats.syslog(
                    when, "sshd", pid, f"Failed password for root from {ip} port {port} ssh2"
                ),
                attack,
            )
            if n % 6 == 5:
                rec.add(
                    when,
                    formats.syslog(
                        when,
                        "sshd",
                        pid,
                        f"error: maximum authentication attempts exceeded for root from {ip} "
                        f"port {port} ssh2 [preauth]",
                    ),
                    attack,
                )
                rec.add(
                    when,
                    formats.syslog(
                        when,
                        "sshd",
                        pid,
                        f"Disconnecting authenticating user root {ip} port {port}: "
                        "Too many authentication failures [preauth]",
                    ),
                    attack,
                )
        else:
            rec.add(
                when,
                formats.syslog(when, "sshd", pid, f"Invalid user {name} from {ip} port {port}"),
                attack,
            )
            rec.add(
                when,
                formats.syslog(
                    when,
                    "sshd",
                    pid,
                    "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
                    f"ruser= rhost={ip}",
                ),
                attack,
            )
            rec.add(
                when,
                formats.syslog(
                    when,
                    "sshd",
                    pid,
                    f"Failed password for invalid user {name} from {ip} port {port} ssh2",
                ),
                attack,
            )
            rec.add(
                when,
                formats.syslog(
                    when,
                    "sshd",
                    pid,
                    f"Connection closed by invalid user {name} {ip} port {port} [preauth]",
                ),
                attack,
            )


# --------------------------------------------------------------------------- app events


def _app_setup(rec: Recorder, pool: AddressPool, p: Params) -> tuple[RequestIds, list[str]]:
    ids = RequestIds("req")
    people = population(rec, pool, _int(p, "users"))
    app_background(rec, people, ids, _int(p, "duration"), p["noise"])
    return ids, people.accounts


def password_spraying(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    ids, accounts = _app_setup(rec, pool, p)
    sources = _sources(pool, HOSTILE, _int(p, "sources"), variant)
    targets = accounts[: _int(p, "attempts")] if _int(p, "attempts") <= len(accounts) else accounts
    attack = rec.attack(
        Attack(
            id="password-spraying-1",
            kind="password-spraying",
            description="One common password tried against many accounts",
            expected_rules=(
                "PRH-AUTH-002",
                "PRH-AUTH-001",
                "PRH-AUTH-007",
                "PRH-AUTH-011",
                "PRH-AUTH-012",
            ),
            sources=tuple(sources),
            accounts=tuple(targets),
        )
    )
    rng = rec.rng
    gap = 1 / (p["rate"] * len(sources))  # each source sends `rate` attempts per minute
    for n, account in enumerate(targets):
        when = rec.at(p["attack_at"] + n * gap + rng.uniform(0, gap / 4))
        rec.add(
            when,
            formats.app(
                when,
                "auth.signin.failure",
                "authentication",
                "failure",
                ip=sources[n % len(sources)],
                request_id=ids.next(),
                user_agent="python-requests/2.32.3",
                user=user_fields(account),
                reason="bad_password",
            ),
            attack,
        )


def credential_stuffing(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    ids, accounts = _app_setup(rec, pool, p)
    count = _int(p, "sources")  # spread out except in the default variant
    sources = pool.take_many(HOSTILE, count) if variant == "default" else pool.take_spread(count)
    attack = rec.attack(
        Attack(
            id="credential-stuffing-1",
            kind="credential-stuffing",
            description="Leaked email and password pairs replayed; a few still work",
            expected_rules=(
                "PRH-AUTH-001",
                "PRH-AUTH-002",
                "PRH-AUTH-003",
                "PRH-AUTH-008",
                "PRH-AUTH-009",
            ),
            sources=tuple(sources),
        )
    )
    rng = rec.rng
    gap = 1 / (p["rate"] * len(sources))
    for n in range(_int(p, "attempts")):
        ip = sources[n % len(sources)]
        when = rec.at(p["attack_at"] + n * gap + rng.uniform(0, gap / 4))
        if rng.random() < 0.3:  # an email the shop does not know: no hash is logged
            rec.add(
                when,
                formats.app(
                    when,
                    "auth.signin.failure",
                    "authentication",
                    "failure",
                    ip=ip,
                    request_id=ids.next(),
                    user_agent="python-requests/2.32.3",
                    reason="unknown_user",
                ),
                attack,
            )
            continue
        account = f"u-{5000 + n}" if rng.random() < 0.5 else rng.choice(accounts)
        works = rng.random() < 0.06
        rec.add(
            when,
            formats.app(
                when,
                "auth.signin.success" if works else "auth.signin.failure",
                "authentication",
                "success" if works else "failure",
                ip=ip,
                request_id=ids.next(),
                user_agent="python-requests/2.32.3",
                user=user_fields(account),
                reason=None if works else "bad_password",
            ),
            attack,
        )


def token_reuse(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    ids, accounts = _app_setup(rec, pool, p)
    victims = accounts[: _int(p, "attempts")]
    source = pool.take(HOSTILE if variant == "default" else IPV6)
    attack = rec.attack(
        Attack(
            id="token-reuse-1",
            kind="token-reuse",
            description="Stolen refresh tokens replayed after the victims already used them",
            expected_rules=("PRH-SESS-001",),
            sources=(source,),
            accounts=tuple(victims),
        )
    )
    for n, victim in enumerate(victims):
        when = rec.at(p["attack_at"] + n * 7.5 + rec.rng.uniform(0, 2))
        client = "web" if variant == "default" else "android/10203"
        rec.add(
            when,
            formats.app(
                when,
                "session.refresh.reuse_detected",
                "session",
                "failure",
                ip=source,
                request_id=ids.next(),
                client=client,
                user_agent="okhttp/4.12.0",
                route="/api/auth/refresh",
                user=user_fields(victim),
                severity="high",
            ),
            attack,
        )


def account_takeover(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    ids, accounts = _app_setup(rec, pool, p)
    victim = accounts[-1]
    source = pool.take(HOSTILE)
    attack = rec.attack(
        Attack(
            id="account-takeover-1",
            kind="account-takeover",
            description="Password guessing on one account, sign-in, 2FA and payout changes",
            expected_rules=("PRH-AUTH-001", "PRH-AUTH-003", "PRH-ACCT-001", "PRH-AUTH-010"),
            sources=(source,),
            accounts=(victim,),
        )
    )
    rng = rec.rng
    user = user_fields(victim)
    gap = 1 / p["rate"]
    start = p["attack_at"]
    for n in range(_int(p, "attempts")):
        when = rec.at(start + n * gap + rng.uniform(0, gap / 4))
        rec.add(
            when,
            formats.app(
                when,
                "auth.signin.failure",
                "authentication",
                "failure",
                ip=source,
                request_id=ids.next(),
                user_agent="python-requests/2.32.3",
                user=user,
                reason="bad_password",
            ),
            attack,
        )
    signed_in = start + _int(p, "attempts") * gap + 0.5
    when = rec.at(signed_in)
    rec.add(
        when,
        formats.app(
            when,
            "auth.signin.success",
            "authentication",
            "success",
            ip=source,
            request_id=ids.next(),
            user_agent="python-requests/2.32.3",
            user=user,
        ),
        attack,
    )
    changes = (("account.2fa.disabled", 1.5), ("account.bkash.changed", 2.2))
    if variant != "default":  # waits longer than PRH-ACCT-001's 30 minutes before acting
        changes = (("account.bkash.changed", 35.0), ("account.password.changed", 41.0))
    for action, after in changes:
        when = rec.at(signed_in + after)
        rec.add(
            when,
            formats.app(
                when,
                action,
                "account",
                "success",
                ip=source,
                request_id=ids.next(),
                user_agent="python-requests/2.32.3",
                method="PATCH",
                route="/api/account",
                user=user,
                severity="high",
            ),
            attack,
        )


def _denied(when: datetime, ids: RequestIds, ip: str, account: str, path: str, agent: str) -> str:
    return formats.app(
        when,
        "authz.denied",
        "authorization",
        "failure",
        ip=ip,
        request_id=ids.next(),
        user_agent=agent,
        method="GET",
        route=path,
        user=user_fields(account),
        severity="medium",
    )


def bot_abuse(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    """A scraper that runs into the rate limit and the bot check. Honest clients do too: here two
    customers whose app tries again too fast, a dozen times or so."""
    ids, _accounts = _app_setup(rec, pool, p)
    rng = rec.rng
    for _ in range(2):
        ip, start = pool.household(), rng.uniform(0, p["duration"] - 10)
        for _ in range(rng.randint(8, 15)):
            when = rec.at(start + rng.uniform(0, 4))
            line = formats.app(
                when, "ratelimit.exceeded", "abuse", "failure", ip=ip, request_id=ids.next(),
                user_agent=BROWSERS[0], method="GET", route="/api/books",
            )  # fmt: skip
            rec.add(when, line)
    sources = _sources(pool, HOSTILE, _int(p, "sources"), variant)
    attack = rec.attack(
        Attack(
            id="bot-abuse-1",
            kind="bot-abuse",
            description="A scraper takes the whole catalogue and fails the bot check",
            expected_rules=("PRH-ABUSE-001",),
            sources=tuple(sources),
        )
    )
    gap = 1 / (p["rate"] * len(sources))
    for n in range(_int(p, "attempts")):
        when = rec.at(p["attack_at"] + n * gap + rng.uniform(0, gap / 4))
        limited = rng.random() < 0.8
        line = formats.app(
            when,
            "ratelimit.exceeded" if limited else "turnstile.failed",
            "abuse",
            "failure",
            ip=sources[n % len(sources)],
            request_id=ids.next(),
            user_agent="python-requests/2.32.3",
            method="GET" if limited else "POST",
            route="/api/books" if limited else "/api/auth/signin",
        )
        rec.add(when, line, attack)


def lockout_campaign(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    """Many addresses guess at many accounts until those lock. Customers lock themselves out as
    well: here three of them, at any time."""
    ids, accounts = _app_setup(rec, pool, p)
    rng = rec.rng
    for account in rng.sample(accounts, 3):
        when = rec.at(rng.uniform(0, p["duration"]))
        line = formats.app(
            when, "auth.lockout", "authentication", "failure", ip=pool.household(),
            request_id=ids.next(), user_agent=BROWSERS[0], user=user_fields(account),
            severity="medium",
        )  # fmt: skip
        rec.add(when, line)
    sources = _sources(pool, HOSTILE, _int(p, "sources"), variant)
    targets = accounts[: _int(p, "attempts")]
    attack = rec.attack(
        Attack(
            id="lockout-campaign-1",
            kind="lockout-campaign",
            description="Guessing at many accounts from many addresses until they lock",
            expected_rules=("PRH-AUTH-004",),
            sources=tuple(sources),
            accounts=tuple(targets),
        )
    )
    gap = 1 / p["rate"]  # accounts locked in a minute
    for n, account in enumerate(targets):
        for guess in range(5):
            when = rec.at(p["attack_at"] + (n + guess / 6) * gap)
            last = guess == 4
            line = formats.app(
                when,
                "auth.lockout" if last else "auth.signin.failure",
                "authentication",
                "failure",
                ip=sources[(5 * n + guess) % len(sources)],
                request_id=ids.next(),
                user_agent="python-requests/2.32.3",
                user=user_fields(account),
                reason=None if last else "bad_password",
                severity="medium" if last else "low",
            )
            rec.add(when, line, attack)


def id_probing(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    """A signed-in customer asks for other people's orders by counting up. An old bookmark or a
    menu of another role is refused too: here two customers, at two or three places each."""
    ids, accounts = _app_setup(rec, pool, p)
    rng = rec.rng
    for account in accounts[:2]:
        ip, start = pool.household(), rng.uniform(0, p["duration"] - 10)
        for path in rng.sample(("/admin", "/api/reports", "/api/staff", "/api/audit"), 3):
            when = rec.at(start + rng.uniform(0, 8))
            rec.add(when, _denied(when, ids, ip, account, path, BROWSERS[0]))
    sources = _sources(pool, HOSTILE, _int(p, "sources"), variant)
    thief = accounts[-1]
    attack = rec.attack(
        Attack(
            id="id-probing-1",
            kind="id-probing",
            description="Other people's orders asked for one number after the other",
            expected_rules=("PRH-AUTHZ-001",),
            sources=tuple(sources),
            accounts=(thief,),
        )
    )
    gap = 1 / p["rate"]
    first = rng.randint(10_000, 90_000)
    for n in range(_int(p, "attempts")):
        when = rec.at(p["attack_at"] + n * gap + rng.uniform(0, gap / 4))
        ip = sources[n % len(sources)]
        path = f"/api/orders/{first + n}"
        rec.add(when, _denied(when, ids, ip, thief, path, "python-requests/2.32.3"), attack)


def _same_network(pool: AddressPool, address: str) -> str:
    """Another address in ``address``'s documentation /24, or another /48 for IPv6."""
    if ":" in address:
        return pool.take_v6_network()
    return pool.take(str(ipaddress.ip_network(f"{address}/24", strict=False)))


def _other_network(pool: AddressPool, address: str) -> str:
    """An address in a benign IPv4 /24 other than ``address``'s."""
    home = None if ":" in address else str(ipaddress.ip_network(f"{address}/24", strict=False))
    return pool.take(next(n for n in CUSTOMER_NETWORKS if n != home))


def impossible_travel(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    """A phished password used from far away soon after the owner signed in at home.

    ``heldout`` signs in through a residential proxy in the owner's country but another network;
    ``heldout2`` through one in the owner's own network, which no location check can see.
    """
    ids = RequestIds("req")
    people = population(rec, pool, _int(p, "users"))
    app_background(rec, people, ids, _int(p, "duration"), p["noise"])
    victim = people.accounts[-1]
    home = people.homes[victim]
    client, agent = people.clients[victim]
    user = user_fields(victim)
    start = p["attack_at"]
    owner_at = rec.at(start - 30 + rec.rng.uniform(0, 5))  # the owner, at home: benign
    rec.add(
        owner_at,
        formats.app(
            owner_at,
            "auth.signin.success",
            "authentication",
            "success",
            ip=home,
            request_id=ids.next(),
            client=client,
            user_agent=agent,
            user=user,
        ),
    )
    if variant == "default":
        source = pool.take(HOSTILE)
    elif variant == "heldout":
        source = _other_network(pool, home)
    else:
        source = _same_network(pool, home)
    attack = rec.attack(
        Attack(
            id="impossible-travel-1",
            kind="impossible-travel",
            description="A phished password used from far away, then the payout number changed",
            expected_rules=("PRH-ACCT-001",),
            sources=(source,),
            accounts=(victim,),
        )
    )
    signed_in = rec.at(start + rec.rng.uniform(0, 2))
    rec.add(
        signed_in,
        formats.app(
            signed_in,
            "auth.signin.success",
            "authentication",
            "success",
            ip=source,
            request_id=ids.next(),
            user_agent=BROWSERS[1],
            user=user,
        ),
        attack,
    )
    changed = signed_in + timedelta(minutes=2.5)
    rec.add(
        changed,
        formats.app(
            changed,
            "account.bkash.changed",
            "account",
            "success",
            ip=source,
            request_id=ids.next(),
            user_agent=BROWSERS[1],
            method="PATCH",
            route="/api/account",
            user=user,
            severity="high",
        ),
        attack,
    )


def admin_misuse(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    ids, _accounts = _app_setup(rec, pool, p)
    admins = {"u-0001": pool.household(), "u-0002": pool.household()}
    # Background starts at 00:00 Dhaka time (18:00 UTC); office hours are 10:00-18:00 local,
    # which only fall inside the background when it runs that long.
    admin_background(rec, ids, admins, day_start=600, day_end=1080)
    source = pool.take(HOSTILE)
    attack = rec.attack(
        Attack(
            id="admin-misuse-1",
            kind="admin-misuse",
            description="A hijacked admin session grants admin rights to the attacker's account",
            expected_rules=("PRH-ADMIN-001", "PRH-ADMIN-002"),
            sources=(source,),
            accounts=("u-0002", "u-6666"),
        )
    )
    start = p["attack_at"]
    steps = (
        ("auth.signin.success", "authentication", "/api/auth/signin", {"id": "u-0002"}),
        ("admin.role.granted", "admin", "/api/admin/roles", {"id": "u-0002"}),
        ("admin.payout.recorded", "admin", "/api/admin/payouts", {"id": "u-0002"}),
    )
    for n, (action, category, route, user) in enumerate(steps):
        when = rec.at(start + n * 4 + rec.rng.uniform(0, 1))
        rec.add(
            when,
            formats.app(
                when,
                action,
                category,
                "success",
                ip=source,
                request_id=ids.next(),
                route=route,
                user=user,
                severity="high",
            ),
            attack,
        )


# --------------------------------------------------------------------------- web


SCAN_PATHS = (
    "/.env",
    "/.git/config",
    "/wp-login.php",
    "/wp-admin/",
    "/phpmyadmin/",
    "/xmlrpc.php",
    "/server-status",
    "/backup.zip",
    "/config.json",
    "/admin/",
    "/login.php",
    "/test.php",
    "/old/",
    "/api/v1/",
    "/console",
    "/.aws/credentials",
    "/shell.php",
    "/info.php",
)


def web_scanning(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    web_background(rec, pool, _int(p, "duration"), p["noise"])
    source = pool.take(HOSTILE)
    agent = "Mozilla/5.0 zgrab/0.x" if variant == "default" else BROWSERS[0]
    attack = rec.attack(
        Attack(
            id="web-scanning-1",
            kind="web-scanning",
            description="An automated scan for admin tools, backups and leaked files",
            expected_rules=("PRH-WEB-001", "PRH-WEB-003", "PRH-WEB-004"),
            sources=(source,),
        )
    )
    rng = rec.rng
    gap = 1 / p["rate"]
    for n in range(_int(p, "attempts")):
        when = rec.at(p["attack_at"] + n * gap + rng.uniform(0, gap / 4))
        path = SCAN_PATHS[n % len(SCAN_PATHS)]
        if n >= len(SCAN_PATHS):
            stem = rng.choice(("admin", "backup", "old", "dev", "tmp"))
            path = f"/{stem}{n}{rng.choice(('.php', '/', '.bak', '.zip'))}"
        status = 200 if path == "/admin/" else 404
        rec.add(when, formats.access(when, source, "GET", path, status, 153, agent), attack)


INJECTIONS = (
    "/books?id=1%27%20OR%20%271%27%3D%271",
    "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/download?file=..%2F..%2F..%2Fetc%2Fpasswd",
    "/books?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
    "/search?q=%22%3E%3Csvg%20onload%3Dalert(1)%3E",
    "/books?id=1%3BSELECT%20SLEEP(5)",
)
OBFUSCATED = (
    "/books?id=1%27/**/oR/**/%271%27%3D%271",
    "/books?id=1%20UnIoN/**/SeLeCt%20username,password%20FROM%20users",
    "/search?q=%253Cscript%253Ealert(1)%253C%252Fscript%253E",
    "/download?file=....%2F%2F....%2F%2Fetc%2Fpasswd",
    "/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
    "/books?id=1%20AND%20(SELECT%201%20FROM%20(SELECT(SLEEP(5)))a)",
)


def injection(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    web_background(rec, pool, _int(p, "duration"), p["noise"])
    source = pool.take(HOSTILE)
    payloads = INJECTIONS if variant == "default" else OBFUSCATED
    attack = rec.attack(
        Attack(
            id="injection-1",
            kind="injection",
            description="SQL injection, cross-site scripting and path traversal probes",
            expected_rules=("PRH-WEB-002",),
            sources=(source,),
        )
    )
    rng = rec.rng
    gap = 1 / p["rate"]
    for n in range(_int(p, "attempts")):
        when = rec.at(p["attack_at"] + n * gap + rng.uniform(0, gap / 4))
        target = payloads[n % len(payloads)]
        status = rng.choice((400, 403, 500, 200))
        rec.add(when, formats.access(when, source, "GET", target, status, 420, BROWSERS[2]), attack)


# --------------------------------------------------------------------------- registry

# --------------------------------------------------------------------------- Windows


def windows_signin(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    log = windows_background(rec, pool, _int(p, "duration"), p["noise"])
    sources = _sources(pool, HOSTILE, _int(p, "sources"), variant)
    # Common names first (a spray), then the built-in administrator over and over (guessing).
    names = (*COMMON_NAMES[:4], *STAFF[:4])
    attack = rec.attack(
        Attack(
            id="windows-signin-1",
            kind="windows-signin",
            description="Remote-desktop password spraying and guessing, a sign-in, then a new "
            "administrator account",
            expected_rules=("PRH-WIN-001", "PRH-WIN-002", "PRH-WIN-003", "PRH-WIN-004"),
            sources=tuple(sources),
            accounts=("administrator", "svc-update"),
        )
    )
    rng = rec.rng
    gap = 1 / (p["rate"] * len(sources))  # each source sends `rate` attempts per minute
    attempts = _int(p, "attempts")
    for n in range(attempts):
        minute = p["attack_at"] + n * gap + rng.uniform(0, gap / 4)
        name = names[n] if n < len(names) else "administrator"
        log.failure(
            rec.at(minute),
            name,
            sources[n % len(sources)],
            unknown=name in COMMON_NAMES and name != "administrator",
            logon_type=10,
            workstation="-",
            attack=attack,
        )
    # The guess that works comes from the source that sent the last failure.
    winner = sources[(attempts - 1) % len(sources)]
    signed_in = p["attack_at"] + attempts * gap + 0.4
    log.logon(rec.at(signed_in), "administrator", winner, logon_type=10, attack=attack)
    log.account_created(rec.at(signed_in + 2.5), "administrator", "svc-update", attack)
    log.added_to_administrators(rec.at(signed_in + 2.8), "administrator", "svc-update", attack)


def windows_intrusion(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    log = workstation_background(rec, pool, _int(p, "duration"), p["noise"])
    server = pool.take(HOSTILE)
    attack = rec.attack(
        Attack(
            id="windows-intrusion-1",
            kind="windows-intrusion",
            description="A malicious document runs a script, which installs persistence, dumps "
            "credentials and signs in to the file server",
            expected_rules=("PRH-PROC-001", "PRH-PROC-002", "PRH-PROC-003", "PRH-PROC-004"),
            sources=(),  # an intrusion on a host: no attacking address signs in
            accounts=("amina", "it-admin"),
        )
    )
    start = p["attack_at"]
    at = rec.at
    stage = encoded("Write-Output prohori-simulated-stage")
    payload = "C:\\Users\\amina\\AppData\\Roaming\\UpdHelper\\updhelper.exe"
    if variant == "default":
        # A macro document from mail starts encoded PowerShell.
        word = OFFICE + "WINWORD.EXE"
        log.process(
            at(start),
            word,
            f'"{word}" /n "{DOCUMENTS}invoice-4471.docm"',
            OFFICE + "OUTLOOK.EXE",
            attack=attack,
        )
        log.process(
            at(start + 0.3),
            POWERSHELL,
            f"powershell.exe -nop -w hidden -enc {stage}",
            word,
            attack=attack,
        )
        script_image = POWERSHELL
    else:
        # A script from a zip file, started by Explorer, runs plain PowerShell: no Office parent,
        # no encoded command.
        wscript = WINDOWS + "wscript.exe"
        log.process(
            at(start), wscript, f'wscript.exe "{DOCUMENTS}invoice-4471.js"', EXPLORER, attack=attack
        )
        log.process(
            at(start + 0.3),
            POWERSHELL,
            'powershell.exe -nop -w hidden -c "Write-Output prohori-simulated-stage"',
            wscript,
            attack=attack,
        )
        script_image = POWERSHELL
    name = "updates.example.net"
    log.dns(at(start + 0.4), script_image, name, attack)
    log.network(at(start + 0.41), script_image, server, 443, name, attack)
    log.file_created(at(start + 0.6), script_image, payload, attack)
    if variant == "default":  # persistence as a service
        log.process(
            at(start + 1.0),
            WINDOWS + "sc.exe",
            f'sc.exe create UpdHelper binPath= "{payload}" start= auto',
            script_image,
            attack=attack,
        )
        log.registry_set(
            at(start + 1.01),
            WINDOWS + "services.exe",
            "HKLM\\System\\CurrentControlSet\\Services\\UpdHelper\\ImagePath",
            payload,
            attack,
        )
    else:  # persistence as a Run key, which PRH-PROC-003 does not look at
        log.registry_set(
            at(start + 1.0),
            script_image,
            "HKU\\S-1-5-21-1004336348-1177238915-682003330-1106\\Software\\Microsoft"
            "\\Windows\\CurrentVersion\\Run\\UpdHelper",
            payload,
            attack,
        )
    # Credentials from lsass: rundll32 with comsvcs (default) or the dropped tool (held-out).
    if variant == "default":
        log.process(
            at(start + 3.0),
            WINDOWS + "rundll32.exe",
            "rundll32.exe C:\\Windows\\System32\\comsvcs.dll MiniDump 680 "
            "C:\\Users\\Public\\m.dmp full",
            script_image,
            integrity="High",
            attack=attack,
        )
        log.lsass_access(at(start + 3.01), WINDOWS + "rundll32.exe", "0x1fffff", attack, user=USER)
    else:
        log.lsass_access(at(start + 3.0), payload, "0x1010", attack, user=USER)
    # The stolen administrator account signs in to the file server.
    log.signin(at(start + 6.0), "it-admin", "192.0.2.41", attack)


# --------------------------------------------------------------------------- AWS


def aws_intrusion(rec: Recorder, pool: AddressPool, p: Params, variant: str) -> None:
    log = account_background(rec, pool, _int(p, "duration"), p["noise"])
    sources = _sources(pool, HOSTILE, _int(p, "sources"), variant)
    attack = rec.attack(
        Attack(
            id="aws-intrusion-1",
            kind="aws-intrusion",
            description="Console password guessing, then a new key for another user, enumeration "
            "with it, MFA removed from a third user, SSH opened to everyone and logging stopped",
            expected_rules=(
                "PRH-AWS-001",
                "PRH-AWS-002",
                "PRH-AWS-004",
                "PRH-AWS-005",
                "PRH-AWS-006",
                "PRH-AWS-007",
                "PRH-AWS-008",
            ),
            sources=tuple(sources),
            accounts=(ADMIN, REPORTS, "amina"),
        )
    )
    rng = rec.rng
    browser = BROWSERS[2]
    gap = 1 / (p["rate"] * len(sources))  # each source sends `rate` attempts per minute
    attempts = _int(p, "attempts")
    for n in range(attempts):
        minute = p["attack_at"] + n * gap + rng.uniform(0, gap / 4)
        # Names that do not exist first (CloudTrail hides them), then the administrator.
        identity = HIDDEN if n < 3 else iam_user(ADMIN)
        log.console_login(
            rec.at(minute),
            identity,
            sources[n % len(sources)],
            browser,
            ok=False,
            mfa=False,
            attack=attack,
        )
    # The guess that works comes from the source that sent the last failure; no MFA.
    ip = sources[(attempts - 1) % len(sources)]
    start = p["attack_at"] + attempts * gap + 0.5
    at = rec.at
    log.console_login(at(start), iam_user(ADMIN), ip, browser, ok=True, mfa=False, attack=attack)
    console = iam_user(ADMIN, console=True, mfa=False)
    for step, call in enumerate(("ListUsers", "GetUser", "ListAccessKeys")):
        log.call(
            at(start + 1 + step * 0.2),
            "iam.amazonaws.com",
            call,
            console,
            ip=ip,
            agent=browser,
            attack=attack,
        )
    # A key for the reporting user, which nobody watches.
    log.call(
        at(start + 3),
        "iam.amazonaws.com",
        "CreateAccessKey",
        console,
        ip=ip,
        agent=browser,
        request={"userName": REPORTS},
        response={
            "accessKey": {
                "accessKeyId": "AKIA" + "5B2E7C1D9F04",
                "status": "Active",
                "userName": REPORTS,
            }
        },
        attack=attack,
    )
    # What may the new key do? One service after another, from a script (most calls denied).
    stolen = iam_user(REPORTS)
    stolen["accessKeyId"] = "AKIA" + "5B2E7C1D9F04"
    spacing = 0.15 if variant == "default" else 2.0  # held-out: one call every two minutes
    enumeration_start = start + 5
    log.call(
        at(enumeration_start),
        "sts.amazonaws.com",
        "GetCallerIdentity",
        stolen,
        ip=ip,
        agent=SDK,
        attack=attack,
    )
    for step, (source, call) in enumerate(ENUMERATION):
        log.call(
            at(enumeration_start + (step + 1) * spacing),
            source,
            call,
            stolen,
            ip=ip,
            agent=SDK,
            denied=True,
            attack=attack,
        )
    after = enumeration_start + (len(ENUMERATION) + 1) * spacing + 1
    # MFA removed from a developer, and her console password reset.
    serial = "arn:aws:iam::111122223333:mfa/amina-phone"
    log.call(
        at(after),
        "iam.amazonaws.com",
        "DeactivateMFADevice",
        console,
        ip=ip,
        agent=browser,
        request={"userName": "amina", "serialNumber": serial},
        attack=attack,
    )
    log.call(
        at(after + 0.5),
        "iam.amazonaws.com",
        "UpdateLoginProfile",
        console,
        ip=ip,
        agent=browser,
        request={"userName": "amina", "passwordResetRequired": False},
        attack=attack,
    )
    # SSH on the database servers opened to everyone (held-out: as two halves of the internet).
    world = ["0.0.0.0/0"] if variant == "default" else ["0.0.0.0/1", "128.0.0.0/1"]
    log.call(
        at(after + 2),
        "ec2.amazonaws.com",
        "AuthorizeSecurityGroupIngress",
        console,
        ip=ip,
        agent=browser,
        request=ingress("sg-0d5e2f3a4b6c78901", [("tcp", 22, world, [])]),
        response={"_return": True},
        attack=attack,
    )
    # Logging stopped (held-out: management events left out of the trail instead).
    trail = f"arn:aws:cloudtrail:ap-southeast-1:111122223333:trail/{TRAIL}"
    if variant == "default":
        log.call(
            at(after + 4),
            "cloudtrail.amazonaws.com",
            "StopLogging",
            console,
            ip=ip,
            agent=browser,
            request={"name": trail},
            attack=attack,
        )
    else:
        log.call(
            at(after + 4),
            "cloudtrail.amazonaws.com",
            "PutEventSelectors",
            console,
            ip=ip,
            agent=browser,
            request={
                "trailName": trail,
                "eventSelectors": [
                    {
                        "readWriteType": "All",
                        "includeManagementEvents": False,
                        "dataResources": [],
                        "excludeManagementEventSources": [],
                    }
                ],
            },
            attack=attack,
        )


_APP = {"duration": 180, "users": 40, "noise": 3}
_WEB = {"duration": 120, "noise": 6}

SCENARIOS: Final[dict[str, Scenario]] = {
    s.name: s
    for s in (
        Scenario(
            "ssh-bruteforce",
            "SSH password guessing against root and common user names",
            "auth_log",
            ".log",
            {
                "default": {
                    "duration": 180,
                    "noise": 1.5,
                    "attack_at": 60,
                    "rate": 20,
                    "attempts": 60,
                    "sources": 1,
                },
                "heldout": {
                    "duration": 240,
                    "noise": 1.5,
                    "attack_at": 30,
                    "rate": 1.5,
                    "attempts": 60,
                    "sources": 3,
                },
            },
            {"default": "2026-10-24T08:00:00Z", "heldout": "2026-10-24T08:00:00Z"},
            ssh_bruteforce,
        ),
        Scenario(
            "password-spraying",
            "One password tried against many app accounts",
            "app_json",
            ".jsonl",
            {
                "default": {**_APP, "attack_at": 60, "rate": 4, "attempts": 30, "sources": 1},
                "heldout": {**_APP, "attack_at": 40, "rate": 0.4, "attempts": 30, "sources": 4},
            },
            {"default": "2026-10-24T06:00:00Z", "heldout": "2026-10-24T06:00:00Z"},
            password_spraying,
        ),
        Scenario(
            "credential-stuffing",
            "Leaked credentials replayed against the sign-in API",
            "app_json",
            ".jsonl",
            {
                "default": {**_APP, "attack_at": 50, "rate": 15, "attempts": 120, "sources": 2},
                "heldout": {**_APP, "attack_at": 50, "rate": 0.5, "attempts": 120, "sources": 30},
            },
            {"default": "2026-10-24T06:00:00Z", "heldout": "2026-10-24T06:00:00Z"},
            credential_stuffing,
        ),
        Scenario(
            "token-reuse",
            "Stolen refresh tokens replayed",
            "app_json",
            ".jsonl",
            {
                "default": {**_APP, "attack_at": 70, "attempts": 3},
                "heldout": {**_APP, "attack_at": 70, "attempts": 3},
            },
            {"default": "2026-10-24T06:00:00Z", "heldout": "2026-10-24T06:00:00Z"},
            token_reuse,
        ),
        Scenario(
            "account-takeover",
            "Guessing one account's password, then disabling 2FA and changing the payout number",
            "app_json",
            ".jsonl",
            {
                "default": {**_APP, "attack_at": 90, "rate": 20, "attempts": 12},
                "heldout": {**_APP, "attack_at": 90, "rate": 1.6, "attempts": 9},
            },
            {"default": "2026-10-24T12:00:00Z", "heldout": "2026-10-24T12:00:00Z"},
            account_takeover,
        ),
        Scenario(
            "impossible-travel",
            "A phished password used from another continent half an hour after the owner signed "
            "in at home, then the payout number changed",
            "app_json",
            ".jsonl",
            {
                "default": {**_APP, "attack_at": 90},
                "heldout": {**_APP, "attack_at": 90},
                "heldout2": {**_APP, "attack_at": 90},
            },
            {
                "default": "2026-10-24T08:00:00Z",
                "heldout": "2026-10-24T08:00:00Z",
                "heldout2": "2026-10-24T08:00:00Z",
            },
            impossible_travel,
        ),
        Scenario(
            "bot-abuse",
            "A scraper that runs into the rate limit and the bot check",
            "app_json",
            ".jsonl",
            {
                "default": {**_APP, "attack_at": 60, "rate": 20, "attempts": 200, "sources": 1},
                "heldout": {**_APP, "attack_at": 40, "rate": 2, "attempts": 200, "sources": 5},
            },
            {"default": "2026-10-24T06:00:00Z", "heldout": "2026-10-24T06:00:00Z"},
            bot_abuse,
        ),
        Scenario(
            "lockout-campaign",
            "Guessing at many accounts from many addresses until they lock",
            "app_json",
            ".jsonl",
            {
                "default": {**_APP, "attack_at": 60, "rate": 2, "attempts": 12, "sources": 20},
                "heldout": {**_APP, "attack_at": 40, "rate": 0.15, "attempts": 12, "sources": 60},
            },
            {"default": "2026-10-24T06:00:00Z", "heldout": "2026-10-24T06:00:00Z"},
            lockout_campaign,
        ),
        Scenario(
            "id-probing",
            "A signed-in customer asks for other people's orders one after the other",
            "app_json",
            ".jsonl",
            {
                "default": {**_APP, "attack_at": 60, "rate": 12, "attempts": 60, "sources": 1},
                "heldout": {**_APP, "attack_at": 40, "rate": 0.6, "attempts": 60, "sources": 3},
            },
            {"default": "2026-10-24T06:00:00Z", "heldout": "2026-10-24T06:00:00Z"},
            id_probing,
        ),
        Scenario(
            "web-scanning",
            "Automated scanning for admin tools, backups and leaked files",
            "access_log",
            ".log",
            {
                "default": {**_WEB, "attack_at": 40, "rate": 60, "attempts": 150},
                "heldout": {**_WEB, "attack_at": 40, "rate": 8, "attempts": 150},
            },
            {"default": "2026-10-24T09:00:00Z", "heldout": "2026-10-24T09:00:00Z"},
            web_scanning,
        ),
        Scenario(
            "injection",
            "SQL injection, cross-site scripting and path traversal in query strings",
            "access_log",
            ".log",
            {
                "default": {**_WEB, "attack_at": 45, "rate": 6, "attempts": 18},
                "heldout": {**_WEB, "attack_at": 45, "rate": 6, "attempts": 18},
            },
            {"default": "2026-10-24T09:00:00Z", "heldout": "2026-10-24T09:00:00Z"},
            injection,
        ),
        Scenario(
            "admin-misuse",
            "A hijacked admin session at night grants admin rights to another account",
            "app_json",
            ".jsonl",
            {
                # Starts at 00:00 Asia/Dhaka. Default attack at 02:40 local; held-out at 21:30.
                "default": {**_APP, "duration": 1440, "noise": 0.5, "attack_at": 160},
                "heldout": {**_APP, "duration": 1440, "noise": 0.5, "attack_at": 1290},
            },
            {"default": "2026-10-23T18:00:00Z", "heldout": "2026-10-23T18:00:00Z"},
            admin_misuse,
        ),
        Scenario(
            "windows-signin",
            "Remote-desktop password spraying and guessing on a Windows server, a sign-in, then "
            "a new administrator account",
            "windows_security",
            ".jsonl",
            {
                "default": {
                    "duration": 240,
                    "noise": 3,
                    "attack_at": 60,
                    "rate": 20,
                    "attempts": 40,
                    "sources": 1,
                },
                "heldout": {
                    "duration": 240,
                    "noise": 3,
                    "attack_at": 60,
                    "rate": 1.5,
                    "attempts": 40,
                    "sources": 4,
                },
            },
            {"default": "2026-10-24T03:00:00Z", "heldout": "2026-10-24T03:00:00Z"},
            windows_signin,
        ),
        Scenario(
            "windows-intrusion",
            "A malicious document on a Windows workstation runs a script, installs persistence, "
            "reads credentials from lsass and signs in to a server (Sysmon and Security)",
            "windows_security",
            ".jsonl",
            {
                "default": {"duration": 240, "noise": 2, "attack_at": 90},
                "heldout": {"duration": 240, "noise": 2, "attack_at": 90},
            },
            {"default": "2026-10-24T03:00:00Z", "heldout": "2026-10-24T03:00:00Z"},
            windows_intrusion,
        ),
        Scenario(
            "aws-intrusion",
            "AWS console password guessing and a sign-in without MFA, then a key for another "
            "user, enumeration, MFA removed, SSH opened to everyone and logging stopped",
            "cloudtrail",
            ".jsonl",
            {
                "default": {
                    "duration": 240,
                    "noise": 2,
                    "attack_at": 90,
                    "rate": 10,
                    "attempts": 8,
                    "sources": 1,
                },
                "heldout": {
                    "duration": 240,
                    "noise": 2,
                    "attack_at": 90,
                    "rate": 0.4,
                    "attempts": 8,
                    "sources": 2,
                },
            },
            {"default": "2026-10-24T03:00:00Z", "heldout": "2026-10-24T03:00:00Z"},
            aws_intrusion,
        ),
    )
}
