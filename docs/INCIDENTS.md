# Incidents

The incident builder turns alerts into incidents: related alerts grouped together, scored with a
documented points system, mapped to MITRE ATT&CK and given recommended actions, a timeline,
indicators, a confidence level and the limitations of the evidence.

```bash
prohori incidents samples/logs/account-takeover.jsonl            # one table per incident
prohori incidents samples/logs/account-takeover.jsonl -f json    # JSON Lines, one incident each
prohori incidents auth.log --online                              # enrich with configured providers
prohori incidents auth.log --no-enrich --gap 1h
```

`prohori incidents` takes the same parser and rule options as `prohori detect` (`--parser`,
`--year`, `--rules`, `--no-builtin`, `--lateness`, ...). Exit codes: `0` no incidents, `3`
incidents found (`0` with `--exit-zero`), `1` nothing could be parsed or a rule file is invalid,
`2` invalid usage or setting. With `-f json` a summary is printed on standard error.

**Enrichment is offline by default**: bundled demo data, local GeoLite2 data, stored blocklists and
cached answers, never the network. Logs contain other people's IP addresses, and querying VirusTotal adds them to
its dataset, so sending them out is a choice: add `--online` to use the providers configured in
[ENRICHMENT.md](ENRICHMENT.md). At most 100 distinct addresses are looked up per run, each once.

## Grouping

Alerts that share an **entity** within a **time gap** (default 30 minutes, `--gap`) form one
incident. Entities are these fields:

| Field | Why |
| ------- | ----- |
| `source.ip` | The attacker's (or victim's) address |
| `source.host` | The attacker's host name, when sshd logged one instead of an address (since 1.1) |
| `user.id`, `user.name`, `user.email_hash` | The account involved |
| `request_id` | One request seen by several rules |
| `extra.session_id` | One session, when a parser or field mapping provides it |

- Pairs are compared as `(field, value)`: a user id that happens to equal an IP links nothing.
- An alert's entities are its own (the rule's `group_by` or `sequence.by` fields, or the fixed
  fields of a single-event rule) **plus every entity field that has exactly one value across its
  matched events**. A brute-force alert grouped by IP therefore also links on the one account it
  targeted, which joins it to a later account change made from another address; an SSH scan that
  tried a dozen user names links on its IP only.
- `host` and `log_source` never link: every line of one server's log shares them.
- Two alerts with a common entity are linked when the later one starts at most `gap` after the
  latest end of the earlier alerts with that entity (inclusive). Links are transitive.
- **Shared addresses.** NAT gateways, proxies and VPNs put many people behind one IP. Once an IP
  (or a host name logged instead of one) has linked alerts about more than 10 distinct accounts
  it is treated as shared: it links no further alerts, and the incidents it appears in say so in
  their limitations.
- **Built-in Windows accounts never link** (since 1.2): `SYSTEM`, `LOCAL SERVICE`,
  `NETWORK SERVICE`, `ANONYMOUS LOGON`, computer accounts (`NAME$`) and their SIDs. Unrelated
  services run under them on every machine, so they would chain unrelated alerts on a host into
  one incident. An alert whose only account is one of them (a service's registry entry written
  by `services.exe`) stays in an incident of its own.
- The result does not depend on the order of the alerts.

## Score

The score is a sum of points, each with a reason, shown as the incident's `score_breakdown`. The
breakdown always adds up to the score.

| Component | Points |
| ----------- | -------- |
| Most severe alert | low 10, medium 20, high 35, critical 50 |
| Each further distinct rule | +10, at most +30 |
| A sign-in succeeded after failed attempts from the same IP or for the same account (or `PRH-AUTH-003` fired) | +20 |
| A sensitive change: `account.password.changed`, `account.bkash.changed`, `account.2fa.disabled`, `admin.role.granted` (or `PRH-ACCT-001` / `PRH-ADMIN-001` fired) | +15 |
| Reputation of the worst IP address: abuse confidence >= 75 (+15) or >= 25 (+8); >= 3 vendors flag it as malicious (+15) or at least one (+8); Tor exit node (+5); on a stored blocklist (+15, or +8 when the list's data is more than 7 days from the incident's last event) | at most +20 |
| Spread: each source IP and each account after the first | +5, at most +15 |
| Novelty: a sign-in from an IP not seen before for an account that signed in earlier | +10 |
| Novelty: a sign-in with a client, or (from 1.3) a browser and system or program from the user agent, not seen before for the account (one component, never both) | +5 |
| Account baseline: impossible travel ([below](#account-baselines)) | +15 |
| Account baseline: a sign-in from a country none of the account's earlier sign-ins came from (+8), or, in a known country, from a new network (ASN, +5) | +8 or +5 |
| Account baseline: a sign-in at an hour (UTC) when the account never signed in before | +5 |
| The three account-baseline components together | at most +20 |
| Cap | the total is capped at 100, shown as a negative component |

**Allow-listed addresses** (`allow_ips` in a `--suppressions` file, see
[RULES.md](RULES.md#suppressions-and-allow-lists)) get no reputation points. The breakdown keeps
a 0-point line saying what was not counted and which entry allowed it. Alerts a suppression
silenced never join an incident; the other alerts about the same account or address still do.

**Severity** comes from the score: low below 25, medium from 25, high from 50, critical from 75.
An incident is never less severe than its most severe alert.

**Novelty** uses a bounded history of every successful sign-in in the input (not just the ones in
alerts), per account and by timestamp. If the account has no earlier sign-in in the input, Prohori
cannot tell whether the address is new: that gives no points and a limitation instead. Up to
50,000 accounts and 64 addresses and clients per account are remembered; beyond that novelty is
reported as unknown.

The browser and system come from the user agent as a family ("Chrome on Windows", "Safari on
macOS"; programs by their product name, "python-requests"), never the exact string, so a browser
update is not a new device. They are compared only when an earlier sign-in had a user agent. An
attacker who copies the victim's browser and system exactly is not seen; neither is one on the
victim's own network (see [Account baselines](#account-baselines)).

## Account baselines

From 1.3 the builder compares every successful sign-in to the accounts the incident's alerts
are about (their entities and the incident's keys), from 30 minutes before the incident's first
event to its last (not only the sign-ins in its alerts), with the same account's **earlier**
sign-ins in the input. An incident about one address that tried many accounts does not score
the victims' own sign-ins. Earlier means by timestamp, so a
later sign-in never changes the answer, and the stream and batch agree.

| Check | Fires when | Thresholds |
| ----- | ---------- | ---------- |
| Impossible travel | The distance from the account's previous sign-in (from another address), minus both locations' uncertainty, is at least 500 km and needs more than 1,000 km/h | Uncertainty: the location's accuracy radius, 100 km when the data gives none. A long-haul airliner flies at about 900 km/h |
| New country | The sign-in's country is not the country of any earlier located sign-in | At least one earlier sign-in with a known country |
| New network | Same country, but its autonomous system (ASN) is not that of any earlier sign-in | Scored only when the country is not new |
| Unusual hour | None of the account's earlier sign-ins were within one hour (UTC) of this one's hour | At least 10 earlier sign-ins; the hour either side absorbs clock changes |

A reason gives the numbers, for example "Impossible travel for u-1039: sign-in from
203.0.113.230 (NL) 26 min after a sign-in 7,638 km away (BD); at least 7,438 km after 200 km of
location uncertainty, 16,945 km/h (threshold 1,000 km/h)". It names countries, never cities or
coordinates, and never the earlier sign-in's address.

- **Locations come from local data only:** GeoLite2 files (`GEOLITE2_CITY_DB`, `GEOLITE2_ASN_DB`)
  or, for documentation addresses, the bundled offline data. An account's earlier addresses are
  never sent to an online service, even with `--online`. A GeoLite2 Country database has no
  coordinates: new country still works, travel does not. When a public sign-in address has no
  location, the incident says the checks were partial. Private addresses are skipped silently.
- **Allow-listed networks.** `allow_asns` entries in a `--suppressions` file (for example a
  company VPN whose exit points are in several countries) and `allow_ips` addresses are left out
  of all three comparisons; the incident names the entries that did so. See
  [RULES.md](RULES.md#suppressions-and-allow-lists).
- **Benign causes this cannot tell apart:** a VPN or proxy switched on or off between sign-ins,
  mobile carriers whose addresses geolocate to a distant gateway, travel the account owner
  really made (same city or country is never travel), and shared accounts (`root`, `admin`)
  used by people in different places. The thresholds are conservative for that reason, and the
  points are evidence, capped at 20 together.
- **What it cannot see:** an attacker using a proxy in the victim's own network or city. The
  simulator's `impossible-travel` scenario measures this ([SIMULATOR.md](SIMULATOR.md#account-baselines)).
- **Bounds:** the 64 latest sign-ins per account are kept (a sign-in older than the dropped ones
  is not checked), and the 2,000 most recently used locations are cached per build.

## Confidence

| Confidence | When |
| ------------ | ------ |
| `high` | At least two distinct rules, corroborated by a second log source, bad IP reputation or a sign-in after failures |
| `low` | A single low- or medium-severity alert with no bad reputation |
| `medium` | Everything else |

## ATT&CK

The incident's `attack` tags are the union of its alerts' rule tags: tactics in ATT&CK order, then
techniques. `attack_version` names the release they were verified against (Enterprise ATT&CK
v20.0, see [RULES.md](RULES.md#attck-mapping)). Tags from custom rules that are not in the
verified list are kept and listed as a limitation.

## Recommended actions

The bullets under `## Recommended actions` in each rule's runbook, most severe rule first,
without duplicates and at most 15. Built-in runbooks are packaged with Prohori; a custom rule's
`response` path is read relative to the rule file. A missing runbook gives no actions, not an
error.

## Timeline, indicators and entities

- **Timeline:** every matched event (log source, action, outcome, account, IP, request, client)
  and every alert, by time. Long timelines keep the earliest and latest 100 events.
- **Indicators:** the incident's IP addresses with their enrichment, and up to 10 user agents.
- **Entities:** every entity of the incident's alerts, at most 50 values per field.

## Anomaly alerts

With `--models`, alerts from the anomaly detectors ([ANOMALY.md](ANOMALY.md)) are grouped like
rule alerts, by their source IP. They are `low` severity, so on their own they make a low incident;
next to a rule alert for the same address they count as one more detector (+10). An incident with
one gets the limitation "Raised by an anomaly detector (...): the activity is unusual compared with
the rest of this log, which is not proof of an attack" and the action to review the flagged window,
because anomaly detectors have no runbook.

## Limitations

Each incident lists what weakens its evidence, for example:

- enrichment not run, offline, from bundled demo data, or incomplete for an address;
- a single log source;
- matched events that were no longer in memory (Prohori keeps a slim summary of the last 100,000
  events, never the raw lines);
- no earlier sign-in to compare a sign-in with;
- a shared IP address that stopped linking alerts;
- alerts that were raised but not kept (see below);
- unverified ATT&CK tags;
- the rules' known benign causes (their `falsepositives`).

### Bounded alerts

`prohori incidents` and `triage` collect a run's alerts before grouping them, so a log that
raises millions of alerts (a scanner tripping a single-event rule on every request) could fill
memory. Since 1.1 a run keeps at most 1,000 alerts per rule and set of entities (the first ones)
and 10,000 of each severity, and counts the rest. Each severity has its own budget, so a flood
of low or medium alerts cannot use up the room a later critical alert needs; but once 10,000
alerts of one severity are kept, later alerts of that severity are only counted, and those under
new entities form no incident. An incident whose rule and entities lost alerts says how
many in its limitations; the JSON summary gives the total as `alerts_not_kept`, and the table
output and the triage summary mention it. The limits are far above what the simulator and the
samples produce (at most 14 alerts per rule and entities), so ordinary runs are unchanged. The
streaming pipeline does not apply them: its incident stage releases alerts as their incidents
close.

## Provenance

Each incident written by `prohori incidents` records how it was made: the Prohori version, each
input file's name, parser, event count, size and SHA-256 (hashed while it streams, so standard
input works too), the rules that fired with the SHA-256 of each rule file, and whether enrichment
was off, offline or online. Reports show this in their appendix ([REPORTS.md](REPORTS.md)).

## Determinism

The same input gives the same incidents: the id is `INC-` and the first 16 hex digits of the
SHA-256 of the sorted alert ids, nothing reads the clock, and every list is sorted. Online
enrichment results carry their retrieval times, which naturally differ between runs.
