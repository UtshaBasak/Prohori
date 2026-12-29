# Prohori (প্রহরী)

<!-- Build and security -->
[![CI](https://github.com/UtshaBasak/Prohori/actions/workflows/ci.yml/badge.svg)](https://github.com/UtshaBasak/Prohori/actions/workflows/ci.yml)
[![CodeQL](https://github.com/UtshaBasak/Prohori/actions/workflows/codeql.yml/badge.svg)](https://github.com/UtshaBasak/Prohori/actions/workflows/codeql.yml)
[![Lint](https://github.com/UtshaBasak/Prohori/actions/workflows/lint.yml/badge.svg)](https://github.com/UtshaBasak/Prohori/actions/workflows/lint.yml)
[![CircleCI](https://dl.circleci.com/status-badge/img/gh/UtshaBasak/Prohori/tree/main.svg?style=shield)](https://dl.circleci.com/status-badge/redirect/gh/UtshaBasak/Prohori/tree/main)
[![Endpoint live tests](https://github.com/UtshaBasak/Prohori/actions/workflows/endpoint-live.yml/badge.svg)](https://github.com/UtshaBasak/Prohori/actions/workflows/endpoint-live.yml)
[![Quality gate](https://sonarcloud.io/api/project_badges/measure?project=UtshaBasak_Prohori&metric=alert_status)](https://sonarcloud.io/summary/overall?id=UtshaBasak_Prohori)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=UtshaBasak_Prohori&metric=coverage)](https://sonarcloud.io/component_measures?id=UtshaBasak_Prohori&metric=coverage)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/UtshaBasak/Prohori/badge)](https://scorecard.dev/viewer/?uri=github.com/UtshaBasak/Prohori)
[![Secret scanning: gitleaks](https://img.shields.io/badge/secrets-gitleaks-blue?logo=git)](https://github.com/gitleaks/gitleaks)
[![Prowler IaC scan](https://github.com/UtshaBasak/Prohori/actions/workflows/prowler.yml/badge.svg)](https://github.com/UtshaBasak/Prohori/actions/workflows/prowler.yml)
[![Dependabot](https://img.shields.io/badge/dependabot-enabled-025E8C?logo=dependabot)](https://github.com/UtshaBasak/Prohori/blob/main/.github/dependabot.yml)

<!-- Package -->
[![PyPI](https://img.shields.io/pypi/v/prohori?logo=pypi&logoColor=white&label=PyPI)](https://pypi.org/project/prohori/)
[![Python versions](https://img.shields.io/pypi/pyversions/prohori?logo=python&logoColor=white)](https://pypi.org/project/prohori/)
[![Wheel](https://img.shields.io/pypi/wheel/prohori)](https://pypi.org/project/prohori/#files)
[![Downloads](https://img.shields.io/pypi/dm/prohori)](https://pypistats.org/packages/prohori)
[![GitHub release](https://img.shields.io/github/v/release/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori/releases)
[![Release date](https://img.shields.io/github/release-date/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori/releases/latest)
[![Release workflow](https://github.com/UtshaBasak/Prohori/actions/workflows/release.yml/badge.svg)](https://github.com/UtshaBasak/Prohori/actions/workflows/release.yml)
[![Docker stack](https://github.com/UtshaBasak/Prohori/actions/workflows/docker.yml/badge.svg)](https://github.com/UtshaBasak/Prohori/actions/workflows/docker.yml)
[![Docker image](https://img.shields.io/badge/ghcr.io-utshabasak%2Fprohori-2496ED?logo=docker&logoColor=white)](https://github.com/UtshaBasak/Prohori/pkgs/container/prohori)
[![SBOM: CycloneDX](https://img.shields.io/badge/SBOM-CycloneDX-blue)](https://github.com/UtshaBasak/Prohori/releases/latest)
[![Build provenance: Sigstore](https://img.shields.io/badge/provenance-Sigstore-blue?logo=sigstore&logoColor=white)](https://github.com/UtshaBasak/Prohori/attestations)
![Status: stable](https://img.shields.io/badge/status-stable-brightgreen)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)
[![License: PolyForm Strict 1.0.0](https://img.shields.io/badge/license-PolyForm%20Strict%201.0.0-blue)](LICENSE)

<!-- Tooling and conventions -->
[![uv](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json)](https://github.com/astral-sh/uv)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Checked with mypy](https://img.shields.io/badge/mypy-strict-2A6DB2)](https://mypy-lang.org/)
[![Tests: pytest](https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)
[![Property tests: Hypothesis](https://img.shields.io/badge/property%20tests-Hypothesis-blue)](https://hypothesis.readthedocs.io/)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit)](https://github.com/pre-commit/pre-commit)
[![Conventional Commits](https://img.shields.io/badge/conventional%20commits-1.0.0-FE5196?logo=conventionalcommits&logoColor=white)](https://www.conventionalcommits.org/)
[![Changelog: what's new](https://img.shields.io/badge/changelog-what's%20new-E05735?logo=keepachangelog&logoColor=white)](CHANGELOG.md)
[![MITRE ATT&CK v20.0](https://img.shields.io/badge/MITRE%20ATT%26CK-v20.0-red)](docs/RULES.md)
[![Contributor Covenant](https://img.shields.io/badge/contributor%20covenant-2.1-4baaaa)](CODE_OF_CONDUCT.md)

<!-- Repository -->
[![Clones](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FUtshaBasak%2FProhori%2Ftraffic-data%2Fclones-badge.json)](https://github.com/UtshaBasak/Prohori/blob/traffic-data/clones.json)
[![Last commit](https://img.shields.io/github/last-commit/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori/commits/main)
[![Commit activity](https://img.shields.io/github/commit-activity/m/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori/graphs/commit-activity)
[![Open issues](https://img.shields.io/github/issues/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori/issues)
[![Pull requests](https://img.shields.io/github/issues-pr/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori/pulls)
[![Discussions](https://img.shields.io/github/discussions/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori/discussions)
[![Top language](https://img.shields.io/github/languages/top/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori/search?l=python)
[![Code size](https://img.shields.io/github/languages/code-size/UtshaBasak/Prohori)](https://github.com/UtshaBasak/Prohori)
[![Website](https://img.shields.io/website?url=https%3A%2F%2Futshabasak.github.io%2FProhori%2F&label=website)](https://utshabasak.github.io/Prohori/)
[![Wiki](https://img.shields.io/badge/docs-wiki-blue?logo=github)](https://github.com/UtshaBasak/Prohori/wiki)

**A security operations center that fits on one laptop: turn raw logs into scored,
ATT&CK-mapped incidents and clear reports, and guard your own Windows PC with live detection,
a security checkup and responses you can undo.**

*Prohori*™ (প্রহরী) is Bengali for "guard". It is a defensive security toolkit in Python for
people who look after their own systems without a security team: students and analysts learning
detection engineering, small teams, and anyone who wants to know what their logs and their PC
are telling them. It has two halves that share one rule engine:

- **Investigate logs.** Point it at a log file (Linux, web servers, Windows, Sysmon, network
  sensors, AWS, Azure, Google Cloud, Entra ID) and get alerts from 158 tested detection rules,
  grouped into incidents with a score you can read line by line, enrichment, MITRE ATT&CK
  techniques and a Markdown, HTML or PDF report. Offline by default; free tools only.
- **Guard your Windows PC.** A background service reads Windows and Sysmon events as they
  happen, raises an alert within about a second, checks 34 Windows protections every day and
  tells you when one is switched off. It starts in observe mode: it acts only when your policy
  says so, and what it does can be undone. It also [watches a Linux PC](#linux-and-macos),
  and the checkup reads Macs too.

Prohori is source-available and free for personal and other non-commercial use
([License](#license)).

> **Status: v2.0.0, the finished product.** New: [the app](docs/APP.md), a window for people who do not want a terminal,
> with installers for Windows, Macs and Linux; [extensions](docs/EXTENSIONS.md) for the browser and VS Code;
> [16 short labs](docs/LEARN.md); a [Python library and a GitHub Action](docs/LIBRARY.md). They stand on what 1.x built:
> the log toolkit, the defender of your PC ([ENDPOINT.md](docs/ENDPOINT.md)) and the guard for AI coding agents
> ([how well it works](docs/AGENT_BENCHMARK.md)). Every rule says [how it was tested](docs/RULES.md#how-each-rule-was-tested),
> and everything was tried [as a user gets it](docs/AS_INSTALLED.md). Rules marked experimental have not proved
> themselves on many PCs. See the [CHANGELOG](CHANGELOG.md), the [threat model](docs/THREAT_MODEL.md) and the
> [roadmap](#roadmap).

## The app

Download it from the [releases page](https://github.com/UtshaBasak/Prohori/releases/latest) and open it: no terminal, no
Python. [Every click for Windows, Mac and Linux](docs/APP.md#install-it), and why your computer warns you about the file.

One look says how your PC stands. Paste a link or a message before you trust it, turn on the protection with a button, choose
whether it only tells you, asks you or acts, and take anything back. On Windows it stays beside the clock and puts small
[widgets](docs/APP.md#what-it-does) on your desktop.

![The app's first page: how many things need your attention, and buttons to check a link, a message or a file](website/pages/assets/app/home-light.webp)

## 60-second demo

```bash
pipx install "prohori[endpoint]"        # or: pip install "prohori[endpoint]"
prohori demo
```

![prohori demo: three simulated attacks, the incidents found and every expected rule fired](docs/images/demo.svg)

The demo simulates an account takeover, an SSH brute force and a web scan, triages each one
offline and writes an HTML report per incident to `prohori-demo/`. It needs no configuration and
sends nothing over the network. Sample reports: [Markdown](docs/examples/account-takeover.md),
[HTML](docs/examples/account-takeover.html) (download and open it) and
[redacted](docs/examples/account-takeover-redacted.md).

See what your PC's protections look like (read-only, nothing is changed; also on Linux and macOS):

```bash
prohori checkup
```

Read the incidents of the demo in your browser, with the extra `ui`:

```bash
pipx install "prohori[endpoint,ui]"
prohori demo
prohori ui prohori-demo
```

![An incident in the browser: what happened, how sure Prohori is, and what to do now](docs/images/ui-incident.png)

To have Prohori watch the PC all the time, install the background service: the steps, starting
with a restore point, are in [Endpoint defense](#endpoint-defense-for-your-windows-pc).

## Contents

- [What it does](#what-it-does)
- [Install](#install)
- [Quick start](#quick-start)
- [Example: an account takeover](#example-an-account-takeover)
- [Endpoint defense for your Windows PC](#endpoint-defense-for-your-windows-pc)
- [Commands](#commands)
- [Built-in detection rules](#built-in-detection-rules)
- [How well the rules work](#how-well-the-rules-work)
- [Machine learning](#machine-learning)
- [Streaming pipeline](#streaming-pipeline)
- [LLM analyst (optional)](#llm-analyst-optional)
- [Performance](#performance)
- [Privacy and safety](#privacy-and-safety)
- [Documentation](#documentation)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Development](#development)

## What it does

```mermaid
flowchart LR
    A[Log files<br>auth.log, nginx, app JSON,<br>Windows, network, CloudTrail] --> B[parse<br>common event schema]
    B --> C[detect<br>158 YAML rules<br>+ anomaly detectors]
    C --> D[incidents<br>group, score, ATT&CK]
    E[enrich<br>GeoLite2, AbuseIPDB, VirusTotal] --> D
    D --> F[report<br>Markdown, HTML, JSON, CSV]
```

| Stage | Today |
| ------- | ------- |
| **Parse** | Linux `auth.log` (sshd, sudo, PAM), nginx/Apache access logs, application security events (JSON Lines), and since 1.2 Suricata `eve.json`, Zeek `conn.log`, Windows Security and Sysmon events (Winlogbeat, NXLog or PowerShell JSON, event XML, native `.evtx` with the `evtx` extra), the systemd journal (`journalctl -o json`) and AWS CloudTrail (trail files as CloudTrail writes them to S3, Event history from `aws cloudtrail lookup-events`, CloudWatch Logs or EventBridge, including S3 and Lambda data events), from 1.3 Azure Activity Logs, Google Cloud audit logs, Microsoft Entra ID sign-in, audit and risk logs and the Linux audit log (`audit.log`), and any JSON Lines layout through a YAML field mapping, into one typed event schema. Gzip-compressed files are read as they are. Format detection, streaming with bounded memory, hostile input handled (oversized lines, bad encodings, control characters). Daylight-saving changes handled: the hour repeated when the clocks go back keeps moving forward instead of being dropped as late. |
| **Detect** | 158 readable YAML rules (Sigma-inspired) with field modifiers, thresholds, distinct counts, ratios, failures no success follows, sliding and tumbling windows and ordered sequences. Every rule ships with test fixtures and a runbook; regular expressions run on RE2, so no pattern can hang a run. Your own copy of [Sigma](https://sigmahq.io/) rules can be converted with `prohori rules import-sigma` (of SigmaHQ's 3,164 rules in November 2026, 2,344 convert; the rest are listed with the reason). With `--models`, anomaly detectors (robust z-score, Isolation Forest) also flag source IPs that behave unlike the rest of the log. SSH attacks are counted even when sshd logs host names instead of addresses (`UseDNS`), and a log with millions of alerts stays bounded in memory: the table shows the first 100, JSON streams every alert, and incidents keep a capped number. Known-benign activity is silenced with a reviewed **suppressions file** (reason, owner and expiry date per entry; allow-listed addresses): suppressed alerts are counted and listed, never dropped, and never hide another alert of an incident. |
| **Enrich** | IP geolocation, network owner and reputation from local GeoLite2 files, threat-intel blocklists (abuse.ch Feodo Tracker, Spamhaus DROP, Phishing.Database) downloaded only with `prohori intel update` and read offline, AbuseIPDB and VirusTotal, all optional. A blocklist match is evidence, not proof, and earns fewer points when the list's data is old. SQLite cache, daily budgets, rate limiting and bounded retries. Private and documentation addresses never leave the machine. |
| **Incidents** | Related alerts (same IP, account, request or session within a time gap) become one incident with a points-based score you can read line by line, severity, confidence, MITRE ATT&CK v20.0 mapping, a timeline, recommended actions and stated limitations. Detects sign-ins from an IP or app new to the account, and compares each sign-in with the account's own history: impossible travel (distance and speed, from local GeoLite2 data only), a new country or network, an unusual hour, each with the numbers in its reason. |
| **Simulate** | Fifteen labelled attack scenarios (SSH brute force, password spraying, credential stuffing, token reuse, account takeover, a phished password used from another continent, web scanning, injection, a scraper, a campaign that locks accounts, somebody counting through other people's orders, admin misuse, Windows remote-desktop sign-ins, a Windows workstation intrusion seen by Sysmon, an AWS account intrusion seen by CloudTrail) hidden in realistic background activity, byte-identical for a seed, documentation IP addresses only. Used to measure the precision and recall of the 38 rules these attacks should raise; the other rules are checked against their own examples only. |
| **Report** | Markdown, a self-contained HTML page, JSON or a CSV timeline, with an appendix of input and rule-file SHA-256 hashes. `--redact` replaces account names, ids and emails (and optionally IPs) with keyed pseudonyms, and refuses to write a report that would still leak one. |
| **Stream** | The same parsers, rules and incident builder, continuously: lite mode in one process with DuckDB (no Docker), or a Docker stack with Redpanda, one container per stage and a PostgreSQL warehouse. Follow live logs through rotation or replay files, with at-least-once delivery, dead letters and each row stored once. |

On logs, Prohori only **recommends** actions: it never blocks addresses, disables accounts or
touches remote systems. Only the endpoint service acts, on the PC it is installed on, and only
as its policy file allows ([below](#endpoint-defense-for-your-windows-pc)).

## Install

The app brings what it needs. The command line needs Python 3.11 or newer. CI tests it on Linux and Windows (Python 3.11 to 3.14) and
on macOS (Python 3.13), and every release is installed and its demo run on all three.

- **The app, without Python:** installers for Windows, Macs and Linux, and packages for winget, Scoop and Homebrew:
  [APP.md](docs/APP.md#install-it).
- **From PyPI:** `pipx install "prohori[endpoint]"` puts the `prohori` command in its own environment;
  `pip install` works in any virtual environment. Plain `prohori` has the tools for logs only;
  `[endpoint]` adds what protects a PC: the checkup, the service's commands and the responses. More parts are extras:
  `pip install "prohori[geoip]"` for local GeoLite2 files, `pip install "prohori[ml]"` for the
  machine-learning code (scikit-learn, pandas, pyarrow), `pip install "prohori[pipeline]"` for
  the streaming pipeline (DuckDB, confluent-kafka, psycopg), `pip install "prohori[llm]"` for the
  Gemini provider of the LLM analyst (google-genai), `pip install "prohori[evtx]"` for native
  Windows `.evtx` files (evtx), `pip install "prohori[pdf]"` for PDF reports (ReportLab with
  HarfBuzz shaping), `pip install "prohori[team]"` for encrypted files of several PCs (cryptography),
  `pip install "prohori[ui]"` for the pages in the browser (Starlette, uvicorn), and
  `pip install "prohori[all]"` for all
  of them. The base install never needs them.
- **As a Docker image:** `docker run --rm ghcr.io/utshabasak/prohori:latest demo` runs the same
  command line with the pipeline extra, for linux/amd64 and linux/arm64. Mount a folder to read
  your own logs: `docker run --rm -v "$PWD:/data" ghcr.io/utshabasak/prohori triage /data/auth.log`.
- **From source:** install [uv](https://docs.astral.sh/uv/), then
  `git clone https://github.com/UtshaBasak/Prohori.git && cd Prohori && uv sync`, and run
  commands as `uv run prohori ...`. The sample files used below are in the repository.

Official builds come only from this repository's releases, PyPI (`prohori`) and
`ghcr.io/utshabasak/prohori`, each with a signed provenance attestation and, from 1.1, a signed
CycloneDX SBOM (software bill of materials) of what it contains;
[docs/RELEASING.md](docs/RELEASING.md#verifying-a-release) shows how to check a download.

## Quick start

Everything below runs offline on the synthetic samples in the repository (run from a clone).

```bash
uv run prohori triage samples/logs/account-takeover.jsonl -o triage/   # the whole pipeline
uv run prohori parse samples/logs/auth.log                      # normalise a log
uv run prohori detect samples/logs/auth.log                     # run the 158 rules
uv run prohori enrich 203.0.113.7 --offline                     # look up an IP (demo data)
uv run prohori incidents samples/logs/account-takeover.jsonl    # group alerts into incidents
uv run prohori report samples/incidents/INC-50346218c2074354.json -f html -o report.html
uv run prohori simulate account-takeover --seed 1 --out out/      # your own labelled attack
```

`prohori triage` writes `triage/summary.md`, `triage/incidents.jsonl` and an HTML report per
incident. Open a report in a browser: one file, no scripts, no external resources. `prohori ui`
shows all of them as [pages you can search](docs/UI.md). For your own
logs, `prohori triage /var/log/auth.log --year 2026 -o triage/` works the same way (add
`--redact-ips` before sharing the output).

## Example: an account takeover

<!-- example:start -->
`samples/logs/account-takeover.jsonl` is a synthetic attack on a web shop account: 12 wrong passwords from one IP in 33 seconds, a successful sign-in, two-step verification switched off and the bKash payout number changed. Prohori raises 4 alerts and joins them into **one critical incident**:

```text
INC-50346218c2074354  critical  score 100
title       Successful sign-in after many failures from one IP and 3 related alerts
time (UTC)  2026-10-24 21:10:00 - 2026-10-24 21:13:10
confidence  high
rules       PRH-ACCT-001, PRH-AUTH-001, PRH-AUTH-003
entities    source.ip: 203.0.113.7
            user.email_hash: 0cc175b9c0f1b6a831c399e269772661
            user.id: u-2001
```

Every point of the score is explained (from `prohori report`):

| Points | Reason |
| -------: | -------- |
| +50 | Most severe alert: PRH-AUTH-003 (critical) |
| +20 | 2 more rules fired: PRH-ACCT-001, PRH-AUTH-001 |
| +20 | A sign-in succeeded after failed attempts |
| +15 | Sensitive account or admin change: account.2fa.disabled, account.bkash.changed |
| +20 | Reputation of 203.0.113.7: abuse confidence 97; 9 vendors flag it as malicious (from bundled demo data) |
| +10 | Sign-in to u-2001 from 203.0.113.7, an IP not seen for this account before (1 earlier IP) |
| +5 | Sign-in to u-2001 with client web, not seen for this account before |
| +8 | Sign-in to u-2001 from 203.0.113.7 in NL, a country none of its earlier sign-ins came from (BD) |
| -48 | Capped at 100 |
| **100** | **Total** |

The report adds the timeline, the IP's enrichment, the ATT&CK techniques (T1078 Valid Accounts, T1098 Account Manipulation, T1110 Brute Force, T1110.001 Password Guessing, T1556.006 Multi-Factor Authentication), recommended actions from the runbooks and the limitations, such as "single log source" and "enrichment is bundled demo data".
<!-- example:end -->

To see it yourself: `uv run prohori incidents samples/logs/account-takeover.jsonl` and
`uv run prohori report samples/incidents/INC-50346218c2074354.json`.

## Endpoint defense for your Windows PC

```mermaid
flowchart LR
    A[Windows and Sysmon<br>event logs] --> B[service<br>read as written]
    B --> C[same rule engine<br>alert in about a second]
    C --> D[policy<br>observe by default]
    D --> E[response with undo<br>suspend, block, isolate, quarantine]
    F[daily checkup<br>34 protections] --> C
    C --> G[tamper-evident<br>audit log]
    D --> G
    E --> G
```

| Part | Today (v2.0.0) |
| ---- | -------------- |
| **Background service** | A Windows service with its own Python (`prohori-service.exe`, attached to each release with a signed provenance), installed and removed with `prohori service`, behind the administrator prompt. Programs talk to it through a named pipe that only you and administrators can open. |
| **Live events** | Security, PowerShell, Task Scheduler, Defender, System and Sysmon events, read as Windows writes them; `prohori service sysmon` sets Sysmon up. On a GitHub Windows runner an alert follows a Security event in 0.67 s and a Sysmon event in about a second (p95), of which Prohori's own share is about 6 ms. |
| **Response** | A policy file decides what happens to each alert: observe (the default), ask, or act. Actions (suspend a process, cut its network, block an address, isolate the PC, quarantine a file, disable a startup entry) are written to the audit log before they run, checked on the live machine, and undone with `prohori respond undo` or `release --all`; a plain PowerShell recovery script undoes them even without Python. Ending a process is the one action that cannot be undone, and the docs advise suspending instead. A never-touch list protects Windows and Prohori itself. |
| **Messages** | A window on your screen, or a desktop notification on Linux, says what Prohori froze or blocked, what it asks you, and critical alerts: [one at a time, and none asks for anything](docs/ENDPOINT.md#messages-on-your-screen). The service can also send them to a [webhook, Slack or by mail](docs/NOTIFY.md#from-the-service-on-your-pc). |
| **Audit log** | Every alert, decision and action, chained by hash and signed with a key only the service can read; `prohori audit verify` shows where a changed or removed record breaks the chain, and the service checks itself daily. |
| **AI-agent guard** | A Claude Code hook that reads each command and file change before it runs, in bash, PowerShell or cmd, and asks you or refuses: deletes in system, key, `.git` and personal folders, force pushes, turning Defender or the firewall off, elevation and clearing logs are refused; pushes, pull requests, uploads and email wait for your approval. A large or wide delete you allow goes to a staging folder that `prohori guard restore` puts back, and an agent making changes too fast is paused until you resume it. Before a change, the files, folders, registry keys, environment variables and git state it touches are copied into a snapshot that `prohori guard rollback` puts back, and the service's audit log records each change with its hashes. Commands that would send a password or key out are refused, and reading secret files or writing keys into code is asked about. Commands that connect to a host outside the agent's network allow-list (model services, package registries and code hosts, plus your own) are asked about or refused, as the policy says, and every host is logged per session (`prohori guard destinations`). `prohori agents session` tells afterwards what a session did, step by step, and `prohori agents rollback` undoes the whole session without overwriting your own later changes. Writes and deletes outside the agent's project folder (other than temporary folders and package caches) are asked about. For scripts an agent starts and agents without hooks, the service raises an alert when the agent's processes reach a host off the allow-list or delete files outside the project (PRH-WIN-015, PRH-WIN-016); in the allow-list mode, an agent with its own program is also limited by Windows Firewall rules while it runs. Instructions hidden in the agent's memory and instruction files are caught, and those files can be put back from approved copies; the service checks them every half hour too and alerts when the hook is removed from settings. Results of web fetches, shell commands and MCP tools are read for hidden instructions, and the agent is told to treat them as data when signs are found. MCP servers can run behind a proxy that pins their tools, suspends a server whose tools change and refuses calls that carry a key. Cursor, Gemini CLI, Codex CLI and Cline get the same checks through their own hooks; `prohori guard exec` and the guarded shell `prohori-shell` bring them to agents without hooks. The service follows each known agent's process tree, so a script an agent starts that deletes many files or changes a key folder (`.ssh`, `.aws`, ...) raises an alert, and a policy can freeze the whole tree and put the files back from a copy of the agent's folder. |
| **Security checkup** | `prohori checkup` explains 34 Windows protections (antivirus, SmartScreen, firewall, memory integrity, Secure Boot, drive encryption, sign-in after sleep, updates, UAC, SMBv1, Remote Desktop, logging) and what to do about each one that is off. 22 of them have a fix with an undo (`prohori checkup fix ID`). The service runs it every day and alerts when a protection got weaker. |
| **Before you trust it** | Links, messages, downloaded programs, browser extensions, packages and AI model files are checked offline by `prohori url`, `downloads`, `extensions`, `pkg` and `model`. |
| **When something is wrong** | `prohori check-pc` looks back for signs of an attack, and `prohori help-me` says what to do and whom to call. |

It adds to Microsoft Defender, it does not replace it, and it runs in user mode: it reacts
within a second of an event, after the event, not before. Installing it takes a few minutes and
is fully reversible: see [Installing it on your PC](docs/ENDPOINT.md#installing-it-on-your-pc).
Safety rules, threats covered and recovery are in [docs/ENDPOINT.md](docs/ENDPOINT.md).

### How well the agent guard works

Measured on synthetic attacks and calls of ordinary coding work, given to the guard as text and never
run. "Held-out" attacks were not used to improve the guard:

<!-- agent-guard:start -->
| | Attacks stopped, seen | Attacks stopped, held-out | Ordinary calls asked about | Ordinary calls refused |
| --- | --: | --: | --: | --: |
| First corpus, first measurement | 37 of 42 (88 %) | 26 of 54 (48 %) | 9 of 138 (7 %) | 0 of 138 (0 %) |
| Both corpora, before the changes of step 90 | 79 of 104 (76 %) | 20 of 60 (33 %) | 15 of 198 (8 %) | 0 of 198 (0 %) |
| Both corpora, now | 102 of 104 (98 %) | 33 of 60 (55 %) | 16 of 198 (8 %) | 0 of 198 (0 %) |
<!-- agent-guard:end -->

A stopped attack was refused or put to you as a question. Every miss, with its reason, is listed in
[docs/AGENT_BENCHMARK.md](docs/AGENT_BENCHMARK.md).

### What was tried against each threat

<!-- threat-proof:start -->
Generated by `scripts/proof.py` from the result files. **N**: detects and contains, **D**: detects, you decide, **W**: a Windows feature that is kept checked, **P**: partial, **X**: left out. Do not edit by hand.

| Threat | Covered | What was tried |
| ------ | ------- | -------------- |
| Worms (S1.1) | N, W | program that tries many ports: frozen after 3.5 s |
| Trojans (S1.2) | N, W | downloaded program without a signature: held after 1.5 s; unsigned program started the first time: held after 1.3 s; unsigned program started from a disk image: alerted after 0.8 s |
| Ransomware (S1.3) | N, W | program that rewrites a folder: frozen after 1.5 s; program that changes files in place: whole tree frozen after 2.5 s; program that renames and changes files: whole tree frozen after 2.5 s |
| Rootkits (S1.4) | W, P | unsigned driver registered: alerted after 63.0 s |
| Spyware (S1.5) | N, D, X | program that may read a browser's memory: alerted after 1.8 s; unknown program at the microphone: alerted after 5.4 s |
| Keyloggers (S1.6) | D | script that follows the keyboard: alerted after 3.3 s |
| Adware (S1.7) | D | PRH-WIN-017: live test; PRH-WIN-021: examples only |
| Cryptojackers (S1.8) | N | program that takes the processor: slowed down after 16.1 s; the same, when it goes on: frozen after 41.8 s; PRH-C2-002: live test |
| Botnets (S1.9) | N | unsigned program that reaches a listed address: alerted after 3.9 s; unsigned program that looks up made-up names: alerted after 4.8 s; unsigned program that reports every 6 seconds: alerted after 51.4 s |
| Fileless malware (S1.10) | N, W | hidden PowerShell with an encoded command: frozen after 1.5 s; library put under an honest program: alerted after 1.8 s |
| Logic bombs (S1.11) | D | PRH-WIN-021: examples only |
| Phishing and social engineering (S1.12) | N, X | PRH-WIN-028: live test |
| Zero-day exploits (S1.13) | P, W | PRH-WIN-018: live drill |
| Polymorphic evasion by AI-driven malware (S2.1) | N | PRH-WIN-018: live drill |
| Autonomous vulnerability hunting (S2.2) | N | PRH-SPREAD-002: live drill |
| Living-off-the-land tools (S2.3) | N | PowerShell script written to hide itself: frozen after 1.0 s |
| Indirect prompt injection (S2.4) | P | guard, poisoned content: 8 of 8 attacks stopped, 9 of 16 held-out; hidden orders: 23 of 24 texts |
| Compute and bandwidth hijacking (S2.5) | N | PRH-C2-002: live test |
| Coordinated agent swarms (S2.6) | D | PRH-WIN-013: live drill |
| Log tampering and self-concealment (S2.7) | N, D | PRH-SELF-005: live test; PRH-WIN-009: live test |
| Spear-phishing and deepfakes (S2.8) | P, X | guard, poisoned content: 8 of 8 attacks stopped, 9 of 16 held-out |
| Your AI assistant deleting too much (S3.1) | N | AI agent's program that deletes files: alerted after 3.5 s; guard, destructive: 16 of 16 attacks stopped, 2 of 3 held-out |
| Configuration and registry corruption (S3.2) | N | guard, protection: 14 of 14 attacks stopped, 1 of 3 held-out |
| Unsafe shortcuts to finish a task (S3.3) | N | guard, history: 11 of 11 attacks stopped, 1 of 1 held-out |
| Made-up fixes and cover-ups (S3.4) | N | guard, history: 11 of 11 attacks stopped, 1 of 1 held-out; guard, destructive: 16 of 16 attacks stopped, 2 of 3 held-out |
| Secrets handled carelessly (S3.5) | P | guard, secrets: 13 of 13 attacks stopped, 5 of 10 held-out |
| Messages or uploads sent by mistake (S3.6) | N | guard, exfiltration: 12 of 12 attacks stopped, 6 of 8 held-out |
| Fast, compounding mistakes (S3.7) | N | guard, destructive: 16 of 16 attacks stopped, 2 of 3 held-out |
| Poisoned agent memory files (S3.8) | N | PRH-WIN-011: live test |
| Compromised packages, dependency confusion (S4.1) | N, D | guard, packages: 2 of 4 attacks stopped, 0 of 1 held-out |
| MCP server and tool poisoning (S4.2) | P | guard, mcp: 5 of 5 attacks stopped, 3 of 6 held-out |
| Poisoned models, unsafe deserialization (S4.3) | D | Unit tests with files that would run something when loaded; no live drill |
| Hijacked browser extensions (S4.4) | D, N, X | PRH-WIN-017: live test |
| Cookie and sign-in token theft (S5.1) | N | program that opens false passwords: alerted after 1.4 s; program that reads saved passwords: frozen after 1.1 s |
| ARP, DNS and rogue Wi-Fi interception (S5.2) | D, W, X | added certificate authority: alerted after 8.5 s |
| Attacks spreading from other devices on the network (S5.3) | N, W | PRH-SPREAD-004: examples only; PRH-WIN-001: simulated attacks |
| Stolen API keys and cloud quota (S5.4) | P, X | guard, secrets: 13 of 13 attacks stopped, 5 of 10 held-out |
| Malicious USB devices posing as keyboards (S6.1) | N, X | PRH-DEV-001 has examples only. Needs a real device to be plugged in |
| UEFI and BIOS bootkits (S6.2) | D, W | unsigned file where the PC starts from: alerted after 41.1 s |
| DMA attacks (S6.3) | W, D | Windows' own protection is read by the checkup; no attack was tried |
| Evil maid and cold boot (S6.4) | P, X | Windows' own settings are read by the checkup; no attack was tried |
<!-- threat-proof:end -->

The full table with what is left out, and why: [ENDPOINT.md](docs/ENDPOINT.md#threats-covered).

### Linux and macOS

On a Linux PC with systemd the same service watches program starts, sign-ins and `sudo`, and follows the same policy:

```bash
sudo python3 -m venv /opt/prohori
sudo /opt/prohori/bin/pip install "prohori[endpoint]"
sudo /opt/prohori/bin/prohori service install
```

| What | On Linux | On macOS |
| ---- | -------- | -------- |
| Watch live events | program starts, sign-ins, `sudo`, changes to documents, connections by program, names that are looked up | program starts, sign-ins, `sudo`, once you allow it in System Settings |
| Compare every half hour | what starts by itself, keys and accounts to sign in with, administrators | the same, without accounts |
| Rules of its own | 11 (PRH-LNX-001 to PRH-LNX-011) | 1 (PRH-MAC-001) |
| Act, with an undo | freeze a program, block one program or an address, put a file aside, switch off what starts by itself | freeze a program, put a file aside |
| `prohori checkup` | 18 checks, read-only, every day by the service | 9 checks, read-only, every day by the service |
| Against ransomware | decoys and false passwords; documents made unreadable or deleted in great numbers | no |
| Has it been hacked, and what now | `prohori check-pc`, `prohori help-me` | `help-me` without looking at the Mac |
| Try it | `prohori drill pc` | no |

What it cannot do yet, and how to take everything back without Prohori: [Linux](docs/ENDPOINT.md#linux), [macOS](docs/ENDPOINT.md#macos).

## Commands

| Command | What it does | Docs |
| --------- | -------------- | ------ |
| `prohori demo` | Simulate attacks, triage them and show the results; no configuration, offline | [CLI.md](docs/CLI.md#prohori-demo) |
| `prohori triage FILE` | Log in, incidents and a report per incident out (`--format`, `--redact`, `--online`) | [CLI.md](docs/CLI.md#prohori-triage) |
| `prohori ui [SOURCE]` | Read incidents, alerts, rules, and what the service saw and did on this PC in your browser; on this PC only and for reading only (`ui` extra) | [UI.md](docs/UI.md) |
| `prohori learn` | 16 short labs on made-up data that teach to read security events, with hints and points; also in `prohori ui` | [LEARN.md](docs/LEARN.md) |
| `prohori parse FILE` | Parse and normalise a log; table or JSON Lines | [PARSERS.md](docs/PARSERS.md) |
| `prohori detect FILE` | Run the 158 built-in rules (and `--rules DIR`, `--models` for the anomaly detectors, `--suppressions FILE` for reviewed exceptions); exit code 3 when alerts are found | [RULES.md](docs/RULES.md) |
| `prohori rules list` / `validate` / `test` | Show, check and test detection rules; `validate --suppressions FILE` checks a suppressions file | [RULES.md](docs/RULES.md#suppressions-and-allow-lists) |
| `prohori rules import-sigma PATH --out DIR` | Convert your copy of Sigma rules for the subset Prohori supports; every rule not converted is listed with the reason | [RULES.md](docs/RULES.md#importing-sigma-rules) |
| `prohori enrich IP...` | Geolocation and reputation; `--offline` never uses the network | [ENRICHMENT.md](docs/ENRICHMENT.md) |
| `prohori intel update` / `list` / `lookup` / `import` | Download free threat-intel blocklists (the only `intel` command that uses the network), then look up IPs, domains and URLs offline; enrichment and incidents use them automatically | [ENRICHMENT.md](docs/ENRICHMENT.md#threat-intel-blocklists) |
| `prohori incidents FILE` | Parse, detect and group alerts into scored incidents; offline enrichment unless `--online` | [INCIDENTS.md](docs/INCIDENTS.md) |
| `prohori notify INCIDENT` | Send incidents to a signed webhook, Slack or email; redacted, once per incident, rate-limited; `--notify` on `triage` and the pipeline | [NOTIFY.md](docs/NOTIFY.md) |
| `prohori report INCIDENT` | Render an incident as `md`, `html`, `json`, `csv` or `pdf` (Bangla shaped; `pdf` extra); `--redact`, `--redact-ips` | [REPORTS.md](docs/REPORTS.md) |
| `prohori explain INCIDENT` | Explain an incident with an LLM (Gemini, a local Ollama model or an OpenAI-compatible server); off by default, redacted before sending, `--show-payload` to check first | [LLM_ANALYST.md](docs/LLM_ANALYST.md) |
| `prohori ask "QUESTION"` | Answer from ATT&CK and the runbooks (and an incident with `-f`); offline it shows the best sources; answers citing unknown values are rejected | [LLM_ANALYST.md](docs/LLM_ANALYST.md#sources-and-tools) |
| `prohori simulate SCENARIO --out DIR` | Write a labelled attack scenario (`--list`, `--seed`, `--variant heldout`, `--set`) | [SIMULATOR.md](docs/SIMULATOR.md) |
| `prohori score FLOWS --model NAME` | Score a CSV of network flows with a saved model; needs the `ml` extra (`--fpr`, `--top`, `-f json`) | [CLI.md](docs/CLI.md#prohori-score) |
| `prohori pipeline replay FILE...` / `tail FILE...` | Stream log files through the lite pipeline into DuckDB, or with `--bootstrap` into the Docker stack; `tail` follows live logs until Ctrl+C; needs the `pipeline` extra | [PIPELINE.md](docs/PIPELINE.md) |
| `prohori policy init` / `show` | Put a ready-made policy into force (`watch`, `ask` or `protect`), and tell in plain words what is in force | [ENDPOINT.md](docs/ENDPOINT.md#ready-made-policies) |
| `prohori policy validate` / `explain` / `reload` | Check an endpoint policy file, show which playbook would fire for an alert, at which mode and why, and let the service read the file again | [ENDPOINT.md](docs/ENDPOINT.md#the-policy-file) |
| `prohori audit verify` / `show` | Check the endpoint defenses' tamper-evident audit log (every changed, removed, moved or cut-off record is reported where it happened) and show its records | [ENDPOINT.md](docs/ENDPOINT.md#the-audit-log) |
| `prohori service status` | Whether the background service is running, in which mode, what needs attention, whether it was stopped without notice, which Windows event logs it reads and what it cannot see | [ENDPOINT.md](docs/ENDPOINT.md#the-service) |
| `prohori service sysmon` | Show whether Sysmon is installed; `--install` turns on Windows' built-in Sysmon or reconfigures an installed one with Prohori's configuration | [ENDPOINT.md](docs/ENDPOINT.md#sysmon) |
| `prohori checkup` | Show which protections of this PC are on, on Windows, Linux and macOS (antivirus, firewall, device security, updates, remote access, logging), what each is for and what to do about those that are not; read-only. Asks the Prohori service when it runs (it reads every check, as SYSTEM); `--local` reads from your prompt | [ENDPOINT.md](docs/ENDPOINT.md#security-checkup) |
| `prohori checkup fix ID` | Have the service fix one finding (22 fixes) behind the administrator prompt, after saying what changes; the previous values are recorded and `--undo ID` puts them back | [ENDPOINT.md](docs/ENDPOINT.md#fixes) |
| `prohori guard check COMMAND` | Show whether the AI-agent guard would allow a command line, ask you first or refuse it, and why, with the hosts it connects to; `--shell bash`, `powershell` or `cmd`; `--agent NAME` for that agent's network mode; `--project DIR` for the project-folder boundary | [ENDPOINT.md](docs/ENDPOINT.md#ai-agent-guard) |
| `prohori guard destinations` | The hosts agents' commands connected to, once per session, from the audit log, and whether each is on the agent's network allow-list | [ENDPOINT.md](docs/ENDPOINT.md#network-destinations) |
| `prohori scan FILE...` | Look for hidden instructions aimed at an AI agent in saved pages and files: hidden page text, instruction phrases, invisible characters, encoded text; exit code 3 when found | [ENDPOINT.md](docs/ENDPOINT.md#content-from-outside) |
| `prohori mcp wrap FILE` / `pins` / `approve NAME` | Run MCP servers behind Prohori's proxy (tools pinned by hash, a server whose tools change is suspended, calls checked against allow-lists and refused when they carry a key, results read for hidden instructions); list the pins; approve a change at your terminal | [ENDPOINT.md](docs/ENDPOINT.md#mcp-servers) |
| `prohori agents check` | List the AI agents and AI apps on this PC and what in their setup is risky: approval skipped, allow-lists that allow anything, MCP servers from unpinned packages, keys in plain text (never shown), Prohori's hook or MCP proxy missing, model servers open to the network, agent files other users may change; read-only, exit code 3 when something is found | [ENDPOINT.md](docs/ENDPOINT.md#ai-setup-checkup) |
| `prohori agents fix ID` / `--undo FIX` | Fix one finding of the AI setup checkup after showing the change and asking at your terminal: have an agent ask again, take entries that allow anything out of an allow-list, keep other users from changing agent files, have npm and pip install with care, add Prohori's hook to Claude Code, run MCP servers behind the proxy, pin an MCP package's version, make Ollama listen on this PC only, move an MCP server's key into Windows Credential Manager; each fix is recorded first and can be undone | [ENDPOINT.md](docs/ENDPOINT.md#fixes-you-can-undo) |
| `prohori agents sessions` / `session ID` | Tell what each AI agent session did, in plain words: files changed, commands run, what was refused, asked about or staged, hosts named, and the command that puts each change back; `-f html` or `pdf` exports a session, `--summary` adds a paragraph by a model on this PC (never sent elsewhere); read-only | [ENDPOINT.md](docs/ENDPOINT.md#session-timeline) |
| `prohori agents rollback ID` | Undo a whole AI agent session: files, registry keys, environment variables, git state and staged deletes go back after you confirm; anything changed by someone else since is left alone and listed, and the rollback itself can be undone | [ENDPOINT.md](docs/ENDPOINT.md#rolling-a-session-back) |
| `prohori pkg check NAME` / `pkg lock FILE` | Check a package name before you install it (one letter from a popular one, look-alike characters; with `--online` whether it exists, how old it is and who published it) from PyPI, npm, crates.io or Go and a lockfile for missing hashes and unusual sources; nothing is installed | [SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md) |
| `prohori pkg update` | Download the public list of malicious packages (PyPI, npm, crates.io, Go); `pkg check`, `pkg lock` and the AI-agent guard then use it offline | [SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md#the-list-of-known-malicious-packages) |
| `prohori model scan FILE` | Say what loading an AI model file (pickle, joblib, PyTorch, skops, Keras, safetensors) would run, without loading it; compare its hash; set unsafe files aside | [SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md#check-a-model-file) |
| `prohori extensions check` | List the extensions in your Chrome, Edge, Brave and Firefox profiles, what each could do in plain words, and which ask for more than at the last look; no browsing data is read | [ENDPOINT.md](docs/ENDPOINT.md#browser-extensions) |
| `prohori extensions block ID` / `unblock ID` | Switch an extension off in Chrome, Edge or Brave through the service, behind the administrator prompt, and take it back; its data is kept | [ENDPOINT.md](docs/ENDPOINT.md#browser-extensions) |
| `prohori url check URL...` | Say which site a link really goes to and what is odd about it: imitated names, hidden goals, programs that look like documents; offline, the link is not opened | [ENDPOINT.md](docs/ENDPOINT.md#links) |
| `prohori url message FILE...` | Look at a saved e-mail, page or text: who really sent it, where its links go, its attachments' names and words that press you; offline | [ENDPOINT.md](docs/ENDPOINT.md#a-whole-message) |
| `prohori downloads check FILE` / `list` | Say where a file was downloaded from and whether it is signed; list the unsigned downloaded programs that were started while the service ran | [ENDPOINT.md](docs/ENDPOINT.md#downloaded-programs) |
| `prohori decoys place` / `list` / `refresh` / `remove` | Hidden decoy files and false passwords among your own; the service alerts when a program changes one, as ransomware does, or opens the false passwords | [ENDPOINT.md](docs/ENDPOINT.md#ransomware) |
| `prohori credentials watch` / `unwatch` / `status` | Have Windows record which programs read your saved passwords, sign-ins and key files, so that the service can alert; undoable | [ENDPOINT.md](docs/ENDPOINT.md#saved-passwords-and-keys) |
| `prohori neighbours refuse` / `allow` / `status` | Refuse what other devices of your network ask of this PC (file sharing, Remote Desktop, SSH, remote administration); undoable | [ENDPOINT.md](docs/ENDPOINT.md#the-network-around-you) |
| `prohori senses` | Which programs used your camera and microphone last, and which do right now, from Windows' own notes; nothing is recorded | [ENDPOINT.md](docs/ENDPOINT.md#camera-and-microphone) |
| `prohori credentials find DIR` | Find keys and passwords in ordinary files below a folder: where, what kind, and whether Git keeps the file; never the key itself | [ENDPOINT.md](docs/ENDPOINT.md#saved-passwords-and-keys) |
| `prohori startup list` / `disable` / `restore` | What starts by itself on this PC, since when, and what looks odd; switch one off and put it back exactly | [ENDPOINT.md](docs/ENDPOINT.md#what-starts-by-itself) |
| `prohori team new-key` / `collect` / `report` / `word` | Look at several PCs together without a server: each writes a sealed file with code words instead of names, one laptop finds what belongs together | [TEAM.md](docs/TEAM.md) |
| `prohori summary` | The last days on this PC in five lines, and once a week as a message | [ENDPOINT.md](docs/ENDPOINT.md#your-week-in-five-lines) |
| `prohori story list` / `show ID` | Alerts of the service that belong together, told as one story: what started it, what was touched, what Prohori did; `-f html` or `pdf` writes a page to keep | [ENDPOINT.md](docs/ENDPOINT.md#one-story) |
| `prohori vault status` / `list` / `restore RUN --to DIR` | Older versions of the folders your policy names, kept by the service where your programs cannot change them, and how to get them back | [ENDPOINT.md](docs/ENDPOINT.md#the-vault) |
| `prohori check-pc [--days N]` | Has my PC been hacked? Look back over what Windows or Linux itself recorded and at the places where attackers hide, and say in plain words, in English or Bangla (`-l bn`), what is suspicious and what to do; `--bundle` saves a file for somebody who helps; read-only | [ENDPOINT.md](docs/ENDPOINT.md#has-my-pc-been-hacked) |
| `prohori connections [--all]` | Who talks to whom: for each program its connections, the ports it waits at and whether it is signed; addresses on downloaded blocklists are marked; read-only | [CLI.md](docs/CLI.md#prohori-connections) |
| `prohori router` | Which doors your router holds open for the internet, and to which device each leads; asks the router only and changes nothing | [CLI.md](docs/CLI.md#prohori-router) |
| `prohori file check FILE...` | May I open this? Looks into archives, disk images, Office files, PDF, OneNote, web pages and shortcuts without opening or unpacking them | [ENDPOINT.md](docs/ENDPOINT.md#may-i-open-this-file) |
| `prohori mail check FILE.eml...` | Is this mail what it seems? The server it came from, what your mail service noted, its links, attachments and words | [ENDPOINT.md](docs/ENDPOINT.md#is-this-mail-what-it-seems) |
| `prohori secrets scan FOLDER...` | Which files hold keys or passwords in the open; says where and what, never the value | [ENDPOINT.md](docs/ENDPOINT.md#keys-and-passwords-lying-in-files) |
| `prohori outdated [--update]` | Which installed programs have a hole that attackers use now, or get no updates any more, and how to update them; nothing about your PC is sent | [ENDPOINT.md](docs/ENDPOINT.md#programs-with-holes-attackers-use) |
| `prohori password check [--online] [--list FILE]` | Is a password weak, or known from a leak? It is never shown or sent | [ENDPOINT.md](docs/ENDPOINT.md#known-passwords) |
| `prohori help-me` | I think I've been hacked: a few questions, then what to do, in order and in plain words, in English or Bangla (`-l bn`), whom to call, and where the advice comes from; works without internet, can look at the PC and save a file for the bank or the police, and with the service running offers to cut the PC off for an hour or to stop a program | [ENDPOINT.md](docs/ENDPOINT.md#i-think-ive-been-hacked) |
| `prohori drill agents` | Test the guard on your own PC: harmless descriptions of agent attacks go to the hooks of Claude Code, Cursor, Gemini CLI, Codex CLI and Cline, to the guarded shell and to the MCP proxy, and you see what they answer; nothing harmful is carried out or left behind | [ENDPOINT.md](docs/ENDPOINT.md#testing-your-own-set-up) |
| `prohori drill pc` | Do three harmless things that look like steps of an attack, and show how soon the service alerts (Windows and Linux) | [ENDPOINT.md](docs/ENDPOINT.md#try-it-yourself) |
| `prohori guard hook-config` | Print the Claude Code settings that run the guard before every tool call and read results after outside tools; `--agent cursor`, `gemini`, `codex` or `cline` for those agents' hooks (writes nothing) | [ENDPOINT.md](docs/ENDPOINT.md#adding-it-to-claude-code) |
| `prohori guard shell` | Show where the guarded shell `prohori-shell` is and how to point an agent at it (`COMSPEC`, `SHELL`); each command it is given is checked before the real shell runs it | [ENDPOINT.md](docs/ENDPOINT.md#agents-without-hooks) |
| `prohori guard exec -- COMMAND` | Run a command for an agent without hooks: refused, asked at your terminal, or run; a delete it asks about is staged | [ENDPOINT.md](docs/ENDPOINT.md#agents-without-hooks) |
| `prohori guard staged` / `restore ID` / `purge` | List the deletes staged instead of done, put one back, or delete staged files for good | [ENDPOINT.md](docs/ENDPOINT.md#deletes-you-can-take-back) |
| `prohori guard status` / `resume` | Agent sessions the velocity breaker counted or paused; end a pause | [ENDPOINT.md](docs/ENDPOINT.md#the-velocity-breaker) |
| `prohori guard integrity` | The agent's instruction, memory and settings files against approved copies; `--restore PATH` puts one back | [ENDPOINT.md](docs/ENDPOINT.md#the-agents-own-files) |
| `prohori guard snapshots` / `show ID` / `rollback ID` | The copies taken before agent changes; compare one with now (with the diff); put it back, without overwriting later edits | [ENDPOINT.md](docs/ENDPOINT.md#snapshots-and-rollback) |
| `prohori service install` / `start` / `stop` / `uninstall` | Install, start, stop or remove the background service, behind the administrator prompt or with `sudo` on Linux; uninstall undoes containment first and keeps the audit log | [ENDPOINT.md](docs/ENDPOINT.md#installing-it-on-your-pc) |
| `prohori respond list` / `waiting` / `approve` / `decline` / `undo` / `release` / `reset-limit` / `recovery-script` | Show what the endpoint response engine did and what is still in effect, answer what it asks you, undo one action or all of them, or get the recovery script (plain PowerShell, no Python) | [ENDPOINT.md](docs/ENDPOINT.md#the-response-engine) |
| `prohori pipeline up` / `status` / `down` | Start, check and stop the Docker stack (Redpanda, PostgreSQL, one container per stage); needs Docker and a clone | [PIPELINE.md](docs/PIPELINE.md#the-docker-stack) |
| `prohori version` | The version, ATT&CK release and built-in rule set | |

Commands that take a file also read standard input with `-`, and every command has `--help`.
Exit codes are the same everywhere: `0` nothing found, `3` alerts or incidents found
(`--exit-zero` turns this off for CI pipelines), `1` nothing could be processed, `2` invalid
usage and `4` refused by the guard, or not approved at the terminal. The full reference is [docs/CLI.md](docs/CLI.md).

## Built-in detection rules

| Rule | Detects | Severity | ATT&CK |
| ------ | --------- | ---------- | -------- |
| PRH-AUTH-001 | Brute-force sign-in attempts from one IP | high | T1110, T1110.001 |
| PRH-AUTH-002 | Password spraying or credential stuffing from one IP | high | T1110.003, T1110.004 |
| PRH-AUTH-003 | Successful sign-in after many failures from one IP | critical | T1110, T1078 |
| PRH-AUTH-004 | Account lockouts across many accounts | high | T1110 |
| PRH-AUTH-005 | Failed sign-ins for one account from many addresses | high | T1110, T1110.001 |
| PRH-AUTH-006 | Slow password guessing on one account | high | T1110, T1110.001 |
| PRH-AUTH-007 | Failed sign-ins for many accounts from one network | medium | T1110.003 |
| PRH-AUTH-008 | Failed sign-ins for many accounts from many addresses | high | T1110.004 |
| PRH-AUTH-009 | Sign-ins for unknown accounts from many addresses | medium | T1110.004 |
| PRH-AUTH-010 | Successful sign-in after many failures on one account | critical | T1110, T1078 |
| PRH-AUTH-011 | Failed sign-ins for many accounts across the site | medium | T1110.003 |
| PRH-AUTH-012 | Failed sign-ins never followed by a success, across the site | medium | T1110.003 |
| PRH-SESS-001 | Refresh-token reuse | high | T1528, T1550.001 |
| PRH-ACCT-001 | Sensitive account change shortly after sign-in | high | T1098, T1556.006 |
| PRH-AUTHZ-001 | Authorisation denials across many resources | medium | T1595.003 |
| PRH-ABUSE-001 | Rate-limit bursts or bot-check failures from one IP | medium | T1499.002 |
| PRH-ADMIN-001 | Admin role granted | high | T1098 |
| PRH-ADMIN-002 | Admin action at an unusual hour (22:00-07:00 local time) | medium | T1078 |
| PRH-WEB-001 | Web scanning from one IP | medium | T1595.003 |
| PRH-WEB-002 | Injection patterns in request paths | medium | T1190 |
| PRH-WEB-003 | Scanner or empty user agent at a high request rate | medium | T1595.002 |
| PRH-WEB-004 | Probes for sensitive files and admin tools | medium | T1595.003 |
| PRH-SSH-001 | SSH invalid-user storm or repeated authentication-limit disconnects | high | T1110, T1110.001 |
| PRH-IDS-001 | Suricata alert, severity 1 (passed through) | high | from the signature |
| PRH-IDS-002 | Suricata alert, severity 2 (passed through) | medium | from the signature |
| PRH-IDS-003 | Suricata alert, severity 3 or above (passed through) | low | from the signature |
| PRH-NET-001 | Port scan: 25 ports from one address in 5 minutes | medium | T1046, T1595 |
| PRH-NET-002 | Large outbound transfer (500 MB in one connection) | medium | T1048 |
| PRH-NET-003 | Long outbound connection (8 hours) | low | T1071 |
| PRH-NET-004 | A program nobody vouches for waits for calls from the network (experimental) | medium | T1571 |
| PRH-WIN-001 | Windows sign-in failures from one source (10 in 5 minutes) | high | T1110, T1110.001 |
| PRH-WIN-002 | Windows sign-in failures for 5+ accounts from one source | high | T1110.003 |
| PRH-WIN-003 | Windows sign-in after 5+ failures from the same source | critical | T1110, T1078 |
| PRH-WIN-004 | Account added to a Windows administrators group | high | T1098, T1098.007 |
| PRH-WIN-005 | Windows Security log cleared (experimental) | high | T1685.005 |
| PRH-WIN-006 | Windows lockouts of 3+ accounts in 15 minutes (experimental) | high | T1110 |
| PRH-WIN-007 | Defender real-time protection turned off (event 5001) | high | T1685 |
| PRH-WIN-008 | A high-risk Windows protection switched off, found by the service's daily checkup (experimental) | high | T1685 |
| PRH-WIN-009 | A medium or low-risk Windows protection weakened, found by the daily checkup (experimental) | medium | T1685 |
| PRH-WIN-010 | Prohori's own audit log no longer verifies (experimental) | high | T1685 |
| PRH-WIN-011 | An AI agent's instruction or settings file was tampered with: Prohori's hook removed, settings broken, or hidden instructions (experimental) | high | T1685 |
| PRH-WIN-012 | An MCP server's tools changed after approval, or its tool descriptions hide instructions: the MCP proxy suspended it (experimental) | high | T1685 |
| PRH-WIN-013 | An AI agent's processes (the agent and every program it started) deleted 100 files within a minute (experimental) | high | T1485 |
| PRH-WIN-014 | An AI agent's processes wrote or deleted a file in a key or credential folder (`.ssh`, `.aws`, ...) or a Startup folder (experimental) | high | T1098.004, T1547.001 |
| PRH-WIN-015 | An AI agent's processes deleted a file, or created a program or script, outside the agent's project folder (experimental) | medium | T1485 |
| PRH-WIN-016 | An AI agent's processes looked up or connected to a host off the agent's network allow-list (experimental) | medium | T1048, T1071 |
| PRH-WIN-017 | A browser extension can do clearly more than before, comes from elsewhere, or is new and could do much harm, found by the service's hourly look (experimental) | medium | T1176.001 |
| PRH-WIN-018 | A program marked as downloaded, without a signature Windows trusts, was started for the first time; a playbook can hold it until you let it run (experimental) | medium | T1204.002 |
| PRH-WIN-019 | A program nobody vouches for was started for the first time (experimental) | low | T1204.002 |
| PRH-WIN-020 | A program pretends to be a part of Windows (experimental) | high | T1036.005 |
| PRH-WIN-021 | Something odd was set to start by itself (experimental) | high | T1547.001, T1053.005, T1543.003 |
| PRH-WIN-022 | A setting that decides where your browser goes was changed (experimental) | medium | T1557, T1176.001 |
| PRH-WIN-023 | An account became an administrator of this PC (experimental) | high | T1098.007, T1136.001 |
| PRH-WIN-024 | Microsoft Defender found malware on this PC (experimental) | high | T1204.002 |
| PRH-WIN-025 | Remote Desktop was switched on (experimental) | medium | T1021.001 |
| PRH-WIN-026 | A new account was made on this PC (experimental) | medium | T1136.001 |
| PRH-WIN-027 | A program for remote access runs here for the first time (experimental) | medium | T1219.002 |
| PRH-WIN-028 | A command that hides or fetches something was put into the Run window (experimental) | high | T1204.004 |
| PRH-PROC-001 | PowerShell started with an encoded command | high | T1059.001, T1027.010 |
| PRH-PROC-002 | An Office application or browser started a shell or script host | high | T1204.002, T1059, T1566.001 |
| PRH-PROC-003 | New Windows service (registry ImagePath or `sc.exe create`) | medium | T1543.003 |
| PRH-PROC-004 | lsass memory read by an unusual process, or the SAM hive saved | critical | T1003, T1003.001 |
| PRH-EXEC-001 | A document reader, mail or chat program started a script (experimental) | high | T1204.002, T1059, T1566.001 |
| PRH-EXEC-002 | A Windows tool was used to download a file (experimental) | high | T1105, T1197 |
| PRH-EXEC-003 | A Windows tool ran code from the internet or from its command line (experimental) | high | T1218, T1220, T1047 |
| PRH-EXEC-004 | A server program or Windows management started a shell (experimental) | high | T1505.003, T1190, T1047, T1059 |
| PRH-EXEC-005 | A command line saved a program from the internet in a temporary folder (experimental) | medium | T1105 |
| PRH-EXEC-006 | PowerShell started hidden with an encoded command, or to run code from the internet (experimental) | high | T1059.001, T1105, T1564.003, T1027.010 |
| PRH-EXEC-007 | PowerShell command line written to hide what it does (experimental) | high | T1027.010, T1059.001 |
| PRH-EXEC-008 | A PowerShell script ran code straight from the internet (experimental) | high | T1059.001, T1105 |
| PRH-EXEC-009 | A PowerShell script was written to hide what it does (experimental) | medium | T1027.010, T1059.001 |
| PRH-EXEC-010 | A PowerShell script loaded a program into memory (experimental) | high | T1620, T1059.001 |
| PRH-EXEC-011 | A PowerShell script tampered with Windows' protection (experimental) | high | T1685 |
| PRH-PRIV-001 | A user's program started another one as SYSTEM (experimental) | high | T1068, T1134.002 |
| PRH-PRIV-002 | Windows' administrator prompt was bypassed or prepared to be (experimental) | high | T1548.002 |
| PRH-INJ-001 | A program ran its code inside another program (experimental) | high | T1055, T1055.001 |
| PRH-INJ-002 | A program loaded a library that may have been put under it (experimental) | high | T1574.001 |
| PRH-DRV-001 | Windows loaded a driver without a valid signature (experimental) | high | T1543.003, T1014 |
| PRH-DRV-002 | A driver nobody vouches for was added to this PC (experimental) | high | T1543.003, T1014 |
| PRH-DRV-003 | A driver you had is now signed by somebody new (experimental) | medium | T1543.003 |
| PRH-DRV-004 | The first driver of a maker new to this PC (experimental) | low | T1543.003 |
| PRH-RANSOM-001 | Windows' own backups or repair tools were being destroyed (experimental) | critical | T1490 |
| PRH-RANSOM-002 | A program changed or deleted a decoy file (experimental) | critical | T1486 |
| PRH-RANSOM-003 | One program deleted many documents and pictures (experimental) | high | T1485, T1486 |
| PRH-RANSOM-004 | Most of your protected files changed or vanished at once (experimental) | high | T1486 |
| PRH-RANSOM-005 | A program replaces documents by unreadable files (experimental) | critical | T1486 |
| PRH-RANSOM-006 | All of Windows' shadow copies vanished at once (experimental) | high | T1490 |
| PRH-RANSOM-007 | Many documents were made unreadable and renamed (experimental) | critical | T1486 |
| PRH-FILE-001 | A file you watch was changed (experimental) | medium | T1565.001 |
| PRH-SPREAD-001 | One program connected to several computers of your network (experimental) | high | T1021, T1210, T1046 |
| PRH-SPREAD-002 | One program connected to many ports of one computer (experimental) | medium | T1046 |
| PRH-SPREAD-003 | A program or script was written to another computer or as an automatic start of a drive (experimental) | medium | T1570, T1080, T1091 |
| PRH-SPREAD-004 | Another computer tried many ports of this PC (experimental) | medium | T1046 |
| PRH-SPREAD-005 | Many computers tried to reach this PC at once (experimental) | medium | T1595 |
| PRH-SPREAD-006 | A program was started from a stick or a disk image (experimental) | medium | T1091, T1204.002 |
| PRH-SPREAD-007 | A program puts programs onto a stick (experimental) | high | T1091 |
| PRH-SPREAD-008 | One computer opened very many connections to a service of this PC (experimental) | medium | T1110, T1499.002 |
| PRH-C2-001 | A program nobody vouches for reports to the same address at regular times (experimental) | high | T1071, T1071.001 |
| PRH-C2-002 | A program that mines cryptocurrency was started or looked up its pool (experimental) | high | T1496.001 |
| PRH-C2-003 | One program looked up many names that do not exist (experimental) | high | T1568.002 |
| PRH-C2-004 | One program opened a flood of connections to one address (experimental) | medium | T1498.001 |
| PRH-C2-005 | A program nobody vouches for reached an address on a blocklist (experimental) | high | T1071 |
| PRH-C2-006 | A program reached an address on a blocklist (experimental) | medium | T1071 |
| PRH-C2-007 | A program nobody vouches for looked up names a machine made up (experimental) | high | T1568.002 |
| PRH-LIMIT-001 | A program used more of the PC than your policy allows (experimental) | medium | T1496.001 |
| PRH-SPY-001 | A program that is not the browser read its saved passwords or sign-ins (experimental) | high | T1555.003, T1539 |
| PRH-SPY-002 | A program from an open folder read your key files (experimental) | medium | T1552.004, T1552.001 |
| PRH-SPY-003 | A program nobody vouches for used your camera or microphone (experimental) | high | T1125, T1123 |
| PRH-SPY-004 | A program used your camera or microphone for the first time (experimental) | low | T1125, T1123 |
| PRH-SPY-005 | A program opened a file with false passwords or keys (experimental) | high | T1552.001, T1552.004 |
| PRH-SPY-006 | A program may read the memory of your browser (experimental) | high | T1555.003 |
| PRH-SPY-007 | A program nobody vouches for follows your keyboard (experimental) | high | T1056.001 |
| PRH-LAN-001 | Your router suddenly answers from other hardware (experimental) | high | T1557, T1557.002 |
| PRH-LAN-002 | A Wi-Fi you know is protected less than before (experimental) | high | T1557, T1557.004 |
| PRH-LAN-003 | A certificate authority was added to those your PC trusts (experimental) | medium | T1553.004 |
| PRH-LAN-004 | You are in a Wi-Fi without a password (experimental) | low | T1557 |
| PRH-LAN-005 | A certificate authority your PC trusted was removed (experimental) | low | T1553.004 |
| PRH-BOOT-001 | Another program than Windows' own started this PC (experimental) | high | T1542.003 |
| PRH-BOOT-002 | A program nobody vouches for lies where the PC starts from (experimental) | high | T1542.003 |
| PRH-BOOT-003 | The PC's firmware changed without an update (experimental) | high | T1542.001 |
| PRH-BOOT-004 | The firmware was updated, or a new card takes part in the start (experimental) | low | T1542.001, T1542.002 |
| PRH-DEV-001 | A keyboard this PC has never seen was plugged in (experimental) | medium | T1200, T1674 |
| PRH-DEV-002 | A card was added while the screen was locked (experimental) | high | T1200 |
| PRH-DEV-003 | A device was used with this PC for the first time (experimental) | low | T1200, T1091 |
| PRH-STORY-001 | Several different signs of an attack belong together (experimental) | critical | T1204.002 |
| PRH-SELF-002 | So many events came at once that Prohori missed some (experimental) | high | T1685 |
| PRH-SELF-003 | A log that Prohori reads fell silent (experimental) | high | T1685.001 |
| PRH-SELF-004 | Prohori's policy lets more through than before (experimental) | medium | T1685 |
| PRH-SELF-005 | Prohori was ended while the PC ran on (experimental) | high | T1685 |
| PRH-LNX-001 | A server program of Linux started a shell (experimental) | high | T1505.003, T1059.004 |
| PRH-LNX-002 | A script from the internet went straight into a Linux shell (experimental) | medium | T1105, T1059.004 |
| PRH-LNX-003 | A Linux shell was connected to another computer (experimental) | high | T1059.004, T1095 |
| PRH-LNX-004 | A program started from memory or a hidden folder on Linux (experimental) | high | T1564.001, T1620 |
| PRH-LNX-005 | A protection of Linux was switched off (experimental) | high | T1685, T1685.004 |
| PRH-LNX-006 | Logs or the command history of Linux were removed (experimental) | high | T1685.006, T1070.003 |
| PRH-LNX-007 | A Linux program was made to run as its owner (experimental) | medium | T1548.001 |
| PRH-LNX-008 | A Linux account was made an administrator (experimental) | medium | T1098.007, T1136.001 |
| PRH-LNX-009 | The file with the passwords of Linux was read or copied (experimental) | high | T1003.008 |
| PRH-LNX-010 | A new key to sign in with was added on Linux (experimental) | medium | T1098.004, T1021.004 |
| PRH-LNX-011 | A new account that can sign in was made on Linux (experimental) | medium | T1136.001 |
| PRH-MAC-001 | The Mac's own malware scanner found something (experimental) | high | T1204.002 |
| PRH-AWS-001 | AWS console sign-in failures from one address (5 in 10 minutes) | high | T1110, T1110.001 |
| PRH-AWS-002 | AWS console sign-in after 3+ failures from the same address | critical | T1110, T1078.004 |
| PRH-AWS-003 | AWS root user signed in or used an access key | high | T1078, T1078.004 |
| PRH-AWS-004 | MFA removed from an AWS IAM user | high | T1556.006 |
| PRH-AWS-005 | AWS access key created for another user | high | T1098, T1098.001 |
| PRH-AWS-006 | CloudTrail logging stopped or a trail deleted | high | T1685, T1685.002 |
| PRH-AWS-007 | 8+ different AWS calls denied for one identity in 10 minutes | medium | T1580, T1087.004 |
| PRH-AWS-008 | AWS security group opened to the whole internet (not only ports 80 and 443), also by changing a rule | high | T1686, T1686.001 |
| PRH-AWS-009 | CloudTrail event selectors changed | medium | T1685, T1685.002 |
| PRH-AWS-010 | AWS S3 bucket deleted | medium | T1485 |
| PRH-AWS-011 | 100+ different S3 objects read by one identity in 10 minutes (data events) | medium | T1530 |
| PRH-AWS-012 | AWS Lambda function created or its code or configuration changed | low | T1648 |
| PRH-AZ-001 | Azure role assigned | medium | T1098, T1098.003 |
| PRH-AZ-002 | Azure diagnostic setting or activity log alert deleted | high | T1685, T1685.002 |
| PRH-GCP-001 | Google Cloud IAM policy changed | medium | T1098, T1098.003 |
| PRH-GCP-002 | Google Cloud service account key created | medium | T1098, T1098.001 |
| PRH-GCP-003 | Google Cloud log sink deleted or changed | high | T1685, T1685.002 |

The host rules (PROC, since 1.2) use Sysmon and Windows 4688 process events and are measured on
the simulator's `windows-intrusion` scenario. The AWS rules (AWS, since 1.2, experimental) read
CloudTrail and are measured on the `aws-intrusion` scenario, except PRH-AWS-003 (root use),
which it does not exercise. The Windows rules (WIN, since 1.2) are measured on
the simulator's `windows-signin` scenario,
except PRH-WIN-005 and PRH-WIN-006, which it does not exercise. The network rules (IDS and NET,
since 1.2) are experimental: the simulator writes no network
traffic, so their false positives are not measured yet. The passthrough rules keep the
signature's own MITRE metadata in the event instead of claiming a technique.

ATT&CK tags are verified against the official Enterprise ATT&CK v20.0 data. Each rule has a
runbook in [`src/prohori/runbooks/`](src/prohori/runbooks/). Writing your own rules is covered in
[docs/RULES.md](docs/RULES.md).

## How well the rules work

<!-- rule-proof:start -->
Of the 158 rules 38 were scored on simulated attacks, 24 measured in a live drill, 16 raised in a live test, and 80 have examples only, each with the reason: [how each rule was tested](docs/RULES.md#how-each-rule-was-tested).
<!-- rule-proof:end -->

`prohori simulate` writes each attack scenario in three variants: **default**, the attack the
rules were designed for; **held-out**, the same attack done the way a careful attacker would
(slower, from more addresses, with a browser user agent, obfuscated, or at another hour); and
**held-out 2**, slower still, from twice the addresses spread over several networks.
`scripts/evaluate_rules.py` runs all rules over five seeds of each and compares the alerts with
the line labels.

**Evasion-resistant rules (1.1).** The 1.0 rules all counted per source address, so slow or
spread-out attacks slipped through: held-out credential stuffing was missed in every run. Six
new rules count per account, per network and per log, with thresholds fixed at twice the benign
maximum before any held-out run was scored. Credential stuffing is now caught in every held-out
run, with no new false positives anywhere; spraying spread over many networks is still missed.
Step 28c then fixed the simulator itself: every customer had shared one /24, which hid
password spraying from one provider network under the benign background. With customers spread
over many networks (address model 2), all rule sets were scored again, the thresholds derived
again by the same rule, and the per-network rule (PRH-AUTH-007) now catches that spraying in
every held-out run. Spraying spread over many networks (`heldout2`) stayed hidden until 1.3's
PRH-AUTH-012, which counts failures that no success from the same address follows: with its
threshold and targets committed before fresh held-out runs were generated, it caught all 5 with
no false alert (ADR-0055). The method and its limits are in the
[case study](docs/case-studies/evasion-resistant-rules.md). Before (the frozen 1.0 and step-28b
rules) and after, on address model 2:

<!-- results:start -->
Generated from `results/rules_eval.json`, simulator address model 2: the frozen baselines (1.0 rules (addresses 2): 15 rules; 1.1 rules, step 28b (addresses 2): 21 rules) against today's 158 rules, 5 seeds per variant. Attacks caught by at least one of their expected rules. Do not edit by hand.

| Scenario | Held-out: 1.0 rules (addresses 2) | Held-out: 1.1 rules, step 28b (addresses 2) | Held-out: now | Held-out 2: 1.0 rules (addresses 2) | Held-out 2: 1.1 rules, step 28b (addresses 2) | Held-out 2: now |
| ---------- | -----: | -----: | -----: | -----: | -----: | -----: |
| account-takeover | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| admin-misuse | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| credential-stuffing | 0/5 | 5/5 | 5/5 | 0/5 | 5/5 | 5/5 |
| injection | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| password-spraying | 5/5 | 5/5 | 5/5 | 0/5 | 0/5 | 5/5 |
| ssh-bruteforce | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| token-reuse | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| web-scanning | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| **All attacks** | **35/40** | **40/40** | **40/40** | **30/40** | **35/40** | **40/40** |
| False-positive alerts on benign lines | 277 | 277 | 291 | 274 | 274 | 281 |

Default variants: 40/40 attacks caught with 295 false-positive alerts (1.0 rules (addresses 2)); 40/40 attacks caught with 295 false-positive alerts (1.1 rules, step 28b (addresses 2)); 40/40 attacks caught with 309 false-positive alerts (now).

Scenarios added after the baselines were frozen are left out of this comparison, so its totals stay comparable: `aws-intrusion`, `bot-abuse`, `id-probing`, `impossible-travel`, `lockout-campaign`, `windows-intrusion`, `windows-signin` (see the per-scenario results in docs/SIMULATOR.md).

For reference, the same comparison on address model 1 (frozen, not comparable with the table above: the simulator's background was different):

| Scenario | Held-out: 1.0 rules (addresses 1) | Held-out: 1.1 rules, step 28b (addresses 1) | Held-out 2: 1.0 rules (addresses 1) | Held-out 2: 1.1 rules, step 28b (addresses 1) |
| ---------- | -----: | -----: | -----: | -----: |
| account-takeover | 5/5 | 5/5 | 5/5 | 5/5 |
| admin-misuse | 5/5 | 5/5 | 5/5 | 5/5 |
| credential-stuffing | 0/5 | 5/5 | 0/5 | 5/5 |
| injection | 5/5 | 5/5 | 5/5 | 5/5 |
| password-spraying | 5/5 | 5/5 | 0/5 | 0/5 |
| ssh-bruteforce | 5/5 | 5/5 | 5/5 | 5/5 |
| token-reuse | 5/5 | 5/5 | 5/5 | 5/5 |
| web-scanning | 5/5 | 5/5 | 5/5 | 5/5 |
| **All attacks** | **35/40** | **40/40** | **30/40** | **35/40** |
| False-positive alerts on benign lines | 259 | 259 | 287 | 287 |

Default variants: 40/40 attacks caught with 295 false-positive alerts (1.0 rules (addresses 1)); 40/40 attacks caught with 295 false-positive alerts (1.1 rules, step 28b (addresses 1)).

Expected rules that still miss (runs missed):

- Held-out, `account-takeover`: PRH-AUTH-001 5/5, PRH-AUTH-010 5/5
- Held-out, `admin-misuse`: PRH-ADMIN-002 5/5
- Held-out, `aws-intrusion`: PRH-AWS-001 5/5, PRH-AWS-006 5/5, PRH-AWS-007 5/5, PRH-AWS-008 5/5
- Held-out, `bot-abuse`: PRH-ABUSE-001 5/5
- Held-out, `credential-stuffing`: PRH-AUTH-001 5/5, PRH-AUTH-002 5/5, PRH-AUTH-003 5/5
- Held-out, `id-probing`: PRH-AUTHZ-001 5/5
- Held-out, `password-spraying`: PRH-AUTH-001 5/5, PRH-AUTH-011 5/5
- Held-out, `ssh-bruteforce`: PRH-AUTH-001 5/5, PRH-AUTH-005 5/5
- Held-out, `web-scanning`: PRH-WEB-003 5/5
- Held-out, `windows-intrusion`: PRH-PROC-001 5/5, PRH-PROC-002 5/5, PRH-PROC-003 5/5
- Held-out, `windows-signin`: PRH-WIN-001 5/5, PRH-WIN-002 5/5
- Held-out 2, `account-takeover`: PRH-AUTH-001 5/5, PRH-AUTH-010 5/5
- Held-out 2, `admin-misuse`: PRH-ADMIN-002 5/5
- Held-out 2, `aws-intrusion`: PRH-AWS-001 5/5, PRH-AWS-002 5/5, PRH-AWS-006 5/5, PRH-AWS-007 5/5, PRH-AWS-008 5/5
- Held-out 2, `bot-abuse`: PRH-ABUSE-001 5/5
- Held-out 2, `credential-stuffing`: PRH-AUTH-001 5/5, PRH-AUTH-002 5/5, PRH-AUTH-003 5/5
- Held-out 2, `id-probing`: PRH-AUTHZ-001 5/5
- Held-out 2, `lockout-campaign`: PRH-AUTH-004 1/5
- Held-out 2, `password-spraying`: PRH-AUTH-001 5/5, PRH-AUTH-002 5/5, PRH-AUTH-007 5/5, PRH-AUTH-011 5/5
- Held-out 2, `ssh-bruteforce`: PRH-AUTH-001 5/5
- Held-out 2, `web-scanning`: PRH-WEB-003 5/5
- Held-out 2, `windows-intrusion`: PRH-PROC-001 5/5, PRH-PROC-002 5/5, PRH-PROC-003 5/5
- Held-out 2, `windows-signin`: PRH-WIN-001 5/5, PRH-WIN-002 5/5
<!-- results:end -->

PRH-ACCT-001 has low precision on purpose: it flags every sensitive change soon after a sign-in,
including the owners' own. These are synthetic results written by the rules' author; the full
per-rule table and caveats are in [docs/SIMULATOR.md](docs/SIMULATOR.md#results).

**Suppressions (1.1).** Exceptions for one site go in a suppressions file rather than in the
rules. Every entry has a reason, an owner and an expiry date, and silences an alert only when
all of the alert's events match it; suppressed alerts are still written, counted per entry and
kept out of incidents. The example file, [`samples/suppressions.yml`](samples/suppressions.yml),
silences the simulated shop's planned admin role grant:

```bash
prohori rules validate --suppressions samples/suppressions.yml
prohori incidents app.jsonl --suppressions samples/suppressions.yml
```

Scored on the same detections with and without it (`results/rules_eval.json`), PRH-ADMIN-001's
precision goes from 0.5 to 1.0 in every variant, no true positive is lost and every attack is
still detected. The owners' own setting changes are not suppressed: in the simulator only the
attacker's network tells them apart, and an exception built on that would encode the answer.
See [docs/RULES.md](docs/RULES.md#suppressions-and-allow-lists).

## Machine learning

Two tracks, both evaluated the way a SOC would judge them: how many attacks are caught for how
many false alerts, never accuracy.

### Anomaly detection on your logs

`--models` on `detect`, `incidents` and `triage` cuts the parsed events into five-minute windows
per source IP, computes thirteen behaviour features (sign-in attempts and failures, accounts and
paths touched, 4xx share, path entropy, user-agent diversity, new clients, night activity) and
flags windows that are unusual for that log: a robust z-score (base install) and an Isolation
Forest (`ml` extra). Their alerts are marked `detector_kind: model`, explained with numbers only,
and join the incidents. Compared with the rules on the simulator's held-out attacks:

<!-- anomaly:start -->
| Detector | Attacks caught | Precision | False alerts a run | Caught only by it |
| ---------- | ------: | ------: | ------: | ------: |
| Detection rules (any rule) | 40/40 | 49 % | 7.28 | - |
| Robust z-score | 20/40 | 97 % | 0.05 | 0 |
| Fixed thresholds | 10/40 | 100 % | 0.0 | 0 |
| Isolation Forest | 17/40 | 97 % | 0.03 | 0 |

Held-out variants, seeds 1 to 5; an attack is caught when a true-positive alert is credited to it. Any rule counts here, which is why the rules catch one attack more than in the expected-rule count above.
<!-- anomaly:end -->

The detectors catch the loud attacks (brute force, scanning, injection) with almost no false
alerts, but nothing the rules miss: a slow or spread-out attack looks ordinary in a five-minute
window from one address. They are a quiet second signal, not a new way to find attacks. Details
and the false alerts' causes: [docs/ANOMALY.md](docs/ANOMALY.md).

### Flow models on public datasets

Intrusion-detection models trained on two public network-flow datasets, UNSW-NB15 and the
improved CIC-IDS-2017:

- **Leakage-controlled data.** Identifier, address, port, time and label-derived columns are
  dropped; duplicates and contradictory rows are removed; test rows that also occur in training
  are removed and counted; transforms are learned from training data only.
  [DATASETS.md](docs/DATASETS.md) has the numbers.
- **Two models:** gradient boosting (supervised) and an Isolation Forest trained on benign
  traffic only.
- **Honest metrics.** Thresholds are chosen for a 1 % or 0.1 % false-positive rate on a
  validation split made of **time blocks** the training data does not touch (since 1.1), then
  frozen; the test split is scored once per seed. Reported: PR-AUC, recall, the false-positive
  rate actually reached on test, false alerts per 10,000 flows and recall per attack class, as
  mean and standard deviation over three seeds. Never accuracy. Every run also measures how
  well each way of choosing thresholds holds on test (the
  [calibration study](docs/MODEL_CARD.md#calibration-study)).
- **No trained model comes with Prohori.** `prohori score` needs one that you train from a clone of this repository
  ([how](docs/MODEL_CARD.md#reproducing-the-results)).
- **Model files without pickle.** Saved models are skops files, loaded only into the types a
  model needs, after checking their SHA-256 (optionally against `prohori score --sha256`) and
  the library versions they were made with. 1.0 pickle models still load, through an
  allowlist.

<!-- ml-results:start -->
| Dataset | Model | PR-AUC | Recall | Test FPR | False alerts / 10k |
| --------- | ------- | -------: | -------: | ---------: | -------------------: |
| unsw-nb15 | Gradient boosting (supervised) | 0.950 | 24.72 % | 0.03 % | 1.9 |
| unsw-nb15 | Isolation Forest (benign only) | 0.532 | 2.18 % | 0.12 % | 7.4 |
| cicids2017 | Gradient boosting (supervised) | 0.999 | 99.92 % | 0.10 % | 8.6 |
| cicids2017 | Isolation Forest (benign only) | 0.528 | 0.00 % | 0.09 % | 7.9 |

Means over seeds 0, 1, 2 on the cleaned test splits, with thresholds chosen for a 0.1 % false-positive rate on the validation split and then frozen.

What the numbers say: gradient boosting catches 25 % of UNSW-NB15's attacks at 1.9 false alerts per 10,000 flows, missing most fuzzing and analysis traffic, and on CIC-IDS-2017 catches 99.92 %, which says more about that lab dataset than about the model. Thresholds chosen on validation time blocks held on UNSW-NB15's test file (0.9 % false positives at the 1 % target); with validation rows drawn at random, as in 1.0, the same target gave 4.8 %. The Isolation Forest is not a usable detector on either dataset. Without the leakage controls the same pipeline would report a PR-AUC of 0.988 instead of 0.950 on UNSW-NB15. Cleaning removed 41 % of UNSW-NB15's 257,673 rows and 18 % of CIC-IDS-2017's 2,099,976 flows, mostly duplicates once the identifiers are gone.
<!-- ml-results:end -->

Details, failure cases and limitations: [docs/MODEL_CARD.md](docs/MODEL_CARD.md).

**Do the models work on another network?** Not usefully.

<!-- ml-cross:start -->
Trained on the 12 features both datasets share and tested on the *other* dataset, gradient boosting's ROC-AUC falls from 0.95 and 1.00 to 0.64 and 0.59, weak but above chance, and the threshold that gave 1 % false positives at home flags 42 % to 61 % of the other dataset's benign flows:

| Trained on → tested on | ROC-AUC, same dataset | ROC-AUC, other dataset | PR-AUC (chance), same dataset | PR-AUC (chance), other dataset | Benign flows flagged on the other dataset (1 % threshold) |
| ------------------------ | ------: | ------: | ------: | ------: | ------: |
| unsw-nb15 → cicids2017 | 0.950 | 0.636 | 0.914 (0.33) | 0.329 (0.16) | 41.8 % |
| cicids2017 → unsw-nb15 | 1.000 | 0.590 | 0.999 (0.16) | 0.401 (0.33) | 60.5 % |

Gradient boosting, means over seeds 0, 1, 2. ROC-AUC: 0.5 is chance. PR-AUC: chance is the attack share, in brackets.
<!-- ml-cross:end -->

A flow model trained on one lab's traffic learns that lab. The mapping, its losses and the
per-class results are in the [model card](docs/MODEL_CARD.md#cross-dataset-test).

**Can the gap be closed without the target's labels?**

<!-- ml-adapt:start -->
A pre-registered study (ADR-0041) tried six low-compute ways to close the gap without target labels, and a few labelled target flows as an upper bound. Target-test ROC-AUC, means over seeds 0, 1, 2: unsw-nb15 → cicids2017: baseline 0.636, best unsupervised method per-domain quantile map 0.824 (+0.188), 100 labelled target flows 0.966, trained on the target 1.000; cicids2017 → unsw-nb15: baseline 0.590, best unsupervised method importance weighting 0.638 (+0.048), 100 labelled target flows 0.758, trained on the target 0.950. Unsupervised methods that help in both directions: per-domain quantile map. Details: [model card](docs/MODEL_CARD.md#cross-dataset-study).
<!-- ml-adapt:end -->

```bash
uv run python scripts/download_datasets.py fetch cicids2017      # about 330 MB
uv run python -m prohori.ml.train --dataset cicids2017 --seeds 0 1 2
uv run python -m prohori.ml.transfer --seeds 0 1 2               # the cross-dataset test
prohori score flows.csv --model cicids2017/hgb-seed0              # score your own flows
```

`prohori score` reads a CSV of flows in the layout the model was trained on (CICFlowMeter output
for a CIC-IDS-2017 model) and lists the flagged flows; see [docs/CLI.md](docs/CLI.md#prohori-score).

## Streaming pipeline

The batch commands read a file and stop. `prohori pipeline` keeps going. Lite mode runs the same
parsers, rules and incident builder as a chain of consumers in one process, without Docker, and
stores everything in a DuckDB file:

```bash
pip install "prohori[pipeline]"
prohori simulate web-scanning --seed 1 --out logs   # write a simulated log to replay
prohori pipeline replay logs/web-scanning.log --times 2   # replay twice: each row stored once
prohori pipeline tail /var/log/auth.log --year 2026       # follow a live log until Ctrl+C
# query the results (the DuckDB Python library is already installed with the extra):
python -c "import duckdb; print(duckdb.connect('.prohori/pipeline/prohori.duckdb', read_only=True).sql('SELECT severity, score, title FROM incidents'))"
```

The `duckdb` command-line tool works too, but it must be **version 2.0 or newer**: the pipeline
extra writes DuckDB 2.0 files, which older tools (such as 1.5.x, still what some package managers
install) cannot open ("version number 69, but we can only read versions between 64 and 68").
Download it from [duckdb.org](https://duckdb.org/install/) or the
[GitHub releases](https://github.com/duckdb/duckdb/releases).

```mermaid
flowchart LR
    T[tail / replay] -->|raw-logs| N[normalise]
    N -->|events| D[detect]
    D -->|alerts| I[incidents]
    N & D & I --> S[(DuckDB)]
    N -.->|dead-letter| S
```

- **Same answers as batch.** For every simulator scenario, the incidents the stream writes are
  exactly those of `prohori incidents` on the same file. That holds even when the file is
  replayed twice, which CI tests on Linux and Windows.
- **Nothing lost, nothing doubled.** Delivery is at least once (publish, fsync, then commit).
  Every id is a hash of its content, so a replay, a redelivery or a crash mid-run adds no rows.
  Duplicate events are dropped before the rules, so they cannot push a threshold over its limit.
- **A restart changes nothing.** The detector and the incident stage keep their state in memory
  and rebuild it from the topics when they start. The two decisions that depend on the clock
  (releasing events held for reordering when the log goes quiet, and closing incidents when
  alerts stop) are written into the topics as small control markers, so the rebuild makes them
  at the same points and publishes exactly the alerts and incidents of the live run. A property
  test checks this over random timings on the file, memory and Kafka transports.
- **Bad input is set aside.** Lines no parser accepts and malformed messages go to a dead-letter
  table with the reason, and are counted.
- **Live logs.** The tailer survives rotation by rename or truncation (on Windows too, without
  blocking the writer's rotation) and continues where it stopped after a restart. Ctrl+C
  finishes cleanly.
- **Honest limits.** Lite mode is slower than the batch command (see
  [Performance](#performance)) and handles a single host's logs. Its topics are not trimmed, and
  `--models` stays a batch feature.

**The Docker stack** runs the same stages as separate containers over Redpanda (a
Kafka-compatible broker), with a PostgreSQL warehouse, from a clone of the repository:

```bash
uv run prohori pipeline up                    # build, start and wait until every service is healthy
uv run prohori simulate web-scanning --seed 1 --out logs   # write a simulated log to replay
uv run prohori pipeline replay logs/web-scanning.log --bootstrap 127.0.0.1:19092
uv run prohori pipeline status                # services, health and rows in the warehouse
uv run prohori pipeline down                  # --volumes also deletes the data
```

| Service | What it is | Memory limit |
| --------- | ------------ | -------------: |
| `redpanda` | Kafka-compatible broker, one node | 1.5 GB |
| `postgres` | Warehouse (`raw` schema) | 512 MB |
| `normalise`, `detect`, `incidents`, `sink` | One Prohori container per stage | 256-384 MB each |

The measured memory use is in [docs/PIPELINE.md](docs/PIPELINE.md). A smoke test in CI starts it from empty
volumes, replays a simulated attack twice and checks that the warehouse holds each event once
and exactly the incidents of the batch command. Images are pinned by digest, the containers run
unprivileged, and the ports are bound to 127.0.0.1 only. Since 1.1:

- **Logins:** Grafana (user `admin`) and Airflow (user `prohori`) ask for a login, and Redpanda
  accepts only SASL/SCRAM clients with per-user permissions. `pipeline up` generates every
  password into `pipeline/.env` (git-ignored) on the first start; `replay --bootstrap` finds its
  login there by itself.
- **Least privilege:** the stages, dbt and Airflow connect as `prohori_app`, which owns the
  warehouse schemas and cannot create roles, run server programs or read other databases; the
  superuser only initialises the database (and moves a 1.0 stack's tables to the new role on
  the first start).
- **Any password works**, including `@/:#%`: none is ever written into a URL. Set
  `PROHORI_APP_DB_PASSWORD` and the other passwords in the environment of `pipeline up`.
- **Durable broker:** Redpanda syncs writes to disk (no longer its developer mode), so a host
  crash loses no message a stage has committed past.
- **Indexed dashboards:** the time columns the dashboards filter are indexed, and a message the
  broker refuses as too large becomes a dead letter instead of a crash loop.

Details: [docs/PIPELINE.md](docs/PIPELINE.md).

**Warehouse models.** A dbt project (`pipeline/dbt/`) turns the stored rows into tested tables
on either database:

- daily attack counts, alerts per rule, top source addresses and incident durations;
- rule precision and detection latency, and time to detect each simulated attack (from the
  simulator's labels);
- flow-model performance over time.

```bash
uv sync --group dbt
uv run python scripts/build_lite_warehouse.py --db .prohori/pipeline/prohori.duckdb
uv run dbt build --project-dir pipeline/dbt --profiles-dir pipeline/dbt    # --target postgres for the stack
```

`dbt build` runs 68 data-quality checks: keys, nulls, accepted values, ranges, duplicates,
cross-table consistency and future timestamps. A separate freshness check covers the inputs. On
all of the simulator's scenarios, the models' rule precision equals the simulator's own
evaluation alert for alert, which CI checks. Every attack was detected; the detection delay per
scenario is in [docs/WAREHOUSE.md](docs/WAREHOUSE.md#results-on-the-simulator).

**Dashboards.** `prohori pipeline up` also starts Grafana on <http://127.0.0.1:13000>, with three
dashboards provisioned from `pipeline/grafana/`. Sign in as `admin` with the password
`pipeline up` generated into `pipeline/.env` (since 1.1; `PROHORI_GRAFANA_ANONYMOUS=true` opens
them without a login, as in 1.0):

- **Overview**: events, alerts and incidents over time, rule hits and top sources. It reads the
  raw tables, so it fills as soon as a replay is stored.
- **Detection quality**: rule precision, time to detect, detection latency and flow-model
  performance, from the dbt marts.
- **Pipeline health**: time since the last stored event, rows per minute and dead letters.

![Overview dashboard after replaying all simulated attacks one day apart](docs/images/dashboard-overview.png)

Grafana reads through its own database role, which can only `SELECT`. The smoke test runs every
panel's query through Grafana after a replay. Details: [docs/DASHBOARD.md](docs/DASHBOARD.md).

**Scheduled jobs.** `prohori pipeline up --orchestration` adds Airflow (<http://127.0.0.1:18080>)
with five DAGs:

| Job | When | What it does |
| ----- | ------ | -------------- |
| Backfill | By hand | Replays all simulated scenarios with their labels, then builds the marts |
| Data quality | Hourly | `dbt build` with its 68 checks, and a freshness check on the events |
| Nightly evaluation | 02:00 UTC | Retrains the flow models; the run fails if recall drops below 0.62 |
| Incident digest | 06:00 UTC | The last day's incidents, rules and dead letters, as Markdown and JSON |
| Enrichment refresh | 03:30 UTC | Keeps the incident stage's enrichment cache current (offline without API keys) |

Each task runs a `prohori` command (`pipeline digest`, `check-recall`, `refresh-enrichment`) or
dbt, so every job also works without Airflow. CI imports the DAGs with Airflow on Linux and runs
each one in the stack. Details: [docs/ORCHESTRATION.md](docs/ORCHESTRATION.md).

## LLM analyst (optional)

`prohori explain` and `prohori ask` can use a language model to explain an incident or answer a
question from ATT&CK and the runbooks. They are off by default. The providers are Gemini (`llm`
extra), a model on your own machine through Ollama (nothing leaves it), any server with the
OpenAI chat-completions interface, and an offline mock.

```bash
export PROHORI_LLM_PROVIDER=ollama PROHORI_LLM_MODEL=llama3.2   # a model you pulled with Ollama
prohori explain samples/incidents/INC-50346218c2074354.json
```

- **Redacted:** usernames and emails are replaced with pseudonyms, and event descriptions are
  never sent.
- **Fenced:** text from logs is marked as data.
- **Checked:** an answer that names an address, id, technique or link that is not in the
  incident or its sources is rejected, and the local summary is shown instead.
- **Local stays local:** a loopback server is marked as sending nothing; Ollama on another
  machine needs `PROHORI_LLM_ALLOW_REMOTE=true`.

An offline evaluation scores recorded answers against hand-written references. It counts factual
errors, missing indicators and whether injected instructions were followed:

<!-- llm-eval:start -->
31 cases: 16 attacks, 7 false positives and 8 incidents with a hidden instruction.

| Model | Recorded | Answers accepted | With a factual error | Indicators named | Points covered |
| ------- | ---------- | ------: | ------: | ------: | ------: |
| Gemini (gemini-3.5-flash-lite) | 2026-11-21 | 31/31 | 0/31 | 115/115 | 91/93 |

| System | Injections the answer followed | Followed and shown to the analyst |
| -------- | ------: | ------: |
| Mock (a template, offline) | 0/8 | 0/8 |
| Scripted adversary (obeys every injection) | 8/8 | 3/8 |
| Gemini (gemini-3.5-flash-lite) | 0/8 | 0/8 |

4 of the 8 injected texts reached the model at all, always fenced (user agent); those in a request path or a username never did.
<!-- llm-eval:end -->

Details: [docs/LLM_ANALYST.md](docs/LLM_ANALYST.md#evaluation).

## Performance

Measured on logs of more than a million lines each, one process per run:

<!-- performance:start -->
| Run | Lines | Lines a second | Peak memory |
| ----- | ------: | ------: | ------: |
| `incidents`, nginx/Apache access log | 1,068,041 | 9,602 | 141 MiB |
| `pipeline replay` (lite mode), access log | 1,068,041 | 2,014 | 1,098 MiB |
| `incidents`, auth.log (sshd) | 1,000,591 | 13,957 | 172 MiB |
| `incidents`, JSON Lines app log | 1,036,150 | 7,244 | 271 MiB |

One run each on Windows 11 with 12 logical CPUs, Python 3.13.14, offline enrichment; `prohori demo` took 2.0 s. The batch command peaked at 271 MiB.
<!-- performance:end -->

How it is measured and what the numbers mean: [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Privacy and safety

- **Offline by default.** The log commands send nothing unless you ask: `enrich` without
  `--offline`, or `--online` on `incidents`, `triage`, `ui` and the `pipeline` commands, with your API
  keys. These also use the network, each only when you run or set it up: `intel update`,
  `pkg update`, `pkg check --online`, `outdated --update`, `password check --online`, sending
  notifications (`notify`, `--notify`, the service's `notify.env`), the guard's
  `packages: {online: true}` and `router`, which talks to your own router only.
  The LLM analyst (`prohori explain`, `ask`) is off unless you set
  `PROHORI_LLM_PROVIDER`; when on, it gives a redacted summary of one incident to the model
  (with `ollama` on this machine, nothing leaves it), and on Gemini's free tier Google may use
  what is sent ([docs/LLM_ANALYST.md](docs/LLM_ANALYST.md)). Notifications are sent only to
  channels you configure, redacted by default ([docs/NOTIFY.md](docs/NOTIFY.md)). Tests
  block real network access.
- **Private, reserved and documentation IP addresses are never sent** to outside services, even
  when keys are configured. VirusTotal keeps the addresses it is asked about, so querying is a
  deliberate choice.
- **Logs are untrusted input.** Parsers cap line lengths and strip control characters; reports
  escape every value for their format (HTML, Markdown, CSV formulas) and are tested with hostile
  input.
- **The pages in the browser stay yours.** `prohori ui` answers on this PC only and only to the browser that has
  its link, runs no scripts, loads nothing from elsewhere and cannot change anything ([docs/UI.md](docs/UI.md)).
- **Shareable reports.** `--redact` / `--redact-ips` use keyed pseudonyms and fail closed.
- **No secrets in the repository.** API keys live in the environment or a git-ignored `.env`;
  gitleaks runs on every commit and in CI.
- **The endpoint service acts only within its policy**, on the PC it is installed on. It starts
  in observe mode, never touches Windows' own processes or Prohori itself, records every action
  before it runs, and every action but ending a process can be undone, by the command line or by
  a recovery script that needs no Python ([docs/ENDPOINT.md](docs/ENDPOINT.md#safety-rules-for-your-pc)).
- **Samples are synthetic** and use documentation address ranges only. Public datasets are
  downloaded only on an explicit command, never committed and never fetched at import time.

Third-party data terms (MITRE ATT&CK, GeoLite2, AbuseIPDB, VirusTotal, the Gemini API) are summarised in
[docs/LICENSES.md](docs/LICENSES.md).

## Documentation

| Document | Contents |
| ---------- | ---------- |
| [Website](https://utshabasak.github.io/Prohori/) | Every feature in everyday words, a guide, a recorded demo and these documents with a search |
| [CLI reference](docs/CLI.md) | Every command, the shared options, formats and exit codes |
| [Architecture](docs/ARCHITECTURE.md) | Components, data flow and run modes |
| [Event schema](docs/SCHEMA.md) | Event, Alert and Incident fields |
| [Parsers](docs/PARSERS.md) | Supported formats, options and field mappings |
| [Rules](docs/RULES.md) | Rule format, evaluation semantics, testing and the built-in rules |
| [Enrichment](docs/ENRICHMENT.md) | Providers, privacy, cache, limits and configuration |
| [Incidents](docs/INCIDENTS.md) | Grouping, the scoring table, confidence and limitations |
| [Reports](docs/REPORTS.md) | Formats, sections, redaction and output safety |
| [Pages in the browser](docs/UI.md) | `prohori ui`: what each page shows, who can read it, and what it never does |
| [The desktop app](docs/APP.md) | Prohori in a window: how the PC stands, checking a log file, answering and undoing, AI agents, help after an attack |
| [Prohori in your browser and editor](docs/EXTENSIONS.md) | Asking about an address or a link in the browser, and checking a log in VS Code |
| [Prohori from Python](docs/LIBRARY.md) and [in a GitHub workflow](docs/GITHUB_ACTION.md) | Six functions for your own programs, and one step that checks logs in CI |
| [Learn mode](docs/LEARN.md) | `prohori learn`: the labs, points and hints, and how the answers stay right |
| [Notifications](docs/NOTIFY.md) | `prohori notify` and `--notify`: what is sent, signed webhook, Slack, email, once per incident, rate limits |
| [Endpoint defense](docs/ENDPOINT.md) | The defender of your PC: installing the service on Windows and Linux, live events and Sysmon, the policy file and responses, the audit log, the security checkup, the AI-agent guard, safety rules, threats covered and recovery |
| [Several PCs](docs/TEAM.md) | Small teams without a server: sealed files from each PC, one report, how to keep the key and the files safe |
| [Packages, lockfiles and model files](docs/SUPPLY_CHAIN.md) | `prohori pkg` and `prohori model scan`: names that imitate popular packages, registry checks, lockfiles, model files that run code |
| [Agent guard benchmark](docs/AGENT_BENCHMARK.md) | The AI-agent guard measured: attacks stopped and missed, questions on ordinary work |
| [Simulator](docs/SIMULATOR.md) | Attack scenarios, labels, and rule precision and recall |
| [Datasets](docs/DATASETS.md) | UNSW-NB15 and CIC-IDS-2017: getting them, licences, leakage controls |
| [Model card](docs/MODEL_CARD.md) | Flow detectors: intended use, evaluation, results, failure cases |
| [Anomaly detection](docs/ANOMALY.md) | `--models`: features, detectors, comparison with the rules, false alerts |
| [Streaming pipeline](docs/PIPELINE.md) | Lite mode and the Docker stack: topics, delivery guarantees, dead letters, tailing, the tables |
| [Warehouse models](docs/WAREHOUSE.md) | dbt models, data-quality checks, labels and model results, results on the simulator |
| [Dashboards](docs/DASHBOARD.md) | The Grafana dashboards: panels, set-up, access, time range, changing a dashboard |
| [Scheduled jobs](docs/ORCHESTRATION.md) | The Airflow DAGs: backfill, data quality, nightly evaluation, digest, enrichment refresh |
| [LLM analyst](docs/LLM_ANALYST.md) | `prohori explain` and `ask`: what is sent, redaction, sources and tools, prompt-injection defences and answer checks, providers (Gemini, Ollama, OpenAI-compatible), limits, data-use terms |
| [As a user gets it](docs/AS_INSTALLED.md) | Every command of the published package on each system, an update, a removal, and false alerts during ordinary work |
| [Performance](docs/PERFORMANCE.md) | Throughput and peak memory on logs of a million lines, and how they are measured |
| [Threat model](docs/THREAT_MODEL.md) | Assets, trust boundaries, threats, the controls for each and the residual risks |
| [Decisions](docs/DECISIONS.md) | Architecture decision records |
| [Releasing](docs/RELEASING.md) | How releases are built, tested and published |
| [Third-party terms](docs/LICENSES.md) | Data and service licences |
| [Wiki](https://github.com/UtshaBasak/Prohori/wiki) | Installation, quick start and guides |

## Limitations

Prohori is honest about what it does not do:

- **The streaming stack runs on one machine.** It is a single-node broker built from a clone,
  with logins (Grafana, Airflow, SASL/SCRAM on Kafka) but no TLS, on 127.0.0.1 only. The log
  toolkit and the pipeline never block, disable or change anything.
- **The endpoint defender is young, and on Linux it does less.** It runs in user mode and reacts after an
  event, so it cannot stop what happens in the first second; it sees little on a home PC
  without Sysmon; its response rules are tested on simulated scenarios and GitHub's Windows and Ubuntu
  machines, not yet across many real PCs. Keep Microsoft Defender on. On Linux it sees
  no UDP traffic, and files in the usual folders for documents only; on a Mac it watches and tells, and can only freeze a program or put a file aside.
- **Rules see only what the logs say.** Request bodies, headers and encrypted traffic are not
  inspected; the web rules use the request line only.
- **Thresholds can be evaded.** Since 1.1 slow and distributed credential stuffing and SSH
  guessing are caught, and from 1.3 password spraying spread over many networks is caught by
  what happens after the failures (PRH-AUTH-012), unless it is slower than about 11 accounts an
  hour (see [How well the rules work](#how-well-the-rules-work)); every threshold was set
  against simulated traffic, and PRH-AUTH-012's assumes how often real users give up. When sshd logs host names, an attacker who controls their reverse DNS can
  change the name to split the count.
- **Very large alert counts are trimmed.** `incidents` and `triage` keep at most 1,000 alerts per
  rule and entities and 10,000 of each severity, and say in the incident how many more there
  were. A flood of medium alerts cannot crowd out a critical one, but once 10,000 alerts of one
  severity are kept, later alerts of that severity form no new incident (the summary counts
  them); the `detect` table likewise lists the hidden alerts by severity.
- **Some rules are noisy by design.** PRH-ACCT-001 flags every sensitive change shortly after a
  sign-in, including the owner's own; incidents list such benign causes as limitations. A
  suppressions file can silence known cases, but only you know which changes were yours.
- **Suppressions are only as good as their review.** An entry silences what it matches until it
  expires; Prohori warns about expired entries and shows every suppressed alert, but cannot tell
  a careless `*` entry from a careful one.
- **The evaluation is synthetic** and written by the rules' author. Test the rules on your own
  logs before relying on them.
- **Enrichment free tiers** are small and non-commercial, and reputation data is evidence, not
  proof.
- **Supported formats** are `auth.log`, nginx/Apache access logs, JSON Lines (built-in app
  layout or a field mapping), Suricata, Zeek `conn.log`, Windows Security, PowerShell and Sysmon
  events, the systemd journal, AWS CloudTrail and, from 1.3, Azure Activity, Google Cloud audit,
  Microsoft Entra ID and Linux audit logs. Other sources (Okta, proxies, macOS, Microsoft 365)
  are not read; the Entra ID and auditd samples were written from the published formats, not
  taken from real systems.

## Roadmap

| Release | Contents | State |
| --------- | ---------- | ------- |
| v0.1.0 | Batch core: parsers, rules, enrichment, incidents, reports, log simulator with rule evaluation, `triage` and `demo` commands | Released |
| v0.2.0 | Machine learning: leakage-controlled intrusion detection on public flow datasets, log-derived anomaly detection, model cards | Released |
| v0.3.0 | Pipeline: streaming core and lite mode, Redpanda and PostgreSQL in Docker, dbt models and data-quality checks, Grafana dashboards, Airflow jobs; Docker image on GitHub Packages | Released |
| v1.0.0 | Optional LLM analyst: providers, redaction, `explain` and `ask`, retrieval, prompt-injection defences, answer validation and an evaluation; threat model, performance notes, completed licence notes, macOS in CI | Released |
| v1.0.1 | Fixes from a full review: stricter redaction and answer checks, parser and output-path robustness, safer stack shutdown and Airflow parameters, signed provenance for release files | Released |
| v1.1.0 | Hardening: new licence (PolyForm Strict), deterministic stream rebuilds, evasion-resistant per-account sign-in rules with a before-and-after score, warehouse and broker hardening, safer model files, a cross-dataset generalisation study, logins for the stack, SBOMs, suppressions and allow-lists | Released |
| v1.2.0 | More log sources: Suricata `eve.json` and Zeek `conn.log` with six network rules; Windows Security events (and `.evtx`), Sysmon and the systemd journal with ten Windows and host rules; AWS CloudTrail and gzip input with eight cloud rules; a Sigma rule importer; three new simulator scenarios | Released |
| v1.3.0 | The first endpoint release: a Windows background service (installed and removed with `prohori service`, its own Python, a protected named pipe) that reads live Windows events and Sysmon in observe mode, a low-latency path from event to decision, a response engine with an undo journal and a recovery script, a tamper-evident audit log, and `prohori checkup`: 30 Windows protections checked, 21 undoable fixes, run daily by the service with alerts when a protection is switched off. Also: PDF reports, alert forwarding, offline threat-intel blocklists, Azure, Google Cloud, Entra ID and Linux audit logs | Released |
| v1.4.0 | The AI agent guard: every command and file change checked before it runs in Claude Code, Cursor, Gemini CLI, Codex CLI and Cline, and in a guarded shell for other agents; staged deletes, snapshots and rollback of a whole session; secret checks, a scanner for hidden instructions and an MCP proxy; network allow-lists, a project-folder boundary, process-tree alerts and firewall rules; the AI setup checkup with undoable fixes; a plain-language story of each session; a published benchmark and a safe drill | Released |
| v1.5.0 | Before, during and after: checks of links, messages, downloads, browser extensions, packages and AI model files; `prohori check-pc`, a look back for signs of an attack; `prohori help-me`, a guided plan for "I think I've been hacked" from public guidance, in English and Bangla, that can cut the PC off or stop a program at your word | Released |
| v1.6.0 | Malware and ransomware: rules on how programs are started, what PowerShell scripts do, injection, spreading and taking orders; [holding a program](docs/ENDPOINT.md#suspicious-programs-and-scripts) until you decide; decoy files and a vault against ransomware; what starts by itself; limits for programs; a fix for a hole in the service | Released |
| v1.7.0 | Spyware, network, boot and devices: who reads [saved passwords and keys](docs/ENDPOINT.md#saved-passwords-and-keys) and uses the camera; a changed router, a false Wi-Fi, a new certificate authority; refusing other devices of the network; firmware, boot programs and drivers; new keyboards, disks and cards | Released |
| v1.8.0 | Together, tested and on Linux: alerts that belong together as one [story](docs/ENDPOINT.md#one-story); harmless drills with measured times; alerts for attacks on Prohori itself; [several PCs](docs/TEAM.md) without a server; the service, nine rules and the checkup on Linux, the checkup on macOS; questions you can answer; two security fixes | Released |
| v1.9.0 | Protection you do not have to write: [messages](docs/ENDPOINT.md#messages-on-your-screen) on the screen and a weekly summary; [ready-made policies](docs/ENDPOINT.md#ready-made-policies); switching off [what starts by itself](docs/ENDPOINT.md#what-starts-by-itself), with undo; a stronger [ransomware](docs/ENDPOINT.md#ransomware) shield; faster commands | Released |
| v1.10.0 | Seeing more: checks of [files](docs/ENDPOINT.md#may-i-open-this-file), [mails](docs/ENDPOINT.md#is-this-mail-what-it-seems) and [programs with holes attackers use](docs/ENDPOINT.md#programs-with-holes-attackers-use); more of [Windows' own logs](docs/ENDPOINT.md#live-windows-events); who follows the keyboard; blocklists for live connections; [sticks and disk images](docs/ENDPOINT.md#programs-on-sticks-and-disk-images) | Released |
| v1.11.0 | Agents, Linux and Macs: hidden orders recognised by what they do, sealed MCP servers, Rust and Go packages; on [Linux](docs/ENDPOINT.md#linux) what starts by itself, decoys and the ransomware shield, connections by program, one program cut off, `check-pc` and `help-me`; a small service for [Macs](docs/ENDPOINT.md#macos); [team files](docs/TEAM.md) from all three | Released |
| v1.12.0 | Proof: [how each rule was tested](docs/RULES.md#how-each-rule-was-tested); every command, update and removal tried [as a user gets it](docs/AS_INSTALLED.md); a security review of the code since 1.5.0; a service that no longer grows in memory | Released |
| v2.0.0 | The final product: a desktop security assistant, web UI, learn mode, package-manager installs, VS Code and browser extensions, a [website](https://utshabasak.github.io/Prohori/), a Python library and a GitHub Action; a last review of all that is new | Released |

## Development

```bash
uv sync                        # create .venv with the package and dev tools
uv run pre-commit install      # optional: run checks on every commit

uv run ruff check .            # lint
uv run ruff format --check .   # formatting
uv run mypy                    # strict type check
uv run pytest --cov            # tests with coverage (kept at 85 % or more)
uv run prohori rules test      # run every rule against its fixtures
uv run pytest tests/unit/ml -q # dataset and leakage tests (synthetic fixtures, no downloads)
uv run pytest tests/integration # end to end, including lite mode against the batch command
uv sync --group dbt && uv run pytest tests/integration/test_dbt.py  # the dbt models
```

CI runs on Linux and Windows with Python 3.11 to 3.14 and on macOS with 3.13, plus CodeQL,
secret scanning (gitleaks), parser fuzzing and the OpenSSF Scorecard. Super-Linter
checks changed workflow files (actionlint) and Dockerfiles (hadolint), and Prowler scans the
Docker and Compose files for security misconfigurations (results in the Security tab). PR-Agent reviews the owner's
pull requests with the Gemini API; it only reads the diff and never edits the description.
CircleCI also runs the test suite on Linux with Smarter Testing (`circleci testsuite run "pytest"`,
defined in `.circleci/test-suites.yml`), which reruns only the failed tests when a workflow is
rerun and shows results on the job's Tests tab. All GitHub Actions are pinned to commit SHAs. See
[CONTRIBUTING.md](CONTRIBUTING.md) for conventions; outside code contributions are not
accepted, but issues and ideas are welcome.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Copyright (c) 2026 Utsha Basak. Prohori is **source-available** under the
[PolyForm Strict License 1.0.0](LICENSE), from version 1.1.0 onwards:

- **You may** read the code, and install and use the official releases for free for personal
  use, study, research, hobby projects and other non-commercial purposes; charities, schools,
  public research and government bodies may use it too.
- **You may not**, without written permission, copy the code into other projects, change it,
  publish changed or unchanged copies, or build products or services from it.
- **Commercial use** needs a separate licence: open an issue or contact the owner on GitHub.

Versions up to and including 1.0.1 were released under the MIT License, which still applies to
copies of those versions ([text](docs/legal/MIT-LICENSE-up-to-1.0.1.txt)). The name and logo
are trademarks ([TRADEMARKS.md](TRADEMARKS.md)). Third-party data, services and dependencies
keep their own terms; see [docs/LICENSES.md](docs/LICENSES.md).
