# Third-Party Data and Services

Prohori's own code is under the PolyForm Strict License 1.0.0 (see [LICENSE](../LICENSE));
versions up to 1.0.1 were MIT-licensed and those copies stay MIT. It uses third-party data,
services and software whose terms apply in addition. This page summarises those terms as
checked on the date given in each section (first on **2026-10-26**, completed on
**2026-11-02**). It is not legal advice, and the linked originals are authoritative. Terms
change, so check them again before relying on them.

## Contents

- [MITRE ATT&CK](#mitre-attck)
- [MaxMind GeoLite2](#maxmind-geolite2)
- [AbuseIPDB](#abuseipdb)
- [VirusTotal](#virustotal)
- [Gemini API](#gemini-api)
- [UNSW-NB15](#unsw-nb15)
- [CIC-IDS-2017 (improved release)](#cic-ids-2017-improved-release)
- [Python dependencies](#python-dependencies)
- [Pipeline software (Docker stack and the `pipeline` extra)](#pipeline-software-docker-stack-and-the-pipeline-extra)
- [The container image on GitHub Packages](#the-container-image-on-github-packages)
- [Sample data](#sample-data)
- [Sigma rules](#sigma-rules)
- [Threat-intel blocklists](#threat-intel-blocklists)
- [Fonts in PDF reports](#fonts-in-pdf-reports)
- [Sysmon](#sysmon)
- [Popular package names](#popular-package-names)
- [Malicious packages](#malicious-packages)

## MITRE ATT&CK

- **Used for:** technique and tactic tags on the built-in rules (`prohori.rules.attack`), verified
  against Enterprise ATT&CK v20.0 (see [RULES.md](RULES.md#attck-mapping)).
- **Terms:** <https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>. MITRE grants
  a non-exclusive, royalty-free licence to use ATT&CK for research, development and commercial
  purposes; copies must reproduce MITRE's copyright designation and the licence.
- **Notice:** © 2026 The MITRE Corporation. This work is reproduced and distributed with the
  permission of The MITRE Corporation.
- **Prohori ships:** technique ids, names and tactic names for the rules
  (`src/prohori/rules/attack.py`), and, for the LLM analyst's retrieval, every active technique's
  id, name, tactics and the first paragraph of its description, shortened and without citations
  (`src/prohori/llm/data/attack.jsonl`, built by `scripts/build_attack_corpus.py`). Both carry
  the notice above. The STIX bundle itself is not shipped.

## MaxMind GeoLite2

- **Used for:** optional local geolocation and ASN lookups (`geolite2` provider).
- **Terms:** GeoLite End User License Agreement, <https://www.maxmind.com/en/geolite2/eula>
  (updated 2026-02-12).
- **Attribution:** required. Prohori shows the example attribution from the agreement with every
  GeoLite2 result: "This product includes GeoLite Data created by MaxMind, available from
  `https://www.maxmind.com`."
- **No redistribution:** Prohori never downloads, bundles or publishes the databases. Each user
  downloads them with their own free MaxMind account.
- **Updates:** "You shall cease use of and destroy (i) any old versions of the Services within
  thirty (30) days following the release of the updated GeoLite Databases". Keep the databases
  current with MaxMind's `geoipupdate` tool.
- **Restrictions:** the data must not be used to identify or locate a specific person or
  household, or for purposes covered by the US Fair Credit Reporting Act.
- **Account baselines (from 1.3, checked 2026-11-29 against the agreement updated 2026-02-12):**
  impossible travel compares the approximate locations of an account's sign-in addresses to
  find sign-ins too far apart for the time between them. It never locates or identifies a person
  or household: coordinates are used only for a distance and never stored or shown, reasons give
  distances, speeds and country codes (no city, no street, no coordinates), and the agreement's
  own accuracy note ("none of the Services reliably identifies any geographic level ... more
  precise than the zip code or postal code") is why the thresholds subtract the accuracy radius.
  The agreement neither names nor forbids this use; it is internal use by the person running
  Prohori.

## AbuseIPDB

- **Used for:** optional IP reputation (`abuseipdb` provider, API v2 `check` endpoint).
- **Terms:** <https://www.abuseipdb.com/legal>; API documentation and limits:
  <https://docs.abuseipdb.com/>.
- **Limits:** the documentation lists 1,000 `check` requests per day for the Standard plan, which
  is the plan a free account gets (the documentation does not label it "free"; this is our
  reading of the plan list). Prohori's default daily budget is 1,000 and configurable.
- **Use:** free plans are for evaluation, contributing reports and non-commercial personal
  projects; commercial use requires a paid plan. One account per person; multiple accounts to
  raise the quota are not allowed.
- **Data:** the terms prohibit republishing or reselling AbuseIPDB data. Prohori keeps answers in
  a private local cache only. Reports that include AbuseIPDB results should stay internal.

## VirusTotal

- **Used for:** optional IP reputation (`virustotal` provider, API v3).
- **Terms and limits:** <https://docs.virustotal.com/reference/public-vs-premium-api>: "The Public
  API is limited to 500 requests per day and a rate of 4 requests per minute." It "must not be
  used in commercial products or services" or in business workflows that do not contribute new
  files, and multiple accounts to get around the limits are not allowed.
- **Privacy:** indicators queried through the API are added to the VirusTotal dataset. Prohori
  never sends private, reserved or documentation addresses (see [ENRICHMENT.md](ENRICHMENT.md)).

## Gemini API

- **Used for:** the opt-in LLM analyst's `gemini` provider (`prohori explain`, `prohori ask`),
  through the `google-genai` SDK in the `llm` extra. Checked on **2026-11-02**.
- **Terms:** the [Gemini API Additional Terms of Service](https://ai.google.dev/gemini-api/terms)
  (effective 2026-03-23) and Google's Terms of Service.
- **Free tier:** content sent and answers received may be used to improve Google's products,
  and human reviewers may read them; the terms ask users not to submit sensitive,
  confidential or personal information. Prohori prints a reminder on every free-tier request
  (`PROHORI_LLM_TIER=free`, the default) and sends only a redacted payload
  ([LLM_ANALYST.md](LLM_ANALYST.md#what-is-sent)). Do not send data you may not share.
- **Prohori ships:** nothing from Google except, in `evaluation/llm/recordings/gemini.jsonl`
  (the repository only, not the package), answers Gemini gave about synthetic incidents,
  kept to make the evaluation reproducible.

## UNSW-NB15

- **Used for:** training and testing the flow detectors (`prohori.ml`, since 0.2.0); see
  [DATASETS.md](DATASETS.md). Terms checked on **2026-10-30**.
- **Terms:** <https://research.unsw.edu.au/projects/unsw-nb15-dataset>: "Free use of the
  UNSW-NB15 dataset for academic research purposes is hereby granted in perpetuity. Use for
  commercial purposes should be agreed by the authors." The authors (Nour Moustafa and Jill Slay)
  assert copyright and ask users to cite the papers listed on that page.
- **Prohori ships:** nothing from the dataset. Users download it themselves; the test fixtures
  copy only its column names, with made-up values.

## CIC-IDS-2017 (improved release)

- **Used for:** training and testing the flow detectors; see [DATASETS.md](DATASETS.md). Checked
  on **2026-10-30**.
- **Terms:** the distributor of the improved release
  (<https://intrusion-detection.distrinet-research.be/CNS2022/>) states no licence and asks users
  to cite its paper (Liu, Engelen et al., IEEE CNS 2022). The original dataset's page
  (<https://www.unb.ca/cic/datasets/ids-2017.html>) says the data is "publicly available for
  researchers" and asks for a citation of Sharafaldin et al., ICISSP 2018. With no licence
  stated, treat it as research use only and do not redistribute it.
- **Prohori ships:** nothing from the dataset. `scripts/download_datasets.py fetch cicids2017`
  downloads it from the distributor when a user asks; the fixtures copy only its column names.

## Python dependencies

Checked on **2026-11-02** from each installed package's own metadata (the versions in
`uv.lock`). Prohori's wheel contains its own code and data and two font files
([below](#fonts-in-pdf-reports)); pip installs these packages from PyPI.

| Package | Installed with | Licence |
| --------- | ---------------- | --------- |
| pydantic | always | MIT |
| PyYAML | always | MIT |
| rich | always | MIT |
| typer | always | MIT |
| tzdata | always | Apache 2.0 |
| google-re2 | always | BSD |
| httpx | always | BSD 3-Clause |
| Jinja2 | always | BSD 3-Clause |
| geoip2, maxminddb | `geoip` extra | Apache 2.0 |
| scikit-learn, pandas, joblib | `ml` extra | BSD 3-Clause |
| skops | `ml` extra | MIT |
| pyarrow | `ml` extra | Apache 2.0 |
| confluent-kafka | `pipeline` extra | Apache 2.0 (librdkafka: BSD 2-Clause) |
| duckdb | `pipeline` extra | MIT |
| psycopg, psycopg-binary | `pipeline` extra | LGPL 3.0 |
| google-genai | `llm` extra | Apache 2.0 |
| evtx | `evtx` extra | MIT |
| reportlab | `pdf` extra | BSD (checked 2026-12-05) |
| uharfbuzz (bundles HarfBuzz, MIT) | `pdf` extra | Apache 2.0 (checked 2026-12-05) |
| pillow, charset-normalizer (ReportLab's dependencies) | `pdf` extra | MIT-CMU, MIT (checked 2026-12-05) |
| keyring | `endpoint` extra | MIT (checked 2026-12-05) |
| jaraco.classes, jaraco.context, jaraco.functools, more-itertools (keyring's dependencies) | `endpoint` extra | MIT (checked 2026-12-05) |
| pywin32-ctypes (Windows), SecretStorage and jeepney (Linux) (keyring's dependencies) | `endpoint` extra | BSD 3-Clause; BSD 3-Clause and MIT (checked 2026-12-05) |
| cryptography | `team` extra | Apache-2.0 or BSD 3-Clause (checked 2026-12-24) |
| cffi, pycparser (cryptography's dependencies) | `team` extra | MIT-0 or MIT; BSD 3-Clause (checked 2026-12-24) |
| psutil | `endpoint` extra | BSD 3-Clause (checked 2026-12-05) |
| pywin32 | `endpoint` extra, Windows only | PSF License (checked 2026-12-05) |
| starlette, uvicorn | `ui` extra | BSD 3-Clause (checked 2026-12-26) |
| anyio, h11, click (their dependencies) | `ui` extra | MIT, MIT, BSD 3-Clause (checked 2026-12-26) |
| pywebview | `app` extra | BSD 3-Clause (checked 2026-12-26) |
| bottle, proxy-tools; pythonnet, clr-loader (Windows); pyobjc (macOS) (its dependencies) | `app` extra | MIT (checked 2026-12-26) |
| MkDocs, Material for MkDocs and its icons | the website, only to build it; its scripts and styles are on the site | BSD 2-Clause, MIT; icons Apache 2.0, CC BY 4.0, CC0 (checked 2026-12-26) |
| Hind Siliguri Bold as WOFF2, from `@fontsource/hind-siliguri` 6.0.0 | the website's headings; the licence text is beside the font on the site | SIL Open Font License 1.1 (checked 2026-12-27) |
| PySide6 (Essentials, Addons) with Qt and Qt WebEngine (Chromium); shiboken6; QtPy | `app` extra, Linux only | LGPL 3.0 (Qt, PySide6), BSD and others (Chromium), MIT (QtPy) (checked 2026-12-26) |
| types-pywin32 | development only (type stubs) | Apache 2.0 (checked 2026-12-05) |
| types-psutil | development only (type stubs) | Apache 2.0 (checked 2026-12-05) |
| pyinstaller | `build` group only (makes the frozen service) | GPL 2.0 or later with the bootloader exception (checked 2026-12-05) |
| pyinstaller-hooks-contrib | `build` group only | GPL 2.0 or later, or Apache 2.0 (checked 2026-12-05) |

Their dependencies, installed with them, are under permissive licences (MIT, BSD, Apache 2.0,
ISC, PSF) except **certifi** (MPL 2.0) and **psycopg** above. Both are used unmodified as
separate, replaceable libraries, which their licences allow whatever Prohori's own licence is.
The development tools (pytest, ruff, mypy, dbt and others in the `dev` group) are not installed
with the package.

A test (`tests/unit/test_licensing.py`) reads the licence of every installed runtime dependency
and fails on a strong-copyleft or non-commercial licence (GPL other than LGPL, AGPL, SSPL,
Commons Clause), so a new dependency cannot quietly change what Prohori may be distributed
under. Dual-licensed packages that offer a permissive choice are listed there with the reason.

### The frozen service

`prohori-service.exe` (built by `scripts/build_service.py`, see
[ENDPOINT.md](ENDPOINT.md#how-it-is-installed)) bundles a copy of CPython (PSF License), the
runtime dependencies the service imports (listed above, among them pywin32, psutil, PyYAML and
pydantic) and PyInstaller's bootloader. PyInstaller is GPL, but its licence has an exception
that allows programs it builds, the bootloader included, to be distributed under any licence;
PyInstaller itself is not shipped. The build is made on GitHub Actions; builds of `main` and of releases
carry a signed provenance record.

### The standalone programs

`prohori-desktop`, `prohori` and `prohori-shell` (built by `scripts/build_app.py`, see [APP.md](APP.md#without-python))
bundle CPython (PSF License), on Linux Qt under the LGPL 3.0 (unmodified, as libraries of their own that can be exchanged), PyInstaller's bootloader (GPL with the exception named above) and the packages of the extras
`app`, `endpoint`, `geoip`, `pipeline` without confluent-kafka and psycopg, `evtx`, `pdf`, `team` and `ui`, all listed
above and under permissive licences but certifi (MPL 2.0, unmodified). On Windows the bundle holds Microsoft's
`WebView2Loader` and its .NET libraries, which come with pywebview under Microsoft's BSD-style licence.

## Pipeline software (Docker stack and the `pipeline` extra)

Checked on **2026-11-01** (Airflow's drivers on **2026-11-02**). The Python package ships none
of this software: the `pipeline` extra installs the Python packages from PyPI, and
`prohori pipeline up` pulls the container images and builds Prohori's own two images locally.
The published image is covered [below](#the-container-image-on-github-packages).

| Software | Used for | Licence |
| ---------- | ---------- | --------- |
| [Redpanda](https://github.com/redpanda-data/redpanda/tree/dev/licenses) Community Edition (container image) | Kafka-compatible message broker | Business Source License 1.1 for the core (it converts to Apache 2.0 four years after each release); enterprise features under the Redpanda Community License. Running it yourself, as the stack does, is allowed; offering it as a hosted streaming service is not. |
| [PostgreSQL](https://www.postgresql.org/about/licence/) (container image) | The warehouse | PostgreSQL Licence (permissive, BSD-style) |
| [Apache Airflow](https://github.com/apache/airflow/blob/main/LICENSE) (container image) | Scheduled jobs (orchestration profile) | Apache 2.0 |
| [Grafana](https://github.com/grafana/grafana/blob/main/LICENSE) OSS (container image) | Dashboards | AGPL 3.0. The stack runs the official image unmodified; the dashboards and provisioning files are Prohori's own (PolyForm Strict). |
| [confluent-kafka](https://github.com/confluentinc/confluent-kafka-python) and librdkafka | Kafka client | Apache 2.0; librdkafka BSD 2-Clause |
| [psycopg 3](https://www.psycopg.org/) | PostgreSQL client | LGPL 3.0 (used unmodified as a separate, replaceable library, which the LGPL permits) |
| [DuckDB](https://duckdb.org/) | Lite-mode database | MIT |
| [dbt-core](https://github.com/dbt-labs/dbt-core), dbt-duckdb, dbt-postgres | Warehouse models (a development dependency group, not installed with the package) | Apache 2.0 |
| [psycopg2-binary](https://www.psycopg.org/) and [asyncpg](https://github.com/MagicStack/asyncpg), in the locally built Airflow image | Airflow's own PostgreSQL database | psycopg2: LGPL with exceptions (unmodified); asyncpg: Apache 2.0 |
| [uv](https://github.com/astral-sh/uv) (build stage of both images only) | Installs the locked dependencies | MIT or Apache 2.0 |

## The container image on GitHub Packages

`ghcr.io/utshabasak/prohori`, published with each release ([RELEASING.md](RELEASING.md)), *does*
redistribute third-party software. Checked on **2026-11-02**:

- **Base image:** `python:3.13-slim` (Debian): the Python interpreter (PSF License) and Debian
  packages under their own licences, listed in the image under `/usr/share/doc/*/copyright`.
- **Python packages:** Prohori with the `pipeline` extra and the dependencies above, installed
  unmodified from PyPI at the versions in `uv.lock`. They keep their licence files in the
  image's `site-packages`. psycopg (LGPL 3.0) is a separate, replaceable package; its source is
  at <https://github.com/psycopg/psycopg>.
- **Not included:** uv (build stage only), the broker, PostgreSQL, Grafana and Airflow, which the
  stack pulls from their own publishers.

The image's `org.opencontainers.image.licenses` label is `LicenseRef-PolyForm-Strict-1.0.0`,
Prohori's own licence; the components above keep theirs.

## Sample data

All sample logs and the offline enrichment fixture are synthetic and use documentation address
ranges (RFC 5737, RFC 3849). Organisation names in the fixture are fictional. The ML fixture
datasets in `tests/fixtures/ml/` are synthetic too.

## Sigma rules

- **Used for:** `prohori rules import-sigma` converts Sigma rules a user supplies.
- **Terms:** the SigmaHQ rules are under the Detection Rule License (DRL) 1.1,
  <https://github.com/SigmaHQ/Detection-Rule-License> (checked **2026-11-28**). Sharing rules,
  modified or not, must keep the author, a link to the rule or rule set and the licence; messages
  based on matches must keep the author.
- **Prohori ships:** no Sigma rules. Its test fixtures are Sigma-format rules written for
  Prohori. A converted rule keeps the author (in `author` and in its title, so alerts name
  them), the Sigma rule's id and references, and the licence's link. The converter is Prohori's
  own code; pySigma (LGPL-2.1) is not used (ADR-0048).

## Threat-intel blocklists

Downloaded only by `prohori intel update`, to the user's machine, and never shipped or passed on
by Prohori (its tests use synthetic lists in the same formats). Checked **2026-11-29**.

- **abuse.ch Feodo Tracker** (`feodo`):
  <https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt>. Terms:
  <https://abuse.ch/terms-of-use/> (last updated 2026-10-21). Section 3.4: Feodo Tracker is "free
  to use without limitations according to Creative Commons principles (CC0)", "for both
  commercial and non-commercial purposes", served "on best effort". Section 2.1 says access to
  the abuse.ch platforms "is provided only to" authenticated users; the Feodo file downloads
  without an account or key. From 1.3, setting `ABUSECH_AUTH_KEY` (a free abuse.ch account)
  makes Prohori download it as an authenticated user, which meets the strict reading of
  section 2.1; without a key it downloads as before. The terms forbid using the data to train AI
  models without consent; Prohori does not.
- **Spamhaus DROP** (`spamhaus-drop`): <https://www.spamhaus.org/drop/drop_v4.json> and
  `drop_v6.json`. Terms: <https://www.spamhaus.org/drop/terms/> and the DROP FAQ. "The DROP Lists
  are provided to you free of charge subject to these Terms." The content "is protected by
  copyright and database right" and no licence to it is granted, so Prohori never redistributes
  it. Downloads: the FAQ asks for automated downloads "at least one hour apart" and elsewhere for
  no more than one a day; Prohori waits 23 hours. "When used in a product, credit must be given
  to Spamhaus Project, and the date and (c) text should remain with the file and data": the
  copyright line and date are stored with the list and shown with every match. The terms also
  forbid using the Spamhaus name in marketing or commercial material.
- **Holes in use** (`prohori outdated --update`): NIST's National Vulnerability Database, <https://nvd.nist.gov/developers/terms-of-use> (checked 2026-12-25), and CISA's Known Exploited
  Vulnerabilities catalogue, <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>. Works of the United States government; CISA gives its catalogue out under CC0. NIST asks for
  this notice: "This product uses the NVD API but is not endorsed or certified by the NVD." The list stays on the user's PC and is not part of Prohori.
- **Phishing.Database** (`phishing-database`, not downloaded by default):
  <https://github.com/Phishing-Database/Phishing.Database>, file `phishing-domains-ACTIVE.txt`, served from
  `phish.co.za`, the project's own site.
  MIT licence (Mitchell Krog, Nissar Chababy and contributors). The project asks for false
  positives to be reported as GitHub issues.
- **Not used:** OpenPhish's community feed (its terms forbid use for detection and automation
  without written consent); abuse.ch URLhaus and ThreatFox exports (they need an account key, and
  commercial use needs a paid subscription; import your own export if your use is allowed).
- A listing is evidence, not proof: see [ENRICHMENT.md](ENRICHMENT.md#threat-intel-blocklists).

## Fonts in PDF reports

Checked on **2026-12-05**. PDF reports embed (a subset of) **Hind Siliguri** Regular and Bold,
Copyright (c) 2015 Indian Type Foundry, under the **SIL Open Font License 1.1**. The font files
and the licence text are shipped unmodified in `src/prohori/reports/fonts/`, as the licence
requires; the fonts are not sold on their own, and Prohori's own licence does not apply to them.

They were taken from the Google Fonts repository at commit
`4662aa00aa3cbe69de11428b65ead922c2ab9683` (`ofl/hindsiliguri/`):

| File | SHA-256 |
| ------ | --------- |
| `HindSiliguri-Regular.ttf` | `45071a7da902a74877f432722f525d00502d61aef71fca4cab3da8a23156c33d` |
| `HindSiliguri-Bold.ttf` | `d135765781d1a4aebc7dd4a2af221427ec8689060121d8a48b19bca3eeb3977e` |

## Sysmon

- **Used for:** the endpoint service reads Sysmon's events, and `prohori service sysmon
  --install` sets Sysmon up (checked **2026-12-06**).
- **Two sources, two sets of terms:**
  - **Built-in Sysmon** is an optional feature of Windows 11 (24H2 and 25H2, from the March 2026
    update) and Windows Server 2025, covered by the Windows licence the PC already has; Prohori
    turns the feature on with DISM.
  - **Sysinternals Sysmon** is under the Sysinternals Software License Terms,
    <https://learn.microsoft.com/sysinternals/license-terms>: "You may install and use any number
    of copies of the software on your devices", but not "publish the software for others to
    copy" or "transfer the software ... to any third party". The Sysinternals Licensing FAQ,
    <https://learn.microsoft.com/sysinternals/license-faq>, says: "We are not offering any
    distribution licenses, even if the 3rd party is distributing them for free."
- **Prohori ships no Sysmon** and never downloads it for the user. Users get it from Windows or
  from Microsoft. Installing it accepts Microsoft's terms, which the command says before asking.
- **The live test** downloads Sysinternals Sysmon from Microsoft on a GitHub runner only when the
  runner has no built-in Sysmon, checks Microsoft's signature, installs it for the test and
  removes it afterwards; it is never cached, kept as an artifact or shipped.
- **Prohori's Sysmon configuration** (`src/prohori/endpoint/sensors/sysmon-config.xml`) was
  written for Prohori and is under Prohori's licence.

## Popular package names

- **Used for:** finding package names that imitate popular ones (`prohori pkg`), checked on
  2026-12-23.
- **npm:** the first 5,000 names of [npm-high-impact](https://github.com/wooorm/npm-high-impact)
  1.14.0, MIT licence, copyright Titus Wormer. The notice is at the top of
  `src/prohori/supply/data/popular-npm.txt`.
- **PyPI:** `popular-pypi.txt` is Prohori's own selection. `scripts/popular_packages.py --check-pypi`
  compares it with a public list of the most downloaded packages
  ([top-pypi-packages](https://github.com/hugovk/top-pypi-packages)), which states no licence, so
  nothing from it is shipped.
- **crates.io and Go:** `popular-crates.txt` and `popular-go.txt` are Prohori's own selection, checked on
  2026-12-25 with `--check-crates` and `--check-go` against crates.io and Go's module proxy.

## Malicious packages

- **Used for:** `prohori pkg update` downloads the reports of the OpenSSF
  [malicious-packages](https://github.com/ossf/malicious-packages) project from
  [OSV](https://google.github.io/osv.dev/data/), checked on 2026-12-23.
- **Terms:** Apache License 2.0.
- **Prohori ships:** nothing of it. The user downloads the archives, and only names, versions and report
  numbers are kept on their PC. Tests use made-up reports.
