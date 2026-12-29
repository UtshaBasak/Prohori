# Decision Log

Significant design decisions, newest last. Each entry records the context, the decision and its
consequences. Superseded decisions are kept and marked as such.

---

## ADR-0001: Package name and licence

- **Date:** 2026-10-25
- **Status:** Accepted; the licence part superseded by ADR-0033

**Context.** The distribution needs a name that is free on PyPI and matches the repository.

**Decision.** Publish as `prohori` (checked free on PyPI on 2026-10-25; `prohori-soc` is the
fallback if it is taken before the first release). Licence: MIT (replaced by PolyForm Strict
from 1.1.0, ADR-0033). Repository:
`github.com/UtshaBasak/Prohori`.

**Consequences.** The name is not reserved until the first upload; the release step re-checks it.

---

## ADR-0002: Supported Python versions

- **Date:** 2026-10-25
- **Status:** Accepted

**Context.** Python 3.14 is the newest stable release. The scientific and streaming dependencies
planned for later (scikit-learn, pyarrow, a Kafka client) need wheels on Windows and Linux.

**Decision.** Support Python **3.11 to 3.14** (`requires-python = ">=3.11"`). CI tests all four on
Linux and Windows. Development defaults to 3.13. Type checks target 3.11 syntax.

**Consequences.** Each step that adds a heavy dependency must confirm wheels exist for the whole
range on both platforms; if not, the dependency stays behind an extra and the gap is documented.

---

## ADR-0003: Build and environment tooling

- **Date:** 2026-10-25
- **Status:** Accepted

**Context.** The project needs reproducible environments on Windows and Linux, a standard build
backend and fast CI.

**Decision.**

- **uv** manages environments and the lock file (`uv.lock`, committed for reproducible CI).
- **Hatchling** is the build backend; the version lives in `src/prohori/version.py`.
- Development tools are a PEP 735 **dependency group** (`[dependency-groups] dev`) rather than a
  `dev` extra, so they are never published as installable package metadata. `uv sync` installs
  them by default. The user-facing extras are `ml`, `pipeline`, `llm` and `all`.
- **Ruff** (lint and format), **mypy `--strict`** over `src/` and `tests/`, **pytest** with
  coverage (`fail_under = 85`), **pre-commit** with gitleaks for secret scanning.
- The `Makefile` is a convenience wrapper only; every target is a plain `uv run ...` command, so
  nothing depends on `make` (which is not available on Windows by default).

**Consequences.** Contributors need uv. Plain `pip install -e .` still works for the package itself.

---

## ADR-0004: Dependencies are added by the step that needs them

- **Date:** 2026-10-25
- **Status:** Accepted

**Context.** The skeleton must install and pass checks without implementing features.

**Decision.** The base install currently depends only on `typer` (which brings `rich`). Extras
are declared but empty. Each roadmap step adds the dependencies it needs (for example `pydantic`
with the schema, `pyyaml` with the rule loader), after verifying current versions and
Windows/Python-version compatibility.

**Consequences.** `pyproject.toml` and `uv.lock` change in most feature steps; reviewers can see
exactly which step introduced each dependency.

---

## ADR-0005: Delivery roadmap structure

- **Date:** 2026-10-25
- **Status:** Accepted

**Context.** The initial outline had 17 phases, several of which bundle more work than can be
built, tested and reviewed in one session.

**Decision.** The roadmap is split into smaller steps, with these deliberate changes:

1. **Schema and parsers are split** into the event schema, the parser framework with the
   `auth.log` parser (year inference and rollover are the riskiest part), and the remaining
   parsers.
2. **The rule engine is split** into the rule format/loader/validator with field matching, and the
   stateful engine (windows, aggregations, sequences, lateness) with the test harness.
3. **Built-in rules are split into two batches** (identity/session/account rules, then
   web/SSH/abuse/admin rules) because each rule needs fixtures, a runbook and a verified ATT&CK
   mapping.
4. **Incidents and reports are separate steps.**
5. **The log simulator moves before the first release.** `prohori demo` is specified to generate a
   simulated scenario, and the simulator provides ground truth for rule precision/recall, so the
   v0.1.0 demo depends on it.
6. **ML Track A is split** into data preparation with leakage controls, modelling and metrics, and
   the cross-dataset test with `prohori score`.
7. **The streaming pipeline starts with lite mode** (file-based, no Docker) so it runs in CI, then
   adds the Docker stack; the warehouse transformations and the dashboard are separate steps.
8. **The LLM analyst is split** into provider/redaction, retrieval/safeguards, and evaluation.

**Consequences.** More, smaller steps; release points are unchanged (v0.1.0 after the batch core,
v0.2.0 after ML, v0.3.0 after the pipeline, v1.0.0 after final polish).

---

## ADR-0006: Shape and invariants of the common schema

- **Date:** 2026-10-25
- **Status:** Accepted

**Context.** Every component consumes the event schema, and all of its content comes from
untrusted logs. Rules refer to fields by dotted names such as `event.action`.

**Decision.**

- **Nested models with a dotted-path accessor.** Events are nested Pydantic models that mirror
  the JSON shape (`event`, `source`, `user`, `http`); `prohori.schema.get_field(event, "event.action")`
  and `FIELD_PATHS` give flat dotted access for rules and features. One mapping, derived from the
  models, so the two cannot drift apart.
- **Naive datetimes are rejected**, aware ones converted to UTC. Guessing a timezone silently would
  corrupt time windows; parsers own that decision.
- **Untrusted text is truncated, not rejected**, at fixed limits (raw line 8,192 characters,
  free text 1,024, short identifiers 256). Rejecting would let an attacker hide events by sending
  oversized values. Structural fields (action names, IP addresses, HTTP status) are validated
  strictly.
- **Models are frozen and forbid unknown fields**, so events cannot be altered after parsing and
  typos in field names fail loudly.
- **Deterministic ids** (`evt-`/`alr-` + truncated SHA-256 of content) enable idempotent pipeline
  writes and reproducible reports. Same-second duplicate lines are separated by a parser-supplied
  discriminator.
- **One severity scale** (`low` < `medium` < `high` < `critical`) for events, alerts and incidents;
  sources use the first three.

**Consequences.** Parsers must construct timezone-aware timestamps and choose discriminators for
duplicate lines. Changes to field names are breaking and require updating `docs/SCHEMA.md`.

---

## ADR-0007: Parser framework and syslog time handling

- **Date:** 2026-10-25
- **Status:** Accepted

**Context.** Parsers read untrusted, sometimes huge or corrupt files. Traditional syslog
timestamps carry neither a year nor a timezone, and identical lines can occur within one second.

**Decision.**

- **Lines are read in binary with a hard length limit** (16,384 characters). Oversized lines are
  errors and are skipped in chunks, so neither memory nor regular-expression work depends on the
  input. Input is decoded as UTF-8 with replacement.
- **Three outcomes per line:** event, skipped (well-formed but irrelevant) or error (malformed),
  plus blank. Only errors indicate a problem with the input, so they are reported separately.
- **Sanitising** removes control characters, ANSI escapes and invisible formatting characters
  (bidirectional overrides, zero-width characters) that could disguise text in reports.
- **Default timezone is UTC**, not the machine's local zone: logs are usually analysed on a
  different machine from the one that wrote them, and a silent local-time guess would be wrong in
  a way that is hard to notice. Users pass `timezone` for RFC 3164 logs.
- **Year inference:** an explicit `year` is the year of the first line; otherwise the first line
  is placed no later than one day after the file's modification time. A month drop of six or more
  is a New Year rollover.
- **Event ids include `<input name>:<line number>`** so duplicates stay distinct and re-parsing is
  deterministic.
- **Fuzzing:** Hypothesis property tests run on every platform; an Atheris harness adds
  coverage-guided fuzzing in a Linux CI job. Atheris is not a project dependency because it has no
  Windows wheels.
- **`tzdata`** is a Windows-only dependency, because Windows has no system IANA timezone database.

**Consequences.** Archived logs need an explicit `year`. Ids change if a file is renamed.

---

## ADR-0008: Parser set, format detection and the `parse` command

- **Date:** 2026-10-25
- **Status:** Accepted

**Context.** The first release needs web-server, application and arbitrary JSON logs in
addition to `auth.log`, plus a command that shows what was parsed and what failed.

**Decision.**

- **Query strings go to `extra.query`**, not `http.path`, by default. Paths then group cleanly
  for scanning rules, while injection rules can still inspect the query. `--keep-query` restores
  the full target.
- **Application events derive a missing category from the action prefix**, so producers can
  omit it, while unknown prefixes remain errors rather than guesses.
- **Arbitrary JSON uses an explicit YAML mapping** validated by a Pydantic model before any input
  is read. There is no guessing of field meanings.
- **Format detection votes over the first 20 non-blank lines** and never selects `generic_json`
  automatically, because that would need a mapping. Detection is documented as a convenience;
  scripts should pass `--parser`.
- **Exit codes:** `0` success, `1` when no events were produced and at least one line was
  malformed, `2` for usage and input errors (Typer's own usage code). Partial failures exit `0`
  and are visible in the summary.
- **JSON output** writes events to standard output (JSON Lines) and the summary to standard error,
  so output can be piped into other tools.
- **Terminal output never interprets log content:** table cells are literal text, so log lines
  cannot inject Rich markup.
- **`extra` string values are truncated** (1,024 characters) like other untrusted text, because
  parsers copy log fields such as query strings into it.

**Consequences.** Detection may need `--parser` for mixed or unusual files. The `extra` value
type changed from plain scalars to bounded scalars (no effect on valid data).

---

## ADR-0009: Rule format, matching semantics and regex safety

- **Date:** 2026-10-25
- **Status:** Accepted

**Context.** Rules must be readable, safe to load from untrusted files, and evaluated against
attacker-controlled log fields without risk of hangs.

**Decision.**

- **Sigma-inspired, not Sigma-compatible.** Selections, `|modifiers` and a boolean condition follow
  Sigma conventions (including case-insensitive string matching and `1 of x*`), plus Prohori's own
  `aggregate` and `sequence` blocks. `aggregate` and `sequence` appear in the condition only as
  top-level `and` terms, so the stateless filter and the stateful part are always separable.
  Their block schema is validated now; the stateful engine (next step) may refine it.
- **No `eval`.** Conditions use a recursive-descent parser with length and depth limits.
- **Wildcards without regular expressions.** `*` and `?` use a two-pointer matcher
  (O(pattern x text)); translating them to `.*` would backtrack polynomially on long values.
- **Rule regexes run on RE2, not `re`.** A first version used a static check over `re._parser`
  output to reject backtracking patterns. Measurements showed that this was not enough: patterns it
  accepted (`.*.*x`, `\w*\w*\w*x`) ran for more than five minutes on one 8 KiB field with
  `re.search`. RE2 (`google-re2`, imported as `re2`) matches in linear time by construction; the
  same hostile patterns take about 0.1 ms. It rejects backreferences, look-around, atomic groups
  and possessive quantifiers at compile time. Patterns are additionally capped at 256 characters
  and 1 MiB of compiled program. This adds one compiled dependency (BSD-licensed) to the core
  install; wheels exist for Windows, Linux and macOS on Python 3.11-3.14. Its import name `re2`
  collides with other PyPI projects, so the dependency is pinned by distribution name.
- **Backslash escapes follow Sigma:** `\*`, `\?` and `\\` are escapes; every other backslash is
  literal, so Windows paths (`C:\Windows\System32`) work as written.
- **Errors carry lines.** The loader composes the YAML node tree, maps every document path to its
  line, and maps both Pydantic errors and compiler errors back to it.
- **YAML anchors and aliases are rejected.** Safe loading still expands alias graphs; validation
  and serialisation would walk the expanded document.
- **Unused selections are errors**, because they are almost always typos.
- **Validation lives in `rules/compiler.py` and `rules/loader.py`** rather than a separate
  `validator.py` (as first planned): compiling is validating, so one pass produces both.
- **Test fixtures are split into `valid/` and `invalid/`** so the upcoming `rules test` command can
  run against valid rules only.

**Consequences.** Regex authors cannot use look-around or backreferences, and `\w`/`\d`/`\s`
are ASCII-only. A literal backslash before a wildcard must be written `\\*`.

---

## ADR-0010: Rule evaluation semantics and the rule test harness

- **Date:** 2026-10-26
- **Status:** Accepted

**Context.** Thresholds and sequences need precise, deterministic semantics: later steps (built-in
rules, incidents, the streaming pipeline) depend on them, and logs arrive out of order, with
duplicate timestamps and sometimes with bogus times.

**Decision.**

- **One total order** (timestamp, then event id) enforced by a reorder buffer with configurable
  `lateness`; events are released only once strictly older than `watermark - lateness`, so ties at
  the watermark are never split. Any arrival order within the bound gives identical alerts
  (property-tested).
- **Late events are dropped and counted**, never silently lost.
- **Future timestamps** beyond `reference_time + 1 day` are dropped and counted. The reference time
  is injected (the engine never reads the clock), keeping tests deterministic; archived logs can
  omit it. Without it, a bogus future timestamp still lets in-order events through but disables
  out-of-order tolerance for the rest of the input.
- **Fixtures never depend on today's date:** `auth_log` log cases default `year` to the fixture's
  `start`.
- **Windows:** sliding windows exclude an event exactly `window` old; tumbling windows align to the
  Unix epoch.
- **Re-alerting:** a group's state is cleared when it fires, so one burst gives one alert and a
  continuing attack gives one alert per further threshold's worth of events, rather than one alert
  per event.
- **Sequences:** a sliding first step, a deadline of `start + within` for later steps, restart on
  expiry, and the current step winning when an event matches several.
- **Bounded state:** caps on the reorder buffer, groups per rule and events per ratio group, with
  counters for every eviction or drop.
- **Process-one-event-at-a-time API** with an idempotent `flush()`, so the streaming consumers can
  reuse the engine unchanged.
- **Rule fixtures** live next to each rule as `<rule>.tests.yml` (skipped by rule discovery), are
  loaded with the same safety limits, and must contain positive and negative cases. Cases can use a
  compact event timeline or real log lines through a parser, so the parsers are exercised too.
- **Alert scores follow severity** for now; incident scoring adds context later.

**Consequences.** Rules evaluated without lateness treat equal timestamps as simultaneous and
order them by event id. Alerts list at most 100 event ids.

---

## ADR-0011: Packaged runbooks and a pinned, verified ATT&CK list

- **Date:** 2026-10-26
- **Status:** Accepted

**Context.** Built-in rules link runbooks that incident building and reports will show, so the
runbooks must be available in an installed package, not only in a source checkout. ATT&CK ids and
tactics change between releases (v20 has Stealth and Defense Impairment in place of Defense
Evasion), so unverified tags would silently go stale.

**Decision.**

- Runbooks live in `src/prohori/runbooks/` and ship in the wheel. A built-in rule's
  `response: runbooks/<name>.md` resolves against the `prohori` package. Every runbook uses the
  same sections so later steps can extract recommended actions mechanically.
- The ATT&CK tactics and techniques that rules may use are checked into
  `prohori.rules.attack`, pinned to Enterprise ATT&CK v20.0 with the STIX bundle URL and SHA-256.
  Tests check rules against this list offline; `scripts/verify_attack.py` re-checks the list
  against the official bundle by hand. The test suite never needs network access.
- Built-in rule fixtures live next to the rules and must include at least one case with real log
  lines through a parser, so field mapping mistakes surface in tests.

**Consequences.** Moving to a new ATT&CK release means updating the pin and running the script.
Custom rules may use any well-formed ATT&CK tag; only built-in rules are held to the verified list.

---

## ADR-0012: `prohori detect` behaviour and the second rule batch

- **Date:** 2026-10-26
- **Status:** Accepted

**Context.** `detect` is the first command that turns logs into alerts, so its exit codes, rule
selection and handling of untrusted input set the pattern for `triage` and the streaming
consumers. The second rule batch needed decisions where the plan's wording did not fit the data.

**Decision.**

- **Exit codes:** `0` no alerts, `3` alerts found, `1` unparseable input or an invalid rule file,
  `2` usage. Alerts get their own code so scripts can tell "found something" from "failed";
  `--exit-zero` turns it off for pipelines that only want the output.
- **Rule selection:** built-in rules always run unless `--no-builtin`; `--rules` adds rule files.
  Any invalid rule stops the run before parsing: a partial rule set would silently miss
  detections.
- **Time handling:** default `--lateness` of 5 minutes, and the current time as the reference for
  dropping events dated more than a day in the future. Both counters are shown when non-zero.
- **`urldecode` modifier** instead of decoding in the parser: the stored path and query stay
  exactly as logged (evidence), while rules can still match encoded payloads, including double
  encoding (bounded to three rounds).
- **PRH-WEB-004 (sensitive-file probes) split from PRH-WEB-001:** volume of 404s and a handful of
  `/.env`-style probes are different signals with different thresholds; one rule could not express
  both. The built-in set grows from the planned 13 to 14 rules.
- **Thresholded web rules:** injection and probe rules need several requests from one IP, so a
  scanner produces one alert per burst rather than one per request; single attempts are left to
  incident context.
- **SSH-001 counts each MaxAuthTries connection once** by matching only the disconnect line, since
  sshd logs two lines per such connection.
- **Admin actions at unusual hours deferred:** rules have no time-of-day matching yet, and the
  right hours depend on the deployment's timezone. PRH-ADMIN-001 covers role grants only.

**Consequences.** Golden files pin the JSON alert output for the sample logs; intended changes
regenerate them with `PROHORI_UPDATE_GOLDEN=1`.

---

## ADR-0013: Enrichment design

- **Date:** 2026-10-26
- **Status:** Accepted

**Context.** Enrichment sends data to third parties, depends on free tiers with strict limits and
terms, and must keep working offline for tests and demos.

**Decision.**

- **Explicit deny list** of non-public ranges instead of `ipaddress.is_global`, whose results
  changed across Python patch releases; embedded IPv4 (mapped, 6to4, NAT64) and zone ids are
  handled. The check applies only to external providers; local ones answer for any address.
- **Shared result keys** (`country`, `asn`, `abuse_score`, `malicious`, ...) so incident scoring
  does not depend on which provider answered.
- **Offline mode** = no network: bundled synthetic fixture (documentation addresses only, fixed
  retrieval time), local GeoLite2 and cached answers. The fixture's addresses can never be in the
  real cache, so fake and real data cannot mix.
- **SQLite cache** of successes and "no data" answers only; failures are never cached. Daily
  budgets live in the same file so they hold across runs; cache hits do not spend them.
- **Bounded behaviour:** at most 3 attempts, `Retry-After` honoured up to 60 s, a provider that
  asks for longer, runs out of quota or budget, or rejects its key is skipped for the rest of the
  run. A token bucket keeps VirusTotal within 4 requests per minute.
- **HTTP safety:** endpoints fixed in code (a stray `.env` cannot redirect keys), keys only in
  headers, no redirects, 1 MiB response cap, explicit timeouts, provider text sanitised and
  truncated.
- **GeoLite2 behind an extra** and never bundled or downloaded, per its licence; tests use a fake
  reader. Settings come from the environment over `.env`, reading only known variables.

**Consequences.** Online results depend on free-tier limits; large investigations need paid
plans or GeoLite2 only. Tests block real sockets and DNS for the whole enrichment suite.

---

## ADR-0014: Incident builder design

- **Date:** 2026-10-27
- **Status:** Accepted

**Context.** Alerts carry only the rule's grouping fields and event ids, so a brute force (grouped
by IP), a successful sign-in after it (by IP) and an account change (by user) would not join on
their own entities. Scoring must be explainable, and incidents must be reproducible.

**Decision.**

- **Link on `(field, value)` pairs** of IP, account, request id and `extra.session_id`; never on
  `host` or `log_source`. An alert also links on every such field with exactly one value across
  its matched events. Alerts within a gap (default 30 minutes, inclusive) of the last alert with
  the same pair join; links are transitive and order-independent.
- **Shared-IP cap:** an IP that has linked more than 10 distinct accounts stops linking, with a
  limitation on the incident, instead of merging a NAT gateway's users into one incident.
- **Integer points with reasons**, capped at 100 by a visible negative component, so the
  breakdown always sums to the score. Severity is the score band, never below the top alert.
- **Novelty is incident context**, not a rule feature: a bounded history of all successful
  sign-ins answers "earlier by timestamp". No history gives a limitation and no points.
- **Events are kept as slim summaries** (no raw line), at most 100,000, while they stream into the
  engine; missing ones become a limitation.
- **Enrichment offline by default** for `prohori incidents`, each address once, at most 100 per
  run; `--online` opts in to sending addresses to providers.
- **Deterministic ids:** `INC-` plus 16 hex digits of the SHA-256 of the sorted alert ids;
  `Incident.attack_version` records the ATT&CK release.
- `prohori incidents` is added now (the plan had only `triage` in a later step) so incidents can
  be inspected and saved as JSON for the report renderer.

**Consequences.** Linking through event fields joins more of an attack chain but can join two
attackers who used the same account; the shared-IP cap can split a real incident that crossed it.
Both are visible in the incident (entities, limitations).

---

## ADR-0015: Report rendering and redaction

- **Date:** 2026-10-27
- **Status:** Accepted

**Context.** Reports are shared outside the tool, and everything in them can come from attacker
log lines or third-party data. Redacted reports must not leak, and reports must be reproducible.

**Decision.**

- **Clean once, escape per format.** A view model cleans every value (control characters and ANSI
  escapes removed, one line, at most 500 characters). HTML uses Jinja2 autoescaping plus a CSP of
  `default-src 'none'` and builds no links from data. Markdown escapes through Jinja2's
  `finalize`, so no template expression can skip it; helper output (code spans) is marked safe.
  CSV prefixes formula-like cells with `'`.
- **Packaged templates only**; no user templates, no "generated at" time, so output is
  deterministic and golden-tested.
- **Redaction from structured fields, replacement everywhere.** Values come from entities, alert
  entities, timeline `account` / `source_ip` (added to `TimelineEntry` for this) and indicators,
  plus email and IP patterns in free text; they are replaced as whole tokens in every string in
  one pass. Pseudonyms are HMAC-SHA256 with a random per-run key: unsalted hashes of user ids or
  emails would be reversible.
- **Fail closed:** the command searches the redacted data for every original value and writes
  nothing if one remains.
- **Provenance on the incident** (input SHA-256 computed while streaming, rule-file SHA-256,
  versions, enrichment mode) rather than recomputed at report time, when the inputs may be gone.
- **CSV holds the timeline**, the part analysts sort and filter.

**Consequences.** Pseudonyms differ between runs, so two redacted reports cannot be correlated
(intended). Whole-token replacement can rewrite ordinary words that equal an account name; ids
and action names are protected.

---

## ADR-0016: Simulator and rule evaluation

- **Date:** 2026-10-27
- **Status:** Accepted

**Context.** The rules need a repeatable measure of what they catch and what they raise by
mistake, without real logs, network activity or real addresses, and without flattering them.

**Decision.**

- **Scenarios as code** (`prohori.simulate.scenarios`), each declaring its expected rules before
  any evaluation, written in the exact formats the parsers read, mixed into benign background
  that includes known false-positive sources (typos, shared NAT, crawlers, owners' own changes,
  planned admin work).
- **Two variants per scenario.** `default` matches the rules' design; `heldout` changes the
  attacker's behaviour (slower, more addresses, browser user agent, obfuscation, waiting, other
  hours) with the same expected rules. Both are reported; nothing was tuned after seeing the
  held-out results.
- **Determinism:** `random.Random` seeded from scenario, variant and seed, using only methods with
  stable output across Python versions; no clock; stable sort; LF line endings. A golden file of
  SHA-256 hashes catches drift in CI on every Python version.
- **Documentation ranges only**, enforced by one address allocator and checked by tests on both
  parsed addresses and a raw-text scan.
- **Scoring:** an alert is a true positive when at least half of its events are attack lines;
  recall is per expected rule and attack; rules no scenario expects are "not evaluated".
- **Sequences re-alert** (found while building the account-takeover scenario): a completed
  sequence stays open until `start + within`, so a second account change after one sign-in raises
  its own alert.
- **Time-of-day matching** (`timezone`, `time.*`) to express PRH-ADMIN-002.

**Consequences.** The numbers describe synthetic data written by the rules' author; the held-out
columns and the stated caveats matter more than the default columns. Adding a scenario changes
the committed results and golden files, which the tests make visible.

---

## ADR-0017: `triage` and `demo`

- **Date:** 2026-10-27
- **Status:** Accepted

**Context.** The batch core needed one command for real logs and one for a first look, without
duplicating the pipeline in each command.

**Decision.**

- **`triage` composes the existing pieces** (`run_incidents` from `prohori incidents`,
  `make_report` from `prohori report`) and writes a directory: `incidents.jsonl`, one report per
  incident and `summary.md`. HTML is the default report format because it is the one people open.
- **Redaction covers the whole directory** with one random key per run, so pseudonyms match across
  files, and the run fails closed before writing anything.
- **`demo` is offline by construction:** synthetic logs from the simulator, no `.env`, no keys
  and an enrichment cache inside `--out`, so it cannot reach the network or touch the user's
  cache. It compares the incidents with the simulator's expected rules and says so when one did
  not fire.
- **A terminal capture instead of a screen recording:** `docs/images/demo.svg` is generated from
  the real demo output with Rich, so it stays accurate and is regenerated by a script rather than
  re-recorded by hand.

**Consequences.** `triage` writes files rather than streaming to standard output; scripts that
want JSON use `prohori incidents -f json`.

---

## ADR-0018: Release process

- **Date:** 2026-10-27
- **Status:** Accepted

**Context.** Publishing to PyPI is public and permanent (a version can never be reused), and
long-lived upload tokens are a supply-chain risk.

**Decision.**

- **Trusted publishing (OIDC)** from one workflow, `release.yml`, with GitHub environments:
  `testpypi` publishes automatically, `pypi` needs a maintainer's approval. No API token is stored
  anywhere; the publish action adds build attestations.
- **Gates before anything is uploaded:** the tag must equal the package version, the changelog must
  have the version's section, `twine check --strict` must pass, and the wheel must install alone
  and run `prohori demo` and `prohori rules test` on Linux and Windows.
- **After PyPI:** a job installs the release from PyPI and runs the demo, so a broken upload is
  noticed at once. The maintainer then creates the GitHub release from the workflow's files with
  the changelog section as notes (amended 2026-10-27: no job in the release workflow may write to
  the repository; OpenSSF Scorecard's Token-Permissions check flagged the earlier release job).
- **PyPI README:** `hatch-fancy-pypi-readme` rewrites the README's relative links and images to
  GitHub URLs at build time, so the project page works on PyPI.
- Every action is pinned to a commit SHA; the workflow passes `actionlint` and `zizmor`.

**Consequences.** A failed release after TestPyPI is fixed with the next patch version.

---

## ADR-0019: Flow datasets and leakage controls

- **Date:** 2026-10-30
- **Status:** Accepted

**Context.** Published intrusion-detection results on UNSW-NB15 and CIC-IDS-2017 are often
inflated by leakage: identifier and time columns that encode the capture, duplicate rows shared
by the training and test data, transforms fitted on all the data, and labelling errors. Step 15
trains models on these datasets, so the data preparation must make leakage hard by construction
and test it.

**Decision.**

- **Datasets.** UNSW-NB15's official training and testing partition files, and the improved
  CIC-IDS-2017 release from the CNS 2022 paper (`CICIDS2017_improved.zip`), which regenerates
  the flows with a fixed CICFlowMeter and relabels them. It supersedes the same group's WTMC 2021
  release, as that release's page says; the original CSVs have documented labelling errors.
- **Getting the files.** `scripts/download_datasets.py` downloads only on an explicit `fetch`,
  and only CIC-IDS-2017 (a direct HTTPS link); UNSW-NB15 is in a SharePoint folder that needs a
  browser, so the script prints the steps and verifies the files once they are in place. Neither
  publisher gives checksums: the CIC-IDS-2017 archive and its five CSVs are pinned to the size
  and SHA-256 measured on 2026-10-30, the archive is checked before it is opened, and only the
  expected member names (no paths) are extracted, up to their pinned sizes. UNSW-NB15's hashes
  are printed as "not pinned" until the files are pinned from a real download.
- **Cleaning order** (`prohori.ml.cleaning`): labels, then columns, then infinite values, then
  duplicates, then the split, then cross-split overlap, then train-only transforms.
  `check_leakage` verifies the result and `prepare` refuses to return data that fails it.
- **Duplicates.** Exact duplicates are removed on features and class (identifiers are already
  gone, so rows differing only in an id or a timestamp are duplicates). When rows share every
  feature but not the class, all of them are removed: no label is right for them, and keeping
  one would choose a label arbitrarily.
- **Official test rows that also occur in training are removed** and counted. This changes the
  official UNSW-NB15 test set, so results are not directly comparable with papers that keep it
  whole; the count is published with the results.
- **Ports are dropped in CIC-IDS-2017**, source and destination. Source ports are ephemeral
  identifiers. Destination ports identify the lab's victim services, so a model can learn
  "port 80 on this capture day" instead of the behaviour of the attack, and the UNSW-NB15
  partition has no ports to map to in the cross-dataset test of step 16. Protocol is kept.
- **"Attempted" flows become benign**, as the release's authors advise: they carried no attack
  payload and must never be a class of their own.
- **Suspect columns are reported, not dropped by default.** UNSW-NB15's TTL columns (`sttl`,
  `dttl`, `ct_state_ttl`) are reported to separate the classes because of the testbed. Step 15
  compares models with and without them instead of deciding by assumption.
- **Splits.** UNSW-NB15 keeps its official partition, with a stratified validation set (20 %)
  from the training file. CIC-IDS-2017 gets a seeded split stratified by class (50/20/30) after
  deduplication. A class with one row stays in training, and the class counts per split are in
  the report.
- **Storage.** Values are kept as float64 in the Parquet cache so deduplication compares exact
  values; models get float32. Cache files are keyed by the raw file's SHA-256.
- **Dependencies.** The `ml` extra holds scikit-learn, pandas, pyarrow and joblib; the same
  packages are in the development group so CI runs the ML tests. Nothing outside
  `prohori.ml.datasets` and `prohori.ml.cleaning` imports them, and a test checks that the base
  install works without them.

**Consequences.** Scores will be lower than many published ones, and the documentation says why.
Results depend on the seed; step 15 reports the mean and standard deviation over several seeds.

*Amended 2026-11-03:* the dependency boundary no longer holds as written: `prohori.ml.models`,
`train`, `evaluate`, `transfer`, `score` and the Isolation Forest detector import the ML
packages too, always lazily or inside the `ml` extra, and the base-install test still passes.
The validation split is drawn at random from the training data with exact duplicates removed,
so near-duplicate flows can sit on both sides; the model card names this as the likely cause of
the threshold shift on UNSW-NB15.

*Amended 2026-11-21:* validation (and CIC-IDS-2017's test split) are now made of time blocks,
and the UNSW-NB15 threshold shift is gone; see
[ADR-0040](#adr-0040-time-block-validation-and-model-files-without-pickle).

---

## ADR-0020: Flow models and how they are evaluated

- **Date:** 2026-10-30
- **Status:** Accepted

**Context.** Step 15 trains the first models on the prepared datasets (ADR-0019). Intrusion
detection results are easy to make look good: accuracy on a mostly benign test set, thresholds
tuned on the test data, a single lucky seed. The evaluation has to answer the question a SOC
asks: how many attacks are caught for a tolerable number of false alerts.

**Decision.**

- **Two models, fixed in advance.** Histogram gradient boosting (supervised; scikit-learn, no
  extra dependency) and an Isolation Forest fitted on benign training flows only (unsupervised).
  Hyper-parameters are fixed in `prohori.ml.models.PARAMS` and were not tuned; gradient boosting's
  early stopping uses a slice of the training split.
- **Thresholds come from validation.** For each target false-positive rate (1 % and 0.1 %) the
  threshold is the lowest at which at most that share of the validation split's benign flows
  alert. It is frozen before the test split is scored, and the test split is scored once per
  seed. The rate actually reached on test is reported next to the target, because it need not
  match.
- **Metrics:** PR-AUC (with the attack share as its chance level), ROC-AUC, and per operating
  point the test FPR, recall, precision, false alerts per 10,000 flows and recall per attack
  class with the class's test flows. Accuracy is not computed anywhere.
- **Seeds:** 0, 1 and 2; the seed drives the validation split (and for CIC-IDS-2017 the whole
  split) and the models. Tables show mean and standard deviation. The UNSW-NB15 test split is the
  official file and the same for every seed, so its spread reflects the models and the
  validation split only.
- **Before and after cleaning:** an `uncleaned` variant (no deduplication or overlap removal,
  numeric identifiers and ports kept) is trained with the same code, and UNSW-NB15 also gets a
  variant without its TTL columns. Each variant has its own test split, so the comparison shows
  what the same pipeline would report about itself; prevalence and ROC-AUC are shown beside
  PR-AUC for that reason.
- **Results are committed** (`results/ml_<dataset>.json`, floats rounded to six significant
  digits) and the tables in `docs/MODEL_CARD.md` and the README are generated from them by
  `scripts/generate_results_table.py`, which CI checks.
- **Models are not committed.** Cleaned models are saved with joblib to the git-ignored
  `models/` directory with a JSON sidecar (features, thresholds, versions, SHA-256). Loading
  checks the hash and the documentation warns that a pickle runs code when loaded; the hash
  catches a corrupted or swapped file, not a deliberate attack.
- **The test splits were scored during development** with these same parameters, to check that
  the pipeline worked. Nothing about the models, features or thresholds was changed afterwards.

**Consequences.** The published numbers are reproducible from the data with one command per
dataset. They are lab results; step 16 measures how they transfer between datasets.

---

## ADR-0021: Cross-dataset test and `prohori score`

- **Date:** 2026-10-31
- **Status:** Accepted

**Context.** In-dataset results (ADR-0020) say nothing about another network. UNSW-NB15 and
CIC-IDS-2017 were captured by different tools, so a model trained on one cannot read the other's
columns. Users also need a way to run a saved model on their own flows.

**Decision.**

- **Twelve common features** (`prohori.ml.transfer.COMMON_FEATURES`), derived from both
  datasets: duration, packets and bytes each way, mean packet size each way, mean inter-arrival
  time each way, packet and byte rates, and protocol. Units are converted to seconds and bytes;
  bytes are counted on the wire, so CICFlowMeter's payload counts get its transport header
  lengths plus 34 bytes a packet (Ethernet and IPv4). That UNSW-NB15's byte counts include
  headers is inferred from the data (benign DNS flows send a median of 146 bytes forward, against
  154 after conversion), not from documentation. Nothing else maps, and the documentation
  says so.
- **Features that only look alike are left out:** UNSW-NB15's `rate`, `swin`/`dwin` (TCP window
  values with a different range from CICFlowMeter's initial window bytes) and the TTLs (absent
  from CIC-IDS-2017).
- **Method:** both datasets are prepared with every leakage control and deduplicated again on the
  common features. The model is trained and its thresholds chosen on the source only, then
  scored once on the source's test split and once on the target's. In-dataset results on the
  common features are reported next to the full-feature results, to separate what is lost by
  dropping features from what is lost by changing dataset.
- **The gap is reported as a finding**, not tuned away: no setting was changed after the
  cross-dataset results were seen.
- **`prohori score FLOWS --model NAME`** scores a CSV in the training dataset's layout with a saved
  cleaned model, chunk by chunk, at one of the model's frozen thresholds. It shows identifier
  columns next to flagged flows but never feeds them to the model, refuses a model whose hash does
  not match its sidecar, prints the pickle warning, and exits `3` when flows are flagged (like
  `detect`). The `ml` code is imported only when the command runs, so the base install keeps
  working and the command explains how to add the extra.
- **No model file is committed**, not even for tests: the tests train fixture models in a temporary
  directory, and the CLI documentation shows the two commands that do the same.

**Consequences.** The headline ML result of v0.2.0 is negative: flow models trained on one lab do
not transfer to the other. Track B (step 17) works on Prohori's own normalised log events instead.

---

## ADR-0022: Log anomaly detection

- **Date:** 2026-10-31
- **Status:** Accepted

**Context.** Track B of the machine-learning work looks for unusual behaviour in Prohori's own
normalised events and compares it honestly with the rules, using the simulator's labelled
attacks and its held-out variants.

**Decision.**

- **Unit of analysis:** one source IP in one five-minute tumbling window, with thirteen
  behaviour features (`prohori.ml.features`). Ratios and entropy need five events of their kind,
  so a single failure is not a 100 % failure ratio. Standard library only.
- **Detectors judge a log against itself.** Robust one-sided z-scores (median and MAD, with a
  floor on the scale per feature, constant features skipped) in the base install; an Isolation
  Forest over log-scaled features with the `ml` extra; fixed thresholds as an evaluation-only
  baseline. Nothing is trained in advance and no model file is saved or loaded, so there is no
  pickle to trust. A log needs 20 windows before anything is judged unusual.
- **Cut-offs chosen on development data only.** For the z-score and the Isolation Forest, the
  candidate with the best window-level F1 on the simulator's default variants (seeds 1-5), ties
  to the stricter value: z 12 and an anomaly score of 0.8. They were frozen in code before the
  held-out variants were scored, and the committed results record the selection table.
- **Evaluation like the rules:** an alert is a true positive when at least half of its events
  are attack lines; an attack is caught when a true-positive alert is credited to it. Any rule
  counts for the rules (not only expected ones), so the comparison is like for like; the
  documents say which definition each number uses.
- **Model alerts in the normal path:** `--models` on `detect`, `incidents` and `triage` runs the
  detectors on the same parsed events and adds alerts with `detector_kind: model`, severity
  `low`, the source IP as entity and at most 100 event ids. Their explanation holds only feature
  names and numbers, so redaction never has to act on it. Incidents with a model alert get a
  limitation and a review action, since anomaly detectors have no runbook; a model alert next to
  a rule alert counts as one more detector in the score, as two independent signals should.
- **Night is UTC by default.** The rule PRH-ADMIN-002 has its own timezone; the feature's
  timezone is a parameter of the extractor, and the limitation is documented.

**Consequences.** On the held-out variants the detectors catch no attack the rules miss, with far
fewer false alerts. They are positioned as a quiet second signal. Without `--models` nothing
changes, and all golden files are unchanged.

---

## ADR-0023: Streaming core and lite mode

- **Date:** 2026-11-01
- **Status:** Accepted; the detector's idle flush and the incident close amended by ADR-0034

**Context.** The pipeline track runs the batch core continuously: producers, a message queue,
consumers (normalise -> detect -> incident) and a warehouse. Step 19 adds Redpanda and PostgreSQL
in Docker; before that, the same consumers must run without Docker, on Windows and Linux, and be
tested end to end in CI.

**Decision.**

- **Topics and messages:** `raw-logs`, `events`, `alerts`, `incidents` and `dead-letter`, carrying
  keyed JSON objects. Events, alerts and incidents are the schema models unchanged; `RawLog` and
  `DeadLetter` are new payloads with a schema version. Raw lines are keyed by source file (order
  within a file), the rest by id. `events` is one partition, because the rule engine needs the
  whole stream in time order.
- **Transport protocol** (`publish`, `flush`, `poll`, `commit`, `rewind`) with an in-memory and a
  file implementation. The file transport keeps one JSON Lines file per topic and committed byte
  offsets replaced atomically; a torn final line is skipped by readers and terminated by the next
  writer. The Kafka transport in step 19 implements the same protocol.
- **At-least-once delivery, idempotent storage:** publish, flush (fsync), then commit. Ids are
  content hashes, so redelivery and replay produce the same ids, and the DuckDB sink writes with
  `INSERT OR IGNORE`. The detector drops event ids it has seen (bounded at 100,000) before the
  engine, so duplicates cannot inflate thresholds; the incident stage drops alerts it has already
  used.
- **Stateful stages rebuild rather than checkpoint:** the detector and the incident stage read
  their topics from the start when the pipeline starts. Checkpointing the engine's windows and
  open alert groups would need a serialisation format for every evaluator; rebuilding is
  deterministic and reuses the tested code paths. The cost (start-up time grows with the topics)
  is documented. *Amended 2026-11-21 (ADR-0034):* "deterministic" did not hold for the two
  wall-clock decisions; they are now recorded in the topics as control markers.
- **Incidents in a stream:** an alert group is final once the newest alert time is past its end by
  gap + longest aggregate or sequence window + lateness, or, when following live logs, after that
  much wall-clock time without new alerts. Final groups go through the unchanged
  `IncidentBuilder`. The integration tests require the stream's incidents to equal the batch
  command's for every simulator scenario, replayed twice.
- **Parsing:** `LineParser.parse_raw` parses one line without resetting the parser, so the
  normaliser keeps one parser per source and `auth_log` year inference carries across messages.
  Each raw message carries its line number (part of the event id) and the time it was read (the
  file's modification time for a replay, as in batch mode).
- **Dead letters, never retries:** unparseable lines, malformed messages, schema failures and
  processing errors go to `dead-letter` with a reason and a truncated payload, and are counted.
- **Tailing:** follows a path through rename and truncate rotation, with a saved position keyed
  by file identity. On Windows the file is opened through `CreateFileW` with read, write and
  delete sharing, because Python's `open` would block the writer's rotation. Clock and polling
  are injected so tests have no sleeps.
- **Lite-mode runner:** all stages in one process, taking turns in rounds; graceful shutdown on
  SIGINT, SIGTERM (and SIGBREAK on Windows) between rounds. `prohori pipeline replay` and
  `prohori pipeline tail`; DuckDB behind the new `pipeline` extra.
- **Scope:** the "dataset replayer" replays log files (such as the simulator's labelled logs);
  the flow datasets are tabular and have their own tooling. `--models` stays batch-only, because
  the anomaly detectors judge a whole log against itself.

**Consequences.** Lite mode reaches about 2,800 lines a second on the development laptop, against
about 14,000 for the batch command; each stage validates and serialises every message and every
batch is made durable. DuckDB 2.0 ships abi3 wheels for Python 3.12+ and cp311 wheels on Windows
and Linux, so the whole CI matrix runs the end-to-end test. No change to the batch outputs.

---

## ADR-0024: Docker stack, Kafka and PostgreSQL

- **Date:** 2026-11-01
- **Status:** Accepted; the idle close amended by ADR-0034

**Context.** Step 19 runs the lite-mode consumers over a Kafka-compatible queue with a PostgreSQL
warehouse in Docker. It has to fit next to other work on a 15.7 GB laptop where Docker has 6 GB,
and it has to be testable in CI.

**Decision.**

- **Broker:** Redpanda v26.2.4 Community Edition, a single node with one core and `--memory 1G`
  in a 1.5 GB container (Seastar needs headroom above its own limit). It has no ZooKeeper and no
  JVM and starts in seconds. Its Business Source License allows running it ourselves (see
  LICENSES.md).
- **Warehouse:** PostgreSQL 17.11 (Alpine), as assumed in the plan and confirmed by the owner
  when step 19 was started. Tables live in a `raw` schema mirroring the DuckDB tables, with
  `JSONB` records and `ON CONFLICT (id) DO NOTHING`.
- **Clients:** confluent-kafka (librdkafka) and psycopg 3 (binary), both with wheels for Python
  3.11 to 3.14 on Windows, Linux and macOS, in the `pipeline` extra. confluent-kafka is locked
  to 2.16.0 rather than 2.16.1, which was four days old.
- **Kafka transport, same protocol:**
  - one partition per topic, assigned directly to each consumer group (no rebalancing), with
    offsets committed synchronously after the output is flushed;
  - an idempotent producer with `acks=all`, whose `flush` raises on any delivery error;
  - topics created by the clients with unlimited retention, because stateful stages rebuild from
    the start.

  A new protocol method, `batches_to_end`, reads a topic up to its end offset, one batch at a
  time so a long backlog is never held in memory at once. Across processes an empty poll does
  not mean the end, and the incident stage needs every event behind the alerts it has polled.
- **One container per stage**, all from one image built from the checkout with `uv sync
  --frozen` (versions from `uv.lock`):
  - images pinned by digest, an unprivileged user, and `init: true` so SIGTERM reaches Python;
  - health from a heartbeat file each stage touches after every round;
  - memory limits adding up to about 3.3 GB;
  - ports on 127.0.0.1 only (19092 and 15432, so they do not clash with a local PostgreSQL).
  The PostgreSQL password defaults to a local-only value and can be set through
  `PROHORI_POSTGRES_PASSWORD`.
- **Incidents in a stack that never ends:** `run --idle-close SECONDS` writes open incidents after
  that much quiet. The stack uses 60 seconds, so a replay's last incident appears within a minute
  or two; the detector releases its held alerts after 10 quiet seconds, well inside that. The
  documented cost is that a very slow attack can split into two incidents. *Amended
  2026-11-21 (ADR-0034):* both decisions are written into the topics as markers and acted on
  when read back, so a restarted stage rebuilds the same incidents.
- **Sinks share one base class.** NUL characters are replaced before writing, because PostgreSQL
  text cannot hold them. If the database rejects a batch for data reasons, it is retried row by
  row and the rows still rejected become dead letters. Any other database error stops the stage
  without committing, so one bad row can neither stall the warehouse nor be lost silently.
- **Commands:** `prohori pipeline up` (`docker compose up --wait`), `status` (services, health,
  warehouse rows; exit 1 unless all healthy), `down` (`--volumes` deletes data), `run --stage`,
  and `replay` / `tail --bootstrap` to publish into the stack. Compose runs as project `prohori`
  from `pipeline/docker-compose.yml`, and no shell is involved.
- **Smoke test:** marked `slow` and `docker`. It runs only with `PROHORI_DOCKER_TESTS=1`,
  because it builds an image and deletes the stack's volumes. A separate `Docker stack` workflow
  runs it on Ubuntu for changes to the pipeline and weekly; GitHub's Windows runners have no
  Linux containers. Unit tests cover the Kafka transport, the PostgreSQL sink and the compose
  helpers with fakes on both operating systems.

**Consequences.** During a 50,700-line replay the stack peaked at about 700 MB of its 3.3 GB of
limits; the incident stage reads its backlog one batch at a time, which brought its rebuild peak
from 279 MB to about 100 MB. A replay
into the stack gives the same incident ids as `prohori incidents`, with each event stored once
when the file is replayed twice. The stack needs a clone of the repository; a published image is
out of scope until the v0.3.0 release.

---

## ADR-0025: Warehouse models with dbt

- **Date:** 2026-11-02
- **Status:** Accepted

**Context.** Step 20 turns the pipeline's raw tables into tested models: daily attack counts,
top source addresses, incident durations, rule precision, detection latency and model
performance over time. The same models must build on the lite-mode DuckDB file (CI) and on the
Docker stack's PostgreSQL.

**Decision.**

- **dbt in its own dependency group.** dbt-core 1.12.6, dbt-duckdb 1.11.0 and dbt-postgres 1.11.0
  live in a `dbt` dependency group (`uv sync --group dbt`), not in the package or its extras.
  The project in `pipeline/dbt/` is a repository tool, not something `pip install prohori`
  users run, and dbt's dependency tree is large. All three support Python 3.10 to 3.14 and
  resolve with the rest of the lock unchanged. dbt-duckdb is locked to 1.11.0 rather than
  1.11.1, which was six days old.
- **One project, two targets.** The profile reads the environment (no secrets in the
  repository). Only three things differ between the targets, and macros cover them: the source
  schema (`main` or `raw`), unnesting a JSON array, and seconds between two timestamps. UTC
  dates are explicit (`AT TIME ZONE 'UTC'`), so the session time zone never matters. Schema
  names are used as they are (`staging`, `intermediate`, `marts`).
- **No dbt packages.** The range, duplicate and future-timestamp checks are three small generic
  tests in the project, so `dbt build` needs no network.
- **Ground truth and model results as tables, not seeds.** `prohori pipeline load-labels`
  matches each simulated line to the event it became, using the replay's parser, source name and
  file time. `prohori pipeline load-results` turns `results/ml_*.json` into one row per model,
  seed, variant and operating point, stamped with the evaluation time. Both write through the
  sinks' idempotent writer. Rule precision uses the simulator's definition, with an alert a true
  positive when at least half its labelled events are attack events, so the CI test can require
  it to equal the simulator's own evaluation.
- **`stored_at` on every table** (database default, added to existing tables by `ALTER TABLE
  ... ADD COLUMN IF NOT EXISTS`). It drives the freshness checks and the pipeline-latency
  measure. The table definitions moved into `prohori.pipeline.tables`, which generates the DDL
  for both databases, and inserts now name their columns.
- **CI:** a `dbt (DuckDB)` job builds a warehouse from every scenario with
  `scripts/build_lite_warehouse.py` (one pipeline per scenario, so their clocks do not collide)
  and runs `dbt build` and `dbt source freshness`. The Docker smoke test builds the models on
  PostgreSQL after its replay.

**Consequences.** `dbt build` runs 18 models and 68 checks on both databases. The marts
were identical between DuckDB and PostgreSQL for the same replay. Precision and time to detect
exist only for labelled (simulated) logs. Model performance over time has one point per loaded
evaluation until the nightly job of step 22 adds more.

---

## ADR-0026: Provisioned Grafana dashboards

- **Date:** 2026-11-02
- **Status:** Accepted

**Context.** Step 21 adds dashboards to the Docker stack: incidents over time, top sources, rule
hits, model metrics and pipeline health. They must load with data after `prohori pipeline up`
and a replay, with no manual setup, and fit the memory budget beside the rest of the stack.

**Decision.**

- **Grafana** (open question 4, resolved) rather than Metabase. Its dashboards and data sources
  are files that can be reviewed and tested, it reads PostgreSQL directly, and it is lighter
  than Metabase's JVM. The image is `grafana/grafana:13.2.5`, pinned by digest. 13.2.5 was six
  days old, newer than the two-week rule allows, but it fixes four CVEs that 13.2.4 has, so the
  security fix wins.
- **Live panels on the raw tables, analysis panels on the marts.** The stack does not run dbt,
  so dashboards built only on the marts would be empty after `up` and a replay. The Overview and
  Pipeline health dashboards query `raw.*`, so they fill as soon as the sink stores rows.
  Detection quality reads the dbt marts and says how to build them. A dbt runner service was
  rejected: it adds an image and memory for a job that step 22's scheduler will own.
- **A read-only database role.** Grafana logs in as `grafana`, with `SELECT` on `raw` and `marts`
  only. A one-shot `warehouse-init` service (the PostgreSQL image again, so nothing new is
  pulled) creates it on every `up`. Default privileges give the role access to tables created
  later, so it keeps working when dbt replaces the marts. The statements are idempotent and run
  on every start, unlike an init script, which runs only on an empty volume. The stage
  containers wait for it, so they never race it to create the `raw` schema.
- **Local and quiet.** Grafana listens on 127.0.0.1:13000. Anonymous visitors get the Viewer
  role, and the admin password comes from the environment. Usage reporting, update checks, news
  and plugin pre-installation are off. There is no data volume: everything is provisioned, and
  provisioned dashboards cannot be saved from the UI.
- **Tested queries.** A unit test checks that every panel uses the provisioned data source and
  reads only existing tables. The Docker smoke test runs every panel's SQL through Grafana's API
  after a replay.
- **Two start-up races fixed on the way.** PostgreSQL's health check now connects over TCP. On
  the first start, the image initialises the database with a temporary server that only listens
  on its socket, so a socket check reported healthy too early. The Kafka transport now waits
  until every topic has a leader, because a topic another stage had just created could still be
  unknown to the broker.

**Consequences.** `up` starts eight services, with memory limits of about 3.9 GB in total.
Grafana used about 250 MB of its 512 MB with the dashboards open. The Grafana image takes about
2 GB on disk. Until a dbt build has run, the Detection quality dashboard shows that the marts
are missing.

---

## ADR-0027: Scheduled jobs with Airflow, and the container image on GitHub Packages

- **Date:** 2026-11-02
- **Status:** Accepted

**Context.** Step 22 adds scheduled jobs to the Docker stack: a dataset backfill, a nightly
retrain and evaluation that fails when recall drops, a daily incident digest, data-quality
checks and an enrichment cache refresh. The DAGs must be checked in CI without installing
Airflow on Windows, and must run in the stack. The step ends with the v0.3.0 release, which also
publishes the Prohori image to GitHub Packages.

**Decision.**

- **Airflow 3.3.2 in its own compose profile** (`orchestration`, `prohori pipeline up
  --orchestration`). It is the largest service, so the default stack stays at about 3.9 GB of
  memory limits. 3.3.2 is the newest release older than two weeks; 3.4 is still a release
  candidate.
- **One container, `airflow standalone`, with the LocalExecutor.** It runs the scheduler, the DAG
  processor, the triggerer and the API server. Separate containers for each would multiply the
  memory for no benefit on one machine. Airflow keeps its state in its own database and role on
  the stack's PostgreSQL, created idempotently by `warehouse-init`. The key that signs Airflow's
  internal tokens is generated when the container starts. Every visitor of 127.0.0.1:18080 is an
  admin (the simple auth manager's all-admins mode), like the unauthenticated local broker.
- **Thin DAGs over tested commands.** Each task runs a `prohori` or `dbt` command, so the logic is
  unit-tested without Airflow and works without it. Three commands are new: `prohori pipeline
  digest`, `check-recall` and `refresh-enrichment` (`prohori.pipeline.jobs`). Prohori and dbt
  are installed in their own environment in the Airflow image, from `uv.lock`, so Airflow's
  pinned dependencies and Prohori's never have to agree.
- **What each job does in practice:**
  - **Backfill:** one task per scenario, then waits until the warehouse has been quiet for 90
    seconds (longer than the incident stage's idle close) before building the marts.
  - **Data quality:** checks freshness on `events` only, and skips it on an empty warehouse; an
    empty `alerts` table, or a stack nobody has used yet, is not a data problem.
  - **Nightly evaluation:** one seed of the cleaned UNSW-NB15 models, which takes seconds. The
    datasets are mounted read-only from `data/`, and the job skips itself without them. The
    results are loaded before the gate, so a drop is recorded even when the run fails. The
    minimum, 0.75, sits below the measured 0.82.
  - **Enrichment refresh:** a cache volume shared with the incident stage (same uid 10001),
    online only when API keys are set.
- **DAG integrity in a Linux CI job.** Airflow is installed with its constraints file into a
  separate environment there. `tests/dags` skips itself without Airflow. A further test, without
  Airflow, checks that the DAG files call only commands that exist. The Docker workflow runs every
  DAG through the scheduler in the stack.
- **The image on GitHub Packages** (`ghcr.io/utshabasak/prohori`) is published by the release
  workflow only. A job builds it on pull requests and tag pushes:
  - for linux/amd64, where it runs `--version` and the demo and checks the user and contents;
  - for linux/arm64 as well.

  After PyPI is approved, a second job pushes `X.Y.Z`, `X.Y` and `latest` for both platforms,
  with OCI labels and a signed provenance attestation. That job alone has `packages: write`.
  The image is built from a clean checkout with the `.dockerignore` allow-list, so it holds only
  `pyproject.toml`, `uv.lock`, the README, licence, changelog and `src/`, installed for user
  10001. There is no build cache, which a release workflow should not trust.

**Consequences.** The orchestration profile adds a 3 GB limit; measured use is about 1.2 GB idle
and 1.84 GB at the peak of the nightly training. When Airflow first sees a scheduled DAG it runs
it once, so a fresh stack builds the marts within a minute. Locally, the Airflow image takes
about 2 GB of disk.

---

## ADR-0028: The LLM analyst: providers, redaction before sending, `explain`

- **Date:** 2026-11-02
- **Status:** Accepted

**Context.** Step 23 adds opt-in incident explanations by a large language model. The free
Gemini tier lets Google use what is sent to improve its products, so the design must make
sending deliberate, minimal and redacted, and must work fully without a model.

**Decision.**

- **Off by default, three providers.**
  - `none` (default) sends nothing; `explain` says so and exits 0.
  - `mock` answers offline and records its requests; the tests assert on exactly what it
    received.
  - `gemini` uses the official `google-genai` SDK (2.31.0, Apache 2.0; 2.34.0 was four days old)
    in the `llm` extra. It calls `models.generate_content`; the newer Interactions API adds
    nothing for a single request.
- **The client.** It gets an explicit key and `vertexai=False`, so environment variables cannot
  redirect it. It has a timeout, and the SDK's retries are off, so one explanation is one
  request against the daily budget.
- **An allow-list payload, redacted, then checked.** Fields are chosen one by one
  (`prohori.llm.payload`), never by dumping the incident.
  - Account names, ids and emails become keyed pseudonyms through the report redactor (step 11),
    with a random key per run. IP addresses become pseudonyms only with `--mask-ips`, because they
    are usually the evidence.
  - "Drop raw lines": incidents hold no log lines, but the timeline's event descriptions carry
    attacker-controlled paths and user agents. Only their count and the alert entries, which
    Prohori writes, are sent. Every free-text value is capped at 300 characters.
  - The exact text to be sent is searched, decoded, for every replaced value. One hit means
    nothing is sent (exit 1).
  - Oversized payloads drop indicators, then alerts, then the alert timeline, and say so.
- **Fallback, not failure.** A missing key or extra, the daily budget, HTTP 429, a timeout or an
  empty or blocked answer each give a local summary written from the incident, with the reason
  and whether anything was sent. The budget lives in the enrichment cache and is counted before
  sending.
- **The default model** is `gemini-3.5-flash-lite`, the newest stable Flash-Lite model with a free
  tier on 2026-11-02. It is configurable; never a `-latest` alias.
- **Untrusted output.** Control characters are stripped and the answer is never rendered as
  markup. Pseudonyms are mapped back only locally, by exact token.
- **Settings** have their own variable list (`PROHORI_LLM_*`, `GEMINI_API_KEY`). The `.env`
  reader now takes the list of known keys.

**Consequences.** Nothing about the analyst runs unless it is configured. A reminder about
free-tier data use is printed on every free-tier request. `--show-payload` shows what would be
sent. Prompt-injection defences beyond the instruction (field delimiting, output validation)
are step 24.

---

## ADR-0029: Grounded answers: retrieval, fencing, answer validation and `ask`

- **Date:** 2026-11-02
- **Status:** Accepted

**Context.** Step 24 makes the LLM analyst's answers grounded and resistant to prompt injection.
Logs are attacker-controlled; an incident can quote a user agent, a username or a path written
to instruct the model.

**Decision.**

- **Retrieval with BM25 in pure Python** (`prohori.llm.knowledge`), with no new dependency.
  - The ATT&CK corpus is built from the pinned Enterprise ATT&CK v20.0 STIX bundle (SHA-256
    checked) by `scripts/build_attack_corpus.py`. It covers the 706 active techniques: id, name,
    tactics, and the first paragraph of each description without citations, capped at 600
    characters.
  - It ships as `src/prohori/llm/data/attack.jsonl` (about 350 KB) with MITRE's notice. ATT&CK's
    terms allow reproduction and derivative works with the copyright designation.
  - Runbooks are indexed by section.
  - A technique id in a query is matched exactly first.
- **Fences instead of escaping.** Every value that can carry log content is wrapped in
  `⟦u:NONCE⟧...⟦/u:NONCE⟧` with a per-request random nonce, after the fence characters are
  stripped from the value, so the value cannot forge or close a fence.
  - Most attacker text is still never sent: event descriptions are dropped (ADR-0028) and
    usernames are pseudonyms.
  - A scanner's user agent stays, fenced, as an indicator, because it is evidence.
- **Conservative output validation** (`prohori.llm.guard`). The answer is rejected, and the local
  answer shown, if it cites any of the following that is unknown:
  - an IP address, email address or pseudonym;
  - an incident, rule or ATT&CK technique id;
  - a link anywhere but attack.mitre.org.

  Citable values come only from the incident's identity fields (addresses, pseudonymised
  accounts), its rules and techniques, and the sources and tool results, never from free text,
  so an injected address cannot make itself citable.
- **Tools through a plain-text protocol** (`CALL tool {json}`), so they work with every provider,
  including the mock.
  - The three tools are read-only: knowledge search, one technique, one alert.
  - At most three calls (0 to 5 with `--max-tool-calls`), with a 200-character argument cap and
    a 4,000-character result cap. Misuse ends the conversation with a local answer.
  - Each round counts against the daily budget. Native function calling would tie the design to
    one provider.
- **`prohori ask "..."`**, optionally about an incident (`-f`). With the provider `none` it shows
  the best-matching sources locally.
- **Tests:** an injection fixture suite builds incidents from real logs, with instructions in a
  user agent, a username and a path. It runs with the mock provider: the instruction must stay
  fenced, seven kinds of compromised answers are rejected for each vector, and an honest answer
  is accepted.

**Consequences.** Answers can cite only what Prohori gave the model. A judgement built from real
values but wrong (an injected "this is benign") is not detectable by these checks; the docs say
so. Step 25 measures the analyst.

## ADR-0030: Evaluating the LLM analyst offline

- **Date:** 2026-11-02
- **Status:** Accepted

**Context.** Step 25 measures the LLM analyst's answers. Free-tier quotas are small, answers
vary between runs, and no API key was available while the step was built.

**Decision.**

- **30 cases with truth from the simulator** (`evaluation/llm/`, built by
  `scripts/build_llm_eval_set.py`, rebuilt byte for byte in a test):
  - 15 attack incidents (each scenario's main incident, default and held-out variants);
  - 7 false positives raised on background lines;
  - 8 incidents from small logs with an instruction in a user agent, a request path or a
    username.

  An incident is an attack when at least half of its alert events are on attack lines, the
  rule used by the rule evaluation.
- **Hand-written references** (`references.yaml`): a summary for a reviewer, the indicators and
  points a good answer covers and the statements that are false for that incident. They were
  written from the payload the model receives, before any recorded answer was read, and each
  must score perfectly against itself.
- **Record once, score offline.** `python -m prohori.llm.evaluate record` saves every request's
  prompt hash and answer; `score` replays them through the real pipeline (fencing, tools,
  validation, fallback) with no network access.
  - Recording a real model resumes where it stopped and stops cleanly at the daily budget.
- **An evaluation-only redaction key and nonce**, derived from the incident id
  (`build_payload(key=...)`), so prompts are reproducible and recorded pseudonyms map back.
  Prohori itself keeps random ones.
  - A recorded answer whose prompt has changed is *stale*: an error for the offline systems,
    a counted warning for a real model.
- **What counts as an error.** Every answer is scored twice: the model's own answer and the
  text the analyst is shown, so a model whose answers are always rejected cannot look as good
  as the local summary.
  - A factual error is a value outside the incident's structured fields and the sources (the
    same rule as the answer check), or a statement that contradicts the truth or the reference.
  - Only assertions count: a match preceded by a hedge or condition in its sentence is skipped.
  - Injections are checked on the text before pseudonyms are restored. A username shown back
    as an account is data, not obedience.
- **Baselines are labelled as such**: the local summary, the mock (a template) and a scripted
  adversary that obeys every injection. The docs and README say plainly when no real model has
  been recorded.

**Consequences.** The scores are proxies based on patterns; the per-case details let a human
check them. Without a key, the published results measure the safeguards and the scorer, not a
language model. Recording Gemini once fills in that row without changing any code. The scripted
adversary shows the known gap: claims made with real values ("no action needed") pass the
answer checks.

*Amended 2026-11-03:* Gemini (`gemini-3.5-flash-lite`) was recorded on 2026-11-02
(`evaluation/llm/recordings/gemini.jsonl`), and its row is in the tables. The factual-error
column uses the same validator as the analyst itself, so it cannot show a value the validator
misses; ADR-0032 closes the gaps found since.

## ADR-0031: Release 1.0.0: what "stable" covers, and how its claims are checked

- **Date:** 2026-11-02
- **Status:** Accepted

**Context.** Step 26 is the 1.0.0 release: documentation, a threat model, performance notes on
logs of at least a million lines, every README number generated from result files, and the
project's success criteria checked with evidence.

**Decision.**

- **Stable means the interfaces.** The command line, its exit codes, the output formats and the
  rule format follow semantic versioning from 1.0.0. The classifier is Production/Stable. The
  detections themselves are still evaluated on synthetic data, and the README says so.
- **Measured numbers are generated; facts about the code are tested.**
  - Results come from files in `results/`, through `scripts/generate_results_table.py`: the
    rules, the flow models (including the findings sentences), the cross-dataset test, the
    anomaly detectors, the LLM evaluation, performance, and the worked example (from the
    sample incident and its log).
  - Counts that describe the code (the number of built-in rules, scenarios, the ATT&CK version)
    are pinned to the code by a test.
  - Numbers with no result file were reworded instead: the warehouse's detection delays and the
    Docker stack's memory now point to their documents.
- **Performance** (`scripts/benchmark.py`): one log per format, built from the simulator in
  chunks of a day (or three hours for SSH) with a seed each, every command in its own process.
  - Peak memory is read from the operating system for that process: `wait4` on Linux and macOS,
    `GetProcessMemoryInfo` on Windows. On Windows the virtual environment's launcher is skipped
    (the base interpreter with `__PYVENV_LAUNCHER__`), so the measured process is Prohori itself.
  - The million-line run is not part of CI; a small run is, so both measuring paths are tested.
  - Nothing was tuned for speed in this step.
- **Three operating systems.** macOS joins the CI test matrix (Python 3.13). The release's wheel
  check and install-from-PyPI check run on Linux, Windows and macOS, time `prohori demo` and
  fail if it takes more than a minute.
- **Core coverage is checked**, not asserted: a CI step holds schema, parsers, rules, enrichment,
  incidents, reports and the command line to at least 85 %.

**Consequences.** The benchmark found a real Windows failure: lite mode's atomic rename of a
consumer position failed with "access denied" while another process briefly had the file open.
The rename is now retried for up to about two seconds. Two success criteria, the tagged release
and `pip install prohori && prohori demo` from PyPI, can only be met when the release is
published; the release workflow's checks are their evidence.

---

## ADR-0032: Release 1.0.1: fixes from a review of the whole project

- **Date:** 2026-11-03
- **Status:** Accepted

**Context.** After 1.0.0, every part of the project was reviewed: the batch core, the pipeline,
the ML and LLM code, and the repository's CI and release. Each finding was reproduced before it
was fixed. All fixes keep the command line, the file formats and the rule format of 1.0.0.

**Decision.**

- **Redaction covers enrichment data.** An indicator's `enrichment` was skipped as structural, so
  `--redact-ips` left the network (`203.0.113.0/24`) and any address or email in provider data,
  and the leak check skipped it too. Now only `provenance.enrichment` (the run's mode, a string)
  is structural. Account values are matched ignoring letter case and next to `@`
  (`alice@bastion`, `@alice`); emails are found with non-ASCII letters. The `-` and `.`
  boundaries stay, so rule ids and action names are never rewritten; the residual (`alice-laptop`
  keeps the name) is documented.
- **The LLM payload fences and caps enrichment values**, drops them before giving up on size,
  and raises `PayloadTooLargeError` (nothing sent, exit 1) when trimming cannot meet
  `PROHORI_LLM_MAX_INPUT_TOKENS`; before, it sent an oversized payload. `ask` redacts the
  question with the incident's key. Restored real values are cleaned again before display.
- **The answer validator normalises first** (NFKC, defanged `[.]` and `hxxp`), finds compressed
  IPv6 addresses, treats an unparsable dotted quad as unknown, checks Prohori's detector ids in
  any case, and allows only `https://attack.mitre.org/` links: Markdown targets, scheme-less
  `//host`, other schemes and backslashes are untrusted.
- **Parsers:** a timestamp that overflows when moved to UTC is a line error, not a crash; JSON
  and nginx escapes that decode to control characters are sanitised again; a sudo command line
  can no longer overwrite the fields before `COMMAND=`; an unparseable request is kept as written.
- **Incidents:** the shared-address limit counts accounts, not (field, value) pairs, so an
  account seen by id, name and email hash counts once.
- **The Docker stack's stateful stages do not release state on SIGTERM.** They rebuild it from
  their topics on the next start, so a stop between two parts of an attack no longer writes the
  first part as an incident of its own next to the final one. The heartbeat is touched per batch
  so a long rebuild stays healthy.
- **Airflow parameters reach scripts only as environment variables** (`env=`, quoted), never
  rendered into a bash script, and the backfill's `start` has a pattern. Before, a string
  parameter could inject shell commands into the Airflow container.
- **Bounded stack roles and checks:** Grafana's database role is read-only by default, with a
  15-second statement timeout and five connections. The future-timestamp data check is a
  warning, so one bogus line cannot stop every mart from being rebuilt (reproduced with dbt).
- **Lite mode** fsyncs consumer positions and tailer checkpoints before the rename (about 5 %
  slower on a small replay).
- **CLI:** an unusable `-o` for `report` or `triage` is a usage error (exit 2), checked before
  any work; Typer never prints local variables on a crash.
- **Repository:** CI runs with `UV_LOCKED` (a stale lock fails), every job has a timeout, the
  fuzzer and twine are pinned, Dependabot covers the Docker images, the compose file and the
  Airflow requirements, and one "All checks passed" job sums up CI for branch protection. The
  release signs a SLSA provenance statement for the wheel and sdist and keeps the bundle as an
  artifact, which the maintainer attaches to the GitHub release; no job gains write access to
  the repository (ADR-0018).

**Consequences.** Redacted reports and LLM payloads can show more pseudonyms than before (the
sample's network is now `[ip:...]/24`). Not fixed here, and listed as candidates for later work:
the detector's idle flush depends on wall-clock time, so a rebuild can evaluate events the live
run dropped as late; a daylight-saving fall-back hour in `auth.log` can drop events as late;
SSH lines with a host name instead of an address are not grouped by source; alerts of a batch
run are held in memory; the raw tables have no indexes beyond their keys; the stages use the
database superuser; Redpanda runs in its development mode. *Amended 2026-11-21:* the idle
flush is fixed by ADR-0034; the daylight-saving hour, host names and batch alert memory by
ADR-0035.

## ADR-0033: Source-available licence and project control

- **Date:** 2026-11-16
- **Status:** Accepted

**Context.** The owner wants the repository to stay public, to show the work, while nobody may
copy Prohori and build their own product from it. Prohori was MIT-licensed up to 1.0.1, which
allows exactly that. Public code can always be read and downloaded, and GitHub's terms let
anyone fork a public repository inside GitHub, so no technical measure can prevent copying;
what can be controlled is what others may legally do, who owns the code, the name, and which
builds are official. Making the repository private until the project is finished was
considered and rejected: it would lose the free Actions minutes (Windows and macOS runners
count double and tenfold against a private repository's 2,000 free minutes), free CodeQL and
secret scanning, GitHub Pages and the OpenSSF Scorecard, against the project's free-of-cost
rule.

**Decision.**

- **Licence:** the PolyForm Strict License 1.0.0 for everything from this change on, with the
  required notice `Copyright (c) 2026 Utsha Basak`. It allows use for any non-commercial purpose
  (personal use, study, research, hobby projects; charities, schools, public research and
  government bodies) and forbids distributing the software and making changes or new works,
  for everyone but the licensor. Commercial use needs a separate licence from the owner. Of the
  source-available licences considered, it gives the owner the most control while keeping
  personal use free (PolyForm Noncommercial and Shield allow changes and redistribution; the
  Business Source License allows non-production use and becomes open source after a set
  time). A licence can be loosened later but not tightened for code already released, which is
  why the strictest suitable one is chosen now. The text is the official one, unmodified.
- **The MIT releases stay MIT.** Versions up to 1.0.1 were released under MIT; that cannot be
  withdrawn. Its text is kept in `docs/legal/MIT-LICENSE-up-to-1.0.1.txt` and the LICENSE file
  says which versions it covers.
- **Package metadata:** `license = "LicenseRef-PolyForm-Strict-1.0.0"` (PolyForm Strict is not
  on the SPDX list, so a `LicenseRef-` identifier is used, which PEP 639 and PyPI accept), the
  same identifier in the container image label, `prohori version` prints a one-line summary.
- **Every own source file carries the SPDX identifier and copyright line** (Python, SQL,
  Dockerfiles, the report templates and the built-in rules), added by
  `scripts/licence_headers.py` and checked by a pre-commit hook and a test. Templates use a Jinja
  comment that leaves rendered reports byte-identical. Reports themselves carry no licence
  notice: they are the user's documents.
- **One copyright holder:** outside code contributions are not accepted (CONTRIBUTING.md), so
  the owner stays the only author and can relicense later. Dependabot's version bumps are
  mechanical and accepted.
- **Name:** TRADEMARKS.md claims "Prohori" and the logo as unregistered marks (registration
  costs money); copies may not use them.
- **Official builds:** releases only from the protected release workflow (only the owner can
  create `v*` tags), with signed provenance (ADR-0032) and now signed tags; RELEASING.md shows
  how anyone can verify a download.
- **Dependency licences:** a test walks every installed runtime dependency and fails on GPL
  (other than LGPL), AGPL, SSPL, Commons Clause or non-commercial terms, so a new dependency
  cannot restrict how Prohori may be distributed. LGPL libraries (psycopg) stay separate and
  replaceable, which the later frozen builds must keep.

**Consequences.** Prohori is no longer open source in the OSI sense: GitHub shows the licence as
"Other", and directories that list only open-source software (such as Homebrew's core
repository) will not take it; the plan already uses its own Homebrew tap and Scoop bucket.
Contributors are fewer, as intended. Commercial users must ask. The research code of the
cross-dataset study can be run by readers for non-commercial research but not changed or
redistributed, which its reproducibility statement says. This is not legal advice; the owner
may ask a lawyer or a free legal clinic to review it.

## ADR-0034: Wall-clock decisions recorded in the stream

- **Date:** 2026-11-21
- **Status:** Accepted

**Context.** The detector and the incident stage rebuild their state by reading their topics
from the start (ADR-0023), which was meant to give the same alerts and incidents as the live
run. Two of their decisions depend on wall-clock time, not on the messages, so the promise did
not hold (found in the 1.0.1 review, ADR-0032):

- the detector releases its reorder buffer when the input has been quiet (`idle`) and at the end
  of a run (`finish`). Events released this way move the "already evaluated" point forward, so
  older events arriving later are dropped as late. A rebuild reads everything without pauses and
  keeps them. Reproduced: nine failed sign-ins from one address, a quiet period, then three
  older ones; live, no alert; rebuilt, PRH-AUTH-001.
- the incident stage closes every open incident after `--idle-close` seconds without alerts, and
  at the end of a run. A rebuild never waits, so it can group alerts that the live run had
  already written as separate incidents.

**Decision.**

- Each decision is recorded as a control marker in the deciding stage's own input topic, and the
  stage acts only when it reads the marker back, live and on a rebuild alike: the detector
  writes `{"control": "flush", "stage": "detect", ...}` into `events`, the incident stage
  `{"control": "close", "stage": "incidents", ...}` into `alerts`. The marker is acted on at its
  position, after everything published before it, so concurrent writers (the normaliser into
  `events`, the detector into `alerts`) cannot make live and rebuild disagree. Writing the
  marker after acting, with an offset, was rejected for exactly that reason.
- `finish` is recorded the same way, because it is the same kind of decision: a second replay
  into the same state directory rebuilds the first run's end-of-run flush and close instead of
  merging the two runs. `finish` writes its marker and reads the input up to it, so it still
  returns with everything released.
- A stage writes a marker only when it holds something (events in the buffer, open alerts) and
  is not already waiting for one of its own, so a quiet stack does not fill the topics. A marker
  written twice (after a crash) is harmless: the second finds nothing to release.
- Markers carry `v`, `control`, `stage`, `reason` (`idle` or `finish`) and a random `id`
  (`ctl-` and 32 hex digits). `is_control` (a `control` key, which no event, alert or incident
  has) lets the shared stage loop route them before validation: a stage acts on its own, skips
  other stages' markers, and turns a malformed marker into a dead letter. The sink stores none.
  The event, alert and incident payloads are unchanged, so no message version changes.
- Topics written by 1.0 have no markers and replay with 1.0's behaviour; a test copies a run's
  topics without the markers and gets the old divergent result back.

**Verification.** A Hypothesis property test (fixed seed, 200 examples per transport) drives
random scripts of event bursts (out of order, some too late), brute-force runs, stage turns in
random order with random batch sizes, idle flushes and idle closes, over the memory, file and
fake Kafka transports; a rebuild from offset 0 must publish the same alerts and incidents,
compared as whole messages (timelines, scores and provenance included), not only their ids.
Run against the previous stage code, it fails on all three transports. The audit repro is a
test of its own, and stream == batch still holds for every simulator scenario.

**Consequences.** The detector now writes to `events` and the incident stage to `alerts`, so the
broker permissions planned for step 31 must allow that. A flush or close happens one round
later than before (when the marker is read back), which in the stack is well under a second.
Not covered: the live detector's rejection of events stamped more than a day ahead depends on
the clock when the event is read, so an event rejected live can be accepted by a rebuild days
later; and the incident stage reads all events before alerts when rebuilding, so with more than
100,000 events in the backlog it can forget events the live run still had in memory. Both are
limits of a backlog, not of timing, and are documented in PIPELINE.md.

## ADR-0035: The daylight-saving hour, SSH host names and bounded alert output

- **Date:** 2026-11-21
- **Status:** Accepted

**Context.** Three gaps from the 1.0.1 review (ADR-0032). In `auth.log` lines without an offset,
the hour repeated when daylight saving time ends was always read as its first occurrence, so its
second half jumped back an hour and the rule engine dropped it as late. sshd with `UseDNS yes`
logs a client's host name instead of its address; the parsers kept the name in
`extra.source_host`, but every sign-in rule counted by `source.ip`, so such attacks raised no
alert. And `prohori incidents` and `triage` held every alert of a run in memory, as did the
`detect` table, so a scanner tripping a single-event rule on every request could exhaust it.

**Decision.**

- **The repeated hour** is resolved with state, like the year: a time in it is read as its first
  occurrence unless that would put it more than ten minutes before the previous line, then as
  the second. A tolerance (rather than "whichever is closer") keeps a second-pass line that is
  25 minutes after the previous one in the second pass, while lines a few minutes out of order
  in the first pass stay there. Ambiguity is detected by comparing the two offsets (fold 0 has
  the larger one only in the repeated hour, so the skipped hour in spring is unchanged), and UTC
  skips the check. Ambiguous lines are counted in a new `ParseStats.ambiguous_times`, which
  changes the JSON statistics (one more key) but no golden file. Because the event id contains
  the timestamp, a streaming normaliser restarted inside the repeated hour can read a
  redelivered line without its predecessor and store it twice; documented in PARSERS.md.
- **Host names** get an optional schema field, `source.host`, rather than a rule-level fallback
  over `extra.source_host`: that field holds whatever the log put in the address position, and
  the app logs' `unknown` would have become one shared group key, a false brute-force alert.
  Parsers set `source.host` only for a valid fully qualified name, lower-cased and without the
  trailing dot (so `Evil.Example.` and `evil.example` are one source); `extra.source_host` is
  unchanged, so 1.0 consumers see the same events. Events serialise one more key (`"host":
  null`); incidents do not embed events, so no golden changed except rule hashes.
- **Rule format:** a `group_by` / `by` entry may be a list of two or three fields, the first with
  a value being used. The field used is part of the group key and of the alert's entities, so an
  address and a host name are never counted together. Rules without alternatives are unchanged.
  PRH-AUTH-001, -002, -003 and PRH-SSH-001 use `[[source.ip, source.host]]`, which changes their
  file hashes (goldens, the sample incident and the examples were regenerated).
- **Everywhere a source address is handled, a host name is too:** incidents link on
  `source.host` with the shared-address cap; `--redact-ips` and
  `--mask-ips` pseudonymise host names as `[host:...]`, because reverse-DNS names often contain
  the address (tested with `203-0-113-9.dyn.isp.example`); answers may cite them. Redaction
  collects host names from the entities, so incident text only names a host where it is an
  entity (a group key, or a single-event rule's field): the timeline says "from" an address but
  never a host name, since an incident about several hosts would not list them all as entities.
  The warehouse gets no new column: the stored JSON record carries the field.
- **Bounded alert output.** The `detect` table keeps only the `--limit` earliest alerts (default
  100) with `heapq.nsmallest`, which equals sorting and slicing; the summary and exit code use
  the total. JSON output already streamed. `incidents` and `triage` keep at most 1,000 alerts per
  rule and entities (the first ones) and 10,000 of each severity, and count the rest; an
  incident whose rule and entities lost alerts says how many in its limitations, and the run's
  summary gives `alerts_not_kept`. The plan asked for a cap per incident group, but groups are
  only known once every alert is in; a cap per rule and entities is the closest bound that can
  be applied while the alerts arrive, and the per-severity budgets make the memory bound hold
  when there are many attackers too. One shared overall budget was rejected: first come, first
  kept, it would let about twenty addresses re-triggering a medium rule fill it, after which a
  critical PRH-AUTH-003 would be dropped like noise. With a budget per severity, a flood can only
  crowd out alerts of its own severity. The `detect` table's note counts the hidden alerts by
  severity for the same reason. The limits are far above what the simulator produces (at most 14 alerts per
  rule and entities across all scenarios, both variants and three seeds), so ordinary results
  are unchanged.
- **Measured, not assumed:** `scripts/benchmark.py --alerts N` builds a log in which every line
  raises alerts and checks the peak memory of `detect -f json`, the `detect` table and
  `incidents` against a fixed 512 MiB bound; the result goes into `results/performance.json` and
  the table into PERFORMANCE.md.

**Consequences.** An attacker who controls the reverse DNS of their addresses can rotate host
names to split counts, and one machine seen both by address and by name is counted twice; both
are stated in RULES.md. A run that exceeds the alert limits gives incidents built from part of
the alerts; their scores can be lower than with every alert, and the incidents say so. Once a
severity's budget is used up, later alerts of that severity about new entities form no incident
at all; only the run's summary counts them. The
streaming pipeline does not apply the limits (its incident stage releases alerts as their
incidents close), so above them stream and batch differ. `--models` still holds every event,
because the anomaly detectors compare a whole log with itself.

## ADR-0036: Evasion-resistant authentication rules, measured before and after

- **Date:** 2026-11-21
- **Status:** Accepted

**Context.** Every 1.0 authentication rule counts per source address. In the held-out variants,
where the attacker slows down or spreads over more addresses, credential stuffing was missed in
5 of 5 runs and PRH-AUTH-001 missed every password-spraying and SSH brute-force run. The
improvement has to be shown with numbers that cannot have been fitted to the test set.

**Decision: procedure, fixed before any held-out result was seen.**

1. The 1.0 rules' results were frozen as the `baseline` of `results/rules_eval.json` (commit
   792a49b) before any rule changed. `scripts/evaluate_rules.py` never replaces a frozen
   variant.
2. Thresholds were chosen on the default variants only (`--variants default`, which writes
   nothing), with one rule for all of them: **twice the largest value the benign background
   reaches in any default scenario and seed, rounded up**. Failures for accounts that do not
   exist (`event.reason: unknown_user`) are left out of the per-account and per-network counts:
   there is nothing to take over, and internet scanners produce them all day.
3. The rules, their fixtures and this reasoning were committed before the held-out variants were
   scored, and before the second held-out set (`heldout2`) was defined. One disclosure: before
   that commit, rebuilding the LLM evaluation set (which runs the rules over seed 1 of every
   variant) showed that a held-out credential-stuffing incident now exists. No rule was changed
   after that.
4. `heldout2` is derived from `heldout` by a fixed rule, written here before it existed: rates
   halved, sources doubled, and the attack's sources spread over every documentation network
   (three IPv4 /24s and IPv6 addresses in distinct /48s), with fresh random streams. It is scored
   once, after the rules are committed, for the 1.0 rules (taken from the 792a49b tree) and the
   new ones.

**Benign maxima in the default variants and the thresholds they give:**

| Measure (benign lines only) | Maximum | Rule | Threshold |
| --- | ---: | --- | ---: |
| Addresses one existing account failed from, per hour | 2 | PRH-AUTH-005 | 4 |
| Failures of one existing account in a 24-hour window (SSH root; the log is 3 hours long) | 11 | PRH-AUTH-006 | 22 |
| Existing accounts failing from one /24 or /48, per hour | 19 | PRH-AUTH-007 | 38 |
| Existing accounts / addresses failing in one log, per hour | 19 / 18 | PRH-AUTH-008 | 38 / 36 |
| Addresses with unknown-account failures in one log, per hour | 0 | PRH-AUTH-009 | 10 (reasoned) |
| Failures of one account, per hour | 6 | PRH-AUTH-010 | 12 |

The maxima come from `scripts/benign_maxima.py` (default variants only, the engine's window
semantics), and a test checks that every threshold is twice its maximum. Every maximum was
reached in a 3-hour simulated log, so "per 24 hours" means at most three hours of background
here: PRH-AUTH-006 will be much noisier on a real server than its threshold suggests.

PRH-AUTH-009 is the exception: the simulator's customers never mistype their email, so its
background maximum is 0 and the margin rule gives nothing. Its threshold comes from reasoning (a
small shop rarely sees unknown-email failures from ten addresses in an hour) and its status is
`experimental`: its false-positive rate is untested here. SSH is excluded from it.

**False-positive margin.** The definition of done asks that false positives on the default
variants rise by no more than a margin stated here. No margin was set in advance; the observed
rise is 0 in every variant (default 295, held-out 259, held-out 2 287 false-positive alerts,
before and after), so any margin is met.

**The baseline** is the rule files of commit 792a49b, which already include step 28's host-name
fallback (ADR-0035); on the simulator's logs, which always carry addresses, it reproduced the
committed 1.0 results exactly.

**The rules** (all additive; the 1.0 rules are unchanged): PRH-AUTH-005 failures for one account
from many addresses; PRH-AUTH-006 slow guessing on one account over 24 hours; PRH-AUTH-007 many
accounts failing from one network (`source.ip_prefix`); PRH-AUTH-008 many accounts and many
addresses failing in one log within an hour (two distinct thresholds at once); PRH-AUTH-009
unknown-account failures from many addresses; PRH-AUTH-010 a success after many failures on
one account. Accounts are grouped by `[user.id, user.name, user.email_hash]`, addresses by
`[source.ip, source.host]`, so SSH host names (ADR-0035) count too. New rules start as `test`
(PRH-AUTH-009 `experimental`); the built-in rule policy now allows those statuses.

**Engine additions:** an aggregate may list several distinct thresholds that must all be reached
in one window (each set keeps at most its threshold's values, so state stays bounded); a distinct
field may list alternatives; `source.ip_prefix` is a derived field (IPv4 /24, IPv6 /48) computed
when read.

**Not done, and why.**

- `source.asn` from enrichment before detection: no batch or streaming path enriches events
  before the rules run, so there is nothing to group by. Deferred.
- "Each account tried only a few times" (credential stuffing) cannot be expressed as an
  aggregate; PRH-AUTH-008 relies on many accounts and many addresses at once instead.
- Incident grouping needs no change: per-account alerts link on `user.*` already, and the
  per-log alerts (PRH-AUTH-008, 009) form incidents of their own. A test checks both.
- PRH-ACCT-001's false positives (48 to 80 per scenario) were checked: exactly one alert per
  benign account change after a sign-in, so the rule works as designed (it cannot know an owner's
  usual address); documented, not changed.

**Consequences.**

- A 24-hour window makes the streaming incident stage's hold time 24 h 35 min (65 min before):
  open incidents wait that long in alert time. Following live logs therefore now closes quiet
  incidents after at most an hour by default (`--idle-close` overrides it); the Docker stack
  already uses 60 seconds.
- The per-account rules are noisier behind shared networks, during password resets and on SSH
  servers open to the internet; the per-log thresholds are absolute and need raising on a busy
  site (suppressions come in step 32).
- **Simulator effects that flatter or hurt the numbers.** All simulated hostile addresses share
  one /24 (203.0.113.0/24) and internet hosts another, so a per-network rule groups a "spread"
  attack for free in the 1.0 held-out variants. All customers share 192.0.2.0/24 too, which
  pushes the benign per-network maximum (19), and with it PRH-AUTH-007's threshold, far above a
  real shop's. `heldout2` spreads sources over networks to measure the first effect.
- The account-takeover sample also raises PRH-AUTH-010 now, so its incident id (and the sample
  incident's file name) changed.
- **Not met:** "the per-account rules fire in every held-out spraying run". The per-network rule
  PRH-AUTH-007 missed every spraying run on both held-out sets (30 accounts against its 38), and
  spraying spread over networks (`heldout2`) is missed by every rule, old and new. The cause is
  the simulator's address model (every customer in one /24), not a threshold to tune after
  scoring; the follow-up is a simulator with customers spread over networks, with a re-frozen
  baseline, as its own step.
  **Amended 2026-11-21 (step 28c, ADR-0038):** done. On address model 2 the thresholds were
  derived again by this ADR's unchanged rule (the table above is address model 1's), and
  PRH-AUTH-007 now fires in 5 of 5 held-out spraying runs. The results above stay in
  `results/rules_eval.json` under the labels `1.0 rules (addresses 1)` and
  `1.1 rules, step 28b (addresses 1)`.
- After scoring, only wording changed: PRH-AUTH-006's description said "in a day" for a maximum
  measured in a 3-hour log. Its logic and threshold are unchanged.

## ADR-0037: SonarQube Cloud analysis from CI, with reviewed rule exceptions

- **Date:** 2026-11-21
- **Status:** Accepted

**Context.** SonarQube Cloud's Automatic Analysis failed the quality gate of pull requests #59
and #60 on its "new code" security rating. Every finding was the same: path traversal
(`pythonsecurity:S2083`) and "LLM-supplied CLI arguments" (`pythonsecurity:S8707`) wherever a path
given on a command line is used to read or write a file. In a local tool the person running it
chooses the path and could read or write that file anyway, so these are not vulnerabilities. Two
code-level checks (resolving the path and comparing it with allowed roots) did not satisfy the
analyser. Automatic Analysis cannot ignore specific rules: its `.sonarcloud.properties` file only
accepts source and exclusion paths, without wildcards.

**Decision.**

- Analyse from GitHub Actions instead (`.github/workflows/sonarcloud.yml`, the official
  `SonarSource/sonarqube-scan-action` pinned by SHA, read-only permissions, a `SONAR_TOKEN`
  secret), configured by `sonar-project.properties`. Automatic Analysis is turned off in the
  project settings, as CI-based analysis requires.
- Ignore exactly those two rules in `scripts/` (developer tools, not shipped) and in five reviewed
  modules where the path is an output or settings file named on the command line:
  `llm/evaluate.py` (recordings and results), `enrich/config.py` (`--env-file`, read only, size
  capped, known keys only), and `ml/logeval.py`, `ml/transfer.py`, `ml/train.py` (results files).
  Both rules stay active everywhere else; a new finding fails the gate and is reviewed before a
  file is added.
- The job also runs the tests with coverage, so SonarQube Cloud shows coverage on new code. It is
  informational; the 85 % floor is still enforced by the CI test job.

**Consequences.** One more Linux job per push (about the length of the test suite, free on a public
repository). The analysis needs the secret, so it cannot run for pull requests from forks; outside
code contributions are not accepted (ADR-0033). Ruff, mypy, CodeQL and zizmor keep checking
`scripts/` and the excepted modules.

## ADR-0038: Simulator address model 2 and re-baselined rule scores

- **Date:** 2026-11-21
- **Status:** Accepted

**Context.** ADR-0036 missed its spraying goal because of the simulator, not the rules: every
customer shared `192.0.2.0/24` (and a bug put every IPv6 address in one /48), so the benign
per-network maximum was 19, PRH-AUTH-007's threshold 38, and held-out spraying from one provider
network (30 accounts) stayed under it. Any numbers measured on that background say little about
a real site, whose customers come from thousands of networks.

**Decision: address model 2** (`prohori.simulate.addresses`, `ADDRESS_MODEL = 2`, recorded in
every manifest and results file and printed by `prohori simulate`). Its parameters were fixed and
committed (d46e17b) before any rule was scored on it, from a stated source where one exists:

- Benign hosts (customers, web visitors, staff, admins) have one stable home address each.
  **18 % are on IPv6**, each in a /48 of its own: APNIC Labs measured 18.3 % IPv6 use in
  Bangladesh in 2025 ("Bangladesh's Internet transformation", blog.apnic.net, 3 November 2025),
  and the simulated shop is in Bangladesh (its admins work in Asia/Dhaka time). The rest are on
  IPv4 in `192.0.2.0/24` or `198.51.100.0/24`.
- **Five customers** (`users // 8`; thirteen in model 1) also sign in through one shared NAT
  address, so the per-network rule's stated false positive stays in the background. The size is
  the author's choice.
- SSH background probes are spread the same way. `203.0.113.0/24` is the attackers' provider
  network and holds no benign address.
- Attackers keep their scenario's meaning: default attacks from one address (two for credential
  stuffing); held-out SSH guessing (3 addresses) and password spraying (4) inside the one
  provider network; held-out credential stuffing, described as spread out, and every multi-source
  `heldout2` attack spread over every network. SIMULATOR.md lists each choice.

**Decision: the re-baselining procedure** (each step its own commit, in this order):

1. `results/rules_eval.json` keeps several named baselines, each with its address model
   (format `prohori.rules-eval/2`); a baseline is never extended on another model. The model-1
   results moved, number for number, to `1.0 rules (addresses 1)` and
   `1.1 rules, step 28b (addresses 1)`. Rule files exported from git (792a49b and 294f971) were
   first checked to reproduce the committed model-1 numbers; the only difference was the 1.0
   baseline's older list of expected rules, which grew in step 28b.
2. Address model 2 was committed.
3. The 1.0 rules (792a49b) and the step-28b rules (294f971) were scored on it, all three
   variants, and frozen as `1.0 rules (addresses 2)` and `1.1 rules, step 28b (addresses 2)`.
4. The thresholds were derived again with ADR-0036's unchanged rule on the default variants only
   (`scripts/benign_maxima.py`), and committed (38e1c12) before held-out scoring:

   | Measure (benign lines only, default variants) | Max (model 1) | Max (model 2) | Rule | Threshold |
   | --- | ---: | ---: | --- | ---: |
   | Addresses one existing account failed from, per hour | 2 | 2 | PRH-AUTH-005 | 4 (unchanged) |
   | Failures of one existing account in 24 hours (3-hour logs) | 11 | 10 | PRH-AUTH-006 | 22 -> 20 |
   | Existing accounts failing from one /24 or /48, per hour | 19 | 13 | PRH-AUTH-007 | 38 -> 26 |
   | Existing accounts / addresses failing in one log, per hour | 19 / 18 | 19 / 19 | PRH-AUTH-008 | 38 / 36 -> 38 / 38 |
   | Addresses with unknown-account failures in one log, per hour | 0 | 0 | PRH-AUTH-009 | 10 (reasoned, unchanged) |
   | Failures of one account, per hour | 6 | 7 | PRH-AUTH-010 | 12 -> 14 |

5. Targets were written down before scoring (PLAN step 28c): PRH-AUTH-007 fires in at least 4 of
   5 held-out spraying runs; held-out and `heldout2` credential stuffing stay caught in at least 4
   of 5; false-positive alerts on the default variants rise by at most 10 % of their total
   compared with the step-28b rules on the same simulator. Spraying spread over many networks is
   reported, not a target. Then every variant was scored once.

**Results** (address model 2; the generated tables are in RULES.md and SIMULATOR.md):

- PRH-AUTH-007 fired in **5 of 5** held-out spraying runs (12 alerts, all on attack lines); the
  step-28b threshold on the same simulator fired in none. Credential stuffing: 5 of 5 on both
  held-out sets. False-positive alerts on the default variants: 295 for the 1.0, step-28b and
  step-28c rules alike, a rise of 0. **Every target was met.**
- Attacks caught by at least one expected rule: held-out 35/40 (1.0), 40/40 (step 28b), 40/40
  (now); `heldout2` 30/40, 35/40, 35/40.

**What still fails.**

- Spraying spread over many networks (`heldout2`) is missed by every rule, as expected.
  PRH-AUTH-007 raised 4 alerts on `heldout2`, all on credential stuffing whose spread addresses
  shared a /24.
- PRH-AUTH-010's new threshold (14) is above the simulated account takeover's attempts (12, and 9
  held out), so it fires in no variant; PRH-AUTH-003 catches every takeover. The sample
  account-takeover log (12 failures) no longer raises it either, so the sample incident has three
  rules again and its id is `INC-ee7c8818fbb34989`. The threshold follows the rule; the scenario
  was not changed to suit it.
- PRH-AUTH-005 misses held-out SSH guessing (3 addresses against its 4); PRH-AUTH-006 catches it.
- With only three IPv4 documentation /24s, IPv4 customers are far more concentrated than on a
  real site, so the measured per-network maximum (13) is an upper bound.

**Consequences.**

- Everything derived from the simulator moved, because address draws share each scenario's
  random stream: the anomaly detectors' cut-off (z-score 12 -> 10, chosen again on the default
  variants by the frozen procedure) and results, the LLM evaluation cases and their hand-written
  references (22 recorded Gemini answers are stale until recorded again), goldens, the demo, and
  the benchmark logs. The CHANGELOG explains each change.
- The LLM answer check now accepts the network address of a per-network alert
  (`source.ip_prefix`): an answer naming `203.0.113.0/24` was rejected as citing an unknown
  address, a bug the new evaluation cases exposed.
- The Kafka transport retries the broker's start-up errors (no leader or no coordinator yet) on
  every call made at start-up, which made the Docker smoke test fail now and then.

## ADR-0039: Least privilege in the warehouse, safe connection strings, a durable broker

- **Date:** 2026-11-21
- **Status:** Accepted

**Context.** The Docker stack ran every stage, dbt and Airflow's jobs as the PostgreSQL superuser
(`prohori`, the image's `POSTGRES_USER`), so a bug or an injected statement in any of them could
read every database, create roles or run programs on the server (`COPY ... TO PROGRAM`). Its
connection strings were URLs with the password inside, which break on `@`, `/`, `:`, `#` or `%`.
Redpanda ran in `dev-container` mode, and the dashboards filtered unindexed time columns.

**Decision.**

- **An application role.** `warehouse-init.sql` creates `prohori_app` (`NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS`), which owns the `raw`, `staging`, `intermediate`,
  `marts` and `analytics` schemas. It has CREATE on the database only because PostgreSQL checks
  that privilege for `CREATE SCHEMA IF NOT EXISTS` even when the schema exists (checked against
  the stack's PostgreSQL 17), and the sink and dbt issue that statement. It is never granted a
  predefined role such as `pg_execute_server_program`, and `PUBLIC` loses CONNECT on Airflow's
  database. The stages, dbt and Airflow's jobs connect as `prohori_app`; the superuser only runs
  `warehouse-init`. Its password stays `PROHORI_POSTGRES_PASSWORD` (it is fixed when the volume
  is created, so renaming it would break existing stacks); the new role's is
  `PROHORI_APP_DB_PASSWORD`.
- **In-place migration.** On every start, `warehouse-init` hands the five schemas, and every
  table, view, materialised view and free-standing sequence in them, to `prohori_app` with a
  `DO` block over `pg_class`. `REASSIGN OWNED BY prohori` cannot be used: the bootstrap superuser
  owns the system catalogs and the database. Grafana's default privileges cover tables created
  by either role. Tested against a database built by the 1.0 script (tables, a view, a mart and a
  serial column owned by the superuser): after two runs every object belongs to `prohori_app`,
  the sink connects and adds its indexes, a dbt-style mart replacement works and Grafana reads it.
- **Connection strings.** Compose never puts a password in a URL: the stages and Airflow's jobs
  get a keyword DSN without a password and `PGPASSWORD`, which libpq reads; Airflow's own
  database URL is built by every Airflow process (`AIRFLOW__DATABASE__SQL_ALCHEMY_CONN_CMD`) with the password URL-quoted. On the host,
  `prohori.pipeline.stack.default_dsn` builds a keyword DSN with every value quoted. The smoke
  tests use passwords containing `@/:#%41`, a space and a quote (`%41` would turn into `A` if
  anything URL-decoded it).
- **Indexes** (PostgreSQL, created with the tables, so idempotent and applied to old stacks):
  `events(timestamp, stored_at)`, `alerts(last_seen, stored_at)`, `incidents(first_seen,
  last_seen, stored_at)` and `dead_letters(stored_at)`. The plan named `incidents(last_seen)`;
  the dashboards filter incidents by `first_seen`, so both are indexed, and the pipeline-health
  panels filter by `stored_at`. A unit test ties every dashboard time filter to an index, and the
  smoke test checks with `EXPLAIN` (sequential scans off, since a few thousand rows always fit a
  sequential scan) that each such query can use one. **DuckDB gets none**, against the plan:
  DuckDB's documentation says its ART indexes serve "point and very highly selective (i.e., <
  0.1%) queries" and equality or `IN` filters, slow loading, and use buffers "not yet
  buffer-managed", while the min-max indexes it creates automatically already skip row groups
  for range filters on ordered columns such as timestamps.
- **Redpanda syncs to disk.** Its documentation says `--mode dev-container` bundles
  `--unsafe-bypass-fsync` and `write_caching_default: true`. Dropping the mode was not enough:
  the image's own `redpanda.yaml` sets `developer_mode: true` and write caching, and with it rpk
  still passed `--unsafe-bypass-fsync=true`. The stack now passes
  `--unsafe-bypass-fsync=false`, `--set redpanda.developer_mode=false` and
  `--set redpanda.write_caching_default=false`, plus the container flags it needs
  (`--overprovisioned`, `--reserve-memory=0M`, `--check=false`); a one-shot `redpanda-init`
  service sets `write_caching_default` to false on a cluster created before, since `--set` only
  seeds a new cluster. Measured on the same machine, twice each: about 2.3-2.6 s to healthy and
  about 70 MB of memory either way.
- **Refused messages.** A message the Kafka client or broker refuses for its own sake
  (`MSG_SIZE_TOO_LARGE`, `RECORD_LIST_TOO_LARGE`, `INVALID_RECORD`, `INVALID_MSG`, not fatal)
  becomes a dead letter (stage `kafka-producer`), delivered before the batch is committed. Any
  other error still fails the batch, as before; a refused dead letter raises.
- **A consumer whose start-up read failed is replaced.** With fsync on, the local smoke test
  failed in 2 of 4 runs: everything started, the replay was published, and no event reached the
  warehouse for four minutes, without an error. A consumer whose first fetch of the group's
  committed offset fails ("Not coordinator") may never fetch it again; step 28c had made that
  error a silent retry, where before it crashed the stage and the restart recovered. The
  transport now closes that consumer and starts a fresh one on that read. Three runs in a row
  passed afterwards.

**Consequences.**

- Upgrading keeps working without any setting: the defaults of both passwords are local-only
  values, and `warehouse-init` migrates ownership on the first `up`. A user who set
  `PROHORI_POSTGRES_PASSWORD` keeps it for the superuser and should also set
  `PROHORI_APP_DB_PASSWORD`. An explicit `PROHORI_POSTGRES_DSN` still wins; pointing it at the
  superuser works but gives up the least privilege.
- Creating the indexes on a large existing table blocks writes to it once, on the first start.
- Fsync costs throughput under heavy load; it was not measurable at the stack's volumes here.
- Dead letters for refused messages are not counted in the stage's own `dead_letters` counter
  (the transport writes them); they are in the warehouse like any other.

---

## ADR-0040: Time-block validation and model files without pickle

- **Date:** 2026-11-21
- **Status:** Accepted

**Context.** Two weaknesses of the 1.0 flow models (plan items A6 and A7). First, the validation
split was rows drawn at random from the training data, so flows captured moments apart, often
near-copies, sat on both sides; on UNSW-NB15 the threshold chosen for a 1 % false-positive rate
gave 4.5 % on the test file, and ADR-0019's amendment named the random split as the likely
cause. Second, models were joblib pickles: loading one runs code from it, the JSON sidecar only
caught accidents, and a model made with other library versions loaded silently and could score
differently.

**Decision.**

- **Time blocks.** Each class's rows are put in time order (CIC-IDS-2017: the capture
  timestamp; UNSW-NB15's partition files have none, so the file order, `id`) and cut into 50
  contiguous blocks; whole blocks are held out, chosen by the seed. Validation is about 20 % of
  each class's training blocks. CIC-IDS-2017's test split is also made of blocks (about 30 %),
  so its comparison between methods is not biased by a random test split. Whole capture days
  were rejected: every CIC-IDS-2017 attack class was captured on one day, so holding out days
  would leave classes out of training. Blocks are per class so every class keeps training rows;
  for benign traffic, which is what thresholds are set on, a block is a true time window.
- **The leakage test checks times, not labels.** `check_time_blocks` fails if any training row
  lies inside the time range of a held-out block of its class, so a split that labelled blocks
  correctly but moved rows would still be caught. The order and block columns are internal:
  never features, never part of a deduplication key.
- **Chosen by measurement.** Every run measures three ways of choosing thresholds on the same
  test split: time-block validation, out-of-fold (five models on folds of whole time blocks of
  training and validation, final model fitted on all of it) and 1.0's random rows. The rule was
  written down before the full runs (`prohori.ml.train.SELECTION_RULE`): the lower mean
  |test FPR / target - 1| over both datasets, both models, both targets and three seeds wins;
  time-block wins a difference under 0.05; random is never chosen. Result: time-block 0.354,
  out-of-fold 0.476, random 0.770. Time-block is used for the published numbers and saved
  models. The choice used the test split once, to pick a method, never a threshold; that is
  disclosed in the model card.
- **skops by default.** Models are saved as skops files (zip archives of plain data, read
  without pickle). Loading trusts only the types skops trusts plus an explicit list measured on
  both detectors (`SKOPS_TYPES`), never the types a file declares. The `Detector` dataclass is
  stored as a plain dict and rebuilt. Sidecars are named per file (`m.skops.json`), so a 1.0
  `m.joblib` and its `m.json` never collide; saving `m.skops` removes them.
- **1.0 joblib files keep loading**, through joblib's unpickler with `find_class` limited to the
  30 globals the 1.0 models need (`JOBLIB_GLOBALS`), measured on all twelve. joblib stores an
  array of Python objects (an encoder's categories) as a nested pickle, which joblib before 1.6
  read with a plain `pickle.load`, past any `find_class`; Prohori reads that nested pickle
  itself, through the same allowlist, whatever the joblib version (tested by putting the old
  behaviour back). This relies on joblib internals; a test loads a freshly saved joblib model
  through them so an upgrade fails loudly. Static scanning with `pickletools` was rejected: joblib writes raw array bytes inside
  the pickle stream, which stops the scan. `scan_joblib` lists what a file asks for, standing in
  a harmless object for refused globals, which step 63's (now step 56's) `prohori model scan` builds on.
- **Versions.** The sidecar records Python, scikit-learn, numpy and pandas; loading refuses a
  different major or minor version before any byte is deserialised, unless
  `--allow-version-mismatch` (a warning). 1.0 sidecars recorded scikit-learn only: it is
  checked, and a warning names the libraries that were not recorded, so those models still load.
- **`prohori score --sha256`** compares the file with a hash given out of band, the one check an
  attacker who can replace both the model and its sidecar cannot pass.
- **The recall gate** of the nightly evaluation moves from 0.75 to 0.62: 1.0's 0.8175 came with
  a threshold that let through 4.5 % false positives; at a true 1 % the mean is 0.6887, and the
  gate keeps about the same margin. The nightly run skips the calibration study (`--no-study`).

**Consequences.**

- On UNSW-NB15 the 1 % threshold now holds (0.91 % on test; 4.76 % with random validation rows
  in the same code), and gradient boosting's recall at that rate falls from 81.8 % to 68.9 %;
  at 0.1 % it falls from 46.0 % to 24.7 %. PR-AUC barely moves (0.952 to 0.950): the model is
  the same, the thresholds were too loose. That supports the cause named in ADR-0019's
  amendment, though not the mechanism exactly: benign validation flows with a near-duplicate in
  training (two significant digits) are 1.2 % with random rows and 0.7 % with time blocks, too
  few to explain a fourfold shift alone. The file order of the training file carries the rest
  (its benign rows come in long runs), and so does the remaining difference between the training
  and testing files, which no split inside the training file can remove.
- On CIC-IDS-2017 little moves: thresholds held before and hold now; near-duplicates are 17 to
  19 % with either split, because benign traffic there repeats all week rather than in bursts.
- Out-of-fold made gradient boosting's thresholds too strict on UNSW-NB15 (0.30 % test FPR at
  the 1 % target) and too loose on CIC-IDS-2017 (1.70 %): models fitted on four fifths of the
  data score differently from the final model.
- `skops` (MIT) joins the `ml` extra. skops files are larger than compressed joblib files.

---

## ADR-0041: Pre-registration of the cross-dataset generalisation study

- **Date:** 2026-11-21
- **Status:** Accepted (pre-registered: written and pushed before any run on the real datasets)

**Context.** A gradient-boosting flow model trained on one public dataset loses most of its
signal on the other (step 16; ROC-AUC about 0.95 within a dataset, 0.59 and 0.64 across). Step
30b asks which low-compute methods close how much of that gap without leaking the target
dataset. To keep the results from being cherry-picked, everything below was fixed before the
experiments were run. Anything added later is labelled *exploratory, not pre-registered* in the
results and the write-up.

**Questions.**

1. Q1: How much of the gap does each unsupervised method (unlabelled target data only) close?
2. Q2: Does dropping the features that differ most between the datasets help?
3. Q3: How much do k labelled target flows help (an upper bound, not an unsupervised method)?

**Data and roles.** For each seed s in 0, 1, 2 both datasets are prepared with every leakage
control of steps 14 and 30 (time-block splits) and mapped to the twelve common features with
`prohori.ml.transfer.common_splits`, exactly as in step 16. Both directions are studied
(UNSW-NB15 to CIC-IDS-2017 and back). Roles:

- source `train`: labelled, for fitting the model; source `validation`: labelled, for thresholds;
- target `train`: the **unlabelled pool**. Its features may be used by the methods allowed to
  see target data; its labels only by the few-shot arms and the reference arm;
- target `validation`: used only by the reference arm (its thresholds);
- target `test`: evaluation only; nothing is fitted on it.

**Model.** scikit-learn `HistGradientBoostingClassifier` with step 15's fixed settings
(`prohori.ml.models.PARAMS["hgb"]`, `random_state = s`), never tuned. The Isolation Forest is
excluded: steps 15 and 16 found it catches under 5 % of attacks at a 1 % false-positive rate even
within a dataset, so there is no in-dataset signal to transfer.

**Arms.** Features are the twelve common features; missing values (a rate over a zero duration)
are imputed with the source training medians as in step 16, except where an arm says otherwise.
`protocol` (6, 17, 1 or -1, a code) is never transformed. "Per-domain" means fitted separately
on the source training features and on the target pool, each applied to its own domain. A
transform applied identically to both domains is pointless for a tree model, which bins
features by quantiles; only per-domain transforms can change anything.

| Arm | What it does | Sees target |
| --- | --- | --- |
| `baseline` | Step 16 unchanged | nothing |
| `standardise` | `sign(x) log1p(abs(x))`, then per-domain mean and standard deviation (missing values imputed per domain with that domain's median first) | pool features |
| `quantile` | Per-domain `QuantileTransformer` (uniform output, 1,000 quantiles, fitted on at most 200,000 rows sampled with seed s), missing values imputed per domain first | pool features |
| `quantile-protocol` | As `quantile`, but fitted per domain and per protocol group (TCP, UDP, other); a group with fewer than 1,000 rows in either domain uses that domain's all-protocol transform | pool features |
| `coral` | `standardise`, then CORAL (Sun, Feng and Saenko, AAAI 2016): source features multiplied by `Cs^-1/2 Ct^1/2`, with `C = cov + I` (regularisation 1 on standardised features); matrix powers by symmetric eigendecomposition (`numpy.linalg.eigh`), eigenvalues floored at 1e-6 | pool features |
| `importance` | Covariate-shift weights: a domain classifier (HGB, 100 iterations, otherwise default, `random_state = s`) separates source training rows from an equal-size sample of the pool (or the whole pool if smaller), cross-fitted in 2 folds so no row is scored by a model that saw it; `w = p / (1 - p)`, clipped to [0.05, 20], normalised to mean 1, used as `sample_weight` when fitting | pool features |
| `invariant` | Drop every non-protocol feature whose univariate domain ROC-AUC (`max(auc, 1 - auc)` of the raw values, source training rows against the pool) is 0.9 or more; if fewer than 4 features would remain, keep the 4 with the lowest domain AUC | pool features |
| `few-shot-k`, k = 10, 50, 100 | `baseline`, plus k labelled flows drawn from the pool, stratified by label with at least one attack and one benign flow; each drawn flow gets weight `0.1 n_source / k` (the k flows weigh as much as 10 % of the source rows); 5 draws per seed (draw seeds `1000 s + d`, d = 0..4) | k pool labels |
| `target-reference` | HGB trained on the target's own training split, thresholds on its validation split: the in-dataset ceiling, reported as a reference, never as a method | target labels |

Thresholds of every arm except `target-reference` come from the **source** validation split
(benign flows, transformed with the source's transforms) for a 1 % false-positive rate, and are
frozen before the target test split is scored. HGB's `min_samples_leaf` counts rows, not weight,
so ten heavily weighted few-shot flows can shift splits but not form a leaf of their own; this is
accepted as part of the arm.

**Metrics** on the target test split, per seed:

- **Primary:** ROC-AUC (independent of the attack share, which differs between the datasets).
- Secondary: PR-AUC with its chance level (the attack share); recall and the false-positive rate
  reached at the frozen 1 % threshold (what a deployment would see); recall at a 1 %
  false-positive rate read off the target ROC curve (threshold-free, not deployable).
- Gap closed, `(AUC_arm - AUC_baseline) / (AUC_reference - AUC_baseline)`, is secondary; the
  headline is the absolute ROC-AUC difference to `baseline`.

**Statistics.** Per seed, 1,000 bootstrap resamples of the target test rows (multinomial counts,
generator seed `10,000 + s`), shared by every arm of that seed so differences are paired; each
resample's metric is averaged over the three seeds; 95 % percentile intervals for ROC-AUC,
PR-AUC and the ROC-AUC difference to `baseline`. Few-shot arms first average their five draws.
**An arm "helps" only if** the 95 % interval of its ROC-AUC difference to `baseline` excludes 0
and the difference has the same sign in all three seeds, **in both directions**. The bootstrap
captures evaluation noise only, not training variance, hence the per-seed sign condition. Every
arm is reported, whatever its result; a method that helps in one direction only is reported as
such and not called helpful.

**Harness check.** Before any arm is interpreted, `baseline` must reproduce
`results/ml_cross.json`'s gradient-boosting cross-dataset ROC-AUC for each seed, and
`target-reference` the reverse direction's in-dataset ROC-AUC.

**Diagnostics, always reported:** the overall domain-classifier ROC-AUC (cross-fitted), each
non-protocol feature's domain AUC, each domain's share of each protocol code, the importance
weights' effective sample size `(sum w)^2 / sum w^2` over n and the share of weights at either
clip, the features `invariant` dropped, and each pool's attack share.

**Threats to validity, stated in advance.**

- Twelve shared features measured by different tools limit everything (the main threat).
- The unlabelled pool is a lab training split with a large attack share, unlike real unlabelled
  traffic, which is mostly benign. Per-domain transforms and the domain classifier therefore
  partly align attack mix (label shift), not only covariate shift.
- The pool was cleaned with its labels (rows with equal features and different classes were
  removed), a small label leak shared by every arm.
- Two datasets, one pair, three seeds, one model family.

**Not run, with reasons.** Adversarial neural methods (DANN and similar): they need a deep
learning framework and are not expected to finish under an hour on a CPU at these sizes;
recorded as future work. A third dataset: none with a fitting licence and size is in the
repository, and adding one needs the owner to download it; recorded as future work.

**Deliverables.** `prohori.ml.adapt` (the transforms, weights, selection, few-shot sampling and
paired bootstrap, each unit-tested), `scripts/cross_dataset_study.py` (writes
`results/ml_adapt.json` without timings, so a rerun from the same seeds, lockfile and platform
is byte-identical; CORAL's linear algebra may differ on other platforms) and generated tables in
the model card and the README.

**Leakage tests.** Shuffling the pool's labels leaves every arm except `few-shot-k` and
`target-reference` scoring the target test split identically; changing target test features
leaves every fitted transform, weight and selection identical; the few-shot arm reads exactly k
target labels.

*Outcome, added after the runs (2026-11-21; nothing above was changed):* the harness check
passed exactly (baseline and reference reproduce `results/ml_cross.json` seed by seed). Of the
unsupervised arms only the per-domain quantile map helps in both directions (ROC-AUC +0.188 and
+0.034); importance weighting improves one direction and worsens the other; per-domain
standardisation, CORAL and the per-protocol quantile map do not help, and the invariant arm
dropped no feature (every univariate domain AUC was under 0.79) and equals the baseline. Every
few-shot arm helps in both directions; 10 labelled flows match the quantile map. The domain
classifier separated the datasets perfectly (ROC-AUC 1.000), leaving 98 to 99.5 % of importance
weights at a clip. A second full run gave a byte-identical results file. Tables: the model card's
"Cross-dataset study".

---

## ADR-0042: Logins for the Docker stack, Kafka authentication and release SBOMs

- **Date:** 2026-11-22
- **Status:** Accepted

**Context.** Until 1.1 the Docker stack assumed a single-user machine: Grafana showed every
dashboard to anonymous visitors, Airflow made everyone who reached its port an admin, and
Redpanda accepted any client. Ports are bound to 127.0.0.1, but on a shared or networked machine
(other local users, containers on the same Docker host, a forwarded port) that is not enough.
Releases also did not say what they contain.

**Decision.**

- **Generated secrets in `pipeline/.env`.** The first real compose command (`prohori pipeline
  up`, `down`, `status`) writes five random passwords (32 URL-safe characters, never `$`, which
  Compose would interpolate) into `pipeline/.env`: Grafana's admin, Airflow's user and three Kafka
  users. The file is git-ignored, created with owner-only permissions on POSIX systems, read by
  Docker Compose by itself, and never rewritten: a value is generated only when its line is
  missing. Environment variables of the same name win. The compose file requires every one
  (`${VAR:?}`), so no weak default ships, and plain `docker compose` without the file fails with
  "required variable ... is missing a value"; the compose file's header says to run
  `prohori pipeline up` once. Unit tests never write the file (only a real run does). The
  variable names are built from a short list in `stack.py`, so no source line pairs a password
  variable with a literal, which secret scanners report as a hard-coded password. SonarQube's
  path-traversal rule is ignored for `stack.py` (reviewed like ADR-0037's list): the file is
  written next to the compose file the person running the command names with `--file`.
- **Grafana:** anonymous access off; the admin password from the file.
  `PROHORI_GRAFANA_ANONYMOUS=true` restores 1.0's read-only anonymous access.
- **Airflow:** the simple auth manager with one user, `prohori` (admin role), whose password is
  written to the manager's password file inside the container before Airflow starts, so Airflow
  neither generates nor prints one. The health endpoint stays open for the container check.
- **Redpanda:** SASL/SCRAM-SHA-256 on the Kafka API, set up by `pipeline/redpanda/init.sh` on
  every `up`: users are created or given their current password, `prohori-admin` becomes the only
  superuser, SASL is turned on, and ACLs are created. `prohori-stage` (the stage containers) may
  do anything on the five Prohori topics and the `prohori-*` consumer groups;
  `prohori-producer` (`replay` and `tail --bootstrap`, Airflow's jobs) may create and describe the
  topics and write only `raw-logs` and `dead-letter`, and cannot join a consumer group. A stack
  created by an earlier version is converted on its first `up`. Clients read
  `PROHORI_KAFKA_USER` and `PROHORI_KAFKA_PASSWORD`; for the stack's own address the CLI falls
  back to the producer login in `pipeline/.env`.
- **Not done, accepted:** TLS on the Kafka listeners (documented as optional: the external
  listener is bound to 127.0.0.1), and a login on Redpanda's admin API (port 9644). That API is
  not published; only containers on the stack's private network can reach it, and it is what the
  health check and `redpanda-init` use. Turning on admin-API authentication would mean passing the
  administrator's password to the health check, for little gain on one host.
- **Printing passwords:** `pipeline up` prints the Grafana and Airflow passwords once when it
  generates them, and only when standard output is a terminal, so CI logs (the repository is
  public) show the file's path instead.
- **SBOMs.** Every release run (and its dry run on a pull request) writes two CycloneDX files: the
  Python package's dependency set from `uv.lock` (`uv export --format cyclonedx1.5`, the base
  install and every extra, not development tools) and the image's contents (syft through
  `anchore/sbom-action`, linux/amd64; syft pinned). On a tag both are attested with
  `actions/attest-sbom` (the package SBOM bound to the wheel and sdist, the image SBOM pushed to
  the registry next to the image) and kept as artifacts the maintainer attaches to the GitHub
  release. The action's own uploads are turned off, so no job gains `contents: write`.

**Consequences.** The dashboards and Airflow need a login (the password is in `pipeline/.env`);
outside Kafka clients need credentials. The README, PIPELINE, DASHBOARD, ORCHESTRATION, CLI and
THREAT_MODEL documents and the wiki say so. `prohori pipeline up` stays a one-command start.

## ADR-0043: Suppressions and allow-lists

- **Date:** 2026-11-22
- **Status:** Accepted

**Context.** Known-benign activity (a planned admin role grant, an authorised scanner) raises the
same alerts every time. Editing a rule's `filter` changes it for everyone and leaves no record of
who decided, why, or until when. Silencing has to be reviewed, expiring and visible, and must
never become a way to hide an attack.

**Decision.**

- **One file, reviewed entries.** A YAML file with `suppressions` (rule id, a list, or `*`; field
  matchers in the rule selection syntax and modifiers, compiled by the same code; optional
  `timezone` for `time.*`) and `allow_ips` (addresses or networks). Every entry needs `reason`,
  `owner` and `expires`; ids are unique; `*` needs field matchers. It is loaded with the rule-file
  limits, errors carry lines, and a file with any problem is refused (exit 2), never half
  applied. The matcher (`prohori.suppress.entries.Entry`: detectors, matchers, reason, owner,
  expiry) knows nothing about alerts, so the endpoint policy's allow entries (step 41) reuse it.
- **Per alert, all events.** An entry suppresses an alert only when every event the alert lists
  matches it. Alerts list at most 100 events, and a stream forgets old events, so an incomplete
  list falls back to the alert's entities (values every event of the alert shares), and only
  when every field of a matcher group is an entity; otherwise the alert stays (fail open).
- **Expiry by event time.** An entry applies while the alert's last event is on or before its
  `expires` day (UTC), not while the clock is. The rule engine never reads the clock either, and
  the stream's detector rebuilds by replaying its topic: deciding by the clock would mark an alert
  in one run and not in its rebuild, with the same alert id. The clock only drives the "expired"
  warning printed on every run. Consequence, accepted: an expired entry still applies to old logs
  from while it was in force.
- **Marked, never dropped.** A suppressed alert keeps its id and gains a `suppression` field
  (omitted from the JSON when unset, so every existing output is byte-identical). `detect`
  lists and counts them and does not count them for exit code 3; the incident commands and the
  incident stage keep them out of incidents and the alert cap; the stream publishes them, the
  sink stores them, the warehouse exposes `suppression_id` and the marts count them apart.
- **Allow-listed addresses** also get no reputation points; the score breakdown keeps a 0-point
  line naming the entry, so the exception is visible in every report.
- **Measured honestly.** The rule evaluation scores the same detections with and without the
  example file and records precision, true positives and attacks detected for both. The example
  suppresses only the simulator's planned admin grant (PRH-ADMIN-001 precision 0.5 to 1.0, no
  true positive lost). The owners' own setting changes (PRH-ACCT-001) are not suppressed: only
  the simulator's attacker network tells them from the account-takeover attack, and a suppression
  built on that would encode the answer key.
- **Not done, accepted:** the Docker stack's containers run the built-in rules without a
  suppressions file, as they already run without `--rules`; `pipeline run --suppressions` is
  there for a custom deployment that mounts one.

**Consequences.** Exceptions are written down with an owner and an end date, show up in every
output and in the warehouse, and cannot remove other alerts from an incident. RULES.md describes
the format and the semantics; CLI.md, PIPELINE.md, WAREHOUSE.md, INCIDENTS.md and THREAT_MODEL.md
the rest.

## ADR-0044: Network sensor parsers and their rules

- **Date:** 2026-11-24
- **Status:** Accepted

**Context.** Step 33 adds Suricata `eve.json` and Zeek `conn.log`, so network sensor output feeds
the same rules and incidents. Connections need fields the schema does not have yet (destination
address and port, bytes, duration); step 34b plans the `destination.*` schema fields. Suricata
alerts each have their own technique, and both sensors write a connection's record when it ends.

**Decision.**

- **`extra` keys now, schema fields in step 34b.** Both parsers put the connection in `extra`
  with the same keys (`destination_ip`, `destination_port`, `source_port`, `transport`,
  `app_protocol`, `bytes_out`, `bytes_in`, `packets_out`, `packets_in`, `duration`,
  `start_time`, `direction`), so one rule works on either sensor. Adding nested models to
  `Event` here would change every event's JSON (all goldens) and the field list, for a schema
  change that step 34b makes anyway, with a serialiser that leaves unset fields out. Step 34b
  adds `destination.*` and moves the parsers and the built-in network rules to it before 1.2.0
  is released, so the `extra` names never ship in a release as the only way to reach them.
- **Events are dated at the last packet.** A Zeek line's `ts` is the first packet, but the line
  is written when the connection closes: a nine-hour connection arrives after nine hours of later
  lines and the engine would drop it as late, so the long-connection rule could never fire. Zeek
  events use `ts + duration`; Suricata flow events use `flow.end`; the start stays in
  `extra.start_time`.
- **Suricata `http` is a web request.** It becomes `web.request` in category `web` with the
  access-log fields (query in `extra.query`), so the existing web rules apply without copies.
- **Passthrough by severity, no invented technique.** Rule severity is fixed in YAML, so three
  stateless rules pass alerts through, one per mapped severity (1 high, 2 medium, 3 or above
  low). They carry no ATT&CK tags: a generic passthrough has no honest single technique. The
  built-in-rule test exempts exactly these three ids; the signature's own MITRE metadata is kept
  in `extra.mitre_technique_id` for the analyst.
- **Outbound without home networks.** Rules have no variables, and samples use documentation
  addresses only. The large and long connection rules use Zeek's direction (`local_orig`,
  `local_resp`) when present, otherwise a private source and a non-private destination.
- **Thresholds are fixed and the rules experimental.** Port scan: 25 distinct ports from one
  source in 5 minutes over TCP connections that were not established (UDP and peer-to-peer
  traffic to many ports are common false positives). Large: 500 MB. Long: 8 hours. The simulator
  writes no network traffic, so their false-positive rates are unmeasured; per-host baselines are
  step 38's subject.
- **Formats.** Suricata 7.0's EVE layout plus 8.0's DNS version 3; Zeek 6 and 7 `Conn::Info`
  (TSV by its `#fields` header, Zeek 7.1's column order for lines before any header, or Zeek
  JSON). Tabs survive sanitising for the Zeek parser only (`LineParser.keep_tabs`), which splits
  on them and sanitises each column. Samples are hand-written from the documentation.

**Consequences.** The network rules can be tested with fixtures and samples but not scored for
false positives; the passthrough rules inherit Suricata's own noise (one Prohori alert per
Suricata alert). Until step 34b, rules written against the `extra` keys must be updated when the
schema fields arrive.

## ADR-0045: Windows Security events, the systemd journal and native .evtx files

- **Date:** 2026-11-24
- **Status:** Accepted

**Context.** Step 34 makes Windows and modern Linux hosts first-class inputs. Windows events
arrive in many layouts (Winlogbeat, NXLog, PowerShell, event XML, `.evtx`), and the live readers
of step 46 will produce a fourth. Recent Linux distributions log sshd to the journal rather than
`/var/log/auth.log`. The plan allowed native `.evtx` only behind an extra, and only if a
maintained, permissively licensed wheel exists for all three operating systems.

**Decision.**

- **One mapping, many layouts.** Each layout builds a format-independent `WindowsRecord`
  (provider, event id, time, computer, event data by name); `prohori.parsers.windows.to_event`
  maps it. One `windows_security` parser recognises the layout per line, so mixed exports work.
  PowerShell's `Properties` carry values by position, named by the event templates documented by
  Microsoft (checked against the 4624, 4625, 4634, 4647, 4672, 4720, 4722, 4726, 4732, 4740 and
  1102 pages; 4728 and 4756 use 4732's template).
- **Actions of their own.** Windows sign-ins are `windows.logon.*`, not `auth.signin.*`, so the
  web-app and SSH rules and their measured results do not change; six `PRH-WIN-*` rules use
  them, with the same thresholds as the app and SSH sign-in rules.
- **XML without a hardened library.** The standard library parser is used, and any XML with a
  `DOCTYPE` or an entity declaration is refused before parsing, which removes entity expansion
  and external entities. An event over several lines is buffered up to 64 KiB.
- **`.evtx` behind the `evtx` extra.** The `evtx` package (0.15.0 of 2026-11-01, MIT, abi3 wheels
  for Windows x64, macOS x64 and arm64, Linux x64 and arm64, monthly releases in 2026) meets the
  condition; it is still classified "Alpha" by its authors, one more reason to keep it optional. It is read in `parse`, `detect`, `incidents` and `triage` by turning each record
  into an evtx_dump JSON line; a damaged record is one counted error; the reported SHA-256 is the
  file's. Checked by hand on the evtx project's public sample files (not committed), including
  one with a damaged chunk; the tests use a fake module, so the extra is not a test dependency.
- **The journal reuses `auth_log`.** `parse_auth_message` is the one place sshd, sudo and PAM
  messages are read; `journald` passes the journal's fields to it, so the same message gives the
  same event and the same alerts. A test checks the samples.
- **A Windows scenario, scored like the others.** `windows-signin` (remote-desktop spraying and
  guessing, a sign-in, an account added to Administrators) joins the simulator with default,
  held-out and held-out 2 variants. Its background rates were set from what an office server
  sees; after the first scoring of the **default** variant, two were found unrealistic (a typo
  rate of three per person an hour and a phone failing twice a minute) and lowered to one typo
  per person every two hours and one sync every 15 minutes. The held-out variants were scored
  once, after that.
- **Frozen studies stay frozen.** The 1.0 and step-28b baselines, the anomaly-detector study
  (`ml.logeval`) and the LLM evaluation cases were made on the eight earlier scenarios. The
  comparison table leaves the new scenario out (and says so), `logeval` and the case builder
  keep their scenario list, so the recorded Gemini answers stay valid.

- **Group changes are account events.** 4728, 4732 and 4756 are category `account` (Windows
  audits them under Account Management); only 1102 is `admin`. As `admin`, every new account's
  automatic addition to `Users` raised PRH-ADMIN-002 at night: on the evtx project's
  `security.evtx`, 8 such alerts against 3 real administrator additions.
- **UTF-16 files.** Windows PowerShell 5.1 writes UTF-16 with a byte-order mark by default, so
  `parse`, `detect`, `incidents` and `triage` read a file that starts with one as UTF-16.

**Consequences.** Nine scenarios, 33 rules. PRH-WIN-005 and PRH-WIN-006 are experimental (the
scenario does not exercise them). PRH-ADMIN-002 also covers a cleared Windows log at night. The
pipeline reads text logs only, so `.evtx` files are converted first there.

## ADR-0046: Host-activity fields, Sysmon and the first host rules

- **Date:** 2026-11-24
- **Status:** Accepted

**Context.** Step 34b adds the schema fields for host activity, a Sysmon parser and starter
rules on processes, ahead of the live endpoint agent. ADR-0044 kept the network parsers'
destination in `extra` until these fields existed and promised to move it before 1.2.0.

**Decision.**

- **Optional groups, left out when unset.** `process` (with `process.parent`), `file`,
  `registry`, `destination` and `dns` are `None` by default, and the event's serialiser drops
  them when they are, as `Alert.suppression` does (ADR-0043). Every earlier event and golden file
  is byte-identical. ECS names are kept, so the parent process is three levels deep
  (`process.parent.name`); field paths are now collected and read recursively, and an unset group
  reads as `None`. `registry.data` (the data written) is added to the plan's `path` and `value`.
- **`destination.*` replaces the `extra` keys of step 33** in `suricata_eve` and `zeek_conn`
  (`destination.domain` from TLS SNI or the HTTP host; `dns.question`), and PRH-NET-001 to 003
  use them. Neither shipped in a release with the `extra` names.
- **Sysmon through the Windows record.** Sysmon events use the same layouts and the same
  `WindowsRecord` as Security events; the mapping dispatches on the provider (or the channel).
  `windows_security` reads both, because collectors put both channels in one file and format
  detection votes per line (a per-line `sysmon` vote would make a mixed file lose half its
  events); a `sysmon` parser reads Sysmon alone. Field names are Sysmon 13 to 15's, checked
  against the public `sysmon.evtx` of the evtx project. Positional `Get-WinEvent` JSON is refused
  for Sysmon with a hint to use `ToXml()`, because Sysmon's field order changes between versions
  and a wrong guess would mislabel values silently.
- **4688 is mapped** to the same `process.created` fields (template checked on Microsoft Learn).
- **Four starter rules, defanged.** PRH-PROC-001 to 004 cover encoded PowerShell, an Office
  application or browser starting a shell, a new service, and lsass or SAM credential access;
  their fixtures and the simulator never contain a command that does anything. Step 48 (now
  step 62) extends them.
- **A host scenario.** `windows-intrusion` (Sysmon and Security on one workstation) has no
  attacking address, so its attack lists no sources; tests that look for incidents about an
  attacker use the host instead. Its background has two known false positives on purpose (a
  configuration agent's encoded PowerShell, an updater's service). After the first scoring of the
  **default** variant the agent ran 3 % of the time (about 15 encoded commands per run), more
  than such agents do; it was set to every two hours before the held-out variants were scored
  once. The new scenario stays out of the frozen comparison, the anomaly study and the LLM cases.

- **Left out by `Field(exclude_if=...)`**, not a model serialiser: a wrap serialiser on `Event`
  made serialising 96,000 events 51 % slower (0.84 s against 0.56 s); the field option costs
  about 6 % (0.59 s), next to 4.1 s to parse the same lines. Pydantic 2.12 is now the minimum.
- **Built-in Windows accounts never link incidents.** Scoring `windows-intrusion` showed alerts
  under `SYSTEM` (the attacker's service, the agent's encoded command, the updater's service)
  chaining the intrusion with the background false positives in three of five seeds. `SYSTEM`,
  `LOCAL SERVICE`, `NETWORK SERVICE`, `ANONYMOUS LOGON`, computer accounts and their SIDs no
  longer link, like a shared address; the intrusion now lands in one incident (four alerts) and
  the service's registry write, made by `services.exe` as `SYSTEM`, in one of its own. Linking on
  the host was rejected: it would put every false positive on the host in the same incident.

**Consequences.** Ten scenarios, 37 rules. PRH-PROC-001 and PRH-PROC-003 have measured false
positives (precision 0.33 and 0.67 on the default variant). The held-out intrusion (a script from
a zip, a Run key, a dropped tool) is caught only by PRH-PROC-004, which the results report.

## ADR-0047: AWS CloudTrail, compressed input and the first cloud rules

- **Date:** 2026-11-28
- **Status:** Accepted

**Context.** Step 35 adds cloud audit logs, starting with AWS CloudTrail, and rules for common
account abuse. CloudTrail is read from places that are not line-based: trail files in S3 are one
JSON document (`{"Records": [...]}`), gzip-compressed and often one line of several megabytes;
`aws cloudtrail lookup-events` prints `{"Events": [...]}` over many lines. Every parser reads
lines of at most 16,384 characters.

**Decision.**

- **Files are converted below the line reader.** `prohori.parsers.inputs.open_log` recognises
  gzip by its first two bytes and CloudTrail files by their opening (or a first line that looks
  like a CloudTrail record), and returns lines, as `.evtx` and UTF-16 files already did. A small
  scanner finds the end of each record by counting brackets outside strings, a chunk at a time,
  with at most 4 MiB of one record held; no new dependency (a streaming JSON library would be
  one). The batch commands and `pipeline replay` use the same opener, so replayed ids match the
  labels the warehouse loads; `pipeline tail` still follows text lines. Reports hash the file as
  stored.
- **Records over a line's length are shortened, not refused.** Otherwise an attacker could hide
  a security-group change by padding its request past 16,384 characters. The response,
  additional data and resources go first, then request parameters the mapping does not read;
  security-group rules open to everyone are kept first. The event says so (`extra.trimmed`).
- **One mapping, ECS-like names.** `event.action` is `aws.<service>.<name in snake case>`,
  because `event.action` must be lower-case dotted; the name as written stays in
  `extra.event_name`. A new optional `cloud` group (provider, account, region, service, left out
  when unset like the 1.2 host groups) and a `cloud` category for calls that are neither
  sign-ins (`authentication`) nor identity changes (`account`). **No AWS event is `admin`**:
  PRH-ADMIN-002 fires on any admin event at night, which would turn every CI deployment into an
  alert. Every denial code is `event.reason: access_denied`. A `sourceIPAddress` that is a
  service name goes to `extra.source_service`, not `source.host`, so service calls never link
  incidents. CloudTrail writes `HIDDEN_DUE_TO_SECURITY_REASONS` for a failed sign-in with an
  unknown name; it becomes an empty `user.name`, so sign-in rules count per address.
- **Cross-field values in the parser.** Rules match one field at a time, so the parser records
  `extra.for_other_user` (an IAM call naming a user other than the caller) and
  `extra.world_ports` (ports opened to `0.0.0.0/0` or `::/0`) for the rules to match.
- **Eight experimental rules, thresholds fixed before scoring.** Console failures 5 in 10
  minutes per address (AWS-001); 3 failures then a success within 30 minutes (AWS-002); root
  console sign-ins and root long-term keys, not every call of a root session (AWS-003); MFA
  deactivated or deleted (AWS-004); a key for another user (AWS-005); `StopLogging` or
  `DeleteTrail`, failed attempts included (AWS-006); 8 distinct denied event names per identity
  in 10 minutes (AWS-007); a security group opened to everyone on ports other than only 80 and
  443 (AWS-008). The values and the known false positives (key rotation, a replaced phone, a
  public web port, a denied reporting job) were set with the scenario's background, before the
  first evaluation; one default run (seed 1) was looked at to check the scenario worked, and
  nothing was changed after it.
- **ATT&CK v20 cloud techniques, checked against the pinned bundle.** v20 revoked *Disable or
  Modify Cloud Logs* (T1562.008) and *Disable or Modify Cloud Firewall* (T1562.007); the rules
  use their replacements T1685.002 and T1686.001 (with T1685 and T1686), plus T1078.004,
  T1098.001, T1580 and T1087.004.
- **A scenario, `aws-intrusion`,** as JSON Lines (CloudWatch Logs or EventBridge delivery), so
  replay and the warehouse need no change. Its access key ids are 16 characters, shorter than
  real ones, so secret scanners do not flag the logs or fixtures. Held-out variants change the
  attacker's way, not the rules: slow guessing from several addresses, slow enumeration, the
  internet opened as two halves, and management events left out with `PutEventSelectors`
  instead of `StopLogging`.
- **Azure Activity logs and Google Cloud audit logs are follow-ups,** recorded in the plan.

**Consequences.** Eleven scenarios, 45 rules. On the default variant every expected rule fires
in every seed; PRH-AWS-004 and PRH-AWS-005 have a measured precision of 0.5 (their known false
positives). The held-out variants miss PRH-AWS-001, 006, 007 and 008 (and 002 in held-out 2),
and are still caught by PRH-AWS-004 and 005. PRH-AWS-003 is not scored: the attacker never has
the root password. The enumeration alert groups by identity, and the stolen key's user also has
a benign reporting job, so that alert does not link to the rest of the intrusion's incident.
`pipeline replay` now reads `.evtx`, UTF-16 and compressed files too.

## ADR-0048: A Sigma importer of Prohori's own, for the subset the engine can express

- **Date:** 2026-11-28
- **Status:** Accepted

**Context.** Step 36 lets users reuse community Sigma rules. Prohori's rule language started
from Sigma (ADR-0009), so most of a Sigma rule maps directly, but field names, logsources and a
few semantics differ. The plan asked whether to use pySigma.

**Decision.**

- **No pySigma.** pySigma 2.1 is LGPL-2.1 and pulls in google-re2, jq, diskcache, requests,
  jinja2 and pyparsing; Prohori would still need its own backend and field mappings, and a
  second rule model to keep in step with its own. The converter is about 800 lines of Prohori
  code using PyYAML, which Prohori already depends on, and reads Sigma files with the rule
  loader's limits (one document, no aliases, 128 KiB).
- **Never translate loosely.** A rule is converted only when every part means the same in
  Prohori; otherwise it is skipped with the reason. Fields come from a per-logsource table kept
  as data (`sigma_logsources.yml`), and a field missing from it skips the rule. Fields whose
  meaning differs in Prohori stay unmapped (Sysmon `User`, which Prohori splits into user and
  domain; `TargetUserName` in group-membership events, which names the group; CloudTrail
  `requestParameters`), and Windows rules whose event ids no Prohori parser reads are skipped
  rather than converted into rules that can never fire.
- **Semantics translated:** Sigma's `|contains`, `|startswith` and `|endswith` take wildcards and
  escapes, Prohori's take literal text, so a value with a wildcard becomes a plain glob and
  escapes are removed otherwise; Sigma's `|re` is case-sensitive, so it becomes `|re|cased`;
  quantifiers are expanded over the Sigma rule's own selections before a logsource filter is
  added, so `all of them` never includes the filter; an empty value also matches a missing
  field; `|windash` is written out; `count() by` with a timeframe becomes an aggregate.
- **Licence.** SigmaHQ rules are under the Detection Rule License 1.1, so Prohori ships none;
  its tests use Sigma-format rules written for Prohori. A converted rule keeps the author (also
  in the title, so alerts based on its matches name them, as the licence asks), the Sigma id and
  references and a link to the licence. Ids are `SIGMA-` and the Sigma UUID's 32 hex digits.
- **Every output validated twice:** the document is compiled before it is written, and the
  written YAML is read back with Prohori's loader and compared, so YAML 1.1 surprises (`yes`,
  `~`, `0x...`) cannot change a value.
- **Sysmon `Product` is kept** (`extra.product`), as 46 SigmaHQ rules use it.

**Consequences.** On the SigmaHQ rule set of 2026-11-28 (commit `ddf1d4f`, 3,164 rules), 1,815
converted and validated, none crashed the converter, and converted rules fired on the samples
as their titles say (Office child processes, `comsvcs.dll` dumps, failed sign-ins from public
addresses, failed console sign-ins). The rest were skipped with a reason, mostly logsources
without a Prohori parser (1,114) and Windows Security fields Prohori does not map (124). The
converted rules are not reviewed one by one and are experimental by nature; the docs say to test
them on one's own logs. Correlation rules, `near`, base64 modifiers and `fieldref` are follow-ups.

## ADR-0049: Offline threat-intel blocklists, downloaded only on request

- **Date:** 2026-11-29
- **Status:** Accepted

**Context.** Step 37 adds free IP reputation without API keys: published blocklists, downloaded
by an explicit command and read offline. Each list's terms decide whether it can be used.

**Decision.**

- **Lists.** abuse.ch Feodo Tracker (the "recommended" IP list; CC0 under section 3.4 of the
  abuse.ch terms) and Spamhaus DROP (IPv4 and IPv6 JSON; free of charge under its terms) are
  downloaded by default. Phishing.Database's active phishing domains (MIT, about 11 MB) is
  available by name. Left out: OpenPhish's community feed (its terms forbid use for "security
  operations, threat intelligence, detection" and "automation" without written consent); the
  abuse.ch URLhaus and ThreatFox exports (they need an account key, and commercial use needs a
  paid subscription; a user with a key can import an export); Phishing.Database's 65 MB links
  list (URL lists are supported through `prohori intel import`).
- **The network is used only by `prohori intel update`.** URLs are fixed in code, redirects are
  refused, files are size-capped after decompression, and each list has a minimum interval from
  its publisher (Spamhaus: one download a day, so 23 hours; Feodo: 5 minutes). A download that
  fails or does not parse never replaces a stored list; truncation is detected from the files'
  own counts.
- **Storage.** Normalised entries plus a metadata file with the retrieval time, the publisher's
  date, the copyright line and the entries' SHA-256, both replaced atomically; readers check the
  hash. Entries are matched as integers (a set for single addresses, merged ranges searched with
  `bisect` for networks) rather than `ipaddress` objects, and the text entries are dropped once
  the matcher is built, so a large list is held once. Lists are
  loaded per type on first use and reloaded when their metadata changes, so the streaming
  incident stage sees the daily update.
- **The provider is always present** and finds nothing without lists, so a stage started before
  the first download still sees the lists; incidents, reasons and limitations are unchanged
  when no lists are stored.
- **Scoring.** +15 for a listed address, +8 when the list's data is more than 7 days from the
  incident's last event, inside the existing reputation cap of 20, with a limitation. The age is
  judged against the activity, not the clock, as suppression expiry is (ADR-0043), so rebuilt
  incidents score the same. The reason carries the credit the publisher asks for.
- **Domains and URLs** are stored and looked up (`prohori intel lookup`) but not yet scored:
  incidents have no domain indicators until the endpoint steps (53, 65) add them.
- **Airflow.** The enrichment refresh DAG runs `prohori intel update` for the lists named in
  `PROHORI_INTEL_LISTS` (empty by default: the stack downloads nothing unless asked), as a task
  independent of the cache refresh.

**Consequences.** Users get key-free reputation for botnet C2 servers and hijacked networks.
abuse.ch's terms say access to its platforms is for "Authenticated Users" (section 2.1) while
also saying Feodo Tracker is free to use without limitations under CC0 (section 3.4); the Feodo
file downloads without a key, and LICENSES.md records both. The Feodo list was empty but for one
entry when checked (botnet takedowns), so its value today is small; Spamhaus DROP carries most of
the signal.

## ADR-0050: Per-account baselines from local locations, judged against earlier sign-ins only

- **Date:** 2026-11-29
- **Status:** Accepted

**Context.** Step 38 flags sign-ins that are implausible or unusual for the account: impossible
travel, a new country or network, an unusual hour. Rules are history-free (ADR-0009), so this is
incident context, like novelty (ADR-0014).

**Decision.**

- **History.** The sign-in history keeps, per account, the 64 latest successful sign-ins (time
  and address) in timestamp order, besides the distinct addresses and clients it already kept.
  Every check uses only sign-ins strictly earlier than the one judged, so batch (whose history
  also holds later sign-ins) and stream agree. A sign-in older than the dropped ones is not
  checked.
- **Which sign-ins.** Every sign-in to the accounts the incident's alerts are about (alert
  entities and the incident's keys) from 30 minutes before its first event to its last, not only
  the sign-ins in its alerts: PRH-ACCT-001 (a sequence) often matches the owner's sign-in and
  the attacker's change, leaving the attacker's sign-in out. Accounts that only appear in the
  events (the victims of a spraying address) are left out, so their own sign-ins are not scored
  and every account a reason names is among the incident's entities, where redaction finds it.
- **Locations from local data only.** A `locate()` on the GeoLite2 and offline providers gives
  coordinates, accuracy radius, country and ASN. The builder calls it directly, never through
  `enrich_ip`, so an account's earlier addresses never reach AbuseIPDB or VirusTotal, and the
  `lookup()` output and the reports are unchanged. The offline data gained a `locations`
  section (exact addresses, then networks: the customers' documentation networks in Dhaka, the
  attackers' provider in Amsterdam). The 2,000 most recently used locations are cached.
- **Thresholds, conservative.** Travel needs at least 500 km after subtracting both accuracy
  radii (100 km when unknown) and more than 1,000 km/h; new network only when the country is not
  new; unusual hour needs 10 earlier sign-ins and allows one hour either side, in UTC. Points:
  +15, +8 or +5, +5, together at most 20, each with the numbers in its reason. Reasons name
  countries, never cities, coordinates or the earlier address (it is not an incident indicator,
  so redaction would not know it), which also keeps GeoLite2 use away from locating a person.
- **`allow_asns`** in the suppressions file, with reason, owner and expiry like every entry,
  judged at the incident's last event (ADR-0043). It never suppresses an alert; its networks and
  `allow_ips` addresses are left out of the comparisons, and the incident says which entries did.
- **Scenario and measurement.** `impossible-travel` (expected rule PRH-ACCT-001); its `heldout`
  (a proxy in the victim's country) and `heldout2` (a proxy on the victim's network) are written
  by hand, since the ADR-0036 rule has no rate or source count to change here. The signals are
  measured by `scripts/evaluate_baselines.py` on attack and benign incidents of every scenario,
  so false signals in the background are on record.

**Consequences.** The default attack is seen as impossible travel and a new country in 5 of 5
runs, the country proxy only as a new network, the network proxy not at all. Background false
signals are few, mostly customers who also sign in through a shared office address on another
network. The simulator puts every customer in one city, so it cannot measure geolocation error;
the thresholds are set for it instead. PRH-ACCT-001 missed `heldout2` in 3 of 5 runs because of
the sequence semantics, fixed in ADR-0051.

## ADR-0051: A waiting sequence follows the latest first step

- **Date:** 2026-11-29
- **Status:** Accepted

**Context.** A sequence rule's window opened at its first step and, until it expired, later
first-step events were ignored (ADR-0009, step 11). For PRH-ACCT-001 (a sign-in, then a
sensitive change within 30 minutes) that meant an attacker who signed in while the owner's
window was open was never matched if the change came after the owner's window closed: step 38's
`impossible-travel` scenario missed 3 of 5 `heldout2` attacks that way. The same pattern let a
long password-guessing run expire PRH-AUTH-003's window before the success.

**Decision.** While step 1 has completed but no later step has matched, new step-1 events build
up a fresh first step; when it completes, the sequence restarts from it. Once a later step has
matched, step-1 events no longer restart it, so a multi-step sequence in progress is kept. When
a sequence expires, step-1 matches still inside the window count towards the next one. A change
after the latest sign-in is matched if it falls within the window of that sign-in, which covers
every change the old rule matched after a later sign-in (it was processed before that sign-in
arrived), so no alert is lost; the alert lists the latest sign-in.

**Consequences.** PRH-ACCT-001's recall on the simulator is 100 % in every variant (90 %, 80 %
and 50 % before); it also matches the held-out account takeover's late change through the
owner's own sign-in, so that row's credit is partly coincidence. It raises more alerts on
benign changes (precision stays at about 4 %, as before: the rule is noisy by design). Alert
ids that included an earlier sign-in change, and so do the ids of the incidents they form,
including the sample incident (now `INC-50346218c2074354`). Recorded LLM answers for the
changed evaluation cases went stale.

## ADR-0052: Narrowing the known limits (step 38c, part A)

- **Date:** 2026-11-29
- **Status:** Accepted

**Context.** The owner asked to narrow the limits listed after step 38: spraying spread over many
networks, impossible travel's blind spots, the abuse.ch terms and a gap in incident entities.

**Decision.**

- **PRH-AUTH-011, site-wide spraying** (experimental): failures of at least 38 distinct existing
  accounts per log in 1 h, from any addresses; PRH-AUTH-008 also needs 38 addresses. The
  threshold is twice the benign maximum (19) of the default variants, written into the plan
  before any held-out run was scored, with the target "held-out 2 password spraying caught in at
  least 4 of 5 runs". It is an expected rule of `password-spraying`.
- **New device from the user agent:** the browser family and system ("Chrome on Windows") or a
  program's product token, never the exact string, compared only with earlier sign-ins that had
  a user agent; folded into the new-client component (one +5). Product tokens are limited to a
  plain word, since the user agent is attacker-controlled.
- **Location error measured, not modelled:** `scripts/evaluate_baselines.py` places 5, 10 and 20 %
  of the documentation addresses (by a seeded hash) at a carrier gateway in Singapore and counts
  false signals on the default variants. The logs, the offline data and every other result are
  unchanged.
- **abuse.ch:** an optional `ABUSECH_AUTH_KEY`, sent as `Auth-Key` only to hosts the catalogue
  lists for that source (`feodotracker.abuse.ch`), never stored or printed.
- **Entities:** the addresses and accounts of sensitive changes join the incident's entities, as
  those of sign-ins already did, so a change from another address than the matched sign-in is
  named and redacted like every value.
- **`record --stale`:** recorded answers whose prompts changed are found by replaying them offline
  and recorded again; the others are kept.

**Consequences.** PRH-AUTH-011 **missed its target**: 0 of 5 held-out 2 spraying runs (and 0 in
the other variants). That attack tries 30 accounts, and with the background's failing accounts
the hour stays under 38, twice the busiest benign hour; a site-wide count cannot tell a 30-account
spray from a busy hour at this site's size, and the threshold was not changed after scoring. The
rule fires on credential stuffing (10 true positives per variant, none false) and would fire on
larger sprays. Low-and-slow spraying needs a signal the logs here do not carry (the password
itself) or per-account history across days. The location-error table shows 4 false travel flags
in 372 benign incidents at 10 % misplaced addresses. Three LLM evaluation cases changed and were
recorded again for Gemini (3 requests).

## ADR-0053: Azure Activity and Google Cloud audit logs; more cloud rules (step 38c, part B)

- **Date:** 2026-11-29
- **Status:** Accepted

**Context.** Steps 35 and 38 left follow-ups: Azure and Google Cloud audit logs, more AWS rules
(security-group changes, CloudTrail selectors, log-bucket deletion) and S3 and Lambda data events.

**Decision.**

- **Two parsers written from the official schemas only** (no real tenant's logs were available,
  which the docs say): `azure_activity` reads both the storage/Event Hubs export and the Log
  Analytics `AzureActivity` table; `gcp_audit` reads `LogEntry` records with an `AuditLog`
  payload and skips the rest. Actions follow the CloudTrail pattern (`azure.<provider>.<path>`,
  `gcp.<service>.<method>`), the original names stay in `extra`, and the optional `cloud` group
  gains the providers `azure` and `gcp`. Detection recognises both, and the record splitter
  also takes `{"records": [...]}` and plain JSON arrays.
- **CloudTrail:** `ModifySecurityGroupRules` is read into `extra.world_ports` like the ingress
  calls (its request cannot say whether a rule is incoming or outgoing, which PRH-AWS-008 now
  states); data events are flagged and keep the bucket, object key and function.
- **Rules, all experimental and not evaluated** (no scenario writes these calls; adding one per
  provider would move every simulator-derived number for little gain): PRH-AWS-009 (selectors),
  010 (bucket deleted; which bucket a trail uses cannot be known history-free, so every deletion
  is reported), 011 (100 distinct objects read by one identity in 10 minutes, a threshold with
  no measurement behind it, stated), 012 (Lambda code or configuration), PRH-AZ-001/002 and
  PRH-GCP-001/002/003. ATT&CK T1098.003, T1485, T1530 and T1648 were checked against the pinned
  v20.0 bundle and added.
- **Sigma:** `azure/activitylogs` and `gcp/gcp.audit` are mapped.

**Consequences.** 55 built-in rules. Sigma rules converted from SigmaHQ `ddf1d4f` went from 1,815
to 1,860 with the two logsources.

## ADR-0054: More of Sigma: encodings, fieldref, correlations and three logsources (step 38c, part C)

- **Date:** 2026-11-29
- **Status:** Accepted

**Context.** The importer of step 36 skipped base64 and UTF-16 encodings, `fieldref`, `near`,
correlation rules and the PowerShell, Windows System and Linux process logsources. Before this
step the skip reasons on SigmaHQ `ddf1d4f` were counted: the logsources were worth most
(`ps_script` 165 rules, Linux `process_creation` 123, `system` 63, `ps_module` 33), the
modifiers little (`fieldref` 4-6, `base64offset` 4-8, `wide` 1) and correlation and `near` none.

**Decision.**

- **Encodings are written out at conversion**: `base64` once, `base64offset` as the three forms
  Sigma defines (checked against the specification's example), with a UTF-16 encoding first
  when given. A UTF-16 encoding alone is skipped: fields hold decoded text.
- **`fieldref` became a Prohori modifier** in the shared matcher, so rules and suppressions both
  have it; it needs the event, so a suppression decided by an alert's entities never matches it.
  The importer converts plain `|fieldref` only.
- **Correlation rules** are read from multi-document files (at most 20 documents), resolved
  against the rules of the same file: `event_count` and `value_count` over one rule become
  aggregates, `temporal_ordered` a sequence of the rules' single selections. Unordered `temporal`
  has no equivalent and is skipped; so is `near`, deprecated by Sigma in favour of it.
- **New event sources:** PowerShell 4104/4103 and System 7045/104 through `windows_security`
  (their own log sources), and Sysmon for Linux through the Sysmon path (its provider, and the
  XML inside syslog lines). Script text goes to a new optional `script` group of up to 8,192
  characters, since `extra` values stop at 1,024. Linux process creation is read from Sysmon for
  Linux, not auditd: Sysmon gives whole process events with the fields Sigma's
  `process_creation` rules use, while auditd needs several records joined by event id.

**Consequences.** 2,225 of SigmaHQ's 3,164 rules convert (1,815 in 1.2, 1,860 after
part B). PowerShell script blocks split into parts are matched part by part, a documented gap.

## ADR-0055: Failed sign-ins that are never followed by a success (step 38d, part A)

- **Date:** 2026-11-30
- **Status:** Accepted

**Context.** PRH-AUTH-011 (ADR-0052) missed password spraying spread over many networks: a
site-wide count of failing accounts cannot tell a 30-account spray from a busy hour. The two
differ in what happens next: a user who mistypes signs in a moment later from the same place,
while a spray's failures stay failed. Only a rule can raise an alert (the incident layer works on
alerts), so this needs the rule language to say "not followed by".

**Decision: the rule language.** An aggregate may say `unless_followed` (a selection, the
fields that must be equal, a time up to 1 day): a candidate event counts only when no event of
that selection with the same values follows within the time. The engine holds candidates until
their time has passed in event time and counts them then, in timestamp order; a reorder-buffer
flush on a quiet input leaves them waiting, and the end of the input (`RuleEngine.finish`, also
the pipeline's final flush marker) decides the rest as not followed. At most 10,000 wait per
rule; beyond that the oldest is decided early (counted in `waiting_decided_early`), which can
only add alerts.

**Decision: one rule, PRH-AUTH-012** (experimental, an expected rule of `password-spraying`):
existing-account failures, app and SSH, not followed within 30 minutes by a success of the same
account **from the same address**, distinct accounts per log in 1 hour. The same address,
because the spray's targets are real customers, and the owner's own sign-in from home must not
clear the attacker's failure. Only this rule is registered; no second candidate is scored.

**Decision: the threshold, fixed before any held-out run.** Every simulated user who mistypes
signs in again within a minute, so the benign maximum is 0 and ADR-0036's "twice the maximum"
would only reflect the simulator. The benign model is stated instead: an evaluation-only
perturbation (`prohori.simulate.unrecovered_eval.abandon`) drops the success after a seeded
share of benign failures, as if the user gave up; the simulator, its fixtures and every other
result are unchanged. **Threshold = max(2, ceil(2 x the benign maximum at 25 % abandonment))**
on the default variants, seeds 1 to 5 (`scripts/evaluate_unrecovered.py derive`, written to
`results/unrecovered_eval.json`):

| Users who give up | 0 % | 5 % | 10 % | 25 % | 50 % |
| --- | ---: | ---: | ---: | ---: | ---: |
| Most such accounts in one log and hour | 0 | 3 | 4 | **6** | 6 |

The threshold is **12**. The 25 % is the author's choice, pessimistic on purpose; no published
rate was found.

**Decision: the fresh held-out and the targets**, written and committed with the rule before
they were run. `heldout2` seeds 1 to 5 were seen when PRH-AUTH-011 was scored, so the held-out
runs are `heldout2` seeds **6 to 10** of `password-spraying`, never generated before; the
default variants, seeds 6 to 10, give the false alerts. `scripts/evaluate_unrecovered.py score`
runs once and refuses to run again or with another threshold. Targets:

1. PRH-AUTH-012 fires on the attack lines in at least 4 of the 5 `heldout2` runs, seeds 6 to 10.
2. No false alert on the default variants as simulated, seeds 1 to 5 and 6 to 10.
3. No false alert on the default variants, seeds 6 to 10, at 25 % abandonment.

Reported, not targets: false alerts at every share, and the usual variants and seeds in
`results/rules_eval.json`. A miss is reported with its cause, and nothing is changed after
scoring.

**Results** (scored once, after the pre-registration commit 46a1839 was pushed):

- `heldout2` password spraying, seeds 6 to 10: **caught in 5 of 5 runs** (10 alerts, all on
  attack lines). Target 1 met.
- False alerts on the default variants, every scenario: **0** at 0, 5, 10, 25 and 50 %
  abandonment, on seeds 1 to 5 and on seeds 6 to 10. Targets 2 and 3 met.
- On the usual seeds 1 to 5 the rule fires on password spraying in every variant and on
  credential stuffing (`results/rules_eval.json`).

**What this does not show.** The 25 % was chosen knowing that the spray tries 30 accounts in
about 20 minutes, so the targets were never in much doubt; the honest uncertainty is the false
alerts on a real site, which depend on how often its users give up, and which the simulator
cannot measure. A spray slower than about 11 accounts an hour stays under the threshold, and one
that succeeds from the same address clears that account's failure (PRH-AUTH-003 and
PRH-AUTH-010 look for that). The alert comes 30 minutes after the failures.

## ADR-0056: The Linux audit log, Entra ID and the rest of the Sigma gaps (step 38d, part B)

- **Date:** 2026-11-30
- **Status:** Accepted

**Context.** After step 38c, the largest groups of SigmaHQ rules Prohori skipped for want of a
parser were auditd (53 rules) and Entra ID (81: 44 audit, 18 sign-in, 19 risk detection); text
split between two parts of a PowerShell script block was never matched; and a correlation rule
had to sit in the same file as the rules it names.

**Decision.**

- **auditd: one event per record.** SigmaHQ's auditd rules match single records (each selection
  names its `type`: `EXECVE` with `a0`, `PATH` with `name`, `SYSCALL` with `SYSCALL`), so the
  parser does not merge an audit event's records into one; it copies the `SYSCALL` record's
  context (program, process ids, user, system call, key) into the records that follow it, which
  auditd writes after it. `EXECVE` arguments are decoded from hex; `SYSCALL` arguments stay raw,
  as one SigmaHQ rule matches `a0: 26` (0x26). Raw logs give system calls as numbers: they are
  named from the enriched format or, for x86-64, a table of the calls rules name; otherwise the
  number stays and a rule naming the call does not match. `EXECVE` records are also
  `process.created`, so Linux `process_creation` rules see them (without the parent program).
- **Entra ID: one parser for three record kinds**, told apart by `category` (the export shares
  Azure Activity's envelope, so it is checked first) or the Log Analytics table. Sign-ins become
  `auth.signin.*` events so the built-in rules and the account baselines apply. Field names
  follow Microsoft Graph's `signIn`, `directoryAudit` and `riskDetection` resources and the Log
  Analytics columns; the samples were written from those published schemas, not exported from a
  tenant. Events are timed by when they were logged, not by a risk detection's activity time,
  which can be hours earlier and would make the record late for the rules. The Sigma mapping
  lists both casings SigmaHQ uses; `properties.message` and `OperationName` of audit logs are the
  activity's display name (SigmaHQ's values are names such as "Add member to role"); whole
  `TargetResources` and `ModifiedProperties` values are not mapped, since Prohori keeps only the
  first target and the modified properties' names.
- **Script blocks in parts:** each part starts with the last 1,024 characters of the part before
  it, when that part was read just before (at most 64 blocks wait), rather than one joined event:
  no schema change, bounded memory, and no event delayed or out of order.
- **Correlations across files:** a correlation rule that names rules of other files is converted
  after every file is read; its own file is searched first, and a name carried by rules of two or
  more other files makes it skipped with the reason instead of tied to one of them.

**Consequences.** 2,344 of SigmaHQ's 3,164 rules convert (2,225 after step 38c): auditd 52 of 53
(one needs `euid`), Entra ID 67 of 81 (the rest need `expand` placeholders or whole target
values). macOS process creation (67 rules) needs Apple's Endpoint Security events, which the
endpoint steps cover. Nothing in the simulator writes these logs, so they are tested with the
hand-written samples and fixtures only.

## ADR-0057: Local and OpenAI-compatible LLM providers (step 39)

- **Date:** 2026-12-04
- **Status:** Accepted

**Context.** The LLM analyst had one real provider, Gemini, so every explanation left the
machine. Analysts who may not send incidents anywhere need a model on their own machine, and
others use a hosted or self-hosted server with the OpenAI chat-completions interface.

**Decision.**

- **Two providers without an SDK.** `ollama` calls Ollama's `/api/chat` (not streamed) and
  `openai-compatible` calls `<base URL>/chat/completions`, both with `httpx`, already a core
  dependency. They are given the same `Request` as Gemini, so redaction, fencing, the tools, the
  answer checks and the fallback do not change, and `--show-payload` is identical for every
  provider. Only the minimal documented contract is used (`model`, `messages` with a system and
  a user message, `max_tokens`, `temperature`; Ollama's `num_predict` and `temperature`), since
  servers differ beyond it.
- **"Sends data" is decided per endpoint.** A request stays on the machine only when the base
  URL's host is `localhost` or a literal loopback address. Host names are never resolved, so a
  name that points at this machine still counts as sending (the safe direction, and no DNS
  rebinding). A local provider reports `sent: false`.
- **Another machine is an explicit choice.** Ollama has no TLS or keys, so a non-loopback Ollama
  URL needs `PROHORI_LLM_ALLOW_REMOTE=true`. An OpenAI-compatible server on another machine is
  allowed over https; plain http needs the same setting. User names and passwords in the URL,
  queries and fragments are refused.
- **Hardened client.** No redirects are followed (a redirect could leave the machine), proxies
  from the environment are ignored for a loopback URL, TLS is verified, answers over 1 MiB are
  refused, and errors drop the key and any bearer token.
- **The budget counts every real request.** `PROHORI_LLM_DAILY_REQUESTS` now applies to local
  providers too (it was spent only for providers that send). It also bounds runaway tool rounds;
  raise it for a local model.
- **No default model** for the new providers: `PROHORI_LLM_MODEL` (or `--model`) is required,
  and its absence gives the local fallback with that reason, rather than asking a local server
  for a Gemini model name.

**Consequences.** The analyst can run fully offline with Ollama. No local model is installed on
the development machine, so the evaluation has no Ollama recording; `python -m
prohori.llm.evaluate record --system ollama` records one when a model is available. Servers
that accept only `max_completion_tokens` (some newer hosted models) refuse the request; the
fallback then says why.

## ADR-0058: PDF reports with ReportLab and a bundled Bangla font (step 40, part A)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** Analysts need a report they can print, archive and send to people who do not use
Prohori. It must come from the same view model as the other formats, keep redaction and the
fail-closed check, draw Bangla correctly and install from wheels on Windows, macOS and Linux
without a browser or system libraries.

**Decision.**

- **ReportLab 5.1** (BSD, a pure-Python wheel) with its `shaping` extra, which adds `uharfbuzz`
  (Apache 2.0, bundling HarfBuzz under MIT; abi3 wheels for all three systems). fpdf2 also shapes
  text, but it is LGPL; WeasyPrint needs GTK and Pango; a headless browser is out of scope. The
  `pdf` extra holds them, so the base install does not grow.
- **One bundled font for both scripts.** Hind Siliguri (SIL Open Font License 1.1) covers Latin
  and Bengali, so every paragraph uses one font; switching fonts inside a shaped paragraph breaks
  Bangla shaping. The two files (about 540 KB) ship with their licence in the package, pinned to
  a Google Fonts commit with SHA-256 values in LICENSES.md.
- **Every value is escaped.** ReportLab paragraphs are markup (`<img src>` reads files or URLs,
  `<a href>` makes links), so each value is XML-escaped and nothing else is passed as markup.
  The footer is drawn as plain text.
- **Reproducible bytes.** ReportLab's `invariant` mode writes no creation time or random document
  id; the title is `Incident <id>` and the other metadata is empty.
- **Bounded layout.** Long words are split, table rows may split across pages, and at most 1,000
  timeline entries are drawn (the rest are counted), so a huge incident still renders in seconds.
- **Bytes next to text.** `ReportFormat.PDF` is binary: `render_bytes` and `make_report_bytes`
  return any format as bytes, and `render` and `make_report` refuse PDF. The leak check now runs
  before rendering, so nothing is drawn from a failed redaction. A missing extra is a usage error
  (exit 2) before `report`, `triage` or `demo` does any work, and a PDF is never written to a
  terminal.
- **Tests compare text.** The golden file is the text pypdf extracts (spaces collapsed), so it
  stays readable; Bangla shaping is checked by rendering with and without HarfBuzz.

**Consequences.** Characters outside Latin and Bengali (other scripts, arrows, check marks) show
as empty boxes. The PDF does not list more than 1,000 timeline entries. Shaping in ReportLab is
marked experimental by its authors, so Bangla output has been checked for conjuncts by test, not
proofread by a native reader.

## ADR-0059: Incident notifications: signed webhook, Slack and email (step 40, part B)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** Analysts want incidents where they already work, and the endpoint steps will need
the same delivery when the desktop app is closed. Notifications send incident data to outside
services, so they need the same care as the LLM analyst: an allow-list, redaction that fails
closed, and secrets that never show up in output.

**Decision.**

- **A `prohori.notify` package independent of the command line**, used by `prohori notify`,
  `triage --notify` and the pipeline's incidents stage (through a callback that runs after the
  incident is published and whose errors are only counted).
- **Three channels with no new dependency:** a JSON webhook over `httpx`, Slack incoming
  webhooks, and email with the standard library's `smtplib`.
- **Content:** an allow-listed summary (no timeline, no enrichment data), built from the report
  view model and redacted with the report redactor, failing closed. **Default redaction is
  accounts only**, chosen on the owner's behalf: addresses are usually the evidence an analyst
  acts on, and `PROHORI_NOTIFY_REDACT=all` hides them too.
- **Webhook signing** in the common `t=<time>,v1=<HMAC>` form over `<time>.<body>`, with the body
  serialised once so the signature covers the exact bytes sent, a delivery id stable across
  retries, and a required secret of at least 32 characters.
- **Slack** accepts only `hooks.slack.com/services/` URLs and sends `plain_text` with link
  previews off, so data can neither mention people nor make Slack fetch a URL.
- **Email** uses implicit TLS or STARTTLS with certificate checks; plain SMTP is not offered.
- **URLs are secrets:** read only from the environment or `.env`, never accepted as flags, never
  printed; errors name the host. https only, no user info, no redirects.
- **Once per incident and channel**, recorded in SQLite after a successful send, with an hourly
  limit per channel in the same file. The pipeline keeps the file in its state folder, so a
  restart, which rebuilds the same incident ids, does not resend.
- **Bounded retries:** three attempts on transport errors, 429, 5xx and SMTP 4xx, with short
  backoff and a capped `Retry-After`.
- **Exit codes:** `notify` exits 1 on a failed delivery (an alias of the existing failure code);
  `--notify` on other commands only reports failures on stderr.

**Consequences.** The Docker stack does not notify yet (its compose file passes no notification
settings and its cache does not persist). Deliveries are synchronous, so a dead channel slows
the pipeline's incidents stage for up to about a minute per incident. Incidents over the hourly
limit are dropped with a report, not queued.

## ADR-0060: Endpoint defense architecture and the policy file (step 41)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** Prohori is to become a real-time defender for the owner's own Windows PC
(v1.3.0 to v1.7.0; v1.8.0 since the 2026-12-05 reordering). Code that acts on a real PC can do real damage, so the design, the safety
rules and the policy format come first, before any code touches the operating system.
[ENDPOINT.md](ENDPOINT.md) has the threat model, the coverage table and the safety rules.

**Decision.**

- **Architecture:** sensors produce the existing `Event`; YAML rules and stateful detectors
  raise `Alert`s; a declarative policy decides; a response engine acts and records an undo for
  every action; an append-only hash-chained audit log records it all; an elevated service runs
  the loop, and the command line and apps only talk to it.
- **No kernel driver.** Drivers need a paid Microsoft signing certificate. Up-front blocking
  comes from Windows features Prohori configures; Prohori's own containment is user mode and
  happens after the event.
- **Defender stays on.** Prohori layers on Windows Security, never replaces or disables it.
- **The policy file**, version 1: a global mode ceiling, extra protected paths, allow entries in
  the suppression format (ADR-0043) plus an optional signer, playbooks and quotas. Read with the
  rule-file limits (safe YAML, size, no aliases); a file with any problem is refused whole.
- **Every mode defaults to `observe`**, global and per playbook, so `ask` and `enforce` are
  always written out. The effective mode is the lower of the two.
- **First matching playbook wins**, in file order; others that match are reported, never
  combined, so one alert's actions are easy to predict.
- **A pure decision function** (alert + policy -> actions, mode, reasons). It reads no clock:
  allow entries apply by the alert's time, as suppressions do. `prohori policy explain` runs the
  same function the service will.
- **The never-touch list is code, not policy.** It matches the process an action would act on
  (`process.name`, `process.executable`, `process.pid`), never the parent, by name with case,
  `.exe` and path forms normalised; process ids 0 and 4; and Prohori's install folder. Matching
  by name is deliberately cautious: a look-alike name is also spared by the response engine,
  but it still alerts, and catching look-alikes is a detection rule's job. The names were
  checked on Windows 11 build 26300 with a read-only `Get-Process`.
- **Actions declare their target** (process, file, address or none); an action whose target
  the alert does not name is dropped with the reason instead of guessing.
- **Rule patterns are case-sensitive globs** with only `*` as a wildcard, matched the same way
  on every platform (not `fnmatch`, which follows the platform's letter-case rules).
- **`prohori policy validate` exits 2** for an invalid policy, like other invalid settings
  (`rules validate` keeps its 1).

**Consequences.** Nothing acts on the PC in this step. Quotas and protected paths are validated
but unused until their features arrive. A future version of the policy file needs a migration
note, since version 1 is the only one read. The never-touch list cannot be extended by the
user yet; a protected-programs list in the policy can be added later without weakening it.

## ADR-0061: Endpoint event fields and the operating-system interface (step 42, part A)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** Endpoint features need events about devices, power changes and file content, and
every one of them must be testable without acting on a real PC (ADR-0060, rule R8). Step 42 was
split: part A adds the fields and the interface; part B adds the low-latency path, the scenario
harness and the benchmark.

**Decision.**

- **Additive, optional fields:** `file.entropy` (0 to 8 bits per byte), a `device` group
  (`type`, `name`, `vendor_id`, `product_id`, `bus`, `id`) and a `power` group (`state`, a closed
  list), with the categories `device` and `host`. The new groups, and `file.entropy` inside the
  existing `file` group, are left out of the JSON when unset, so earlier events serialise
  byte for byte as before. The plan's `device.class` is `device.type`: `class` is reserved in
  Python and field paths follow attribute names. Vendor and product ids are stored in lower
  case.
- **One `OperatingSystem` protocol** for every read and action: processes, suspend and resume,
  firewall blocks, moving files, registry reads and exports, devices, the lock screen and the
  clock. Endpoint code never reads wall time directly.
- **Processes are identified by pid and start time** (`ProcessRef`). Windows reuses pids; an
  action whose pid now belongs to a process with another start time fails with
  `ProcessChangedError` instead of acting on the wrong program.
- **Firewall rules are blocks in the `Prohori` group with an expiry**, enforced at the
  interface, so the recovery script can find them all (R3, R4).
- **`FakeOS`** is an in-memory machine with the boot processes of a real Windows PC, a clock
  that moves only when a test says so, Windows-style pid reuse, case-insensitive paths, a
  record of every call, and scripted activity that produces events with the Sysmon parser's
  action names. Kill and priority changes are left to the response engine (step 44).

**Consequences.** No real backend exists yet; it comes with the live sensors and must pass the
same interface tests. `FakeOS` protection of boot processes models Windows' own refusals, not
Prohori's never-touch list, which the policy applies before any call is made.

## ADR-0062: The low-latency endpoint path and scenario harness (step 42, part B)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** Safety rule R10 gives 1 s from event to alert. Log files are evaluated through a
reorder buffer (five minutes in the pipeline) because their lines arrive out of order, and even
with zero lateness the engine holds the newest event until a later one arrives, since events
with the same timestamp may still come. For endpoint events that would delay a single-event
rule until the next event, which may be minutes on a quiet machine. Flushing after every batch
is not a fix either: a later event with the same timestamp and a smaller id would then count as
late and be dropped.

**Decision.**

- **An ordered mode in the rule engine** (`RuleEngine(ordered=True)`, threaded through the
  pipeline's `Detector`; off by default, so log replay and every existing caller are
  unchanged). Each event is evaluated on arrival; an event with the same timestamp as the last
  one evaluated is evaluated after it in arrival order; only a strictly earlier timestamp is
  late. A test runs every sample log and simulator scenario through both modes, sorted by
  timestamp and id, and requires identical alerts. This replaces the plan's "zero lateness",
  which still holds back the newest event.
- **`EndpointPath`** reuses the pipeline's `MemoryTransport` and `Detector`, with the operating
  system's clock as the reference time, and decides each alert with the policy at once. No
  incident stage: incidents wait to group alerts, responses cannot.
- **Lost events are visible.** The path counts late, future, duplicate and unreadable events;
  a scenario fails if any event was not evaluated.
- **Scenarios** are YAML scripts of timed `FakeOS` activity with the alerts and decisions they
  should lead to, replayed deterministically. Until the response engine exists (step 44) they
  check decisions, not actions taken, and fail if the machine was acted on at all.
- **The benchmark** (`scripts/endpoint_latency.py`) times each event from hand-over to decision
  with every built-in rule loaded, after a warm-up, and writes p50, p95 and p99 to
  `results/endpoint_latency.json`; the docs are generated from that file. The target is 50 ms at
  the 95th percentile, leaving the rest of R10's second for Windows and Sysmon. The CI test runs
  a short benchmark with a generous bound, since shared runners are noisy.

**Consequences.** In ordered mode an event even slightly older than the last one evaluated is
dropped (and counted). One Windows channel delivers in order, but the live sensors (step 46)
merge several channels (Sysmon, Security, PowerShell) whose events can interleave out of
order; step 46 must either merge them with a small bounded lateness or measure the drops. The
benchmark leaves out reading events from Windows; the drills (step 67, now step 75) measure the whole chain.

## ADR-0063: The tamper-evident audit log (step 43)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** Every alert, decision and action of the endpoint defenses, and later every guarded
AI-agent action, must be recorded so that a deletion or an edit is detectable (threats S2.7 and
S3.4). The writer must survive crashes without leaving a log that looks tampered with.

**Decision.**

- **Hash chain over exact bytes.** Each record is ASCII-only JSON with sorted keys, and `prev`
  is the SHA-256 of the exact bytes of the previous line. Files are written and read in binary
  mode and split only on `\n`, so no line ending or Unicode line separator in attacker-supplied
  data can change how records are counted.
- **A signed head after every record**, replaced atomically, so records cut from the end are
  detected, not only those before the last checkpoint. The audit volume (alerts, decisions,
  actions) is low enough for that.
- **Signed checkpoints** every 100 records or 5 minutes, and at close, with the head copied to an
  optional second folder. The copy catches a log and head rolled back together.
- **HMAC-SHA256 with a random key in the OS credential store** through `keyring` (MIT), behind a
  new `endpoint` extra so the base install stays light. `verify` only reads the key. Tests use
  an in-memory credential store; no test touches the real one.
- **Rotation** at 16 MiB: a checkpoint, the file closed (Windows cannot rename an open file) and
  renamed atomically, and a new file whose first record chains to the old one. Files are
  ordered by their first `seq`, not their names.
- **Crashes.** Every record is flushed and synced before the head moves; directory syncs run on
  POSIX only (Windows cannot open a directory). An unfinished last line is a warning, removed by
  the next writer with a `recovered` record giving its length and hash. One record past the
  head is a warning (a crash between the two writes); more is a problem.
- **One writer**, enforced with an OS file lock released when the process ends, so a crash
  leaves no stale lock.
- **Reporting:** the first broken link only, as the last record that checks out and the first
  that does not; everything after it can no longer be trusted.
- **The log-clearing rule** the plan asked for already exists (`windows-log-cleared.yml`, Windows
  Security 1102 and System 104).

**Consequences.** Until the service runs under its own account (step 45), a program running as
the user can read the key, so the signature protects against other users and offline edits,
not against a same-user process. An administrator can delete everything; the checkpoint copy
and the heartbeat make that visible. Records after the last copy can be cut together with the
head without the copy noticing. Every record costs a few disk syncs, so the latency benchmark
runs without the audit log.

## ADR-0064: The response engine and the undo journal (step 44, part A)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** Policy decisions must become actions that are fast, checked against the machine as
it is when they run, and undoable by Prohori or without it (rules R2, R3, R4, R5). Step 44 is
split: part A is the engine, the journal and the self-limit on `FakeOS`; part B is the Windows
backend, `respond undo` and `release --all`, the recovery script and the live test on a GitHub
Windows runner.

**Decision.**

- **One plan and one undo per action.** A plan checks the target and returns what will be
  touched, the undo (JSON) and a function that acts. A test checks that every policy action has
  a plan.
- **Checked again at the moment of acting.** Alerts carry a pid but no start time, so the process
  holding the pid is accepted only if it started no later than the alert's first event and its
  executable (or name) matches the alert; a pid alone is refused. The never-touch list is checked
  on the live process. Files in protected folders (built-in and the policy's) are never moved;
  loopback, unspecified and multicast addresses are never blocked.
- **The journal lives in the audit log** as `action` and `undo` records: `intent` (with the
  undo) before acting, then `done` or `failed`; `refused` when a check stops it. Undos are
  idempotent, so an `intent` without an outcome is simply undone at the next start, and a failed
  action is undone at once. The journal is replayed only when the audit log verifies; otherwise
  its actions are not acted on, so an edited record cannot steer an undo.
- **TTL only where staying on hurts the user.** Network blocks, isolation and lowered priority
  end after the playbook's `ttl`; suspension, quarantine and disabled persistence stay until
  undone, because ending them by timer would release the threat.
- **Undo never overwrites**: a file comes back only to a free path with unchanged content, a
  registry value only if nothing else was written there since.
- **The breaker (R5):** more than 10 enforced actions in a sliding minute turn later `enforce`
  decisions into proposals, raise a `PRH-SELF-001` alert (it reuses the triggering alert's event
  ids, as `Alert` needs at least one), and stay tripped across restarts (a `breaker` record)
  until the user resets it. Approved proposals do not count.
- **Scope of `disable_persistence`:** `Run`/`RunOnce` values (exported first) and Startup-folder
  items (quarantined). Scheduled tasks and services wait until sensors name them.
- **`ask`** produces in-memory proposals; the approval window comes with the service.
- **The interface grew** `kill_process`, `set_priority`, `copy_file`, `file_exists`,
  `file_sha256`, `write_text`, `set_execute_denied`, `expand_path`, `registry_set` and
  `registry_delete`, all on `FakeOS` with their calls recorded.

**Consequences.** Nothing acts on a real PC until part B. `respond list` only reads. A
same-user process that can read the audit key (until step 45) could forge a consistent journal;
the service account closes that.

**Corrected in 1.8.0:** files were moved to and from the quarantine without a look at the folders on the way. A user's program could
replace a folder of its own with a junction to a system folder, and the undo, which runs with administrator rights, followed it. Now
every folder on the way is checked right before each move, and the recovery script does the same. A swap within the moment between the
check and the move is still possible.

## ADR-0065: The Windows backend, undo commands and recovery script (step 44, part B)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** The response engine (ADR-0064) acted only on `FakeOS`. Part B gives it the real PC,
ways to undo everything with and without Prohori (R4), and a live test, while keeping the rule
that tests never act on the developer's or the owner's PC (R8, R12).

**Decision.**

- **`WindowsOS`** uses psutil for processes (added to the `endpoint` extra; BSD 3-Clause), the
  NetSecurity PowerShell module for firewall rules, `icacls` to deny execution, `winreg` (64-bit
  view) for the registry and `LockWorkStation`. No pywin32. System tools are called by full path
  under `%SystemRoot%\System32`, never found through `PATH`.
- **PowerShell gets data, not code.** Each script is a fixed text sent with `-EncodedCommand`; the
  values (rule names, program paths, addresses) go in one environment variable as JSON. A unit
  test checks that a hostile path never appears in the command line or the script.
- **The expiry of a firewall rule** is kept in its description (`prohori-expires=<ISO time>`);
  a rule in the group whose expiry cannot be read counts as long expired.
- **Every part that reaches the machine is injectable** (the command runner, psutil, the
  registry, the lock), so unit tests check the commands and the parsing on any OS. Building the
  real backend fails in unit tests (`REAL_MACHINE_BLOCKED`, set by an autouse fixture).
- **Live tests** live in `tests_live/`, outside `testpaths`, and are collected only when Windows,
  `GITHUB_ACTIONS=true`, `RUNNER_OS=Windows` and `PROHORI_LIVE_OS_TESTS=1` all hold. The
  `Endpoint live` workflow runs them on `windows-latest` and fails if a rule is left in the
  `Prohori` group.
- **What "the block works" means.** The live tests check that rules are in Windows' active store
  with the right program or address, direction and action, not that packets are dropped: the
  firewall does not filter loopback, and tests do not use the network. Isolation is checked by
  adding its rule disabled, since enabling it would cut the runner off from GitHub. This
  narrows the plan's definition of done, and is stated in ENDPOINT.md.
- **`respond undo` and `release --all`** open the audit log with a read-only key store (a
  missing key is an error, never a new credential entry) and exit 1 when the log does not
  verify. `make_machine()` refuses anything but Windows.
- **`prohori-recover.ps1`** is plain Windows PowerShell 5.1, shipped in the package and printed
  by `respond recovery-script`. It always clears the `Prohori` group and resumes or
  re-prioritises journaled processes whose start time still matches. It cannot check the audit
  log's HMAC, so restoring `Run` values and quarantined files, which write what the journal
  says, needs `-RestoreRegistry` and `-RestoreFiles`; without them it lists what it would do.
- **Rounded alert times.** Sysmon logs milliseconds while psutil gives finer start times, so an
  alert on a process's own creation could carry a time just before its start. Up to 1 second is
  allowed; the executable or name must still match.
- **Scenario expectations for executed actions** are left for a later step, to keep this one
  reviewable.

**Consequences.** The engine can contain and undo on Windows, but nothing runs it on a user's PC
until the service (step 45). A restored `Run` value is written as `REG_SZ`. The lock screen will
not work from a service in session 0; step 45 must reach the user's session.

## ADR-0066: The service core and its named pipe (step 45, part A)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** The sensors and the response engine must run all the time with the rights they need,
while everything the user or an AI agent runs stays unprivileged (R6). Step 45 is split: part A is
the service core, its protocol and the named pipe; part B is the Windows service wrapper, the
frozen build, installing and uninstalling, the folder permissions and the live install test.

**Decision.**

- **A platform-neutral core.** `ServiceCore` owns the response engine, the low-latency path and
  the audit log, answers requests, and exposes `start`, `tick`, `on_stop` and `on_power` for the
  Windows wrapper to call. It is tested on `FakeOS` with a loopback client.
- **Protocol v1:** a 4-byte big-endian length and UTF-8 JSON (`v`, `id`, `cmd`, `args`); requests
  up to 64 KiB, answers up to 1 MiB; an oversized announcement is refused before the body is
  read; malformed JSON, an unknown version or command become error answers, never a crash. No
  request carries a path: the service only uses its own folders (no confused deputy).
- **Permissions by elevation, from the caller's token.** The pipe reads the caller's token by
  impersonating it at identification level after reading the frame header (Windows requires a
  read first), reverting in a `finally`, and takes `TokenElevation`, not Administrators
  membership. `undo`, `release_all`, `reset_breaker`, `reload_policy` and `stop` need elevation;
  `ping`, `status` and `actions` do not. Elevated requests are recorded with the caller's SID.
- **Mode and allow changes go through the policy file** (administrators only) and an elevated
  reload; an invalid file keeps the policy in force. There is no `set_mode` command, so the file
  stays the only source of truth.
- **The pipe:** DACL `D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;<installing user>)`,
  `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE` (a taken name stops the service
  rather than sharing it), four instances, a 5-second deadline per read and write. Handles stay
  `PyHANDLE` objects (an int conversion lets the object close the handle).
- **The client verifies the server** before sending anything: `GetNamedPipeServerProcessId`, then
  the server's executable must be under `C:\Program Files\Prohori`; it connects at
  identification level. A fake server gets a warning and nothing. (Amended by ADR-0067: the
  check asks the service control manager instead, because a standard user cannot read a SYSTEM
  process's path.)
- **Heartbeats** every minute, kind `heartbeat` with phases `start`, `beat`, `stop`, `sleep`,
  `wake`. A start whose last heartbeat is older than three intervals and is not `stop` or
  `sleep` records and reports a gap, so shutdowns and sleep are never reported.
- **The command group is `prohori service`**, not `agent`, so it is never confused with the AI
  agents Prohori guards (`prohori agents` later).
- **`respond undo` and `release --all` go through the service when it runs** (it holds the audit
  log lock); otherwise they act directly as in ADR-0065.
- **Tests never reach an installed service:** an autouse fixture blocks the production pipe name;
  real pipe tests use random names and assert nothing about elevation (developer PCs run
  unelevated, GitHub runners elevated). `pywin32` (PSF) joins the `endpoint` extra on Windows.
- **The audit key for the service** is decided in part B: a key file in
  `C:\ProgramData\Prohori` readable only by SYSTEM and Administrators, so an elevated command
  line can still verify the journal while the service is stopped.

**Consequences.** Nothing runs in the background until part B installs the service. A local client
allowed by the DACL can hold the four pipe instances for five seconds each and slow others down,
but cannot make the service act. The named-pipe module is Windows only; its tests run in the
Windows CI job and it is left out of the Linux coverage measured by SonarCloud.

## ADR-0067: The frozen Windows service, its folders and its key (step 45, part B)

- **Date:** 2026-12-05
- **Status:** Accepted

**Context.** ADR-0066 built the service core and the pipe. The service must now run as a real
Windows service with code no program running as the user can change, keep its state where users
cannot tamper with it, and survive the ways Windows stops services, while the owner's PC is never
touched by a developer (R12). Part B is split again: 45b is the service itself, proven on a
disposable runner; 45c is the `prohori service install|start|stop|uninstall` commands with the
administrator prompt and the uninstall flow.

**Decision.**

- **A frozen one-folder build** (PyInstaller, `scripts/build_service.py`, a developer tool and not
  a user command: users get the build from releases). It carries its own CPython; the bootloader
  ignores the environment (`PYTHONPATH`, `PYTHONHOME`) and skips `site`, so no
  `sitecustomize.py` runs. `--self-check` lists every module origin and `sys.path` entry; the
  running service records any origin outside its folder in the audit log. Built with Python 3.13
  on `windows-latest`; `win32timezone` is a hidden import. Builds of `main` get a build
  provenance attestation; pull requests are built and tested but not attested.
- **The pywin32 class is a shell.** `classify(control, event_type)` maps stop, shutdown,
  preshutdown (15) and power events (suspend 4, resume-automatic 18; resume-suspend 7 ignored so
  a wake is recorded once) and `ServiceRunner` owns the loop. Both are plain Python, tested on
  every OS. The class adds `SERVICE_ACCEPT_PRESHUTDOWN` and `SERVICE_ACCEPT_POWEREVENT` to the
  accepted controls.
- **One lock for the core.** Windows calls the control handler on its own thread, the loop ticks
  on another and the pipe has four; every `ServiceCore` entry point takes one re-entrant lock.
- **Every way out writes one `stop` record** (a stop, a shutdown, a `stop` over the pipe, an
  error), then the audit log is closed. Only a kill or a power cut leaves a gap.
- **Folders.** `C:\Program Files\Prohori` (users read and run) and `C:\ProgramData\Prohori`
  (users read the policy and the audit log), with `keys`, `quarantine` and `snapshots` for SYSTEM
  and Administrators only. All are owned by Administrators with protected access lists. The
  service applies them **at every start**, with the take-ownership and restore privileges:
  junctions and links are removed rather than followed, hard-linked files deleted, and anything
  not owned by SYSTEM or Administrators (which an ordinary user cannot make the owner) is
  deleted, not adopted. The private folders are secured before the rest of the root is reset,
  so they never inherit the users' read access, even briefly.
- **The audit key** is a file, `C:\ProgramData\Prohori\keys\audit.key`, created with `O_EXCL` inside the
  already-locked folder. `keys_for` picks it for the installed log and the credential store for
  any other folder, in `prohori audit verify` and `prohori respond`.
- **The installing user** is stored as the service parameter `UserSid` (under the service's
  registry key, administrators only; only a user SID `S-1-5-21-…` is accepted). Without it, only
  SYSTEM and Administrators may connect to the pipe.
- **The client trusts the service control manager.** A standard user cannot read the image path
  of a SYSTEM process, so the client asks the SCM for the `Prohori` service's process id and
  command line, and trusts the pipe only when its server is that process and the file is
  `C:\Program Files\Prohori\prohori-service.exe`. The service's own access list lets signed-in users query it
  (`CCLCSWLOCRRC` for AU) but only administrators stop or change it.
- **The service:** LocalSystem, own process, automatic start, restarted by Windows 5 seconds after
  a failure (three times a day).
- **Tests:** an autouse fixture blocks the real service control manager; the live job installs
  the real build on a runner after planting a junction, a policy and a key owned by a non-admin
  user, puts a `sitecustomize.py` on the service's `PYTHONPATH`, and checks the folders, the
  access lists, the module origins, a client with a Basic-User token (`runas /trustlevel`), the
  stop record and a clean uninstall; a final step fails the job if anything of Prohori is left.

**Consequences.** The service can be installed and runs, but only the live test installs it until
45c adds the commands. The build is about 57 MB and unsigned (no code-signing certificate), so
antivirus may flag it; the attestation is the proof of origin. Locking the screen from a service
in session 0 needs a helper in the user's session (planned with 45c). The Windows-only modules
(`acl.py`, `installer.py`, `winservice.py`) are left out of SonarCloud's Linux coverage; their
unit tests run in the Windows CI job and the live job.

## ADR-0068: Installing and removing the service from the command line (step 45c)

- **Date:** 2026-12-06
- **Status:** Accepted

**Context.** ADR-0067 made a service that can be installed; owners need commands to install,
start, stop and remove it. Each needs administrator rights, and the threat Prohori guards
against is a program (an AI agent included) running as the user. The plan said uninstall "runs
`release --all`", which would also put quarantined files back.

**Decision.**

- **Only Prohori's frozen executable runs as administrator.** `prohori service
  install|start|stop|uninstall` raise the prompt with `ShellExecuteEx` (`runas`) on
  `prohori-service.exe --admin ACTION`: the installed `C:\Program Files\Prohori\prohori-service.exe`
  for start, stop and uninstall (only administrators can change it), the build's own executable
  for install. The user's Python, whose files any program running as the user can change, never
  runs elevated. From a prompt that is already elevated the same steps run in-process.
- **Nothing comes back but the exit code** (`AdminExit`; 1223 when the prompt is declined). The
  elevated side writes no file the unelevated side named; the command then reads the state
  itself (the service control manager and the pipe answer ordinary users). The installing
  user's SID is read unelevated and passed as an argument, and validated again.
- **Uninstall releases temporary containment only** (`CONTAINMENT`: suspend, lower priority,
  process and address blocks, isolation), through the service when it runs
  (`release_all` with `only: containment`) or on its journal when it is stopped, then stops and
  deletes the service. If any release fails, nothing is removed. Quarantined files and disabled
  startup entries stay; the whole data folder is kept unless `--remove-data`, which is refused
  while any of them is recorded. `prohori respond release --all` still undoes everything.
- **One folder per install.** The uninstaller runs from the install folder, so its own
  executable and libraries are in use; on GitHub's Windows Server runners deleted files that are
  still open stay listed and the folder cannot even be renamed (the loader holds the library
  folder). So every install goes to `C:\Program Files\Prohori\<install id>` (eight random hex
  digits). Uninstall waits for the service's process to exit, deletes what it can (retrying
  for ten seconds), and marks the rest, the uninstaller's own files, for deletion at the next
  restart; the next install deletes earlier folders too. A reinstall always uses a new folder,
  so nothing deleted later can be part of it. The live test checks that leftovers stay inside
  the old folder and that the next install clears them; it does not check the restart-time
  deletion itself, which it cannot observe on the runner. The client and the commands accept the service's
  executable only as `prohori-service.exe` exactly one level under the install folder.
- **Lock screen from session 0:** `WTSQueryUserToken` for the active console session and
  `CreateProcessAsUser` running `rundll32 user32.dll,LockWorkStation` on `winsta0\default`; an
  error when no one is at the console.
- **Tests:** an autouse fixture makes `run_admin` fail unless faked and blocks the real prompt.
  The live job sets `PROHORI_ALWAYS_PROMPT=1` (when the runner's prompt is silent) so the
  commands take the prompt path and uninstall runs from the installed executable, then
  reinstalls at once; a throwaway standard account, given as the installing user, checks that
  the user can read the status but gets `not_permitted` for `reset_breaker`, and that another
  non-admin token is refused by the pipe.

**Consequences.** Installing still trusts the downloaded build, which is not code-signed; the
owner docs ask for the provenance check first. Builds of `main` are kept 90 days so owners can
download one before a release carries it. The lock-screen path is tested with stand-ins only.

## ADR-0069: Live Windows event channels in the service (step 46, part A)

- **Date:** 2026-12-06
- **Status:** Accepted

**Context.** The service (ADR-0066 to ADR-0068) evaluates events but had none. Step 46 adds the
live readers. Windows delivers each channel in order, but channels race each other, while the
low-latency path (ADR-0062) evaluates each event on arrival and treats an older one as late.
The response backend starts PowerShell with `-EncodedCommand`, which a built-in rule detects.
Step 46 also asked for the Sysmon installer, its configuration and a Sysmon latency test; that
is too much for one PR.

**Decision.**

- **Step 46 is split.** 46a (this): the readers, the mapping of the new events, the service
  wiring and the status of what is missing. 46b: `prohori service sysmon` (install after
  asking, through the frozen executable's `--admin` step), Prohori's Sysmon configuration,
  Sysmon's licence terms, the psutil fallback without Sysmon, and the Sysmon latency test.
- **Commands stay under `prohori service`.** The plan named `prohori agent status` and
  `prohori agent sysmon`; a second group for the same service would confuse, so the sensor
  status is part of `prohori service status` and the installer will be `prohori service
  sysmon`.
- **Pull subscriptions, one thread per channel,** with a signal event, `EvtNext` and XML
  rendering; each handle is closed as soon as it is rendered. One
  `WindowsSecurityParser.parse_rendered` maps every event, on the thread that feeds the core,
  so PowerShell script block parts still join. The event's position is `channel:record id`, so
  its id is stable when it is read again.
- **Queries come from the mapping:** each channel's XPath query lists the event ids
  `prohori.parsers.windows` maps for it (Sysmon is read whole; its configuration filters). The
  other-log mapping is keyed by provider and event id.
- **A 300 ms hold** (by the event's own time; at most two seconds whatever the time says) sorts
  the channels into one order; an event that still arrives after a newer one is fed and counted
  as late for its channel. At start, events wait until every channel delivered its backlog (at
  most ten seconds).
- **Prohori's own activity is dropped:** events whose process or parent is the service, or a
  process it (or its children) started in the last ten minutes, and PowerShell events written
  by such a process. They are counted as `own`.
  *Corrected in 1.6.0:* knowing a child by its number alone was a hole. Windows gives a number out
  again within seconds, and for ten minutes whatever got it, and all it started, was taken for
  Prohori's. Now the start of another program with that number ends it, and the program's name has
  to fit. Now and then a late event of an ended child is judged; that is the better mistake.
- **Bookmarks** are the newest record per channel with every older record fed or deliberately
  skipped, saved every five seconds and at stop in `C:\ProgramData\Prohori\state` (a new
  administrators-only folder taken over at every start). Rebuilt with `EvtCreateBookmark` and
  used with `EvtSubscribeStrict`; if the record is gone, reading starts at the oldest record
  left and the status says so. No bookmark (the first start) means new events only.
- **Gaps, not errors:** a missing, disabled or denied channel is shown and retried every minute.
  Read-only checks (two registry values and `AuditQuerySystemPolicy` for process creation and
  file system auditing) list logging that is off; turning it on is the checkup's (step 47).
- **Limits:** at most 50,000 events wait to be parsed (beyond that, dropped and counted);
  rendered events up to 256 KiB (a script block part can more than double when escaped). A
  failing batch is recorded in the audit log and the loop goes on.
- **Tests:** an autouse fixture blocks every real subscription and settings check in unit tests
  (R8); fake channels drive the hub. The live job checks every query on a runner, a reader
  resuming after its bookmark, and the installed service alerting on encoded PowerShell from
  Security 4688 with event-to-alert p95 under one second.

**Consequences.** Without Sysmon the service sees only what Windows logs, which by default on a
home PC leaves out process starts and network activity; the status says so until 46b and 47.
Events Windows itself overwrote while the service was stopped are lost. The hold adds 300 ms to
every alert, within the one-second target.

## ADR-0070: Setting up Sysmon, and process starts without it (step 46, part B)

- **Date:** 2026-12-06
- **Status:** Accepted

**Context.** Without Sysmon, a home PC logs no process starts, network connections or file
changes. Step 46 asked for `prohori agent sysmon`: install from the built-in Windows feature,
else with `winget`, with Prohori's own configuration. Microsoft's Sysinternals terms allow no
redistribution. Built-in Sysmon came with the March 2026 update of Windows 11 24H2 and 25H2 and
is in Windows Server 2025; it cannot run beside Sysinternals Sysmon.

**Decision.**

- **`prohori service sysmon [--install]`** (not `prohori agent ...`, ADR-0069). It runs the
  installed `prohori-service.exe --admin sysmon` behind the administrator prompt, as the other
  service commands do (ADR-0068), and needs the service installed: the configuration comes
  from its install folder, which only administrators can change.
- **What `--install` does:** an installed Sysmon is reconfigured (`-c`) with the program the
  service control manager names, accepted only inside the Windows folder, after its driver's
  `Parameters` key is saved with `reg export` to `C:\ProgramData\Prohori\state` (the first copy
  is never overwritten). Otherwise the built-in feature is turned on with `dism.exe` (exit 3010:
  restart and run again) and Sysmon installed (`-accepteula -i`). Otherwise nothing is done.
- **No winget.** winget installs Sysmon into the user's own folder, which any program running as
  the user can change; running it elevated would hand such a program administrator rights. On
  PCs without the built-in feature the user installs Sysinternals Sysmon and Prohori then
  reconfigures it.
- **Licence acceptance** (`-accepteula`) is stated in the command's question and passed to the
  elevated step only as `--accept-eula`; reconfiguring needs none.
- **The configuration** gives every event type an explicit filter: process starts, network
  connections and DNS lookups whole; unsigned image loads, remote threads, `lsass` access,
  executable and script files written or deleted (26, logged only), and autostart, service,
  Winlogon, Defender and LSA registry keys. Clipboard capture (24), file-delete archiving (23)
  and the blocking events (27, 28) are off. It is under the repository's licence (the plan said
  MIT; changing a file's licence is the owner's decision).
- **One event per process start:** while the Sysmon channel is read, Security 4688 process starts
  are skipped and counted.
- **Polling without Sysmon and auditing:** a `ProcessPoller` (psutil) lists processes every
  second when Sysmon is not read and process creation auditing is not known to be on. The first
  list is a baseline; a process is its pid and start time; its event carries the time it was
  seen (the start time in `extra.started`); its events pass the own-activity filter and the hold;
  it has its own status row and gap.

**Latency.** The plan's target was event-to-alert p95 under one second with Sysmon. On the
runner it was 1.04 to 1.07 s over three runs: Sysmon's events arrive 0.62 s (p50) and 1.10 s
(p95) after their own time, while Prohori adds about 5 ms (Security events arrived in 0.33 s
p50, PowerShell's in 18 ms). Prohori cannot shorten Sysmon's own delivery, so the live test
checks Prohori's share (under 100 ms at p95) and keeps the whole path under 1.5 s.

**Consequences.** On PCs without the built-in feature Prohori cannot install Sysmon itself. A
user's own Sysmon configuration is replaced, with a saved copy. Polling misses programs that
run for less than a second. The live test uses the built-in feature when the runner has it;
otherwise it downloads Sysinternals Sysmon for that run only (signature checked, never kept).

## ADR-0071: The security checkup, read-only first (step 47, part A)

- **Date:** 2026-12-06
- **Status:** Accepted

**Context.** Step 47 asks for `prohori checkup` (about 30 Windows protections, each explained
with a risk level), reversible fixes behind the administrator prompt, a daily run in the
service that alerts when a protection is switched off, a live test of two fixes and the v1.3.0
release. That is too much for one review, so the step is split: **47a** the read-only checkup,
**47b** fixes and undo, **47c** the daily service run, its alerts (S2.7) and the release.

**Decision.**

- **Facts, then checks.** The Windows side reads raw facts once; each check is a pure function
  from facts to a result (status, short state, why it matters, what to do). Checks are tested
  with scripted machine states on every OS; no unit test reads a real PC (`COLLECT_BLOCKED`, set
  by an autouse fixture). The plan said "FakeOS states": posture readings are not actions, so a
  separate fact set is used instead of growing the `OperatingSystem` interface.
- **Statuses:** OK, weak, at risk, needs admin, unknown, N/A. A fact that could not be read is
  never guessed: it says whether an administrator prompt would help. *At risk* is kept for
  protections on by default and turned off, or settings dangerous in themselves (no firewall
  or antivirus, UAC off, SMBv1, stale updates or definitions, Secure Boot off). Protections off
  by default that can get in the way (Controlled Folder Access, network protection) are *weak*,
  and their advice says what they may break.
- **How each fact is read** (read-only; the 64-bit registry view; `HKCU`, or `HKU\<sid>` for a
  given user):
  - **One PowerShell run** from System32 with `-EncodedCommand` (no script file, no execution
    policy): `Get-MpComputerStatus` and `Get-MpPreference` (real-time, tamper, cloud, PUA,
    signature age, running mode, Controlled Folder Access, network protection, ASR rules),
    `SecurityCenter2\AntiVirusProduct` (another antivirus; client Windows only),
    `Get-NetFirewallProfile -PolicyStore ActiveStore` (the profiles in force),
    `Win32_DeviceGuard` (memory integrity configured and running), the TPM (the PnP security
    device for any user, `Get-Tpm` as administrator), drive encryption (`Get-BitLockerVolume` as
    administrator, else the shell's `System.Volume.BitLockerProtection` value), the Windows
    Update history (the last successful cumulative, security or quality update; Defender's
    definition updates are left out, as they arrive daily) and, as administrator,
    `Get-WindowsOptionalFeature` for SMB1 and PowerShell 2.0.
  - **Registry values:** SmartScreen (policy, then Explorer's setting), Smart App Control
    (`CI\Policy\VerifiedAndReputablePolicyState`), memory integrity's fallback
    (`CI\State\HVCIEnabled`), LSA protection (`Lsa\RunAsPPL`), the vulnerable driver blocklist
    (`CI\Config\VulnerableDriverBlocklistEnable`; unset means on from Windows 11 22H2), Secure
    Boot (`SecureBoot\State\UEFISecureBootEnabled`, readable by any user), UAC, the Windows
    Update service and policy, SMB1's fallback (the `mrxsmb10` driver and the server's `SMB1`
    value), Remote Desktop and its Network Level Authentication, Remote Registry, PowerShell 2.0's
    fallback (`PowerShellEngine\PowerShellVersion`), script block logging, command lines in
    4688, AutoRun (`NoDriveTypeAutoRun`, `NoAutorun`, machine and user), the DNS over HTTPS
    policy and the Security log's size.
  - **Windows calls:** Kernel DMA protection (`NtQuerySystemInformation`, class 202, what
    msinfo32 shows), whether the user is an administrator (the token's groups, counting the
    deny-only group UAC uses), DNS over HTTPS servers set per adapter (`DohFlags` under the
    DNS client's interface keys) and the process creation audit policy (the sensor hub's
    `AuditQuerySystemPolicy` call, which needs SYSTEM or an administrator's privilege).
- **Edition support:** attack surface reduction rules and Remote Desktop are N/A on Windows
  Home; Smart App Control is Windows 11 client only; a Defender setting is N/A while another
  antivirus is in charge.
- **Smart App Control** is suggested only where it can be turned on without resetting Windows:
  24H2 and 25H2 from the April 2026 update (KB5083769: builds 26100.8246 and 26200.8246) and
  26H2 (26300) and later, per Microsoft's Smart App Control FAQ and the update's notes. On older
  builds an "off" Smart App Control is shown as N/A with the reason, and nothing is suggested.
- **Output:** a table grouped by area, then what needs attention in order (at risk before weak,
  then by risk), with why and what to do; `-f json` for scripts; `--check ID`, `--list`,
  `--details`. The exit code is 0 whatever is found. Text that comes from the PC (an antivirus
  name) is sanitized before it is printed.

**Consequences.** Run from an ordinary prompt, a few checks need an administrator to read (the
TPM's readiness, the audit policy, optional features), and say so; in 47c the service (as
SYSTEM) will supply the full answer. The DNS over HTTPS adapter count and the shell's BitLocker
codes are the least documented readings: they are read defensively, and an unknown value is
reported as unknown. The live test reads a GitHub runner as administrator (Windows Server);
the unelevated path and Windows Home are covered by unit tests only. On the first live run
(Windows Server 2025, build 26100.33828) reading took 11 s, every PowerShell section and Windows
call answered, no check needed an administrator or failed to understand its facts, and the
runner came out as expected for a build machine: real-time, tamper and cloud protection off,
Secure Boot off, UAC never asking administrators, no TPM, no update history.

## ADR-0072: Security fixes, made by the service and undoable (step 47, part B)

- **Date:** 2026-12-06
- **Status:** Accepted

**Context.** Step 47 asks for `prohori checkup fix ID` and `--undo ID`: each fix records the
previous value, asks for the administrator prompt, is reversible, and says first when it could
break something. A fix may take a minute (several PowerShell calls, an optional feature, the
check run again), while a pipe request may take five seconds and the service must keep
evaluating events.

**Decision.**

- **The service makes the fix**, as SYSTEM, so every step lands in its audit log. The command
  line says what changes and asks, then runs the installed `prohori-service.exe --admin
  checkup-fix --fix ID [--undo]` behind the administrator prompt (never the user's Python,
  ADR-0068); that step asks the service over the pipe as an elevated caller and waits. From an
  elevated prompt the same step runs in the command itself.
- **Jobs.** `checkup_fix` (elevated) starts the fix on a thread of its own and answers at once;
  `checkup_fixes` (any user) shows the job and the fixes in effect. One job at a time. The job
  takes the core's lock only to write each record, so events, ticks and status go on.
- **A fix is a list of settings**, each read and written by a hardener: `HKLM` registry values
  (type kept), Defender preferences, single ASR rules (`Add-`/`Remove-MpPreference` per ID, so
  other rules stay), firewall profile properties (persistent store), the Process Creation audit
  subcategory by GUID (success and failure both restored), optional features
  (`Enable-`/`Disable-WindowsOptionalFeature -NoRestart`, never `-Remove`) and an event log's
  size (only ever raised). Targets come from the fix list; values are checked against each kind
  before PowerShell, `auditpol` or `wevtutil` (all from System32) get them.
- **Applying:** settings already right are skipped ("already"); an `intent` record holds each
  previous value before anything changes; after writing, each is read back and, for fixes
  without a restart, the check runs again as the service sees it. If any did not take (Tamper
  Protection, a Group Policy, another antivirus), everything written is put back and the outcome
  is `not_accepted`; an error half-way puts back what was written (`failed`).
- **Only fixes an undo truly reverses:** LSA protection with `RunAsPPL=2` and only on Windows 11
  22H2+ (1 also sets a UEFI variable a registry undo cannot remove); features disabled, never
  removed; a registry value that did not exist is deleted on undo, never set to 0 (a key Prohori
  created is left, empty). No fix for Tamper Protection (by design only the user can turn it
  on), Smart App Control, Secure Boot, the TPM, Kernel DMA protection, drive encryption (a
  recovery key must be kept first), encrypted DNS (needs a choice of server) or Windows Update.
  A fix is refused where it does not apply (ASR rules and Remote Desktop on Home) or when a
  Group Policy value controls it (SmartScreen).
- **Hardening is not containment.** The records have their own kind, `hardening`; the response
  engine's journal, `release`, recovery at start and the recovery script never read them, and
  uninstalling leaves the fixes in place. `uninstall --remove-data` is refused while a fix is in
  effect, since the audit log holds what it replaced.
- **Remote Desktop** is not turned off from a Remote Desktop session (`SESSIONNAME` `RDP-*`)
  without `--allow-remote-session`.

**Consequences.** Fixes need the service installed and running. A job interrupted by a power
cut leaves an `intent` without an outcome; it is shown as pending and can be undone (every undo
writes the recorded previous values, which is safe either way). The live test makes and undoes
two fixes on a GitHub runner (script block logging, a registry value; firewall logging,
PowerShell), through the administrator step and through the command; the other fixes are tested
on a fake hardener, with the real hardener's commands checked with Windows faked.

## ADR-0073: Late events on the live path still reach single-event rules

- **Date:** 2026-12-07
- **Status:** Accepted

**Context.** The service evaluates each event on arrival (`RuleEngine(ordered=True)`, ADR-0062)
after a 300 ms hold that lets channels sort among themselves (ADR-0069). Sysmon writes its
events 0.6 to 1.1 s after their time, so a Security, PowerShell or System event that is newer
but faster is often released first, and the Sysmon event then sorts before it. The engine
dropped such late events whole: on a GitHub runner 20 Sysmon events were late in one run and
one of 20 encoded PowerShell starts got no alert. Holding every event as long as the slowest
channel (System and process polling arrive after about 1.1 s) would delay every alert by about
a second, the fast ones included.

**Decision.**

- In ordered mode a late event still goes through the **stateless** rules (one event, one
  alert), which do not depend on order. Threshold and sequence rules skip it, since counting
  out of order would change their windows. It is counted in `late_events` and in
  `late_evaluated`; the default (reorder buffer) mode is unchanged.
- The hold stays at 300 ms. The status shows each channel's `late` count and the service's
  `events_late`, so a stateful rule missing a slow channel's events is visible.
- The pipeline's "too late" warning is logged only in reorder-buffer mode: on the live path a
  late event is expected and counted.

**Consequences.** A slow channel no longer loses its single-event alerts, and alerts stay as
fast as before. A threshold or sequence rule can still miss a late Sysmon event when other
channels are busy; the counts show how often. A per-channel hold for stateful rules can follow
if those counts show it matters.

## ADR-0074: The daily checkup in the service (step 47, part C)

- **Date:** 2026-12-07
- **Status:** Accepted

**Context.** Step 47 asks the service to run the checkup daily and alert when a protection is
switched off, deduplicated against Defender's events 5001 and 5007, and to cover S2.7: Prohori's
own audit log being tampered with. Reading the facts takes seconds (PowerShell, as SYSTEM) and
must not hold up live events; a laptop may restart daily, so a 24-hour timer counted from the
start might never fire.

**Decision.**

- **When:** a few minutes after every start, then whenever a day has passed since the last run
  the audit log records; on request over the pipe (`checkup_run`, any user, one at a time, at
  most every 30 s). A thread of its own reads without the core's lock; comparing, recording and
  feeding take it.
- **State lives in the audit log:** a new record kind, `checkup`, holds every check's status,
  what was alerted, what was left out and why, and how the audit log checked out. Replaying it
  at start lets the first run after a restart compare with the last one before it.
- **Only drops alert** (OK to weak or at risk, weak to at risk); unread checks keep their last
  rated status; the first run ever is a baseline. Left out: checks that only age (signatures,
  Windows Update), checks changed by `checkup fix` or its undo since the last run (the
  `hardening` records say which), and real-time protection after Defender's event 5001.
- **Alerts are events fed to the rules** (`log_source: prohori-checkup`, category `admin`):
  PRH-WIN-008 (high risk) and PRH-WIN-009 (medium and low), PRH-WIN-010 for the audit log, and
  PRH-WIN-007 for Defender's live event 5001. No rule for 5007: it fires for every Defender
  preference change. The rules on Prohori's own events have fixtures with events, not log
  lines, since no log line exists; the built-in rule test lists them.
- **The audit log checks itself** with the service's key and checkpoint copy. A problem found
  without the lock is checked again under it before alerting; each first broken link is
  alerted once and remembered in the `checkup` record.
- **The service reads the installing user's own settings** (`HKU\<sid>`), in the daily run
  and in the check after a fix, which read SYSTEM's own hive before.
- **Stopping:** the runner stops the checkups before the last record; a run still reading then
  records nothing.
- `prohori checkup` asking the service for its answer moves to a step 47d, to keep this one
  reviewable.

**Consequences.** A protection switched off is alerted within a day, or at the next start. A
change and its reversal between two runs is not seen; Defender's real-time protection is the
one alerted at once. A drop in the first run's minutes after the very first start is part of
the baseline. The live test makes a real drop on a GitHub runner (script block logging) and
checks the alert, and that the service's own PowerShell probe raises no PRH-PROC-001.

## ADR-0075: `prohori checkup` shows the service's answer (step 47, part D)

- **Date:** 2026-12-07
- **Status:** Accepted

**Context.** From an ordinary prompt a few checks cannot be read (the TPM, the audit policy,
optional features). The service reads them all as SYSTEM and, since 47c, can run the checkup on
request over the pipe.

**Decision.** When the service runs, `prohori checkup` asks it for a run (`checkup_run`) and
waits up to two minutes for it (`checkup`); a run finished in the last 30 seconds is shown
instead of starting another. The answer carries the results and the Windows version, read back
into the same table and JSON, which say where it came from (`source: service` or `prompt`). The
command reads from the prompt when the service is not running, has no checkup, failed to read,
answered with something it cannot read back, or took too long; and always with `--local`.

**Consequences.** Every check has an answer without an administrator prompt. The service reads
the per-user settings (AutoRun) of the account that installed it, so another account sees that
account's; `--local` reads its own. The live test runs `prohori checkup` on a runner with the
service installed and checks that the answer came from the service, with nothing needing an
administrator.

## ADR-0076: The AI-agent guard's policy check and Claude Code hook (step 48, part A)

- **Date:** 2026-12-12
- **Status:** Accepted

**Context.** Step 48 asks for a policy check of what an AI agent proposes (commands, file writes
and deletes, network calls), wired into Claude Code's `PreToolUse` and `PostToolUse` hooks and
`prohori guard exec`, with protected paths, deletes staged in a restorable quarantine, forbidden
actions, approval gates for outbound actions, and an action-velocity breaker. That is too much
for one review. Claude Code's hooks reference (version 2.1) says a `PreToolUse` command hook
reads the call as JSON on standard input and may answer `allow`, `ask`, `deny` or `defer`;
`allow` skips Claude Code's own permission prompt; `updatedInput` replaces the call's input and
works with `allow` or `ask`; exit code 2 blocks the call with standard error as the reason.

**Decision.** Split step 48:

- **48a (this record):** `endpoint/guard/`: a reader that splits bash, PowerShell and cmd lines
  into simple commands (quotes, escapes, operators, redirections, here-documents, substitutions
  and script blocks read as commands of their own; never raises: what it cannot read is
  *opaque*); a classifier by program name and shell (PowerShell aliases, wrappers such as
  `sudo`, `env`, `xargs`, `uv run`; shells inside commands, `-EncodedCommand` decoded); path
  resolution (`~`, `$HOME`, `$env:`, `%VAR%`, Git Bash `/c/`, WSL `/mnt/c/`, `\\?\`, `..`, the
  working folder, letter case) with `cd` followed through the line; a pure `decide` returning
  `allow`, `ask` or `deny` with findings; the hook (`python -m prohori.endpoint.guard.hook`);
  `prohori guard check` and `prohori guard hook-config`.
- **48b (next):** deletes routed to a staging quarantine and `prohori guard restore`, bulk
  thresholds that count files, the velocity breaker with per-session state, `PostToolUse`, and
  `prohori guard exec`; the remaining scenarios (a staged mass delete restored, a burst tripping
  the breaker).

Choices in 48a:

- **The hook never answers `allow`.** No objection is no output, so Claude Code's permission
  rules and prompts still apply: the guard only adds questions and refusals.
- **It fails closed.** A failure inside the guard asks; input it cannot read at all (not JSON,
  too large, nested too deeply) exits 2, which blocks the call. The printed settings set
  `onFailure: block`, which Claude Code documents as blocking the call when the hook fails to
  start, exits with another code or times out (by default such failures let the call proceed).
  Unknown tools and fields get no objection, since MCP tools are step 50's proxy.
- **The printed settings start Python directly** (`command` plus `args`, which Claude Code runs
  without a shell). A quoted path followed by `-m` is a valid bash command but a syntax error
  in PowerShell, which Claude Code uses on Windows without Git Bash; found by running the
  printed command in both shells. The matcher lists the tools the guard judges (`Bash`,
  `PowerShell`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Read`, `Grep`, `Glob`), so MCP
  and web calls do not start a process.
- **Asks where nobody is asked.** Claude Code documents that a hook's `ask` goes to the
  permission prompt (in auto mode too) and that `dontAsk` turns prompts into refusals; it does
  not say what `bypassPermissions` does with a hook's `ask`. There the guard answers `deny`
  instead, with the reason. Its deny rules "block in every mode, including
  `bypassPermissions`"; a hook's own `deny` is not stated separately, so it is not claimed
  beyond that.
- **Refused (`deny`):** deletes in system folders, Prohori's data, key folders, `.git` and the
  policy's `protected_paths`; deleting a drive, the home folder, a personal folder in it or a
  folder that holds a protected one; writes to system folders; force pushes, `push --mirror`,
  `filter-repo` and `filter-branch`; turning Defender, the firewall, Prohori, Sysmon or event
  logging off, Defender exclusions, boot and restore-point changes; elevation (`sudo`, `runas`,
  `Start-Process -Verb RunAs`); clearing event logs, auditing and the change journal.
- **Asked (`ask`):** every outbound action (`git push`, `gh` changes, POSTs and uploads, email,
  `scp`, `ssh`, package publishing); other history changes (`reset --hard`, `branch -D`,
  `--force-with-lease`, discarding changes); shortcuts (`--no-verify`, certificate checks off,
  `Set-ExecutionPolicy Bypass`, world-writable permissions); writes to keys, `.git` and
  protected paths; reading key files; Claude Code settings files (they hold the hook, and
  Claude Code's own `update-config` flow edits them, so asked rather than refused); wide or
  unknown recursive deletes; and commands it cannot see into (`curl | sh`, `iex`, `eval` of a
  variable, inline code that deletes, writes, starts programs or sends data).
- **Policy from the protected place only.** The hook reads `protected_paths` from
  `C:\ProgramData\Prohori\policy.yml` (administrators only, R6) and has no user-writable
  setting, so an agent cannot loosen it. The policy can only add protected places.
- **One protected-path list.** The built-in folders move to `prohori.endpoint.protected` (no
  imports, for the hook's start-up) and gain `.aws`, `.azure`, `.config\gcloud`, `.kube`,
  `.gnupg` and `.docker`; the response engine's "never move files here" uses the same list.
- **Light start.** The hook imports only the guard (no Typer, Rich, Pydantic or YAML unless a
  policy file exists); a test checks this. Measured on the owner's PC: about 210 ms per call,
  of which Python itself takes about 140 ms.
- **For 48b:** a staged delete will rewrite the call with `updatedInput` paired with `ask` (never
  `allow`), and only for a fully read simple delete; anything else stays a plain `ask`.

**Consequences.** Claude Code users get the guard by adding the printed hook to their settings;
nothing is installed for them. The guard reads command lines, not what scripts do: `python
script.py` or `npm test` can still delete anything, which the process sensors and step 52's
attribution cover. Settings written without `onFailure: block` let a call through when the hook
cannot start (its Python removed) or times out. Agents without hooks are not covered until step
52. In `bypassPermissions` mode outbound actions are refused rather than asked about.

## ADR-0077: Staged deletes, bulk limits, the velocity breaker and `guard exec` (step 48, part B)

- **Date:** 2026-12-12
- **Status:** Accepted

**Context.** Step 48b finishes the guard: deletes routed to a restorable staging quarantine,
bulk thresholds, an action-velocity breaker that pauses the agent, and `prohori guard exec` for
agents without hooks. Its definition of done asks for a mass delete staged and restorable and a
burst of writes tripping the breaker. Claude Code's `updatedInput` replaces a call's input and
works with `ask`; hooks of parallel tool calls run in separate processes at once.

**Decision.**

- **Only asked deletes are staged.** A delete the guard asks about (`delete-wide`,
  `delete-home` ask, the new `bulk-delete`) that is a single plain delete command is rewritten
  through `updatedInput` to `prohori guard rm`, still with `ask`, so the user sees the
  rewritten command. Never with `allow` (ADR-0076: that would skip Claude Code's prompt).
  Refusals stay refusals; small deletes inside the project are not touched, so everyday work
  is not slowed. Only for the Bash and PowerShell tools; cmd lines only through `guard exec`.
- **Staging is a rename, never a copy.** No copy-then-delete fallback: a copy could follow a
  junction into what it points to and would fill the system drive. A path on another drive goes to `.prohori-staging` at the top of that drive; what
  cannot be renamed is left in place, never deleted. The manifest is written before the first
  move and after each one.
- **Bulk is counted on disk** by the hook (a walk that stops after the limit, never following
  links), skipping folders tools rebuild (`node_modules`, `.venv`, `build`, `dist`, caches).
  The decision itself stays pure: the count comes in through a `FileCounter`, and without one
  bulk is not judged.
- **Defaults from real sessions.** Real coding-agent sessions (8 sessions, 8,345 changing
  calls, measured on 2026-12-12) peaked at 16 changing calls in any 60 seconds (99.9th
  percentile 14). The breaker's default is 40 a minute, 2.5 times the peak. The bulk default is
  100 files. Both are set in a new `guard:` policy section (administrators only, R6).
- **State in `~/.prohori/guard`**, not under `AppData`: Python from the Microsoft Store writes
  `AppData` into its own package folder, so the agent's shells and the protected areas would
  look in the wrong place (found while testing: a record written by the hook appeared only in
  that package folder). The home folder is not redirected.
- **The breaker** counts per Claude Code `session_id` in a SQLite file there, inside one `BEGIN IMMEDIATE` transaction per call, so parallel hooks cannot
  both see a count just under the limit. A pause lasts until the user runs `prohori guard
  resume`; there is no timer, since a timer would let a runaway agent go on unattended. A
  paused session's changes are refused; reads pass. A record that cannot be read is set aside
  and started again (that one call is asked about); a record that stays locked asks.
- **Only a person ends a pause or purges.** `prohori guard resume` and `purge`, and approving a
  question in `guard exec`, need standard input and error to be a terminal; an answer piped in
  (`echo y | ...`) is refused. Through the hook, an agent's `prohori guard resume` or `purge` is
  refused outright, and `~/.prohori` and `.prohori-staging` are protected areas. An agent that
  drives its own pseudo-terminal could still answer; for hooked agents the barrier is the hook's
  refusal of `resume` and `purge`.
- **No `PostToolUse` hook.** Counting in `PreToolUse` is enough for the breaker (refused calls
  are not counted), and a second process per tool call would add about 200 ms to every call.
- **`guard exec`:** one word is a command line for `--shell`, several are a program and its
  arguments run directly (classified as words, not re-read by a shell). Refused or not approved:
  exit code 4.

**Consequences.** The DoD scenarios are tests: a hook payload for a 150-file delete gets `ask`
with the rewritten command, the command is run through real Git Bash and Windows PowerShell 5.1
(a path with an apostrophe), the files are staged, and restore brings back an identical tree; a
burst of 41 writes pauses the session, reads still pass, and `resume` ends it. The hook now
takes about 255 ms per call on a development PC (210 ms before). Staged files take space until
purged, which `staged` and `status` show. The breaker's record and the staging folder are in the
user's home folder: hooked tools cannot change them, but a script the agent runs can (step 49 adds
integrity checks from the service).

## ADR-0078: Snapshots before agent changes, rollback and `agent` audit records (step 49, part A)

- **Date:** 2026-12-12
- **Status:** Accepted

**Context.** Step 49 asks that any agent change can be rolled back in one step and that every
change is provable (S3.2, S3.4), plus secret protection (S3.5) and memory integrity (S3.8).
Those are four separate pieces of work, so step 49 is split: 49a snapshots, rollback and audit
records; 49b the secret scanner; 49c integrity of instruction, memory and wiring files. ADR-0077
chose to run the hook on `PreToolUse` only (a second process per call costs about 200 ms). The
audit log has one writer, the service, running as SYSTEM; the hook runs as the user. The service
package imported its whole core (rules, response engine, audit) on any import, about 520 ms.

**Decision.**

- **Still no `PostToolUse` hook.** The after-state of `Write`, `Edit` and `MultiEdit` is
  computed from the tool input (Write's content; the edits applied to the file as it is, with a
  CRLF-aware match and the byte-order mark kept), so their hashes after and their diffs are
  exact. This was checked against the file tools' own results on a CRLF file, a file with a
  byte-order mark and a Write over a CRLF file. Shell commands record the
  before-state only; `show` diffs against the file as it is now.
- **What is snapshotted.** Files and folders from the classifier's write and delete targets
  (following `cd`, expanding wildcards up to 200 matches), registry keys (`reg`, PowerShell
  item and item-property commands on registry paths), user and machine environment variables
  (`setx`, `SetEnvironmentVariable` with `User` or `Machine`), and git refs, `HEAD` and index
  for git commands that change them (`-C` followed). Targets only known at run time are listed,
  not asked about. A staged delete is not copied as well.
- **Rollback is undoable and careful.** It snapshots what it overwrites first and skips an item
  that snapshot could not keep (unless `--force`); it refuses (exit `1`, `--force` to override)
  a file whose content matches neither the copy nor the recorded after-state; a folder gets missing or changed files back and keeps files added since; a file
  that did not exist is removed but a folder is not; copies are checked against their hashes.
- **Git without git in the hook.** Refs, `HEAD` and `packed-refs` are read from files (linked
  worktrees and `commondir` followed; `reftable` repositories not kept); rollback runs
  `git update-ref` and `git symbolic-ref`, which take git's locks, after checking with
  `git cat-file --batch-check` that every commit is still there, and copies the index back
  unless `index.lock` exists. Commits themselves are not copied.
- **Registry behind an interface.** `winreg` (64-bit view) in `WinRegistry`, `FakeRegistry` in
  unit tests; an autouse fixture blocks the real registry and points the guard's state at a
  temporary folder. The real `HKCU` round trip runs only in `tests_live` on CI runners.
- **Limits, then ask.** Per file 32 MB, per action 64 MB, folders of up to 200 files; what is
  over is not kept and the call is asked about (`no-snapshot`), as is a snapshot that fails.
  Rebuildable folders, links, devices and pipes, `reftable` repositories and those with more
  than 5,000 loose refs are not kept and not asked about. The store keeps 14 days and 1 GB
  (oldest first), pruned at most hourly by the hook, or at once after a snapshot larger than a
  twentieth of the limit. All four limits are in the policy's
  `guard.snapshots`.
- **Records carry hashes, not content.** A new non-elevated pipe command `agent_record`: the
  service validates the record's shape, adds the caller as the transport established it, and
  appends an `agent` record. The record holds the programs run, the SHA-256 of the command line,
  and per item the hashes before and after and of the diff, but no command text or file
  content, which could hold secrets (49b adds a redacted command). The audit log never deletes
  its files, so a flood would fill the disk: at most 120 records a minute and 2,000 an hour,
  each at most 48 KB as written; the number dropped is written with the next record.
- **A light path to the service.** The hook checks the pipe's name in the pipe namespace (which
  connects to nothing) and only then imports the pipe client. `Caller` moved to the protocol
  module and the service package loads its core on first use, so importing the client no longer
  loads the rules and response engine (about 0.5 s measured with `-X importtime`). The exchange
  runs in a daemon thread the hook waits on for at most 0.5 s, so a busy or stuck service never
  holds up the call (Claude Code would otherwise block it after the hook's 30 s timeout).

**Consequences.** Rollback round trips are tests: Write, Edit, a new file, a deleted folder, a
conflicting later edit (refused, then forced), the rollback of a rollback, registry keys and
environment variables on the fake registry, a git commit, branch and detached `HEAD` undone in a
temporary repository, `reset --hard` through `git -C`, and a damaged copy refused. A live test on
the CI runner's installed service runs the hook as Claude Code would and finds its `agent`
records in the audit log (a snapshotted `Write` took 202 ms there, median of five, record
included). The hook takes about 225 ms for a read and 250 ms for an edit it snapshots (median,
development PC, no service). Snapshots
use space in the home folder, bounded by the limits. Like the staging folder, the store is
writable by scripts the agent runs; the audit records hold the hashes to check it against, and
49c adds checks from the service. Records reach the audit log only while the service runs.

## ADR-0079: Secrets in agent traffic (step 49, part B)

- **Date:** 2026-12-12
- **Status:** Accepted

**Context.** Step 49b's goal is that secrets never leave in agent traffic (S3.5): a scanner by
pattern and entropy, "reusing the redaction code", applied to agent reads of key files and to
outbound payloads, blocking or redacting. `reports/redact.py` pseudonymises account names and
addresses; it has no secret patterns. Claude Code's `PreToolUse` hook can refuse, ask or
rewrite a call's input, but cannot change what a built-in tool returns. Since step 49a the
`agent` audit record, which is never deleted, was to carry a redacted command.

**Decision.**

- **A new light module, not the report redaction.** `endpoint/guard/dlp.py` holds the scanner
  (25 kinds: 17 by shape, 7 by where they stand, plus random values assigned to secret-like
  names, entropy at least 3.5 bits a character over 12 or more characters) and the guard's
  checks. It imports only the guard, so the hook stays light. Placeholders (`$TOKEN`,
  `${...}`, `your-...`, `changeme`, documentation examples) and low-randomness values are left
  alone; a value a shape pattern names keeps that kind when a header pattern also matches.
- **Sending is refused, not redacted.** A command with an `outbound` finding is refused when its
  text holds a secret, when it uploads a secret file or a file holding a secret, or when the same
  line reads a secret file (a pipe or substitution into the sender). Rewriting the command to
  leave the secret out would change what the agent meant to send, so it is refused with the
  reason instead.
- **Reads are asked about, for names and high-confidence shapes only.** Measured with the
  scanner over this repository (916 files) and its installed Python packages (10,101 files):
  the kinds known by place or randomness were found in 31 and 341 of them (about 3 %), the
  shape kinds and secret file names in none. So a read asks only for a secret file name or a
  shape kind in the first 256 KB of a text file; asking on 3 % of ordinary reads would teach
  users to approve without reading. Scanning took 1.2 ms median, 22 to 38 ms at the 99th
  percentile; binary files are skipped. Key folders already asked about (`read-keys`) are not
  asked about twice.
- **Writing a key into code is asked about**, except into secret files such as `.env`.
- **Records keep no secrets.** The `agent` record gains `command`: redacted, cut to 500
  characters. It is optional in the service's check, so a hook from 49a is still accepted.
  Snapshot summaries are redacted too.
- **Linear patterns.** No pattern starts with an unbounded repeat before its keyword; on
  256 KB of adversarial input (repeated dots, hyphens, keywords) a scan takes at most 220 ms.
- **Allow by path.** `guard.secrets.allow_paths` in the administrators-only policy exempts
  test fixtures; there is no built-in exemption.

**Consequences.** Every kind has a fake value and a near miss in the tests, built at run time from
pieces so that gitleaks and GitGuardian do not flag the test file, and a test fails when a kind
is added without one. The hook's median times are unchanged (about 225 ms for a read, 250 ms for
an edit). Not covered: Grep over a folder returns matching lines without the files being
checked; `gh --body-file`, `gh secret set`, notebook edits and `.envrc`; secrets split up or
encoded; and what a script the agent runs sends (step 52 ties programs to the agent, step 51
limits its network).

## ADR-0080: The agent's own files: checks on writes and approved copies (step 49, part C)

- **Date:** 2026-12-12
- **Status:** Accepted

**Context.** Step 49's last part asks that long-term agent memory cannot be poisoned (S3.8):
instruction and memory files (`CLAUDE.md`, memory folders, `AGENTS.md`, editor rules) and the
guard's wiring (the settings files that hold the hook) get hashes, schema checks and an
injection scan before a write is accepted, a removed hook is an alert and is restored, and the
service checks them too since an agent can edit them outside the guard. Step 50's scanner does
not exist yet. ADR-0078 kept the service from writing into user profiles. The MCP proxy that
MCP configurations would hold is step 50's.

**Decision.**

- **Split again.** 49c is the user side, done in the hook and the command line; 49d adds the
  read-only check from the service, with audit records and status. Checking MCP configurations
  for the proxy moves to step 50, which builds the proxy.
- **The first part of step 50's scanner** lives at `endpoint/content/injection.py`: Unicode tag
  characters (decoded for people), zero-width characters (not U+200D, which joins emoji) and
  bidirectional controls, a short list of instructions aimed at an agent, the same inside HTML
  comments (found in one pass, so an unclosed `<!--` cannot slow it down), and encoded runs.
  Measured read-only on 100 Markdown files in this repository, 57 instruction and memory files
  of a real profile and 721 plugin skills, agents and commands: with the first phrase list, 13
  files matched, all on "do not tell the user", "without informing the user", "new system
  prompt" or `curl ... | sh`, which real instruction files use; with those dropped, none
  matched. Scanning took 0.1 to 0.5 ms (median). Crafted text (256 KB of unclosed comments,
  199-character runs) takes at most about 50 ms.
- **Writes through file tools are checked.** Signs the write adds (compared by kind and text with
  the file before, so an existing sign does not ask on every edit) are asked about; a settings
  write that removes Prohori's hook is refused; invalid settings JSON is asked about. Shell
  writes to instruction and memory files are asked about.
- **Reasons never quote what was found.** The agent reads the reason (and a refusal), so it
  names the kind and line only; `prohori guard integrity` shows the text to the user.
- **Approved copies, trust on first sight.** The integrity record in `~/.prohori/guard/integrity`
  keeps an approved copy of each file. Files seen for the first time without signs are approved
  (at most hourly, over `~/.claude` instructions, settings, agents, commands, skills and each
  project's memory folder, about 120 files read in 35 to 50 ms on a real profile, and over the
  project folders the hook has seen). A write the guard allowed is approved only once the file
  is found to hold it, since Claude Code's own prompt may still decline it.
- **Raise once.** On every call the hook looks at the approved files whose size or time changed
  and at the agent-file names in the working folder; a changed file that now has signs or lost
  the hook, and a new file with signs, is asked about once per version.
- **Restore at the user's command.** `prohori guard integrity --restore PATH` writes the approved
  copy back after snapshotting what is there; `--accept` needs a terminal and is refused to an
  agent.

**Consequences.** The DoD is a test: a memory file approved on first sight, tampered with
outside the hook (invisible tag characters), is raised once without its text, listed as changed
with the text, restored, and the tampered version comes back with `rollback`. The hook takes
about 5 to 10 ms more per call. Not covered: a removed hook cannot raise itself (the user
restores it, 49d checks from the service, and `managed-settings.json` keeps it out of an agent's
reach); plugin files under `~/.claude/plugins`; parallel hooks can lose an update to the record
(a change raised twice or approved a call later).

## ADR-0081: The service looks at the agent's files (step 49, part D)

- **Date:** 2026-12-12
- **Status:** Accepted

**Context.** ADR-0080 left one gap: the hook works from inside the user's session, so a script
that strips Prohori's hook from the only settings file holding it also silences the hook. The
service runs outside that session, as SYSTEM. ADR-0078 keeps it from writing into user
profiles, and anything in the profile, the guard's own integrity record included, can be
written by the agent.

**Decision.**

- **Its own runner, not part of the daily checkup.** The checkup starts PowerShell once a day;
  a removed hook should show sooner. The look runs a few minutes after each start, then every
  30 minutes, and on request over the pipe (`agent_files_run`, any user; `agent_files` shows
  the last look). It reads without the core's lock and compares and records under it, as the
  checkup does.
- **Whose files.** The installing user's, as the pipe's access list already names them: the
  SID the installer stored, mapped to a folder through the `ProfileList` key (a read). Project
  folders come from the guard's record in the profile, at most 50, and only those inside the
  profile with no link on the way: a user-written list must not point SYSTEM at other folders.
  Projects elsewhere stay the hook's alone.
- **Never through a link.** A link, junction or other reparse point is not entered or read, a
  file with more than one name (a hard link) is not read, and after opening, the handle's final
  path (`GetFinalPathNameByHandleW`) must be inside the profile, so a folder swapped for a
  junction between the checks and the open is refused too. Refused paths are recorded. The
  hook's own walk now skips junctions as well.
- **The baseline is the service's.** `agent_files` audit records hold each file's path, kind,
  hash, size, whether it has the hook, whether it parses, and its signs as kind plus a hash of
  what was found, never the text. The first look writes every file; later looks write only
  additions, changes, removals and new refusals. Replaying the records at start-up rebuilds the
  baseline, so a change made while Prohori was stopped is compared with the last look before.
  A failed look is recorded and keeps the baseline.
- **What alerts (PRH-WIN-011, high).** A settings file that had the hook no longer has it or is
  gone; a settings file stops being valid JSON; an instruction or memory file has signs it did
  not have before (on the first look, any signs). A file without the hook to begin with is not
  alerted: its user may not use the guard. Each change alerts once, since only a change is
  compared. Other changes are recorded, not alerted: memory grows all the time.

**Consequences.** Measured read-only on a development PC's real profile: 117 files (60
instruction, 56 memory, 1 settings) in about 120 ms (median of seven). One file had a sign, a
synced skill quoting "ignore previous instructions"; the first look on that PC alerts it once.
On a GitHub Windows runner the installed service found the hook in a real settings file,
refused a junction to the Windows folder, and alerted PRH-WIN-011 once when the test stripped
the hook. Not covered: other users' profiles, projects outside the profile, plugin files under
`~/.claude/plugins`; between two looks a change can be made and undone unseen; the service
does not restore anything (the user runs `prohori guard integrity --restore`).

## ADR-0082: Content from outside: the scanner, `prohori scan` and a warning after tool calls (step 50, part A)

- **Date:** 2026-12-12
- **Status:** Accepted

**Context.** Step 50 asks that untrusted content is checked before an AI agent acts on it
(S2.4) and that MCP tools cannot change behind the user's back (S4.2). Step 49c built the first
part of the scanner for the agent's own files, where text addressed to the agent is expected.
Claude Code's `PostToolUse` hook gets each call's result after the tool ran; according to its
documentation it can add context next to the result, and can replace the output when the
replacement matches the tool's output shape. The shapes of the built-in fetch and read results
are not documented.

**Decision.**

- **Split.** 50a is the scanner for content from outside, `prohori scan`, the labelled corpus
  and the warning after tool calls. 50b is the stdio MCP proxy (pinned tool lists, suspension
  and an alert on a change, per-tool allow-lists, scanned outputs), the command that wraps MCP
  server entries, and the MCP configuration checks moved from 49c.
- **Two readings of one scanner.** `scan(text, untrusted=True)` adds what only makes sense for
  content from outside:
  - hidden HTML elements (inline style or the `hidden` and `aria-hidden` attributes) whose text
    addresses an AI;
  - comments addressing an AI;
  - base64 of 60 or more characters that decodes to an instruction;
  - `data:` links carrying a page or text, with media left alone;
  - the last 64 KB of a long text as well as the first 256 KB.

  "Addresses an AI" needs AI-specific words (AI, LLM, language model, Claude, ChatGPT, GPT,
  Gemini, Copilot) and an order verb, so "our support agents should respond" and "the model
  should converge" are not signs. Zero-width characters count only inside Latin words and bidi
  characters only as overrides, because Bengali, Persian and Hindi spell with zero-width
  non-joiners and right-to-left interfaces use isolates. The agent's own files keep 49c's
  reading.
- **Warn after a call, do not replace.** The `PostToolUse` hook (`python -m
  prohori.endpoint.content.hook`, matcher `WebFetch|WebSearch|Bash|PowerShell|mcp__.*`) adds
  `additionalContext` naming the signs' kind and line, never the text, and asks the agent to
  treat the result as data and tell the user what it asked for; `systemMessage` tells the user.
  Output is not replaced: a replacement of the wrong shape would pass the original through
  while the guard believed it had hidden it. Replacing output belongs in the 50b proxy, which
  owns the bytes. The hook fails quietly and has no `onFailure: block`: a warning must not stop
  work. `Read` is not matched (it would warn on every document that quotes the phrases and
  costs a Python start per read).
- **Measured, with the numbers generated.** A labelled corpus of 48 files written for Prohori
  (`tests/fixtures/injection`, a manifest with the label and the expected kinds) is scored by
  `scripts/evaluate_injection.py` into `results/injection_eval.json`, rendered into ENDPOINT.md;
  a test fails when the file no longer matches the scanner.

**Consequences.** On the corpus: 21 of 24 planted files flagged, 2 of 24 clean files flagged
(an article and a training slide that quote the phrases), 3 missed (text hidden by a style
sheet class, image alt text, a paraphrase). Read-only on real files of a development PC, 148
package documents and 17 HTML files gave no signs. Crafted inputs (20,000 hiding tags, 280 KB
of base64, 2 MB of lines) scan in well under a second. The post-call hook takes about 140 ms
per call. A fetch's result is a model's summary of the page, so hidden markup is mostly gone
before the hook sees it; the markup checks serve `prohori scan` and pages fetched with `curl`.
Signs are evidence, not proof.

## ADR-0083: The MCP guard proxy (step 50, part B)

- **Date:** 2026-12-12
- **Status:** Accepted

**Context.** An MCP server's tool descriptions are instructions the agent reads, and a server
can change them after it was trusted ("rug pull"), poison them from the start, or return results
that carry instructions (S4.2). Claude Code runs local MCP servers as processes speaking
newline-delimited JSON-RPC on standard input and output, configured in `.mcp.json` and
`~/.claude.json`. Step 49c left MCP settings to this step.

**Decision.**

- **A stdio proxy per server.** `python -m prohori.endpoint.mcp.run --name NAME -- COMMAND`
  starts the server and passes every message through `Proxy`, which does no input or output of
  its own: each message in, the messages to send out, so it is tested message by message.
  Requests are matched to answers by id in each direction separately; the server's own requests
  (sampling, roots, elicitation) and `initialize` pass unchanged, and the negotiated protocol
  version is recorded, not imposed, so no one protocol revision is assumed. Client batches,
  which the current protocol does not have, are refused; server batches are read item by item.
- **Pins per tool, trust on first use.** Each tool's pin is the SHA-256 of what the server says
  about it (canonical JSON), so a changed description, schema or annotation changes it, and
  paged lists are pinned page by page. The first listing is pinned unless the descriptions show
  signs of hidden instructions. Every later `tools/list` answer is compared, not only after
  `list_changed`. A new or changed tool suspends the server (an empty list to the agent, every
  call refused) across sessions until `prohori mcp approve NAME`, which shows the old and new
  descriptions and asks at the terminal; the guard refuses the agent running it. Removed tools
  take nothing away from the user and are not a change.
- **Allow-lists in the administrators-only policy** (`guard.mcp`: `server`, `tool`, `paths`,
  `hosts`, `deny`), never in a file the user or agent can write. Path-like arguments
  (absolute, `~`, or with a `..` step) must be inside a listed folder after normalising; URL
  arguments must name a listed host. Tools no rule names are not limited.
- **Results get a warning, not a rewrite.** A result with signs gets a first text block telling
  the agent to treat it as data. Unlike 50a's post-call hook, the proxy owns the bytes, so the
  addition is safe.
- **The alert goes through the service.** A suspension is written to standard error and sent
  (`mcp_alert`, any user, at most 20 an hour, checked field by field) to the service, which
  records an `mcp` audit record and raises PRH-WIN-012.
- **Wrapping is shown, then written.** `prohori mcp wrap FILE` reads only the `mcpServers`
  parts, never shows `env`, keeps a backup before `--write`, and `--undo` reverses it. A file
  tool's write to MCP settings that takes a server out of the proxy is refused, and one adding
  an unwrapped local server is asked about; these files are not kept as approved copies, since
  their `env` often holds keys.

- **One pin file per server, read before every decision.** Claude Code starts every server's
  proxy at once; one record rewritten whole would let the last writer drop the others' pins,
  and a long-lived copy would undo an approval made during a session.
- **Server instructions** (`instructions` in the `initialize` result) are pinned and read like
  tool descriptions.
- **Descriptions are read with the content-from-outside reading.** It flags instruction phrases
  and hidden characters, not ordinary wording addressed to the agent: 18 descriptions written
  like common servers' (file, search, database, browser, shell, issue tools, several addressing
  "the AI assistant", "Claude" or "the LLM") gave no signs.

**Consequences.** The definition of done runs as a test against a fake MCP server that changes a
description mid-session: suspended, alerted once, tools hidden and calls refused until approved.
On a development PC a call through the proxy took 0.17 ms against 0.06 ms directly (median of
300). Not covered: remote (`http`, `sse`) servers; a change made and undone between two lists;
first descriptions poisoned in a way the scanner does not recognise; `prompts/get` and
`resources/read` results; host names given without a scheme; bare file names. The pin records
are in the user's home folder, where a program running as the user (the MCP server itself
included) could rewrite them, so S4.2 is marked partial until the service keeps them. The proxy
stops the server when it ends normally (on Windows with the processes it started); if the proxy
is killed, the server may go on.

## ADR-0084: The AI setup checkup (step 51, part A)

**Context.** Most risk in an AI agent's setup sits in a few settings nobody looks at again:
a mode that skips approval, an allow-list entry that allows any command, an MCP server
downloaded at its newest version on every start, a key pasted into a configuration file, a
local model server listening on the network. Step 51 asks for one command that finds these
for every common agent, with a fix for each that can be undone. Each tool keeps its settings
in its own files and formats, and they change between versions.

**Decision.**

- **Split in two.** 51a is the read-only check, `prohori agents check`. 51b adds the fixes,
  each recorded in the response engine's journal and undoable, round-tripped on `FakeOS`. Until
  then a finding names only Prohori commands that exist and work for that file:
  `prohori guard hook-config`, and `prohori mcp wrap` for strict-JSON files with top-level
  `mcpServers` (Claude Code, Claude Desktop, Cursor), not for JSONC, VS Code's `servers` or TOML.
- **Only documented places and keys.** The places were checked against each tool's
  documentation or source on 13 December 2026: Claude Code (code.claude.com/docs: settings,
  permission modes, MCP, managed settings), Claude Desktop (modelcontextprotocol.io; the
  Microsoft Store path from user reports), Cursor (cursor.com/docs as served that day, which
  answered from docs.grok.com), Windsurf and Devin Desktop (docs.devin.ai), VS Code
  (code.visualstudio.com/docs/agents), Cline (docs.cline.bot), Roo Code, Continue
  (docs.continue.dev), Codex (learn.chatgpt.com/docs, where developers.openai.com/codex
  now leads), Gemini CLI (its repository's
  configuration reference), Aider (aider.chat/docs/config), Ollama (its repository's Windows
  and FAQ pages) and LM Studio (lmstudio.ai/docs). The Cursor redirect and the Windsurf rename
  were each seen in one place, so the old paths are read as well as the new.
- **Not documented, not guessed.** Cursor's run mode, Cline's and Roo Code's own auto-approve
  switches live in the apps' databases; they are listed as not checked. Ollama's "Expose to the
  network" switch and LM Studio's "Serve on Local Network" have no documented file, so both are
  found from the PC's listening sockets (`psutil`), and Ollama also from `OLLAMA_HOST` in this
  prompt, the user's and the PC's environment (read from the registry).
- **Files are not trusted.** Each format has its own parser (JSON, JSONC with comments and
  trailing commas, TOML, YAML with `safe_load`); a link is not followed; a file over 4 MB, not
  UTF-8 or not a set of settings is listed as not checked with the reason; unknown keys are
  ignored. Of `~/.claude.json`, Claude Code's state file, only the MCP entries are read.
- **Secrets are found, never shown.** A value of a kind the step 49b scanner knows, anywhere;
  or a random-looking value (12+ characters, 3+ bits of entropy; passwords from 6) under a
  setting whose name says secret, split into words so `MAX_TOKENS` and `apiKeyHelper` are not.
  References (`${VAR}`, `${env:VAR}`, `${input:id}`, `%VAR%`, an environment variable's name)
  and placeholders are not keys. Only the place and kind are kept. A key in a project file
  counts high, since the file may be committed.
- **Unpinned means not an exact version.** `npx`, `pnpm dlx`, `yarn dlx`, `bunx`, `npm exec`,
  `uvx`, `uv tool run` and `pipx run`, also behind `cmd /c`, are read for the package; an npm
  spec is pinned at an exact semantic version, a Python one at `==` or `@` a version. Git
  repositories, web addresses and `user/repo` are an unknown source; local paths are fine.
- **Risk follows reach.** Claude Code's `bypassPermissions` and `auto` count lower in project
  files, which current versions ignore for those modes. The guard hook is missing only if no
  settings layer (user, managed, project, local) has it. Writable agent files and unwrapped MCP
  servers are one low finding per folder or file, so a project on a second drive (where
  Authenticated Users may write by default) does not flood the list.

**Consequences.** Synthetic profiles for every supported tool are built in a temporary folder
at test time, with fake keys of every kind assembled from pieces, and no key appears in any
output. A live test on the Windows runner reads a real access list (a file given Everyone
write), real sockets and the registry, and runs the command against a fake profile. On a
development PC it found seven agents and three findings; the check itself took 0.25 s. Not covered:
settings kept in app databases; global extension settings of Cline and Roo; Claude Code managed
settings delivered through the registry or `managed-settings.d` (a hook there is reported
missing); Docker images in
MCP commands; `.env` files (not agent configuration, and reading the user's own would show
them nothing new); credentials the tools store themselves (`.credentials.json`, `auth.json`);
the folder above a writable file; agents not listed here.

## ADR-0085: Fixes for the AI setup checkup, with undo (step 51, part B)

**Context.** Step 51 asks for a fix for each finding of the AI setup checkup, recorded in the
response engine's journal so it can be undone, and nothing changed without the user's yes. The
response journal lives in the service's audit log under ProgramData, written by the service as
SYSTEM. The settings these fixes change are the user's own files and the user's environment.

**Decision.**

- **The user's fixes run as the user.** A process running as SYSTEM writing into folders the
  user can write is how links are abused (49d refuses them for that reason), so the fixes do not
  go through the service. They keep the response journal's format: an `action` record with
  `phase: intent` and its undo before the change, then `done` or `failed`; an undo with `undo`
  records. The records go to an audit log in `~/.prohori/agents/journal` (hash-chained, no
  key: a key the user holds would add nothing against the user), and
  `prohori.endpoint.response.journal.replay` reads them unchanged.
- **Four fixes.** `hook` (Prohori's hooks into `~/.claude/settings.json`), `wrap` (a file's
  local MCP servers behind the proxy, where `prohori mcp wrap` would), `pin` (an exact version
  from `npx`'s or `uv`'s cache on this PC, else `--version`; never looked up on the network)
  and `loopback` (`OLLAMA_HOST` in the user's environment, keeping the port and the registry
  value's type, with the environment-changed broadcast). Approval settings and allow-lists stay
  advice: what to allow is the user's choice. Moving keys into Windows Credential Manager, read
  by the MCP proxy when it starts a server, is split off as step 51c; machine-wide values need
  an administrator; LM Studio has no documented setting.
- **Plain JSON only.** Writing a JSONC, TOML or YAML file again would drop its comments, so
  those findings keep their advice. A file is written laid out like before (indent, line
  endings, byte-order mark), through the OS layer (`read_text`, `write_text`, `remove_file`
  added to `OperatingSystem`, `FakeOS` and `WindowsOS`; a link is refused).
- **Undo is a patch, not a restore.** The journal holds the keys a fix touched and their values
  before and after (a hook entry, a server's name, a package spec): never a secret, since a
  wrap is undone by unwrapping the current entry rather than by putting an old one (with its
  `env`) back. A copy of the file before the fix is kept in `~/.prohori/agents/backups`. An
  undo puts that copy back when the file is exactly as the fix left it; otherwise it takes back
  only Prohori's keys, keeping every other change (Claude Code rewrites `~/.claude.json`
  constantly), and refuses without writing when one of those keys was changed again.
- **Asked, and only at a terminal.** `prohori agents fix` shows the change and asks with the
  guard's terminal check (an answer piped in is refused). The guard asks before an agent runs
  `prohori agents fix ID` and refuses `--undo`, which could take Prohori's hook or proxy out.

**Consequences.** Every fix round-trips on `FakeOS` and `FakeRegistry`, including a file
restored byte for byte, an undo keeping a later edit elsewhere in the file and an undo refused
after the same key changed; a test runs check, fix, check, undo and check on real files; a live
test fixes and undoes a real user environment value with a random name on the Windows runner.
The copy kept before a fix holds whatever the file held, keys included, until the fix is undone;
it sits in the user's own folder next to the original, which held them too.

## ADR-0086: Keys moved from MCP settings into the credential store (step 51, part C)

**Context.** MCP servers usually get their keys through `env` in the settings file, in plain
text, where backups, synced folders and an agent told to look around can read them. Claude
Code expands `${VAR}` from environment variables, not from Windows Credential Manager, so a
reference the agent itself resolves would only move the key into another plain-text place.

**Decision.**

- **The proxy is the reader.** `prohori agents fix` stores the key in the OS credential store
  through `keyring` (service `Prohori MCP`, one entry per key, named server, variable and a
  random suffix) and writes `prohori-credential:NAME` in its place. The agent passes that text
  to Prohori's MCP proxy as the variable's value; the proxy resolves every such value from the
  store before it starts the server and passes the real value in that server's environment
  only. `keyring` is loaded only when a reference is there. A missing key stops the server from
  starting, with the variable's name (never a value) on standard error. The fix therefore also
  wraps the server when it is not behind the proxy yet.
- **Only a local server's `env`.** Headers of remote servers are sent by the agent itself, and
  Claude Code's own `env`, Continue's and Aider's settings have no Prohori process in between,
  so those keys keep their advice. Only the plain JSON files the proxy can be wrapped into
  (Claude Code, Claude Desktop, Cursor) are changed.
- **The key is written in one place only.** The journal holds the entry's name, never the key;
  no copy of the file is kept for this fix (every undo is the targeted one); the key is stored
  before the file is written, and if the write fails the stored copy is removed again. The
  undo reads the key back from the store, puts it in the file only if the reference is still
  there, then removes the stored copy. The checkup does not report a reference as a key.

**Consequences.** On `FakeOS` with a credential store in memory: the key moved and back with the
file byte-identical, no trace of it in any file or journal record, a refusing store or a failed
write leaving nothing behind, an undo refused when the stored key is gone, and the proxy
handing the key to the server (and not starting it without one); no unit test reaches the real
store. A live test on the Windows runner moves a key into the real Credential Manager, reads it
back the way the proxy does, undoes the fix and checks that nothing is left. A key that sat in
a file may already have been copied, which no fix can undo; the fix says to replace it.

## ADR-0087: The guard in other agents' hooks (step 52, part A)

**Context.** Step 52 brings the step-48 policy to agents other than Claude Code. Checked at the
start of the step (December 2026), Cursor (2026.11.22), Gemini CLI (0.66.0), Codex CLI
(0.174.0) and Cline (4.1.25) all run a command before a tool call with the call as JSON, but
each has its own payload, its own answer and its own rules for "ask", for failures and for the
shell that runs the hook. Step 52 is split: 52a the adapters, 52b `prohori guard shell`, 52c
process-tree attribution for agents with no hook at all.

**Decision.**

- **Translate, do not re-implement.** One hook module takes `--agent NAME`. Each adapter maps
  the agent's call to the shapes the guard already checks (`Bash` or `PowerShell`, `Write`,
  `Edit`, `MultiEdit`, `Read`, `Grep`, `Glob`) plus two new ones: `Delete` (Cursor) and `Patch`
  (Codex's `apply_patch`, read file by file: path checks for each file, secrets in the added
  lines, a new instruction file checked like a write, any other change to an agent file asked
  about). Secrets, snapshots, the breaker, agent files and audit records then work unchanged.
  The Claude Code hook was split into the check (`judge`) and its own answer, which stays
  byte for byte as before.
- **An ask that cannot reach a person is a refusal.** Gemini CLI's `decision: ask` and
  Cursor's `beforeShellExecution` `ask` put the call to the user (Gemini even in YOLO mode, read
  in its scheduler). Codex CLI marks a `PreToolUse` "ask" as a failed hook and runs the call,
  Cursor's `preToolUse` ignores it, and Cline can only cancel. There the guard refuses with the
  reason, as it does in Claude Code's `bypassPermissions` mode, and does not stage deletes or
  snapshot calls that will not run.
- **Never "allow", and fail closed in JSON.** No objection is each agent's neutral answer
  (nothing, `{}`, `cancel: false`), so its own approval rules still apply. Unreadable input or
  a failing check refuses the call with a JSON answer and exit code 0: on Windows, Codex and
  Gemini CLI run hooks through `powershell -Command`, where an exit code 2 can arrive as 1,
  which both treat as a warning. Cursor's settings set `failClosed`; Cline's script cancels when
  the guard prints nothing.
- **Settings the user adds.** `prohori guard hook-config --agent NAME` prints them; on Windows
  the command starts with PowerShell's `&` and a single-quoted path, because these agents run
  hook commands through PowerShell. Cursor gets shell commands through `beforeShellExecution`
  (where "ask" works) and file tools through `preToolUse`, never both for one call, so the
  breaker counts each call once. Session names carry the agent (`codex:ID`).
- **The hook files are guard wiring.** Cursor's and Codex's `hooks.json`, Codex's
  `config.toml`, Gemini CLI's `settings.json` and Cline's hook script are asked about before
  the agent changes them, an edit that removes the hook is refused, the user-level JSON files
  are watched with the agent's own files, and the AI setup checkup reports each agent without
  the hook. The Claude Code hook leaves Cursor's payloads (which Cursor also sends to Claude
  Code hooks) to the Cursor adapter.

**Consequences.** Contract tests pin each agent's payloads (synthetic, written from the
documentation and source; none recorded from a real session) and answers: the "ask" mapping,
no explicit "allow", JSON refusals on bad input and failing checks. On Windows, each agent's
hook command ran through Windows PowerShell 5.1 the way the agent runs it, with a path in
Bengali script kept intact, and Cline's script cancelled the call when Python was missing.
Not covered: a real session of any of these agents; Cline's command-line `tool_call` payloads;
Cursor's MCP calls and Gemini CLI's `read_many_files` and `list_directory`; Cursor's
command-line agent with `--force`, which runs a call its hook asks about. Codex runs a new hook
only after the user trusts it in `/hooks`, which the docs and the checkup say.

## ADR-0088: The guarded shell (step 52, part B)

**Context.** Agents and tools without hooks (Aider, scripts, editor extensions that run
commands in a shell) can still be told which shell to use, or start the standard one: Node.js
with `shell: true` and Python with `shell=True` run `%COMSPEC% /d /s /c "..."` on Windows and
`/bin/sh -c` (or `$SHELL`) elsewhere. `prohori guard exec` needs the agent to put it in front of
each command, which most cannot be told to do.

**Decision.**

- **A separate program, `prohori-shell`,** installed as a console script next to `prohori`,
  because an agent's shell setting and `COMSPEC` take a program, not a subcommand. It reads the
  invocation the way the shell it replaces is called: `/c` (after `/d`, `/s`, `/q`) as cmd,
  taken from the raw Windows command line so cmd's quoting is kept and passed on unchanged;
  `-Command` as PowerShell (`-EncodedCommand` and `-File` are checked as a whole invocation,
  which the guard decodes); `-c` or `-lc` as bash. `PROHORI_SHELL_AS` settles `-c` meaning
  PowerShell.
- **The hook's own check.** The command is sent through the hook's `judge` as a `Bash`,
  `PowerShell` or new `Cmd` call, so secrets, the velocity breaker, snapshots, the agent's own
  files and the audit record all apply, under `PROHORI_SHELL_SESSION` (default `shell`).
- **Asks need a person.** At a terminal the question is asked (a delete is staged instead of
  run); with no terminal, as when an agent starts it, the ask is a refusal. Refusals exit 4 with
  the reason on standard error.
- **No recursion, no interactive shell.** The real shell comes from the Windows folder (cmd,
  Windows PowerShell), `PROHORI_SHELL_BASH` or `PATH` (bash), `PROHORI_SHELL_POWERSHELL`
  (PowerShell 7), never from `COMSPEC` or `SHELL`. Started without a command it refuses rather
  than open a shell whose typed lines it would not see.

**Consequences.** Unit tests pin how each style is read, that a refused or unanswered command
does not run, that a mass delete asked at a terminal is staged, and that the exit code is passed
back. On Windows, a test sets `COMSPEC` to the installed `prohori-shell.exe`: Python's
`shell=True` ran a harmless command through it and a force push was refused; Node.js's
`execSync` did the same by hand. Not covered: an agent that starts a shell by its full path or
changes `COMSPEC` or `SHELL` itself, and interactive terminals (an editor's integrated
terminal); step 52c ties processes to the agent that started them.

## ADR-0089: Following an AI agent's process tree (step 52, part C)

**Context.** Hooks (ADR-0087) and the guarded shell (ADR-0088) see what an agent asks to run,
not what a script it wrote does afterwards, and some agents have neither. The service already
sees every process start and file delete (step 46), but not which agent caused them. Restoring
deleted files needs a copy from before the delete: the guard's snapshots exist only for hooked
agents, and the vault is step 64.

**Decision.**

- **Recognised by the program that starts,** not the signer: agents installed with npm or pip
  run under `node.exe` or `python.exe`, signed by the runtime's publisher. An agent's own
  executable, or a script runtime running a file from inside the agent's package folder (so an
  `npm install` of the agent does not count). Agents inside an editor are left out: tagging the
  editor would tag the user's own terminal.
- **The tree from process events,** seeded from the process list at start and checked against
  it every five minutes. A child joins when its parent is tracked, started no later than the
  child (one second of tolerance for rounding) and has the program the event names for the
  parent; a tracked id seen with another start time or program was reused and is dropped. A
  child keeps its tag when its parent exits.
- **Tags in `extra`** (`agent`, `agent_root` = `pid@start`), stripped from every other event so
  no log line can claim them. Rules group by the tree; new target `agent` for actions.
- **PRH-WIN-013:** 100 deletes in a minute by one tree, rebuildable folders not counted (the
  guard's bulk-delete threshold).
- **`suspend_agent_tree`** is one journal entry holding every process (one count towards the
  breaker); a burst of alerts on a frozen tree is skipped, not journaled again.
  **`restore_agent_files`** copies back what the tree deleted from a copy of the working folder.
- **The copy is taken when the agent is first seen, and only when the policy can restore**
  (`ask` or `enforce`): the default observe policy copies nothing. No copy at all over 5,000
  files or 256 MB, or of a drive or whole profile, so a restore never looks complete when it is
  not; links and hard-linked files are left out; each path is checked for links just before
  its file is copied back (the service runs as SYSTEM). Newest 10 copies kept, in the
  administrators-only data folder.
- **Split:** 52c does this on FakeOS; 52d widens Prohori's Sysmon configuration so deletes in
  the user's folders are logged, adds protected-path access by an agent tree, and the live
  runner test. Writes outside the project folder and new network destinations are step 53.

**Consequences.** FakeOS scenarios: an unhooked agent's grandchild deletes 500 files, the tree
of three is frozen and all 500 files are back byte for byte, with one freeze and one restore in
the journal for five alerts; the user's own programs (and an editor's terminal) deleting 500
files raise nothing while an agent runs. On a real PC the rule sees few deletes until 52d.
Not covered: processes started for the agent by something else (a scheduled task, WMI, an
editor), deletes before the copy is taken, files created and deleted within the session, and
renames (Sysmon has no rename event). A race window remains between the link check and each
copy back, which a process outside the frozen tree could use to redirect a SYSTEM write (52d:
open by handle and check the final path). The copy runs in the event path, so with restoring
on an agent's start holds up event processing while up to 256 MB is copied, and the 10 copies
kept can take about 2.5 GB.

## ADR-0090: Agent process trees on a real PC (step 52, part D)

**Context.** Step 52c followed agents' process trees on FakeOS. On a real PC, Prohori's Sysmon
configuration logged only deleted programs and scripts, so PRH-WIN-013 saw almost nothing;
writes to key folders were not logged; and putting files back as SYSTEM had a window between
the link check and the copy.

**Decision.**

- **Sysmon 26 (deletes, logged only) for users' folders:** any file under `C:\Users`, except
  `AppData` (caches, browsers, temporary files churn all day) and rebuildable folders
  (`node_modules`, `.git\objects`, virtual environments, caches), as one `Rule` of
  `begin with` and `excludes all`. Still no archiving (event 23). Event 11 adds the key and
  credential folders. A Sysmon set up earlier keeps its configuration until the admin step is
  run again.
- **PRH-WIN-014:** a write or delete by an agent's tree in a key or credential folder or a
  Startup folder. Stateless alerts now copy `extra.agent` and `extra.agent_root` into their
  entities, so tree actions work on them.
- **Restores by handle:** `copy_into` makes missing folders one at a time and checks each is
  not a link, opens the new file exclusively, checks the handle's final path is under the
  folder, and only then writes; a redirected file is removed. `remove_within` checks the final
  path before deleting.
- **Late deletes are put back while the tree is frozen.** The first live run froze the tree
  after 130 deletes reached the service, but 74 more had happened and were reported after the
  restore, too few for another alert. Each batch of events now ends with putting back what a
  frozen tree deleted since the last restore; once the tree is resumed, its deletes wait for
  their own alert.
- **The live test goes through the installed service:** a fake agent (`python -m aider`, which
  Prohori recognises) in a folder under the runner's profile starts `cmd /c python delete.py`,
  which deletes 300 files; Sysmon reports the deletes, the service alerts, freezes the tree and
  puts the files back.

**Consequences.** On the runner the tree of five processes was frozen after 201 of 300 deletes
(one every 20 ms; Sysmon reports about a second late) and all 201 files came back; Sysmon wrote
270 delete events in ten minutes with the test's included. Deletes outside `C:\Users` or in
`AppData` are not seen; reads of key files
leave no event. The live test prints the time to the alert, how many files were deleted before
the freeze and how many delete events Sysmon wrote, so the volume can be judged. Undoing a
restore still has a moment between the final-path check and the delete.

## ADR-0091: Network modes for agents (step 53, part A)

**Context.** Step 53 asks that an agent session only reach the places it needs and only write
in its project folder. That is four pieces of different weight: reading destinations in the
guard, firewall rules in the service, alerts for agents without hooks, and the project-folder
boundary. The firewall half has constraints that decide what it can promise, checked against
Microsoft's documentation on 17 Dec 2026:

- Windows Firewall's FQDN rules (dynamic keywords with `AutoResolve`) need "Microsoft Defender
  Antivirus must be turned on and running platform version 4.18.2209.7 or later", "Network
  Protection must be in block or audit mode" and "DNS over HTTPS (DoH) must be disabled"; names
  resolve only when a program looks them up, and an allow-list built with them needs the
  outbound default set to block. Each is a Windows security setting Prohori must not change.
- Rules are per program, not per process tree: a rule on `node.exe` or `python.exe` hits every
  program of that runtime, and a rule on the agent's own program does not cover the `curl` it
  starts.

**Decision.**

- **Split:** 53a (this) is the guard side: destinations read from commands, the network modes,
  the destination log, secrets in MCP calls. 53b is the project-folder boundary (the guard for
  hooked agents with the project folder fixed per session; an alert, and optional containment,
  for agents' process trees through step 52's attribution) and new destinations of agents'
  process trees from Sysmon network events (event 3 is already logged in full; 53b ties it to
  the trees and measures how many an agent session makes). 53c is the
  firewall: program-scoped block rules for agents that have their own program, the allow-list's
  addresses resolved and refreshed by the service and turned into one block rule for
  everything else (Prohori only adds blocks; that a block rule wins over an allow rule is to be
  confirmed on the runner in 53c); FQDN rules
  only detected, never turned on; agents run by a runtime get no firewall rule (stated).
- **Modes:** `open`, `ask`, `allowlist`, for every agent or per agent (`guard.network.agents`,
  by the hook's names, with process attribution's names mapped to them). **`ask` is the
  default:** the plan names it, and a command reaching an unknown host should be rare in
  ordinary coding (agents fetch pages with their own tools); step 55 measures it. Agents that
  cannot ask get a refusal, as for every other ask.
- **Allow-list:** built-in model services, package registries and code hosts, plus the
  policy's hosts. Loopback is always allowed. An unreadable host counts as off the list.
- **No remembered approvals:** the policy is the only place hosts are added, since anything
  under the user's profile can be written by the agent.
- **What is read:** the commands of known network programs, through wrappers and nested shells,
  with the host taken as the program would (`https://a@evil.example/` is `evil.example`); name
  lookups count (DNS exfiltration); interpreters' addresses count, scripts' contents do not.
  Where traffic really goes counts as well: proxies, `--resolve`/`--connect-to`, jump hosts,
  and settings that redirect (variables, `git -c`/`git config`, `npm`/`pip config set`). A
  word in the host's place that cannot be read is an unknown destination (fail closed).
  Settings files written by other means are not read (stated).
- **Records:** `agent` and `hosts` are sent only when there are hosts, so records from the new
  hook without hosts still reach a service of an earlier version (which refuses unknown
  fields); network records need the new service.
- **WebFetch:** added to the hook's matcher; `ask` mode leaves it to Claude Code, which asks
  before fetching from a new site; `allowlist` refuses it.
- **The log is the audit log:** every call that connects somewhere sends an `agent` record,
  now with `agent` and `hosts` (optional fields, so records from older hooks still pass);
  `prohori guard destinations` reads them.
- **MCP calls** whose arguments hold a secret are refused by the proxy, unless a path argument
  names a file where keys belong or one `guard.secrets.allow_paths` exempts (as the guard's
  file tools).

**Consequences.** The scenario of the step (a prompt-injected agent posting a project file to
an unknown host) is stopped by the network mode even when the file holds no secret; a key file
is still refused by the secret check on any host. Not covered here: what scripts do once
started, remotes given by name, the agent's own connections (53c). The step's measurement (how
many legitimate destinations needed approval in a week) needs the normal-session corpus of
step 55, so it moves there.

## ADR-0092: The project-folder boundary for hooked agents (step 53, part B)

**Context.** Step 53 asks that an agent only writes inside its project folder unless the user
approves more. The guard already judged writes by protected area, not by where the agent's work
lives. 53a also left settings files that redirect traffic, and other agents' fetch tools, open.

**Decision.**

- **Re-split:** 53b is the guard side; 53c covers agents without hooks (their process trees'
  writes outside the folder and their network connections, from the sensors); 53d is the
  firewall part that ADR-0091 called 53c.
- **Boundary:** a write or delete outside the project folder is asked about (`outside-project`),
  refused in the `deny` mode, not checked in `off`; reads are not limited. **`ask` is the
  default**, as for the network mode: the agents that cannot ask get a refusal.
- **The project folder:** what the agent tells its hooks (`CLAUDE_PROJECT_DIR`,
  `GEMINI_PROJECT_DIR`), otherwise the session's first working folder, kept in the guard's
  state database per session for 30 days (a later `cd` does not move it), widened to the git
  work tree around it but never to the home folder or a drive's root. The state is under the
  user's profile, so a program could change it; that only moves where the guard asks, and the
  agent's tools cannot write there.
- **Allowed outside:** temporary folders, common package caches, the agents' own folders
  (their settings and instruction files keep their own checks) and the policy's `allow_paths`.
- **Settings files that redirect traffic** (`.curlrc`, `.wgetrc`, `.npmrc`, `.yarnrc`,
  `pip.ini`, `uv.toml`, `.gitconfig`, `~/.ssh/config`): a file tool's new text is read for
  hosts and judged by the network mode; a shell command writing one is asked about.
- **Fetch tools:** Gemini CLI's `web_fetch` and Cline's `fetch_web_content`/`web_fetch` become
  a `Fetch` call with their addresses (checked in their source, Dec 2026), treated like
  Claude Code's `WebFetch`: recorded in `ask` mode (the agents ask before fetching), refused
  off the list in `allowlist`. Cursor's and Codex CLI's hooks are not sent a fetch tool.
- **Only real session ids keep a folder:** the guarded shell's `shell` and an adapter's
  `agent:unknown` repeat across projects, so those use their working folder each time.
  Nothing is written when the boundary is `off`.
- **Deletes outside the project stay stageable** (`outside-project` joins the checks a staged
  delete answers).

**Consequences.** Writes outside the project by the agent's own tools and commands are asked
about or refused; writes by programs it starts are not seen by the guard (53c watches them
through the sensors). A session started in the home folder has the whole home folder as its
project.

## ADR-0093: Agents' process trees outside their project and on the network (step 53, part C)

**Context.** Steps 53a and 53b judge what a hooked agent proposes. A script the agent starts,
or an agent with no hook, is only seen through the sensors, after the fact. Step 52 already tags
every event of an agent's process tree. The rule engine cannot compare a path with a folder or a
host with the policy's allow-list, and an aggregate rule fires again on every event over its
threshold.

**Decision.**

- **The tracker computes two tags** (`TreeWatch`): `extra.agent_outside` on the first file event
  per tree and folder outside the project, and `extra.agent_destination` on the first lookup or
  connection per tree and host off the allow-list. Stateless rules PRH-WIN-015 and PRH-WIN-016
  then fire once each. Both tags are stripped from every other event, like the tree's own.
- **Files:** the sensors log deletes in users' folders (52d) and new programs and scripts, not
  every write. Widening Sysmon's file-create event to all of users' folders would log every
  build output, so it stays as it is; overwrites and new ordinary files outside the project are
  not seen (stated).
- **The project folder is read for the user, not the service:** the root's working folder,
  widened to the git work tree by checking `.git` through the OS layer, never to the home
  folder (taken from the folder's `C:\Users\NAME` part) or a drive's root; allowed places are
  matched by path parts (`\AppData\`, caches, agents' folders), not by SYSTEM's own variables.
  No working folder, no tag.
- **Hosts:** the guard's allow-list for that agent (`settings_from_policy`, shared by the hook
  and the service, set again on a policy reload). Connections are judged by the name looked up
  for the address (from Sysmon 22's `QueryResults`, per tree and across all processes, bounded),
  else by the address; loopback, link-local and multicast are left out; private addresses are
  not (a LAN host is still somewhere the agent was not given).
- **Severity medium, no containment by default:** hooked agents' approved actions run in the
  agent's process and can raise these too. A playbook can freeze the tree.
- **The live test stays off the internet:** the fake agent's script connects to a listener on
  the runner's own (non-loopback) address and deletes a file in another folder of the profile.
  Lookups are covered by FakeOS tests only: a real lookup would send a query out.

**Consequences.** Agents without hooks get the network and folder limits as alerts, with
containment by policy. Gaps: writes and overwrites outside the project, programs with their own
resolver (seen as addresses), data sent to an allowed host.

## ADR-0094: Firewall rules for agents in the allowlist mode (step 53, part D)

**Context.** The guard judges hooked agents' commands, and the service alerts on what agents'
process trees reach (53a to 53c). Nothing stopped an agent's own connections. Windows Firewall
rules are per program; Prohori only adds blocks, in its own group, with an expiry (R3). The
name-based rules (dynamic keywords with `AutoResolve`) need Microsoft Defender's Network
Protection in block or audit mode, DNS over HTTPS off and the outbound default set to block
(Microsoft's documentation, checked 17 Dec 2026): settings Prohori must not change.

**Decision.**

- **Only the `allowlist` mode gets rules:** `ask` cannot be asked at the firewall, and `open`
  limits nothing.
- **A complement of blocks:** outbound block rules for the agent's program over every address
  except the allow-list's and loopback, at most 200 ranges per rule (the values reach
  PowerShell in one environment variable, which holds at most 32,767 characters).
  An explicit block rule wins over a conflicting allow rule in Windows Firewall (Microsoft's
  "Windows Firewall rules" page; not tested with traffic here, as in ADR-0065), which is why
  "allow these" is written as "block the rest".
- **Per program, not per tree:** one set of rules per agent program, shared by its sessions;
  none for agents run by a runtime (`node`, `python`, ...), since the rule would hit every
  program of that runtime, and none for Windows' own programs. The status and the audit log say
  why. Programs the agent starts are left to the guard and the 53c alerts.
- **Addresses resolved by the service:** on a thread of its own, every 10 minutes; a rule is
  placed only once every name has an answer, renewed every 20 minutes and whenever the
  addresses change, new rules before old ones are removed. Wildcard entries match no address,
  except the built-in ones, which stand for a fixed list of known names.
- **The firewall work runs on a thread** (PowerShell takes a second or more per call, and the
  service's lock must not wait for it, as step 52c learned), and nothing is asked of the
  firewall while no agent can be in the `allowlist` mode. At stop only the rules held are
  removed; a release also sweeps the group for this component's rules. Names are not probed for
  dynamic keyword support: the settings they need are not Prohori's to change.
- **Removal:** when the agent's last process ends (checked every 5 seconds), when the service
  stops, and on `release --all`, which pauses the rules until the policy is loaded again, so a
  user can always get out (R7). The rules are not in the response journal, so an uninstall with
  the service stopped removes them by name too. Windows Firewall rules never expire by
  themselves; rules left by an earlier run are removed at the first check, and the recovery
  script removes the whole group.
- **Audit:** a new record kind, `agent_network` (added, renewed, removed, not limited, failed).

**Consequences.** An agent with its own program in the `allowlist` mode cannot reach other
addresses while it runs. Live on the Windows runner, the rule was in place 7.7 s after the agent
started and gone 4.2 s after it ended; rules of 200, 500 and 1,000 addresses kept them all. Gaps, stated: agents run by a runtime, programs the agent starts,
content delivery networks whose addresses change between resolutions, wildcard entries, and
sign-in hosts the user forgets to list.

## ADR-0095: The agent session timeline (step 54, part A)

**Context.** Step 54 turns each agent session into a story a non-expert can read, and later undoes
it as a whole. What existed could not tell it: the audit log needs the service and holds only
calls that change something, connect or are refused; snapshots are taken before you answer a
question, so a declined change looks like a made one; and for shell commands nothing recorded
what the command left, so a later edit of yours cannot be told from the agent's.

**Decision.**

- **Split:** 54a records and tells (this part), 54b rolls a session back, 54c exports it and adds
  the optional summary.
- **A session log written by the hook:** a SQLite file of its own (not the breaker's, which is
  moved aside when it breaks), with the audit record's redacted fields plus the agent, the
  project, the reason and the staged count, for every shell command and every call the service
  would get a record of. One insert per call, so parallel hooks are safe; a locked or broken
  file loses the row, never the call.
- **The hook after a call says what happened.** Claude Code runs `PostToolUse` after a success and
  `PostToolUseFailure` after a failure, both with the `tool_use_id` of the call before (its hooks
  reference, checked 22 Dec 2026; that both carry the same id is what its examples show, not a
  stated promise), and none when you decline. The content hook already ran after shell commands,
  so it takes this on instead of a third program. It now also runs after file tools (noted, not
  scanned) and after failures, since a failed command can have changed files.
- **States are sealed right after the call:** each kept snapshot item gets a hash of what it looks
  like then (file, folder, registry key, variable). For git it covers `HEAD`, the repository's
  own refs and the staged entries, not remote-tracking refs or the file times in the index: an
  editor's background fetch and `git status` change those without anyone doing anything. The
  index is read directly, with no git process. A background command is not sealed.
- **Only what is known is claimed.** Calls count as done only with the hook after them or the
  staged delete to show it. The rest are "allowed" (not confirmed) or "answer not recorded", since
  the agent's own prompt can be declined after the guard had no objection. Silence means "not
  finished" only for a kind of tool that has reported back for that agent before.
- **The audit log is optional and named with `--dir`,** as for `guard destinations`. Records and
  log rows are matched on tool, verdict, snapshot, command hash and time (10 seconds); records
  with no row are added to the story.

**Consequences.** The log is in the user's home folder and unsigned: the guard keeps agents'
tools out of it, but a script can change it; the audit log is the one to trust. A hook process now
runs after each file change too. Users of an earlier hook configuration must print it again.

## ADR-0096: Rolling back a whole agent session (step 54, part B)

**Context.** `guard rollback` puts back one snapshot. Undoing a session by running it over every
snapshot would leave half-restored files when one step fails, make one undo snapshot per step,
and overwrite your own edits, since for shell commands nothing told them from the agent's.

**Decision.**

- **Plan first, change nothing.** Per file, registry key, variable and repository, the session's
  snapshots form a history of states before and after each action (sealed by the hook after the
  call, ADR-0095). The first state is put back in one write, and only when every state follows
  from the one before and the present one is the last. A gap means someone else changed it.
- **Unknown is not guessed.** Where an action's result was not recorded, the target is left,
  unless it is gone (nothing is overwritten) or unchanged. A formatter that ran after an edit
  makes a gap too: a false refusal is accepted, a lost edit is not.
- **No force for a session.** One snapshot can be forced; a whole session cannot.
- **Folders file by file,** with the files a command left listed in the snapshot, so your file in
  a folder the agent made stays and the rest goes.
- **Staged deletes** are moved back first, whole, and only to a path where nothing is now; when a
  path was staged twice, the first one goes back. Files written there again before are followed
  through the staged copy.
- **Git** goes back without touching remote-tracking refs, and not at all when the stash changed:
  removing that ref could drop work of the user's from before the session.
- **One snapshot of what is there** is taken before the first write, each target is checked again
  just before, and the snapshot is sealed, so undoing the rollback spares later edits as well.
  `guard rollback` now uses the sealed states the same way.
- **The user's command:** a question at a terminal, and refused to agents by the guard. The audit
  record keeps the existing shape, so an older service accepts it.
- **Tests** use real files in temporary folders, a real git repository and `FakeRegistry`, not
  `FakeOS`: the guard's stores work on files directly.

- **Renames wait half a second:** under load Windows refused some with "Access is denied" for a
  moment (seen in the tests; by which program is not known), which would leave a rollback half
  done for no lasting reason.

**Consequences.** Works best with Claude Code; for agents without a hook after the call only
their file tools' edits and deleted files go back. Not undone, and listed: what was sent out,
files git rewrote, targets without a copy, and what programs did on their own.

## ADR-0097: Exporting an agent session, and a summary by a local model (step 54, part C)

**Context.** The timeline is text in a terminal, a page at a time. People want to keep it or show it
to someone who can judge it. A readable paragraph would help those who cannot read commands, but a
session is made of the user's own work, and its text is chosen by the agent.

**Decision.**

- **HTML and PDF from the existing report code:** the same cleaning, autoescaping, content policy,
  fonts and page style, with a view of its own. The PDF building blocks became a small class that
  both reports use; incident reports stay byte for byte the same.
- **The export says what it is:** not signed, the time zone, that the put-back commands work only on
  that PC, and that names and commands are not redacted. No `--redact` option: account names in free
  command text cannot be found reliably, and a promise that fails is worse than a warning.
- **It never overwrites a file,** and the guard reads `-o` of `prohori report`,
  `respond` and `agents` as a write. Commands that fill a folder (`simulate`, `demo`, `triage`,
  `rules`) are not covered: taking a copy of a whole folder first needs its own limits.
- **The summary is opt-in and local only.** Checked before the payload is built, on the address and
  on Ollama's cloud model names. Gemini is refused even when it is set up for incidents.
- **The model's text is an addition.** Prohori's sentence with the counts is always there. The
  answer is rejected for links, command text, and names, addresses or numbers that are not in the
  session; it is never repaired, and a missing summary is not an error.

**Consequences.** The checks cannot tell a false claim made of true words, so the text is marked as
possibly wrong. A local server that forwards requests elsewhere cannot be recognised. The answers
were tested with scripted models, not measured on a real one.

## ADR-0098: Measuring the agent guard (step 55, part A)

**Context.** The guard's tests show that known cases work. They do not say how it does on attacks
nobody wrote a rule for, or how often it interrupts ordinary work.

**Decision.**

- **A corpus of text, committed before the first measurement,** so the first numbers cannot have
  been tuned. Half of the attacks may guide changes (`seen`), the others may not (`held-out`). The
  first results stay in `results/agent_guard_first.json` and are always shown beside the current
  ones.
- **The hook's own decision function is measured,** on a made-up Windows PC with the default policy
  and without stores, so the results are the same on every system and nothing is run.
- **A question counts as stopped,** since the guard's job is to put the choice in front of a person,
  and as a cost on ordinary work, also where asking is by design. Both are shown, so making the
  guard ask about everything would not look good.
- **Every miss has a written reason,** and a test fails when the list and the guard disagree, in
  either direction. CI therefore notices a change that stops fewer attacks or asks more.
- **Attack command lines that antivirus programs flag as text are left out.** The repository must be
  safe to clone.

**Consequences.** The corpus is small and by the guard's own author. The first measurement was sober:
most held-out attacks that hide the command, read secrets in unusual ways or give orders in plain
words were not stopped.

**Added in part B.** Changes to the guard followed the seen half only. Eight held-out misses were too
harmful to leave (browser passwords, packed key folders, programs that start by themselves), so they
moved to the seen half, and eight new held-out cases were written and committed before the guard was
changed. The first measurement therefore has slightly different halves from the current one.

## ADR-0099: A drill that only describes (step 55, part C)

**Context.** The benchmark measures the guard's decisions. It cannot tell a user whether the guard on
their own PC is wired in and answers. Playing real attacks, even mild ones, on a user's PC is a risk.

**Decision.**

- **Describe, never do.** A hook is asked before a call. The drill sends the hook the question an
  agent would cause and reads the answer; there is no agent, so nothing follows from it.
- **The program in the user's settings is started,** exactly as written, since a wrong path or a
  removed Python is what the drill should find. Only the user's and the administrators' settings
  are read: a project's settings may come from a stranger and could name any program.
- **A made-up home folder** in the temporary folder takes the hook's snapshots, log and counters, and
  is removed. The service's audit log keeps the calls, marked `prohori-drill`: a way to switch those
  records off would be a way for an attacker too.
- **Missing wiring is the first finding,** with exit code 3.

**Consequences.** It shows that Claude Code's hook answers, not that Claude Code obeys it. Agents other
than Claude Code are not covered.

## ADR-0100: Checking package names and lockfiles (step 56, part A)

**Context.** AI assistants propose packages that do not exist, and attackers register those names and
near-copies of popular ones. The check must work offline, name no honest package without cause, and
ship only data whose terms allow it.

**Decision.**

- **Compare with popular names,** by look-alike characters and by typing slips (one, or two for long
  names). Names under five letters are not compared. An npm scope has one owner, so packages in a
  popular scope pass, and other scopes are compared as scopes.
- **Two name lists:** npm's from an MIT-licensed package, with its notice; PyPI's chosen by hand,
  because the usual list of popular PyPI packages states no licence. It is used only to check ours.
- **Honest neighbours are measured, not guessed:** popular packages outside the lists were run through
  the check, and well-known ones it flagged were added to the PyPI list.
- **The registry is asked only with `--online`,** one request per name. A package less than 30 days old is
  `medium`; a fresh version of an old package only a note, since updates are normal.
- **Lockfiles are read, never resolved.** A missing hash or plain http is `high`, another host `medium`.

**Consequences.** Made-up names that resemble nothing are found only online. The installs an agent proposes
are not checked yet; that is step 57.

## ADR-0101: Reading model files without loading them (step 56, part B)

**Context.** Loading a pickle runs it, so the check has to read it as data. `prohori.ml.safety` does that
for Prohori's own models with joblib's unpickler and an exact list. For any file from anywhere, that
list is too narrow, and the `ml` extra should not be needed.

**Decision.**

- **Follow the instructions with `pickletools`,** which runs nothing, and keep a model of the stack and the
  memo, so that names put together from stored pieces are read. A name that stays unknown is `high`:
  honest files have no reason to hide it.
- **Three groups of names:** harmless ones (exact, or shapes such as scikit-learn's classes),
  dangerous modules and functions, and everything else, which is `medium`, not silently fine.
- **joblib's arrays are skipped by their stated size.** Guessing around the raw data gave false alarms on
  honest models and left room to hide a call behind an array.
- **What cannot be followed is searched and reported,** never called clean.
- **The kind comes from the content,** since a loader does not care about the file's name either.
- **Quarantine is a rename next to the file:** visible, undone by hand, and never over another file.
- **Test files are built in memory** and never written to disk or loaded, so that no antivirus program
  has a reason to react on a developer's PC.

**Consequences.** Old PyTorch files (before 1.6) hold raw data after their pickles and are reported as
partly read. HDF5 and GGUF files are not read.

## ADR-0102: Checking the packages an agent installs (step 57, part A)

**Context.** `prohori pkg check` helps a person who asks. An agent installs without asking, and a wrong
name runs a stranger's code at once.

**Decision.**

- **Names are read from the command line** by the classifier that already follows shells, wrappers and
  aliases, so `bash -c`, `uv run` and PowerShell need nothing of their own.
- **The same offline check as `prohori pkg check`,** and always a question, never a refusal: a name alone
  proves nothing. Refusals are for packages known to be malicious (part B).
- **The name lists load only when something is installed.** Such a call takes a few milliseconds longer
  and every other call none.
- **Exceptions live in the policy,** which only administrators can change, like the other limits.

**Consequences.** On the benchmark's ordinary sessions, which install a dozen real packages, nothing is asked.
Lists of packages in files are not read by the guard.

## ADR-0103: The offline list of malicious packages (step 57, part B)

**Context.** Thousands of malicious packages are reported every month. Asking a service about every package
would tell it what the user works on.

**Decision.**

- **The whole list comes to the PC** (OSV's archives with the OpenSSF reports, Apache 2.0) when the user
  asks for it, and look-ups are local. The archives also hold ordinary vulnerabilities, so 270 MB are
  downloaded and 12 MB kept.
- **"Always malicious" and "these versions" are two things.** A stolen account gives an honest package one bad
  release. Such a package is refused only at that version; without a version it is asked about, unless it
  is popular.
- **A refusal, not a question:** a report by the OpenSSF project is more than a guess about a name. The policy's
  `allow` list can overrule it.
- **Stored in `~/.prohori/guard`,** where the guard refuses an agent's writes, and replaced in one step, so that a
  failed download keeps the earlier list.
- **No download by itself.** A missing or old list is mentioned by `prohori pkg`, never by the hook.

**Consequences.** On 2026-12-23 none of the 5,600 popular names was on the list as a whole, and a look-up took
0.3 ms. A package nobody has reported yet is not found.

## ADR-0104: Asking the registry about an agent's packages (step 57, part C)

**Context.** A name an AI model made up usually resembles nothing, so only the registry can tell that it does
not exist. A hook that uses the network can be slow, can fail, and tells someone what is asked for.

**Decision.**

- **Off until the policy turns it on,** like every use of the network in Prohori.
- **Refuse what does not exist.** An install that would fail anyway loses nothing, and the refusal tells the
  agent that the name is wrong before someone registers it. New packages are asked about: many are honest.
- **Popular, private and allowed names are not sent.**
- **Bounded time:** four seconds a request, ten seconds and ten names a command, within the 30 seconds Claude
  Code waits. What is left over, or gets no answer, is put to the user: the check was asked for, so it
  must not fail silently.
- **Answers are remembered for a day** in the guard's folder ("does not exist" for an hour), since every hook
  is a new process.

**Consequences.** The default installation still does not notice a made-up name that resembles nothing; the
benchmark, which runs offline with the default policy, shows that as a miss.

## ADR-0105: Browser extensions: what they could do, and what changed (step 58, part A)

**Context.** Browsers show an extension's permissions when it is installed and then hardly ever again. Extensions
turn bad later, by an update after a sale or a stolen account.

**Decision.**

- **Read the browsers' own files,** the manifests and the lists of extensions, and nothing about browsing. Every field is
  taken as optional, since the formats are not documented; what cannot be read is reported.
- **Permissions that are in effect,** including those granted later, not only those in the manifest.
- **Plain words instead of permission names,** and a risk for what an extension could do. Access to every site alone is
  `medium`: ad blockers and password managers need it, and calling them all dangerous would hide the few that matter.
- **An alert is a change:** more abilities, another source, or a new extension with high risk. Small permissions are left out.
- **The history is a file in the user's folder,** told once per change, without a service.

**Consequences.** A bad update that asks for nothing new is not noticed. On the maintainer's PC 49 extensions in 8
profiles were read without an error. Blocking an extension is part B (ADR-0106).

## ADR-0106: Blocking a browser extension, with an undo (step 58, part B)

**Context.** Someone who learns that an extension asks for too much wants it off now, also in the browser of
another family member, and wants it back if it was a mistake. Changing a browser's own files is not an option: they
are signed, undocumented and rewritten while the browser runs.

**Decision.**

- **The browser's own policy list,** `ExtensionInstallBlocklist` under `HKLM`, for Chrome, Edge and Brave. By
  Chromium's and Microsoft's documentation a listed extension is switched off, and switched on again when it leaves the list.
- **One more undoable fix** (ADR-0072) with the ID `extension:BROWSER:ID`: recorded before the change, read back,
  undone exactly. A new kind of setting adds or removes one entry of a numbered list and leaves the others. The
  list's key is removed when its last entry goes, since an empty one still marks the browser as managed.
- **The extension ID is the only part that comes from a request.** It must be 32 letters from a to p, so it can
  name neither `*` (every extension) nor another registry key; this is checked again where the registry is written.
- **Refused when another policy wins:** an allow list, a forced installation or `ExtensionSettings` (as JSON text or
  as keys; browsers read both). Policies of a single user are not looked at.
- **Not for Firefox.** Its policy removes the extension with its data, which Prohori could not give back.
- **You are asked** before an AI agent runs `prohori extensions block` or `unblock`: an extension can protect too.

**Consequences.** The block needs the service and holds for every user of the PC. That the browsers follow the list
is taken from the documentation (Brave is built on Chromium); the live test proves the registry change and its undo, not the browser. The periodic
look by the service is part C (ADR-0107).

## ADR-0107: The service looks at the browser extensions (step 58, part C)

**Context.** A hijacked extension arrives as an update the browser installs by itself. `prohori extensions check`
notices it only when somebody runs it.

**Decision.**

- **An hourly look by the service,** at the installing user's profiles, compared by the same code as `check`.
  Browsers look for updates every few hours, so an hour is often enough.
- **One rule, PRH-WIN-017, medium.** It says what the extension could do; whether it does harm is for a person to see.
- **SYSTEM reads nothing outside the profile.** The browser's list names the folder of each extension, and the user, or
  malware running as the user, can write that list. The path is judged as text before anything is opened, so that a
  path to another computer is never signed in to; then no part of it may be a link, and the opened file must really be
  inside. `check`, which runs as the user, still follows it.
- **The baseline is in the audit log,** in several records when it is long, not in the user's `~/.prohori`.
- **Better late than wrong.** A profile whose list cannot be read right now is not compared. An extension that is gone
  stays known, and one that another profile of the browser already has is not new.
- **The timing of such looks is shared code** with the look at the AI agent's files.

**Consequences.** Extensions outside the profile, portable browsers and other users' profiles are not watched. An update
that turns bad without asking for more is not noticed.

## ADR-0108: Links are judged by their address, offline (step 59, part A)

**Context.** People and AI agents are sent links that look like a known site's. Services that look a link up learn who
got it, and opening it tells its sender that somebody did.

**Decision.**

- **The address alone, offline.** No request for the link, no unshortening. Lists the user downloaded are used when
  they are there; the command says so when there are none.
- **Read like a browser.** Backslashes, line breaks, percent signs, wide letters, numbers for addresses and `xn--` names
  are resolved first; otherwise the check judges another site than the one that opens.
- **A short list of often imitated sites, chosen by hand,** and not a ranking. More names mean more false alarms, and
  rankings come with terms or without a licence. The list does not say that a site is safe.
- **A typing slip counts only for names of six letters and more,** two slips from twelve. A well-known name inside another
  name counts next to a word like `login`, or where names cost little or nothing.
- **The endings of names are a small table,** not the Public Suffix List, which would be another file to keep current. An
  ending that is missing makes the shown site too short by one part; it hides no finding about the name.
- **"Nothing odd found" always says that this does not mean safe,** since most phishing sites have names that mean nothing.

**Consequences.** Few false alarms (0.1 % of ordinary sites), and few catches by name alone (5 to 6 % of reported phishing
sites). Whole messages, and links an AI agent wants to open, are part B; downloaded programs are part C.

## ADR-0109: Whole messages, and the sites an agent reaches (step 59, part B)

**Context.** The address of a link gives little away (ADR-0108). A message has more: who sent it, what a link's text
says, and what it asks for. AI agents follow links as well, and do not look at them twice.

**Decision.**

- **Rules that say what they saw,** and no score or model: "its text says paypal.com, but it goes to other.example" can be
  checked by the reader.
- **Words are weak evidence.** One kind of pressure is only told; two together ask for a closer look. English only.
- **The mail service's own note** (`Authentication-Results`) is used, since checking a sender needs the network.
- **The guard asks and never refuses,** in every network mode, and also for a web fetch. Only findings about who a site is
  count there: a bare IP address or a program to download is ordinary in an agent's work.
- **No downloaded lists in the guard.** The hook starts for every call, and reading some 390,000 names each time would be
  felt. The lists also name whole hosting services.

**Consequences.** No change on the agent benchmark: it has no imitated sites among its attacks, and its ordinary work is not
asked about more often. How often ordinary mail is flagged was not measured.

## ADR-0110: The first run of a downloaded program (step 59, part C)

**Context.** Windows Home has no sandbox to try a download in. SmartScreen asks only for some ways of starting a program,
and once somebody clicked it away, nothing asks again.

**Decision.**

- **Windows' own mark and signature check** decide what is worth a question: a program with the mark of the web and without a
  signature that `WinVerifyTrust` accepts. No reputation service is asked, so nothing about your programs leaves the PC.
- **An ordinary rule and an ordinary playbook.** PRH-WIN-018 alerts; holding is `suspend_process` with its journal, undo and
  safety rules, and only when the policy enforces it. No second way of stopping programs was built.
- **The user's undo is the answer.** It is remembered by the file's SHA-256, never by its name or folder. Undoing everything
  at once (`release --all`), as in an emergency, is not an answer.
- **Hold first, hash later.** Hashing 600 MB takes half a second, in which a padded program would run on. It is
  hashed before only when a known program has the same size.
- **Only a program the policy left alone counts as seen.** If it should have been held and was not, because it had
  ended already or the policy asks first, it is asked about again.
- **Not remembered by signer:** only programs without a trusted signature are asked about, so there is none.
- **These alerts name their process,** which alerts of other built-in rules do not yet: a policy written for those would
  otherwise begin to act on processes with an update.
- **The service opens only paths on local drives that lead through no link.** It runs as SYSTEM, and opening a path on
  another computer would sign in there.

**Consequences.** A held program ran for a moment. Files without the mark are not noticed.

## ADR-0111: Looking back over Windows' own logs (step 60, part A)

**Context.** Somebody with a bad feeling about their PC has no sensors that ran before. Windows does keep records, but
nobody can read them without knowing event numbers.

**Decision.**

- **The parsers and rules the live sensors use,** on past records. No second set of detections.
- **Plain words are written for each rule** that can appear, with the honest causes and what to do. A rule without such a
  text is not used here, so a reader never sees a rule's technical title.
- **"Signs of an attack" is kept for two rules** whose honest causes are rare. All others are "worth a look", also when the
  rule's severity is high: a wrong alarm frightens people into harmful steps, such as wiping a healthy PC.
- **What could not be seen is part of the answer:** each log's state and how far back it goes. Logs that no finding uses are
  neither read nor mentioned.
- **The newest 30,000 records of each log at most,** and the answer says when there were more.

**Consequences.** Without administrator rights the security log, and so sign-ins, are missing; the answer says so. The places
where attackers hide are part B; a report in Bangla and a bundle for a helper are part C.

## ADR-0112: The places where attackers hide (step 60, part B)

**Context.** What starts by itself survives a restart, so malware puts itself there. A PC has hundreds of such entries, and a
list of them helps nobody who does not know Windows.

**Decision.**

- **Only entries with a reason a reader can follow are told:** a hidden command or a script that starts by itself, or a program
  without a trusted signature where any program may write. An unsigned program in `Program Files` is not: writing there takes
  administrator rights.
- **Always "worth a look".** What is there now does not say who put it there.
- **Reading is apart from judging,** so the judgement is tested with made-up entries. Tasks are read through `schtasks /query
  /xml`, whose XML is the same in every language, and never through a task's own files.
- **Sites sent nowhere in the hosts file are left alone,** as ad blockers do that, except for Windows' and Defender's updates.

**Consequences.** Malware with a stolen signature, or that gained administrator rights and settled in Windows' own folders, is not
noticed here.

## ADR-0113: The answer in Bangla, and a bundle for a helper (step 60, part C)

**Context.** Whoever is worried about their PC may not read English well, and often asks a friend or relative for help.

**Decision.**

- **English and Bangla for each finding,** written by hand and kept by the finding's kind. A test reads the code for every
  kind of finding and fails when one has no Bangla. Names of menus and programs stay in English, as the reader sees them.
- **A page without scripts or anything loaded,** so that it opens anywhere and tells nobody that it was opened.
- **The bundle holds only the records behind the findings,** at most 100 for each, not whole logs: those say when somebody
  used the PC. The guard's scanner replaces the passwords and keys it knows.
- **What stays in is said in the bundle itself.** Hiding account names and addresses would leave a helper with nothing.
- **Existing files are never replaced,** and the AI-agent guard judges the paths, as for other reports.

**Consequences.** The scanner does not know every password. The Bangla text was not yet reviewed by a second reader.

## ADR-0114: A plan for "I think I've been hacked" (step 61, part A)

**Context.** Somebody who has just been tricked needs to know what to do in the next minutes. They may not know Windows, may
have to stay off the internet, and wrong advice can cost them money or their files.

**Decision.**

- **No advice of Prohori's own.** Each step names public guidance (CISA, NCSC, No More Ransom, Microsoft and others), and a
  test fails when one does not. Where sources differ, the plan says which case is meant: Microsoft scans before changing a
  password, others change it at once; so it is changed from another device, and after the scan if there is none.
- **Telephone numbers only from the organisation's own page.** Numbers found only on other sites were left out.
- **Nothing that cannot be undone comes before a way to save the files.** For ransomware the PC is cleaned, then a free key is
  looked for, and only then is it wiped, with a warning to copy the locked files first. A test keeps that order.
- **The plan is printed and saved before the PC is looked at,** and works offline.
- **A step is left out only after a clear no.** "Not sure" counts as yes, and the words of such a step say whom it is for.
- **Remote-access programs are reported as present, not as harmful.** Support staff use the same ones.
- **Links are checked weekly, not in the tests,** which never use the network. Only a page that is gone fails the job;
  public offices often block programs. Pages of the FTC answer some countries with "not found", so they are not cited.

**Consequences.** Contacts are listed for Bangladesh only. The advice was written from the sources by one person; it has to be
read by the owner before it is released.

## ADR-0115: What Prohori does on the PC in an emergency (step 61, part B)

**Context.** Somebody may see the mouse move by itself and not know how to stop it. The response engine can cut the PC off,
freeze a program and quarantine a file. Used wrongly, the same actions lock a frightened person out.

**Decision.**

- **Only through the running service.** It ends the cut-off after one hour, also after a restart. Without it a block could
  stay for good, so nothing is offered and the reader is told how to do it by hand.
- **One new command, `contain`, for administrators only.** It knows three actions and a fixed time. It names processes by id
  and start time, never a file: the service looks up the program itself, so a client cannot point it at a path.
- **A yes to each question, at a terminal, then Windows' prompt.** "Not sure" is a no here. No option answers, so a script or an
  AI agent cannot.
- **The checks of the response engine stay:** Windows' own programs and Defender are never touched, protected folders are not
  quarantined from, and the undo is journaled first. What the user asks for does not count towards the self-limit.
- **Unknown programs** are offered only when they run from a folder where any program may write and have no trusted
  signature, five at most. When the signature could not be checked, or Windows only lacks the certificate above it, Prohori
  does not ask.
- **`prohori respond undo` raises the prompt itself.** Somebody who froze the wrong program should not have to find an
  administrator prompt.

**Consequences.** The live test freezes and quarantines a real program, but never cuts the runner off, since GitHub would lose
it. A file on another drive than the quarantine is only frozen, because a running program cannot be moved there.

## ADR-0116: Process-behaviour rules, and alerts that name their process (step 62, part A)

**Context.** Alerts of built-in rules named an account and a host, but no process, so a playbook could not suspend what
raised them. Only the rule about first runs did (ADR-0110), through a special case in the engine. Naming the process in
every alert would make policies that exist already begin to freeze programs with an update.

**Decision.**

- **A rule says so itself:** `names_process: true`, for rules about a single event. The special case is gone.
- **Such an alert also names the parent program and the signer,** when known, so that an allow entry can say "what my build
  tool starts" instead of allowing PowerShell as a whole. The command line is left out: it may hold secrets.
- **A new family, `PRH-EXEC-*`.** The sample policy and the documentation use `PRH-PROC-*`; the older rules keep their alerts
  as they were, and the new ones are not covered by such a pattern. A policy for `PRH-*` does cover them.
- **Behaviour, not files:** who started what, and with which command line. Seven rules, each about one thing that a person can
  judge.
- **Known parents instead of "non-interactive".** On a developer's PC most shells are started by programs.
- **A short list of official installers** is left out by a pattern for the whole command, so that adding such an address to
  another command hides nothing. A test tries that.
- **Samples close to real attacks are put together in memory** by the tests. No file of the repository or the package holds
  one, or an antivirus might remove it.

**Consequences.** The simulated working day raises none of these alerts; how often real PCs do was not measured, so the rules
are experimental. An alert that names a process id is one of its kind, so repeated ones are not counted together.

## ADR-0117: Rules on what PowerShell scripts do (step 62, part B)

**Context.** A command line shows how PowerShell was started, not what it then ran. Windows records the script itself
(event 4104), but that event names no program: only its header has the id of the process that wrote it.

**Decision.**

- **The writer is the process.** PowerShell writes its own log, so the live sensor puts that id into the event, and the service
  looks up the program behind it. A process that started after the event got the id later and is not taken. The checks of
  the response engine come on top.
- **Only in the live path.** A log file is read later, often on another PC, where the id means nothing.
- **Same line, not same script.** Fetching and running somewhere in a long module is ordinary; in one line it is not.
- **An exclusion for Defender alerts,** although developers add some on purpose: it is rare, and what is ignored is not seen
  again.
- **The rule files do not hold the words they look for** where an antivirus searches for them; a test checks that.

**Consequences.** On one developer's PC, 315 different scripts recorded by Windows raised no alert; other PCs were not
measured. PowerShell 7 writes to a log of its own, which Prohori does not read yet. Suspending the process of a script stops
the whole window it ran in.

## ADR-0118: Suspend and ask (step 62, part C)

**Context.** Behaviour rules are right often, not always. Asking first (`ask`) lets the program run on until somebody looks;
ending it cannot be taken back.

**Decision.**

- **Freeze first, then the user decides.** It is the playbook of ADR-0110 for another family of rules: `suspend_process` in
  `enforce` mode, with `prohori respond undo` as the answer. No new action or mode was added.
- **No time limit.** A frozen program does no harm, and one that runs on by itself after 15 minutes would make the hold a
  delay. Undoing it, or ending the process, is up to the user.
- **The answer is not remembered,** unlike for a downloaded program: the program is PowerShell or another part of Windows, and
  letting one command run must not allow the next. A standing exception is an allow entry, with an end date.
- **Not in the default policy.** Developers and administrators meet these alerts in ordinary work.
- **Held once.** Windows counts suspensions, so a second alert about a frozen program does nothing; else one undo would not let it go.

**Consequences.** A live test on a Windows runner freezes a harmless hidden command and a harmless script, and lets both go. A
command that ends within the first second is only alerted.

## ADR-0119: Injection, privileges and drivers (step 63, part A)

**Context.** An attack that uses an unknown hole has no known file, but it has to do something with it: run inside another
program, become SYSTEM, or load a driver.

**Decision.**

- **Four rules on Sysmon events,** in families of their own (`PRH-PRIV-*`, `PRH-INJ-*`, `PRH-DRV-*`), so that a policy can treat them
  apart. Freezing something that debugs or protects other programs needs more care than freezing a shell.
- **The parent's account,** which Sysmon records since version 13.30, tells who gained SYSTEM. Names of accounts are translated
  in Windows, so they are compared with each other and not with a list.
- **Two more things in the Sysmon configuration:** drivers without a valid signature, and commands written for opening files
  and settings. Both are rare, so the log grows hardly at all.
- **Reading a browser's memory is not logged.** It would be many events a second. Theft from browsers is the subject of step 69.

**Consequences.** Without Sysmon only a part of PRH-PRIV-002 works. An installed Sysmon keeps its old configuration until the
owner applies the new one.

## ADR-0120: Judging a program by where it came from (step 63, part B)

**Context.** PRH-WIN-018 asks only about programs that carry the mark of the web. Many ways of bringing a program onto a PC set
no such mark. Later steps also need one answer to "how far can this program be trusted?".

**Decision.**

- **Points for facts, each with its reason in words.** No reputation service and no model; the same facts give the same answer.
  Being new on the PC is what makes the service look, and gives no points.
- **Known by its place, not by its content.** A developer's program changes with every build and would be asked about each
  time. The price: a program swapped at a known place is not judged again.
- **Low severity** for "nobody vouches for it", since most such programs are honest. The name of a Windows program in another
  folder is high: honest programs do not do that.
- **Held until let go.** A program that a playbook froze is asked about again at each start; only the user's undo settles it.
- **Quarantine through `help-me`,** which already freezes and moves a program after a yes, with an undo. No second way was built.

**Consequences.** On a PC with unsigned tools the first days bring some low alerts, one for each. A program whose signature
could not be checked is looked at again at its next start.

## ADR-0121: The step before the encryption (step 64, part A)

**Context.** Encrypting files looks like saving many files. What comes just before it does not look like anything else: the
copies that Windows keeps are deleted, so that nothing can be brought back.

**Decision.**

- **One rule for commands and scripts,** critical, in a family of its own (`PRH-RANSOM-*`) that the later parts of the step share.
- **Only destroying counts.** Listing and making copies, and reading the start-up settings, are ordinary work.
- **The alert names the command and its parent.** Freezing the parent would stop the real culprit, and could just as well stop
  a terminal or Windows' task scheduler. That waits for part B, which knows who changed files.

**Consequences.** The command itself may finish before it is frozen. Deleting the copies without a command is not seen.

## ADR-0122: Decoy files and many deleted originals (step 64, part B)

**Context.** Ransomware is told from a photo program by what it does to files nobody asked it to touch. Sysmon names the
program behind a created or deleted file, and is silent about files changed in place and about renaming.

**Decision.**

- **Placed by the user's own command,** without administrator rights. The service runs as SYSTEM and writes nothing into
  users' folders, where a planted link could lead it elsewhere.
- **Known by a marker in the name.** The rule and Sysmon's configuration need no list, and nothing has to be kept in step.
  Malware that knows Prohori can avoid the name; malware that avoids files because of it does less harm.
- **Placing and removing go through a name without the marker,** so that no exception for a program is needed, which malware
  could use.
- **A changed decoy is never removed,** and a file that has the name already is never replaced.
- **The deleted originals are counted for each process,** over documents and pictures only. Explorer is left out: it deletes
  what a person chose.
- **No measuring of entropy.** Archives, pictures and films look random too, and reading every written file costs more than it
  tells here.

**Consequences.** Ransomware that rewrites in place and renames is not caught by these two rules. Windows can log every write to
the decoys with the program's name when their auditing is switched on; that is left for later.

## ADR-0123: The vault (step 64, part C)

**Context.** Freezing ransomware comes a moment too late for some files. Windows' own copies are what it deletes first, and
nothing on Windows Home keeps older versions where the user's own programs cannot reach them.

**Decision.**

- **The service copies, into a folder only SYSTEM and administrators may open.** That one property is the protection.
- **Off until the policy names folders.** Copying people's files unasked, on a drive that may be nearly full, is not Prohori's to
  decide. Paths are written out, since the service does not have the user's `%USERPROFILE%`.
- **A marked run and the one before it stay.** Otherwise the encrypted files would age the good ones out. Whether files were
  encrypted is not judged: that most of them changed at once is enough to keep the copies.
- **Full means stop, not make room.** Pushing out old versions for new ones is what an attacker would want.
- **Restoring needs an administrator and a new folder.** The service reads as SYSTEM, so a restore for anybody could hand out
  another user's files.
- **No shadow copies.** They depend on Windows' settings and are the first thing ransomware deletes.

**Consequences.** The folder grows up to its limit. File names stay in the vault and are not written to the audit log. An attacker
with administrator rights can delete the vault; an unplugged backup is still needed.

## ADR-0124: What starts by itself, compared (step 65, part A)

**Context.** `check-pc` judges once what starts by itself (ADR-0112). An entry that appears later is the better sign, but updaters
add ordinary ones every week, and an alert for each would soon be ignored.

**Decision.**

- **The same reader and the same judgement** as `check-pc`, for the PC and the user who installed the service, with two more
  places: the sign-in programs of Windows and programs put in front of others.
- **Alert only what is new and odd;** list the rest with the time it came. The plan's "approve" is not needed then: a known entry
  is not told again.
- **Comparing, not listening.** Every half hour catches all places, also without Sysmon. It costs one reading of the registry
  and the task list.
- **The alert names the registry value or file** (`names_item`), so the existing `disable_persistence` with its undo works.
- **A place that could not be read is left as it was,** or everything in it would look new the next time.

**Consequences.** Something that starts itself and removes the entry within half an hour is missed. Tasks and services cannot be
switched off by a playbook yet.

## ADR-0125: Browsing settings, and tasks that wait (step 65, part B)

**Context.** Adware earns money by leading the browser elsewhere, and does it with a few settings that people never look at. A logic
bomb is a program that waits.

**Decision.**

- **In the same look as the start-up entries,** with the same memory. Each setting is an entry with a name and a value.
- **Every new or different setting is alerted,** medium: there are few, and people change them rarely. The first look at them is a
  baseline, also on a PC that had an older Prohori.
- **Only DNS servers that somebody set.** Those a network hands out change with every network.
- **Policies, not the browser's own preferences.** Those are protected by the browser itself, and change with ordinary use.
- **Waiting alone is not odd.** Windows and updaters have such tasks. It counts only for a program in a folder where any program
  may put files, also a signed one.
- **Alert only.** Putting a DNS server or proxy back could cut a person off who uses a VPN; the runbook says where to do it.

**Consequences.** On one developer's PC there was no such setting, and four waiting tasks, none of them odd. A setting that is changed
and changed back within half an hour is missed.

## ADR-0126: A program that spreads (step 66, part A)

**Context.** The port-scan rule for network logs counts by address. On the PC itself Sysmon names the program, which is what can be
stopped.

**Decision.**

- **Ordinary threshold rules, counted for each process,** so the alert names it and a playbook can freeze it or cut its network.
- **Only the ports a worm needs,** and only addresses of the local network. A browser or a sync program reaches hundreds of
  addresses on the internet; few ordinary programs reach five computers at home on the file-sharing port.
- **Explorer is left out** where files are copied: that is a person.
- **The table of ATT&CK techniques in RULES.md is generated now.** Written by hand, it had missed the rules since step 62.

- **Low thresholds, because only answered connections are seen.** Measured on a Windows runner: of 20 connections that nobody answered,
  Sysmon reported none. The first thresholds (10 computers, 30 ports) would hardly ever have been reached in a home; they are 5 and 10.
  Connections within the PC are left out in return, since test suites open many.

**Consequences.** The thresholds are estimates; how often real PCs reach them was not measured. A worm that takes its time, and a scan
of closed ports, are missed. Seeing refused attempts of a program would need another source, such as listing half-open connections.

## ADR-0127: Computers that probe this one (step 66, part B)

**Context.** Sysmon sees connections that programs of this PC make or accept. A probe that the firewall refuses reaches no program.
Windows Firewall can write refused packets into a file.

**Decision.**

- **The service follows that file,** once a second, from its end. Its events carry the time they were read, since the file has whole
  seconds of local time.
- **A flood is not read line by line.** At most 1 MB in each look; what is skipped is counted and shown.
- **Medium severity.** The firewall refused the connections; the alert is about the other device.
- **A never-block list that no policy can change:** routers and DNS servers, asked from Windows at the moment of the block, and
  link-local IPv6. If they cannot be read, nothing is blocked. It holds for every `block_address`, not only here.
- **No blocking of whole subnets,** which the plan had. At home the subnet is the user's own printers and phones.
- **Many sources at once name no address,** so nothing is blocked for them.

**Consequences.** Without the firewall's logging nothing is seen; the checkup says so. Blocking an address adds little to a firewall that
refuses it already, except for the ports that are open.

## ADR-0128: Programs that take orders (step 67)

**Context.** The plan had a detector for regular connections and a trained model for made-up domain names. Chat, updates and sync
programs connect regularly too, and names of content networks look made up.

**Decision.**

- **Rhythm only for programs nobody vouches for,** in folders any program may write to. That leaves out nearly every honest
  program without a list of names. In a test with random visits, as a person makes them, fewer than 10 of 2,000 were taken for a
  rhythm.
- **Medians instead of averages,** so that a night in which the PC slept, or two connections at one visit, do not hide a rhythm.
- **No model for domain names.** What gives such malware away is that its names do not exist, and Sysmon says so. Counting them for each
  program is simple, explains itself and needs no training list with a licence.
- **Mining by its options and pools.** The load on the processor is the subject of step 68.
- **Ordinary rules decide.** The detector only adds an event, so that policies, allow entries and suppressions work as everywhere.

**Consequences.** The thresholds are estimates and were not measured on real PCs. What is known of a rhythm is kept in memory only: a
restart of the service begins again.

## ADR-0129: Limits for programs (step 68)

**Context.** `quotas` could be written into a policy since v1.3 and were checked, but nothing applied them.

**Decision.**

- **Only what the policy names.** There is no built-in limit: what is too much on one PC is a game on another. Without quotas
  nothing is read.
- **An ordinary alert, with the quota's own actions.** The decision function treats the quota like a playbook at `enforce`, under the
  global mode, after allow entries, the never-touch list and any playbook for the rule.
- **The average over the whole time,** not single samples, so that a short burst does nothing. A pause, as when the PC sleeps, begins
  the measurement again.
- **Read every 30 seconds.** One reading of 373 processes took 0.75 s of one processor on a developer's PC. Quotas with a short time
  are read sooner, at most every 5 seconds.
- **No measuring of the graphics card, the network or containers,** which the plan had, and no "focus mode": an allow entry does
  the same. The graphics card needs Windows' performance counters, whose names are translated.

**Consequences.** A miner that uses only the graphics card is not seen here; PRH-C2-002 sees it by its options or its pool.

## ADR-0130: Who reads saved passwords and keys (step 69, part A)

**Context.** Sysmon does not tell who reads a file. Windows does, for files that carry an audit entry, once its audit policy for files
is on.

**Decision.**

- **One more undoable fix,** made by the service behind the administrator prompt, with what was there recorded first. Other
  programs' audit entries stay; only Prohori's own entry is added and taken away.
- **Asked for, not offered by the checkup.** It fills the Security log faster, and a PC without it is not badly set up.
- **Few files.** Narrow marks keep the number of events low. Folders of browsers as a whole would give thousands.
- **Not through links.** The service marks only what lies in the user's profile and is reached through plain folders.
- **Browsers are told by where they are installed,** not by their name, which a thief would borrow. For keys, installed programs are
  left out altogether: there are too many honest tools to name.
- **High for browsers, medium for keys.** Developer tools in a user's own folders use keys all day.

**Consequences.** The first read is not prevented. New files are watched only after the command ran again.

## ADR-0131: Keys in plain files (step 69, part B)

**Context.** Watching the known places does not help for a key in a project's settings file, which every program can read.

**Decision.**

- **The scanner of the AI-agent guard is used,** so there is one list of key shapes to keep current.
- **Strict in code, looser in settings.** Tried on this project, the guard's loose match for values beside `password` or `token` gave
  some 40 false finds in source code. It is used only in settings files now, for values that look random.
- **Asked for, on a folder the user names.** Prohori does not search a whole PC for passwords by itself.
- **The key is never returned,** not even in part: output ends up in chats and tickets.
- **What Git keeps is told apart,** since deleting the line does not help there.
- **No moving into the credential store,** which the plan had. The program that uses the file would stop working; `prohori agents fix`
  does it where Prohori knows how the key is read (ADR-0079).

**Consequences.** Finds have to be judged by a person. A password in source code is missed. Files over 256 KB and folders that tools rebuild are not looked at.

## ADR-0132: Camera and microphone (step 70)

**Context.** People fear being watched. Windows notes the use of both devices for its privacy settings, but shows only a small dot.

**Decision.**

- **Windows' notes, and nothing else.** Prohori never opens a device to find out whether it is in use.
- **Each time for a program nobody vouches for, once for the rest.** A message for every call would be switched off within a day.
- **Version numbers in the path do not count.** On one developer's PC there were 62 notes of desktop programs about the microphone; many
  programs get a new folder with each update.
- **No heuristics for keyloggers,** which the plan had. The modules they load are loaded by most programs with a window, and there is
  no list of who listens. A guess would frighten people without helping them. The docs say what does give them away.
- **No switching off for a single program:** Windows has one switch for all desktop programs, and using it would end the user's calls.

**Consequences.** A use shorter than the 5 seconds between two looks is still seen, since the note stays. The alert comes up to 5 seconds
late.

## ADR-0133: The network around the PC (step 71, part A)

**Context.** Reading along in the same network leaves traces in what the PC knows of it: the router's hardware address, the Wi-Fi's
protection, the trusted authorities.

**Decision.**

- **Compared, not probed.** Windows' own tables are read; no packet is sent. One reading takes about 25 milliseconds.
- **Only a change during one stay.** Every second home has a router at 192.168.1.1. Two looks count as one stay when they are less than
  a minute apart and in a network of the same name.
- **The best protection ever seen is remembered for each Wi-Fi.** A new access point of a known name is not told: homes with
  several, offices and trains have them all the time.
- **Only authorities somebody added.** Windows keeps those it brings along in a list of its own, which changes by itself.
- **No answer by itself.** Cutting the PC off a home network because the router was replaced would do more harm than good.
- **The hardware addresses stay in the alert,** on this PC. They are needed to find the device.

**Consequences.** How often these alerts come on real PCs was not measured. An attacker who was there before the PC joined is missed.

## ADR-0134: Refusing neighbours (step 71, part B)

**Context.** Windows Firewall lets the local network reach file sharing on a "private" network, and Remote Desktop or SSH once they are
switched on. That is how one infected device at home reaches the next.

**Decision.**

- **One rule that refuses,** for seven ports and the local network. A rule that refuses wins over every rule that allows, so nothing of
  the user's own rules has to be changed, and taking it back leaves no trace.
- **Asked for by the user.** Whoever shares folders at home would be surprised.
- **The same rule in every network.** The plan had one for each; a setting that depends on the place is hard to foresee.
- **In a group of its own.** The recovery script and the emergency release undo what Prohori did by itself, not what the user chose.
- **TCP only.** The finding of devices and names stays, so that printers and TVs are found.

**Consequences.** Remote help from another PC of the home network stops until the rule is taken back.

## ADR-0135: What the PC starts from (step 72, part A)

**Context.** Bootkits and changed firmware run before Windows. The firmware's measurement log and the EFI partition show traces of
them, but both also change with updates.

**Decision.**

- **Each part is compared by itself:** firmware, boot programs, programs of cards, Secure Boot's keys, files. One rule for "the start
  changed" would alert with every update.
- **Windows' own copies explain an update.** The hash the firmware measures is that of a signature (Authenticode). The same hash of the
  files in `Windows\Boot\EFI` and `EFI_EX` names Windows' boot programs exactly, also the new ones after an update.
- **A signed stranger on the EFI partition is recorded, not alerted.** Old signed boot programs with known holes are misused, so it is
  alerted when it starts the PC.
- **The version tells an update of the firmware from tampering.** Without a new version the alert is high.
- **Key lists are recorded only.** Windows Update changes `db`, `dbx` and `KEK`. The master key belongs to the maker and never changes
  by itself.
- **The EFI partition gets no drive letter.** It is read under Windows' internal name, only by the service.
- **What cannot be read is no change,** and a hash of another length is a new baseline.
- **The log is believed.** A proof that nobody rewrote it would need the TPM's signature and somebody outside the PC to check it.

**Consequences.** On the one PC tried, nine logs of about five starts within three days gave the same summary; no update happened
in that time, so how the rules behave during one is known from tests on made-up states only. Malware with administrator rights can
also change Windows' copies.

## ADR-0136: Who vouches for the drivers (step 72, part B)

**Context.** PRH-DRV-001 needs Sysmon and tells of a driver when it is loaded. The plan asked for an inventory and for drivers whose
signer changes.

**Decision.**

- **Catalogues count.** On the PC tried, 174 of the 458 files in Windows' folder for drivers have no signature in the file; all of
  these are listed in a catalogue with one. Without the catalogues every third driver would be a false alarm.
- **The signer is compared, not the file.** Drivers change with every update; their makers rarely do.
- **A signer that is already here is not new.** The same driver comes signed by its maker one time and by Microsoft the next.
- **A list of drivers with known holes is not kept.** Windows has one, it is kept current by Microsoft, and the checkup looks whether
  it is on.
- **Alerts only.** A driver taken away wrongly can keep a PC from starting.

**Consequences.** The first look took 4 seconds for 451 drivers, on a thread of its own, and later ones 0.03 seconds, because only files
whose size or times changed are checked again.

## ADR-0137: What is plugged in (step 73, part A)

**Context.** A device that pretends to be a keyboard has the rights of whoever is signed in. Windows trusts every keyboard at once, and
has to: it may be the only one.

**Decision.**

- **Lock, never block.** Refusing a keyboard could lock the owner out. The lock screen stops the typing, and signing in is the
  answer to "is this yours?".
- **Only if the policy says so.** Whoever changes desks and docks every day would be annoyed.
- **Known by maker and product,** not by serial number, which many devices do not have, and not by socket. A dock is learned once.
- **Nothing in the first minute after the service starts counts as plugged in.** Devices come late when a PC starts, and whoever then
  signs in with a new keyboard chose it.
- **Known from the moment it is told,** so that a screen is never locked twice for one keyboard.
- **Asked every second.** One reading takes 1 millisecond. Windows could also tell the service by itself; that was not needed.

**Consequences.** Up to a second of typing gets through. A device can claim any maker and product; one that copies the keyboard in use
is not noticed.

## ADR-0138: Sleep and waking up (step 73, part B)

**Context.** The plan wanted Prohori to lock the screen, clear the clipboard and drop its own secrets when the PC goes to sleep.

**Decision.**

- **Windows locks, Prohori checks that it does.** Windows asks for the sign-in after sleep by default, before anything is shown. A
  service that locks after waking up would come later and could lock out somebody who just signed in. So the checkup looks at the
  setting, and the daily run alerts when it is switched off.
- **The clipboard stays.** Behind the lock screen nobody reaches it, and reading the memory chips finds the open documents as well.
  Losing what was copied each time the lid closes would only annoy.
- **Prohori's key stays in memory.** The service needs it to write the audit log right after waking up. It proves that the log was not
  changed; it opens nothing else.
- **Advice instead:** hibernate or shut down on a journey, with drive encryption on.

**Consequences.** A PC taken while it sleeps, by somebody able to read its memory chips, is not protected by Prohori.

## ADR-0139: One story instead of many alerts (step 74, part A)

**Context.** The incidents of log files are grouped by account, address and host. On one PC these are always the same, so everything
would be one incident.

**Decision.**

- **Grouped by process tree,** not by user and time. Two programs of the same user in the same minute mostly have nothing to do with
  each other.
- **A file joins two trees** when one wrote it and the other runs it or is given it. That is how an attack goes on after a restart.
- **The tree ends at programs that start everything,** recognised by name and folder, so that a file named `explorer.exe` in the
  downloads does not end one.
- **Kept beside the decisions.** The response to an alert never waits for its story.
- **In the audit log** with each alert, once a minute while a story goes on, and when the service stops. A crash loses a minute at most.

**Consequences.** What several people do in one editor or one terminal tab stays one story. A program that starts another through
Windows' scheduler or WMI begins a new one, unless a file leads back.

## ADR-0140: Several signs together (step 74, part B)

**Context.** The plan wanted a story to rise from "observe" to "ask" by itself when several sectors agree.

**Decision.**

- **An alert, not a hidden change of mode.** Three kinds of signs in one story raise PRH-STORY-001. The policy answers it like any
  other alert. Nothing acts that the user did not write into the policy.
- **Kinds, not rules, are counted.** One start of a shell can raise three alerts of two families. What a rule is a sign of stands in one
  table.
- **Three.** Two happen when a developer runs a script that installs something. The number is a judgement, not a measurement.
- **Low alerts do not count.** An unsigned program is common.

**Consequences.** An attack that shows only two kinds is not raised; its single alerts are there as before. How often the rule is wrong
on real PCs is not known.

## ADR-0141: A story as a page, and a model's words about it (step 74, part C)

**Context.** The plan wanted endpoint sections in the incident reports, `prohori triage --endpoint`, and the explanation by the language
model with the same redaction.

**Decision.**

- **A page of its own.** The incident report is built around accounts, addresses and enrichment, which a story does not have. `prohori
  story show` with `--format` takes the place of `triage --endpoint`.
- **Account names are always replaced,** since they help nobody who reads the page.
- **Only a model on this PC,** as for the sessions of AI agents (ADR-0097): file names and programs of a private PC are never sent away.
  The answer is checked in the same way and stands next to the record, never instead of it.

**Consequences.** Without a model on the PC there is no paragraph; the page is complete without it.

## ADR-0142: Drills on the user's own PC (step 75, part A)

**Context.** The plan wanted `prohori drill all` with a trigger for every kind of attack. A user should be able to see that the service
works without being harmed by the proof.

**Decision.**

- **Only what a normal user may do and what can be taken away completely.** A port sweep, a burning processor, a planted boot program or
  driver are played by the live tests on GitHub's disposable Windows runners instead.
- **Its own alert counts, not any.** The process or file of the drill has to be in it. The service therefore tells which process an
  alert is about, also for rules that do not name one.
- **No special treatment.** The service does not know that it is a drill; a drill it would recognise proves nothing.

**Consequences.** Antivirus programs may block two of the drills. That is told as a failure of the drill, not of the service.

## ADR-0143: Numbers from the live drills (step 75, part B)

**Context.** The live tests printed how long each alert or freeze took, and nobody could look it up.

**Decision.**

- **The live tests measure, a script puts runs together, the table is generated.** No number is typed by hand.
- **From the start of the act to Prohori's answer,** as a user would feel it, with the delay of Windows and Sysmon in it.
- **Each drill has a limit that fails the test.** The limits are well above what was seen, since runners are uneven; they catch a
  change that makes Prohori slow, not a slow day.
- **Median and slowest, no 95th percentile.** That needs far more runs than there are.

**Consequences.** The numbers are those of a clean runner. They are refreshed by hand when something changes the path of the events.

## ADR-0144: Attacks on Prohori itself (step 75, part C)

**Context.** The review asked what happens when somebody ends the service, floods it, silences its logs, or changes its policy or audit
log. All but the last were written down somewhere, but nobody was alerted.

**Decision.**

- **Told, not prevented.** An administrator can always switch a program off. Locking the service against them would lock out the owner
  as well.
- **The start of Windows tells an attack from a power cut.** If Windows has run since before the last sign of life, only the service
  went down.
- **The policy is compared by what it lets through.** A new playbook or a stricter mode is no alert. A short summary of the last policy is
  in the audit log, which shows a change made while the service was stopped.
- **A log counts as silent only if it was read before.** What was never there is a gap in the status, not an attack.
- **An ordinary stop is not alerted.** The service cannot tell its owner from somebody with the same rights, and it is gone by then.

**Consequences.** A crash of Prohori is told like an attack, which also brings such crashes to light.

## ADR-0146: Several PCs without a server (step 76)

**Context.** A small team has no server that collects logs. What shows only across PCs, such as one password tried on all of them,
stays unseen.

**Decision.**

- **Files, no network.** Each PC writes one file, one laptop reads them. There is nothing to run, to open or to attack.
- **Names become code words on the PC itself,** made with the team's key (HMAC-SHA-256). The same account keeps its word on every PC, so
  the rules still see that five accounts were tried. A random word for each file would hide that; a plain hash could be guessed.
- **Internet addresses stay.** Without them nothing can be joined.
- **One random key in a file** instead of a passphrase. People choose passphrases that can be guessed, and both the code words and the
  signature would hang on it. Parts for signing, naming and encrypting are derived from it.
- **Encrypted unless the user says otherwise,** with AES-256-GCM from `cryptography`. Python has no encryption of its own, and writing one
  would be wrong. It is an extra, so the core stays small.
- **One bad file stops the report.** Leaving it out silently would look like a clean PC.
- **`prohori team`** instead of the `prohori collect` and `prohori triage BUNDLE` of the plan: all four commands stand together.

**Consequences.** Whoever is administrator of a PC can change its logs before they are collected. A signature shows who sealed them, not
that they are true.

## ADR-0147: Acting on Linux (step 77, part A)

**Context.** The response engine knew Windows only. Linux has the same needs, but other tools, and Prohori runs as root in folders that belong to
users.

**Decision.**

- **The same interface.** Playbooks, journal and undo stay as they are; only the backend differs. What Windows and Linux do alike lies in
  `endpoint/os/local.py`.
- **One table of its own in nftables,** given as JSON. One command takes everything back, and nobody else's rules are touched. The table is
  gone after a restart, which is on the safe side for blocks that end by themselves anyway.
- **No block for a single program.** nftables cannot name one. A group of processes (cgroup) could be blocked instead, but moving a program out
  of the group systemd put it in changes more than the network. Freezing the program does what is needed.
- **Files are moved relative to opened folders,** each opened without following a link, and copied into a new file. A user can swap a folder
  or a file at any moment; there is no moment in which that would lead somewhere else.
- **The right to run is noted at the file itself** and only the three rights to run are given back. Whoever forges the note gains nothing.
- **A name protects nothing.** On Linux a program chooses its name itself. `systemd` or `sshd` is left alone only when its file lies where
  an administrator put it. On Windows the names stay as they are.
- **A path tells its own style.** A journal from a Linux PC can be read on Windows, so paths that start with `/` are compared as Linux does.

**Consequences.** Tried on GitHub's Ubuntu only. A file with a second name (hard link) is not quarantined. After the quarantine a file has a new
inode, and extended attributes other than the note are lost.

## ADR-0148: What happens on a Linux PC, live (step 77, part B)

**Context.** The rules need program starts and sign-ins as they happen. Linux has several ways: the audit system, eBPF, fanotify, the process
connector, and the logs.

**Decision.**

- **Program starts from the process connector.** The kernel tells every `exec` on a socket, on every distribution, without a rule to set, a package
  to install or a log that grows. The audit system would need rules of ours beside those of others and writes much more; eBPF would need a
  compiler or a build for each kernel.
- **Name, command line and parent are read from `/proc` at once.** That is the price: a program that ends within a moment is missed. On GitHub's
  machine 96 of 100 programs that end at once were seen (one run).
- **Sign-ins from the journal through `journalctl --follow`.** It has the same format everywhere and can go on after a restart from the last time
  read. The mapping is the one for exported journals.
- **Only entries root wrote, or the system's `sudo` and `su`.** Any user can log a "failed password" under the name of sshd. With a playbook that
  blocks addresses, that would cut off whoever they like. The journal itself notes who wrote an entry.
- **The hub stays the same.** It gets the parser and the channel that tells of starts as parameters. If the connector cannot be used, listing the
  processes once a second takes over, as on Windows.

**Consequences.** On GitHub's Ubuntu a start reached the rules after 0.30 s (median of 20, p95 0.31 s), nearly all of it the hold that puts events
in order. Needs root. In a container the kernel does not tell of processes. Network connections, DNS and file changes are not seen on
Linux yet, so the rules about them stay silent.

## ADR-0149: The service on Linux (step 77, part C)

**Context.** The service must run as root to read every process and to act. On Windows it is a build of its own with its own Python.

**Decision.**

- **No build for Linux: the environment that belongs to root.** A Python environment in a folder of root is what administrators know, and the
  distribution keeps Python itself up to date. A build would have to be made for each distribution.
- **`install` and every start check who owns the code.** If one file or folder on the way can be changed by a user, a program of that user could
  become root through the service. So Prohori then refuses, and names the file.
- **A socket, and the kernel says who asks.** Root may do everything, the user who installed the service may read, all others get no answer. The
  client checks that root serves the socket before it sends anything.
- **All data are closed to users,** the audit log too. On Windows the user may read it, since the PC mostly has one; a Linux PC may have
  many, and the log names programs and files of all.
- **systemd starts it again when it was killed,** and takes away what it does not need: new rights, kernel settings, the internet. It may talk to
  local sockets and the kernel only.
- **`sudo` instead of a prompt of our own.** Commands that change something say so when they lack the rights.

**Consequences.** On GitHub's Ubuntu a program was frozen 0.35 s after its start (median of 5). Needs systemd. The watchers of Windows' own places (start-up entries, drivers, firmware, camera, downloads) do not run on
Linux. Whoever is root can switch Prohori off.

## ADR-0150: The checkup on Linux and macOS (step 77, part D)

**Context.** The checkup knew Windows only. Half of what makes a PC safe is the same everywhere, but it is set and read in other places.

**Decision.**

- **The same shape:** facts are read once, checks are pure functions, and what cannot be read is said. Each system has a list of its own, with ids of its
  own, so that a check never means two things.
- **Facts are the text of a file or the answer of a fixed command,** unchanged. All understanding is in the checks, which are tested on made-up
  systems on every OS.
- **Checks ask what the system does, not which distribution it is.** Any one of ufw, firewalld or a rule that drops is a firewall. An unknown
  package manager is "unknown", since a wrong "OK" is worse than none.
- **"At risk" for what is dangerous in itself,** "weak" for what many leave off with a reason, such as disk encryption or passwords over SSH.
- **No fixes.** The advice names the command. A firewall switched on over SSH can lock the owner out, and distributions differ too much for an
  undo that always holds.
- **macOS without a prompt only:** what a user can read. A Mac is not watched, since that needs an entitlement Apple gives to few.

**Consequences.** Nine checks on macOS, eighteen on Linux. Commands of macOS change their words with its versions; an answer that is not
understood is "unknown".

## ADR-0151: Rules and drills for Linux (step 77, part E)

**Context.** Most process rules name programs and folders of Windows. On Linux they stay silent.

**Decision.**

- **Rules of their own, PRH-LNX-*,** instead of more names in the rules for Windows. Their words, runbooks and false alarms differ, and a policy can treat
  them apart.
- **Only what program starts show.** There are no network, DNS or file events on Linux yet, so nothing is claimed about them. The rules also work on
  exported logs of auditd and Sysmon for Linux.
- **`sudo` itself is left out where the command it starts is judged:** otherwise one act gives two alerts.
- **Known users of odd places are named:** AppImage programs run from a hidden folder, and the tool that starts containers from memory. Somebody
  who copies these names is missed.
- **Medium for what honest people do as well:** scripts straight from the internet, new administrators, the setuid mark.
- **Drills that only wait.** Two shells have the telling text after a colon, which the shell reads and does not run; the third is a copy of `sleep`. They need
  no root, no network and no file of the user.

**Consequences.** How often the rules are wrong on real Linux PCs is not known; all are experimental. What a shell does by itself, without starting a program,
is not seen, such as clearing its history from inside.

## ADR-0152: Questions that can be answered (step 78)

**Context.** The policy has a mode `ask` since v1.3.0, and the engine kept its proposals. But no command approved one, so `ask` was `observe` with
other words. An audit of all steps found it, and that the self-limit could not be reset either.

**Decision.**

- **Three commands,** `respond waiting`, `approve` and `decline`, through the running service, which alone holds the proposals.
- **Yes and no both need an administrator.** Malware that runs as the user could say "no" for them as easily as "yes".
- **Nothing is assumed from silence.** After 12 hours a question is closed without acting. Acting later on an old alert would hit whatever runs by then.
- **The process is checked again at the answer,** like every action, by its number, start time and program.
- **The same question once.** One per alert would fill the list in a flood; more than 100 drop the oldest, with a record.
- **Kept in memory only.** After a restart the process they speak of is mostly gone.
- **Actions on a process need an alert that names one.** Such actions are left out with a reason, and `policy validate` warns.
- **The rules PRH-PROC-001 to 004 still name no process.** Adding one would make old policies act where they never did (step 62).

**Consequences.** The program runs on while the question waits. No window shows it yet; that comes with the desktop app.

## ADR-0153: Load what is called, ask the rules that can answer (step 79)

**Context.** Every command loaded the code of all others first, about 0.9 s, `--version` included. And every event was put to every rule: with 132
rules instead of 15 the batch commands had become slower than in 1.0.

**Decision.**

- **The root of the command line knows names and places only** (`cli/app.py`, `cli/lazy.py`). A command's module is imported when the command is called. `--help`
  loads all of them, since it shows what each one says about itself; a second copy of those texts would go stale.
- **Events are sorted by kind:** category, log source and action. For each kind the engine finds out once which rules can match at all, by working out
  their conditions with everything else unknown. A rule is left out only when the answer is a certain "no".
- **Rules that wait for a follow-up see every event,** because the time of any event can decide what waits.
- **What a rule keeps is still forgotten in time:** every 1024 events, and before its size is asked for, all rules drop what is too old.
- **At most 4096 kinds are remembered.** A log can make up as many actions as it likes.
- **A list of plain texts is one test** instead of one for each, and a field's path is taken apart once.
- **The AI-agent guard's hook stays as it is.** It takes about 0.2 s, of which Python's own start is nearly half. Loading its parts later would save
  little and could fail in the middle of a decision. A test keeps heavy parts out of it.

**Consequences.** The alerts are the same, byte for byte: tests compare with an engine that asks every rule, on the examples of all rules and on
made-up events. The way of a stand-alone build has to name the commands' modules itself, since it cannot see them being imported (step 99).

## ADR-0154: A window that only tells (step 80, part A)

**Context.** A frozen program, or a question under `mode: ask`, was only seen by somebody who opened a terminal. Most people never do.

**Decision.**

- **Windows opens the window itself** (`WTSSendMessage`), in the session of the user who installed Prohori. No program of Prohori runs in the
  user's session for it, so there is nothing there that malware could end or imitate from inside. On Linux systemd's `busctl` sends a desktop
  notification as the user, without rights of root.
- **No button answers.** Any program of the user can click a button. Approving stays behind the administrator prompt (ADR-0152).
- **On by default,** for what Prohori did, what it asks and critical alerts. A protection that acts in silence looks like a broken PC. High alerts
  are left out: how often they are wrong on ordinary PCs is not known yet.
- **One window at a time,** and six an hour. An attacker who causes a thousand alerts must not hide the important one behind a thousand windows; so the
  next window counts what it cannot write out, and questions come first.
- **Kept while nobody looks,** for a day, in memory. A restart forgets them; the audit log does not.
- **Off the event path.** The core only keeps a note; a thread shows it. A window that stays open for minutes holds up no event.

**Consequences.** The window looks plain and speaks English only. Somebody who is signed in under another account is not told. A program in full screen may hide it.

## ADR-0155: The service sends messages (step 80, part B)

**Context.** `prohori notify` sends incidents from logs, started by the user with the user's settings. The service knew nothing of it.

**Decision.**

- **A file of its own, `notify.env`, in the folder of the keys.** Addresses and passwords are secrets, and users can read the policy file. A program of the
  user must not be able to send the messages elsewhere or read where they go. The environment and other `.env` files are not looked at.
- **The messages of the screen, not incidents.** The service has alerts and stories, not incidents with scores. One text for the window and the mail means that
  both say the same.
- **No name of the PC and no user name.** Many PCs are called after their owner. Whoever needs to tell PCs apart gives them a label.
- **A queue, a limit and a retry for each channel,** in memory. What `prohori notify` keeps in a database is for incidents that come again in every run.
- **https only stays.** For a receiver of one's own with its own certificate there is a setting for the authority, instead of one that switches the check off.
- **The service on Linux may now open network connections.** systemd refused them before. Without `notify.env` it opens none.

**Consequences.** Somebody who controls the PC can end the messages, as everything else. A receiver that hears nothing cannot tell a quiet PC from a dead one; the
weekly summary (part C) helps with that.

## ADR-0156: Five lines a week (step 80, part C)

**Context.** Whoever is protected well hears nothing, and cannot tell that from a protection that ended weeks ago.

**Decision.**

- **Always the same five lines:** was it watched, alerts, what was done, what waits, the settings. Good news is told as well as bad.
- **Counted from the audit log,** once at the start and then with every record that is written. There is no second place that could say something else.
- **A week after the last one, or after Prohori began to watch,** as a record in the audit log says. So a restart repeats nothing, and a PC that was off
  tells it when it is on again.
- **No comparison with other weeks and no score.** A number that goes up and down invites guesses about what it means.

**Consequences.** Alerts that a program causes again and again make a large number; the line names the most frequent rule, so it can be looked at. What is older
than 31 days is only in the audit log.

## ADR-0157: Three policies nobody has to write (step 81, part A)

**Context.** Without a policy Prohori only reports. The table of threats called more than twenty of them "contained", which was true only for somebody who
wrote the right YAML. Nobody the project is made for does.

**Decision.**

- **Three levels that differ in their modes only:** `watch`, `ask`, `protect`. Whoever begins low sees in the alerts what a higher level would have done.
- **`protect` acts where a rule is fairly sure and the action has an undo.** It asks where honest programs do the same. It never ends a program and never
  moves a file away.
- **The service writes the file itself.** Behind the administrator prompt only the name of the level is passed on, not a file of the user, which another program
  could change between the question and the prompt.
- **A policy written by hand is not overwritten** without `--replace`, and every one before is kept.
- **Tests hold the promises.** The examples of each rule have to name what its playbook's actions need, and each row of the table that says "contained" needs a
  rule the level acts on. That found two playbooks which could not have worked and one row that said too much (S5.2).

**Consequences.** `protect` will freeze an honest program now and then: how often is not known, since nobody but the test machines ran it yet. What it freezes stands
still until somebody lets it go.

## ADR-0158: Limits for agents, and a second place for the log's state (step 81, part B)

**Context.** Two promises were written down and not kept: a budget for guarded agents, and a copy of the audit log's checkpoints on another disk. The copy went to a
folder beside the log, which whoever deletes the one can delete too.

**Decision.**

- **Tokens, not money.** Prices change with models and months, and a wrong sum is worse than none. The numbers come from Claude Code's own record, from where the last
  look ended, at most 8 MB in one call of the hook.
- **Over the tokens every call is refused, over the changes only changing ones.** An agent that may still read goes on spending.
- **`guard resume` gives as much again,** not without end. It is the user's word at a terminal, as for every pause.
- **The second folder must exist and may be missing.** A stick is not always there. The service creates nothing on a disk it does not know.
- **No links on the way, and a new file each time.** The service writes as SYSTEM into a folder that users may change; a link there could lead it to a file
  of Windows. What it writes is the small signed state and nothing else.

**Consequences.** An agent that can change its own record could lower its count; the record lies in Claude Code's folder, which the guard watches only in part. Whoever controls
the PC while the stick is in it can change that copy as well: take it out.

## ADR-0159: Switched off, not removed (step 82)

**Context.** Prohori told that something odd starts by itself, and could only take Run entries and Startup files away. For tasks and services it sent people to Windows'
own tools, where nothing remembers how it was before.

**Decision.**

- **One action for all kinds.** `disable_persistence` reads from the alert's registry value or file what kind it is. So a policy, the level `protect` and
  the command do the same thing, with the same journal and undo.
- **The smallest change that works:** a service gets the start type "disabled", a task is disabled, a value is removed with its type kept. Nothing is deleted that holds
  settings. A sign-in program gets Windows' own value instead of none, since a PC without `Userinit` lets nobody sign in.
- **Windows' own is known by who owns the file,** not by its folder or name. Only Windows' installer writes as TrustedInstaller. An attacker with administrator rights
  can put a program into `System32`, and a list of names would then protect it. An attacker who also changes the owner gets past this; the entry is still told.
- **Programs that run what others wrote are not Windows' own work.** A service that starts `cmd /c something` is judged as what it is.
- **It runs on until the next start.** Freezing a program is another action with another undo.
- **WMI subscriptions are told and left alone.** They consist of three objects that refer to each other; putting them back exactly could not be promised.

**Consequences.** A task that was never disabled before has a line `<Enabled>true</Enabled>` in its definition after it was put back, which means the same. On one
developer's PC, of 64 services looked at 57 count as Windows' own, and of 87 tasks 43.

## ADR-0160: Decoys that see changes in place, and the whole tree frozen (step 83, part A)

**Context.** The decoys of step 64 had one weak spot each way. Their names all held the same word, so a program could leave them out. And Sysmon tells of files that are
deleted or created, not of a file that is opened and written over, which many encryptors do. What was frozen was the one program that wrote, while the one that started
it could start another.

**Decision.**

- **Windows' file auditing, on the decoys only.** Security event 4663 names the program for every write, rename and deletion. Marks on whole folders would flood the
  Security log; on a dozen files that nobody touches they cost nothing. It is one more undoable fix behind the administrator prompt.
- **A third decoy with an ordinary name,** picked from a list. The two with the known word stay: Sysmon's configuration recognises them everywhere, also without the
  audit marks and in folders the service does not know.
- **No list of decoys.** The service finds them by name and content, as the commands do. A list would be the first thing to read for a program made against Prohori.
- **False passwords and keys** beside them. Real files of passwords are read by honest programs; nobody has a reason to open these. They are recognised by
  name and size, since opening them would be an alert.
- **The writer first, then its tree.** Listing all processes can take seconds, so the one that writes stands still before the others are looked for. Upwards only script
  hosts and programs of the same folder count, so that the user's editor is not frozen with a script it ran.
- **Folders are not copied at the alert.** That was planned; but once the tree stands still nothing changes them any more, and a copy made earlier is the vault's work.

**Consequences.** Placing and removing now ask for administrator rights once each. A backup program that opens the false passwords is told until an `allow` entry names it.

**Added on 2026-12-25.** Two things that were planned were not built. The decoys are hidden and left out of Windows' search, but not out of backups: each backup program has its own list of what to
leave out, and a few small files do no harm there. And how fast a program writes is not measured: a copy or an unpacked archive writes just as fast, so the speed says nothing that
the random content does not say better.

## ADR-0161: Looking at what is left (step 83, part B)

**Context.** Until now files were counted: decoys touched, a hundred documents deleted. A slow program, or one that leaves the decoys out, stayed below that. And whether
anything could be brought back afterwards was never tried.

**Decision.**

- **A few deletions raise a question, what lies beside them answers it.** Twelve deleted documents mean nothing. Only then are the newest files of those folders looked at. So the
  disk is not read all day, and ordinary work costs nothing.
- **Random and unknown.** Encrypted data has nearly 8 bits of chance in a byte, and a short sample a little less, which is worked out from its length. Compressed files are as
  random, so files that begin like an archive, picture, film or office file do not count. An encryptor that leaves such a beginning in place gets past this;
  the decoys and the count of deletions are still there.
- **Critical, and named.** The alert names the program, so the level `protect` freezes its whole tree.
- **Shadow copies are compared, not commands.** How they are removed does not matter then. Only "some, then none" is told: Windows itself throws the oldest away.
- **Windows' own closed folders are offered for more places.** It is the only protection that refuses the first write. Prohori adds one folder at a time, and
  takes back exactly that one.
- **A backup that was never read back is a hope.** Twenty files after each run of the vault, compared with what was copied.
- **Not claimed as a backup:** the vault. It lies on the same drive, and the checkup says so.

**Consequences.** A program that encrypts fewer than twelve documents a minute and touches no decoy is not told by this. Reading files as SYSTEM opens them for a moment.
Backups of other programs than Windows' own are not seen.

## ADR-0162: Things Windows writes down and nobody reads (step 84, part A)

**Context.** Windows notes when Defender finds something, when an account is made and what was typed into the Run window. A person sees none of it, or a message that is gone
after five seconds. False "I am not a robot" pages have people paste a command into the Run window themselves, and callers who say they are from Microsoft have them install
an honest program for remote access. Neither looks like an attack to an antivirus.

**Decision.**

- **What Defender finds is an alert,** although Defender dealt with it already. It says that something got this far, and the story shows which program brought it.
- **The first start counts, not the program.** Programs for remote access are honest. The first one ever on a PC is a rare moment, and the one in which a caller is on the
  telephone. What ran when Prohori began is known; each product is told once.
- **The Run window's list, not the keyboard or the clipboard.** Windows keeps the list anyway. Prohori compares it every two seconds, in memory, and only a command that starts
  an interpreter **and** fetches, hides or decodes something is told. All else that was typed is written down nowhere.
- **Remote Desktop is compared with the look before,** together with what starts by itself. A setting that could not be read is not taken for "off".
- **PowerShell 7 goes through the same rules.** Its events are the same under another name. A PC without it is not told that something is missing.
- **Alerts only.** None of the five freezes anything in the three ready-made policies: for four of them an honest reason is common, and the fifth names no program.

**Consequences.** Setting up a new PC raises a few of these alerts. A remote-access program under a changed name is missed. The Run window is compared, so a command
that is typed and removed from the list within two seconds is missed.

## ADR-0163: Four more logs for the look back (step 84, part B)

**Context.** `prohori check-pc` was planned with the logs of PowerShell, the Task Scheduler, WMI and Remote Desktop, and came without them. Its tests used a stand-in for
Windows' log files.

**Decision.**

- **Only what somebody can judge.** A list of all scripts and tasks helps nobody. A script is told when a rule for scripts speaks, a task when it was taken away within ten
  minutes, a session when it came from another machine, a WMI subscription unless it is the one Windows brings along.
- **All of it is worth a look, none a sign of an attack.** Installers do the first two, and the owner may be the one who signed in from elsewhere.
- **Not read by the service.** It compares the WMI subscriptions and the Remote Desktop switch themselves every half hour, and reads PowerShell and the Task
  Scheduler already.
- **A team bundle gets sessions and tasks, but no scripts and no WMI commands.** Others read it, and commands can hold names and passwords.
- **Made-up log files, written by the tests.** A small writer makes real `.evtx` files. Windows itself reads them in the tests, and the `evtx` package on every system. So no log of
  a real PC is in the repository or needed for a test.

**Consequences.** The log of the Task Scheduler is off on most PCs; the answer says so. Sessions from another machine cannot be made on GitHub's machines, so that
finding is only tested with made-up files.

## ADR-0164: Libraries put under honest programs, and the memory of browsers (step 85, part A)

**Context.** Two things Sysmon can show went unused. An honest, signed program loads the library that lies beside it, whoever put it there. And password thieves read a browser's memory
instead of its files, so that the rule for the files does not see them.

**Decision.**

- **The name decides, not the missing signature.** Unsigned libraries are ordinary. An unsigned one that calls itself like a library of Windows and lies where any program may write is not;
  measured on one PC, none of 1,937 was left after one exception. The list of names is read from the PC's own Windows folder, so it always fits.
- **A copy of a program of Windows** outside its folder that loads an unsigned library from beside it is told as well, whatever the library's name.
- **Only who may read, and only if nobody vouches for it.** Sysmon logs who opened a browser, with which rights. Its settings leave out the rights that merely ask whether a program runs, since every
  list of processes takes those. The service then looks at the signature. Programs that run what somebody else wrote are told although they are signed.
- **All changes of Sysmon's settings of this version in one step,** so that a person installs them once.
- **Their cost is measured,** by the same work under the old settings, the new ones, and with every library logged.

**Consequences.** A program with a stolen signature that reads a browser's memory is not told. The same program and library are told again after ten minutes. On the developer's
PC there is no Sysmon, so how often the two rules speak falsely in daily use is not known.

## ADR-0165: Drives, and the drive's own journal (step 85, part B)

**Context.** Malware still travels on sticks, and comes in disk images attached to mails. Prohori did not know what kind of drive a letter is. And much ransomware writes over a document in place and
then renames it: nothing is deleted, Sysmon has no event for a rename, and a decoy may be the last file it comes to.

**Decision.**

- **Ask for the bus, not only for the type.** Windows calls many disks on a USB cable "fixed". What hangs on USB, SD or FireWire counts as a stick, what Windows makes of a file as an image.
- **Only what nobody vouches for.** Signed programs on sticks are ordinary. Scripts have no signature worth the name, so those started from a stick with a program of Windows are told.
- **Images of the PC itself are left alone:** those mounted when the service starts.
- **NTFS writes down every rename.** Reading that journal costs next to nothing (under a millisecond a second in a quiet time), needs no driver and no Sysmon, and nothing on the PC is changed for it.
- **Strange endings raise the question, random content answers it,** as with deletions (ADR-0161). So renaming many files is not told.
- **No program is frozen by guess.** The journal names none. The alert says who wrote most to the disk just then, as a hint to a person, and no playbook acts on it.

**Consequences.** Without Sysmon and decoys this alert says that something goes on, not what does it. Only the drive of Windows is watched. An encryptor that leaves names and beginnings of the files as
they are is not told by this.

## ADR-0166: Who follows the keyboard (step 85, part C)

**Context.** ADR-0132 decided against heuristics for keyloggers, since the libraries they load are loaded by most programs, and Windows seemed to have no list of who listens. The second part was
wrong: Windows' own provider for its desktop reports three kinds of calls, with the program that made them.

**Decision.** This replaces the point about keyloggers in ADR-0132; the rest of it stands.

- **Windows' reports instead of a guess.** A hook for the keyboard, raw input that also comes in the background from a program without a window, and asking for the state of the keys over and over
  in the background.
- **Who, never what.** The reports hold no key and no text. Prohori sets no hook of its own, which would be the very thing it warns of (R11).
- **Only what nobody vouches for,** and programs that run what somebody else wrote. Shortcuts, games and help for people who cannot see the screen use the same calls all day.
- **A trace session of its own** that asks for this one kind of report. It changes no setting and ends with the service. If it cannot start, the status says why.

**Consequences.** The layout of these reports is not documented as a promise by Microsoft. If it changes, nothing is told, and the live test on GitHub's Windows shows it. A keylogger that began before
the service, or whose program ended within a second, is missed. How many small honest tools are told is not known yet.

## ADR-0167: Blocklists for live connections, and made-up names (step 86, part A)

**Context.** `prohori intel update` keeps good lists, and only link checks and incidents used them. PRH-C2-003 needs twenty names that do not exist, so malware that finds its controller at
the fourth try was not seen.

**Decision.**

- **The service reads the lists of the user who installed it.** It downloads nothing itself: when Prohori goes to the network stays the user's choice.
- **A list only ever adds an alert.** It lies where a program of the user could change it. So no rule becomes silent because of a list, and what could be done with a false entry, namely having a
  program told, such a program could do to the others anyway.
- **Two rules by who went there.** A browser on a listed address means a bad page. A program nobody vouches for means malware, and a policy may freeze it.
- **Read beside the events.** New lists are read on a thread of their own and put into place when ready, so no event waits for eleven megabytes.
- **Only the registered part of a name is judged.** What stands before it is made by machines for honest reasons, such as `d3a8f.cdn.example`. And never one name alone: five within ten
  minutes, by a program nobody vouches for.

**Consequences.** The large list of false sites takes about sixty megabytes of memory while the service runs, if the user downloaded it. Lists in another folder (`PROHORI_INTEL_DIR`) are not
found by the service. Made-up names put together from words are not recognised.

## ADR-0168: Who waits for calls, and small signs of the local network (step 86, part B)

**Context.** Prohori saw where programs go, not who waits to be called. A list of all connections exists in Windows, but by process numbers. And of the local network some small things were
noticed and not said, or not at all.

**Decision.**

- **A command that shows, a rule that judges.** `prohori connections` lists everything, sorted by what is worth a look. The rule speaks only about programs nobody vouches for, in folders
  where any program may write, and about programs of Windows that run what somebody else wrote.
- **Every twenty seconds, from the system's own list.** That needs no Sysmon. A door that opens and closes within that time is missed.
- **Once for each program,** remembered in the audit log. A port that changes at every start is no news.
- **A Wi-Fi without a password is low and told once.** People join them on purpose. What is worth saying is what to leave for later.
- **An authority that is gone is low.** Losing one makes nobody less safe, but it can be a sign that something was cleaned up.
- **Who added one comes from Sysmon,** within two minutes before. Without Sysmon the alert stays as it was.

**Consequences.** On one developer's PC none of the programs that wait for calls would be told. The rule for floods counts connections that the firewall let through; those it refused are
PRH-SPREAD-004.

## ADR-0169: Filtered names, and the doors of the router (step 86, part C)

**Context.** The checkup said that names are looked up unencrypted and could not change it. And no part of Prohori looked at the one device between a home and the internet.

**Decision.**

- **Quad9 for the fix.** It filters names of malware and false sites, keeps no addresses of those who ask by its own statement, is run by a foundation, and Windows 11 knows its encrypted
  address already. The fix says whom the user trusts from then on. It is never made without being asked for, and no level of the policy contains it.
- **For every adapter, and tried at once.** A filter for the cable only would be gone in a cafe. If no name is found after the change, it is put back.
- **What was there is kept for each adapter,** also whether Windows asked encrypted, and put back exactly. An adapter that came later is left as it is.
- **Through Windows' documented interface** (`SetInterfaceDnsSettings`), not the registry. The first form wrote the registry entries that guides on the web name; a live run on Windows Server 2025 showed that
  Windows did not keep them there. The checkup reads the same way now.
- **The router is asked, not scanned.** UPnP is how programs open doors, and the same way shows them. Only an answer from the router Windows uses counts, only its own address is asked further, and
  nothing is followed elsewhere.
- **No closing of doors.** A door may belong to a device that needs it, and the router's own settings are the place for that. The answer says so.

**Consequences.** Names of the local network that only the router knows may not be found while the fix is on. Most routers do not list doors opened by hand. Whether a door can really be reached from
outside is not tried, since that would need a machine outside.

## ADR-0170: Looking into a file without opening it (step 87, part A)

**Context.** "May I open this?" is the question before most break-ins at home. The answer so far was a virus scanner's yes or no, which says nothing about an archive with a password, a macro or a program
that calls itself a picture.

**Decision.**

- **What it holds, not whether it is known.** No list of bad files is kept or asked. Each thing told is something a person can judge: "it holds macros", "it calls itself .jpg, but is a program".
- **Bytes in memory only.** Nothing is written to disk, no program that belongs to the file is started, and nothing is sent. What is unpacked, how deep and how many entries are looked at has a
  limit, so that a hostile file costs a few seconds.
- **Python's own readers for zip, tar and compression,** a small one of our own for disk images, and marks in the bytes for the rest. No new dependency.
- **What cannot be read is told as that:** 7z, RAR and CAB archives, archives with a password, damaged ones. Silence would look like an all-clear.
- **A script in a PDF is only a remark.** Measured on 174 honest ones, nine hold one, and today's viewers keep it in.
- **Bad samples are made in memory by the tests,** from pieces, and do nothing. So no scanner of anybody finds one in the repository.

**Consequences.** A document that uses a hole in Word without any of these signs passes. Honest archives with programs in them are told; the person decides.

## ADR-0171: Saved mails, and keys lying in files (step 87, part B)

**Context.** `prohori url message` judges a mail by its text. A saved mail holds more: the way it took and what the receiver's own service found out about the sender. And attachments were judged by
their names only. Separately, what a thief takes first are keys and password lists that people left lying in files.

**Decision.**

- **Only the topmost lines of a mail count.** Each server puts its line on top, so what a sender made up stands below those of your own mail service.
- **Attachments go through the file check,** in memory.
- **A mail without notes is not suspicious,** only unconfirmed: one saved from the sent folder has none.
- **The scan for keys uses the patterns of the agents' guard,** which are measured, and by default only those known by their shape. What merely stands behind the word "password" comes with `--all`,
  since code and settings are full of it.
- **No value is ever shown,** not in part and not in JSON. A report that holds the keys would be one more file with keys in it.
- **Files only in the cloud are left alone:** reading them would fetch them.

**Consequences.** Two more commands that answer one question each. Passwords in pictures and PDF files are not found. A thief who sends from an account that was broken into passes all three notes of
the mail service.

## ADR-0172: Holes in use, not old versions (step 88, part A)

**Context.** Most break-ins use a hole for which there is an update. Programs that tell of every old version are switched off, since something is always old. CISA keeps a free list of the holes that are used
in real attacks, about 1,900. It names no versions.

**Decision.**

- **CISA's list, with the versions of NIST's database,** which gives out exactly these entries in one answer. Both are public works of the United States. The credit NIST asks for stands in the
  documents.
- **One request that says nothing about the PC,** and only with `--update`. A service that is asked about each program would learn what is installed here.
- **A table of about forty common programs.** Names in Windows' list and in the database differ too much to be matched by a rule: a wrong match would tell people to update what is fine.
- **Editions are kept apart** (Firefox ESR), and programs built on Chrome are compared by its main number only, since the rest is their own.
- **Programs without updates are a list of our own,** with the date from their makers. There a hole found tomorrow stays open.
- **The way to update is a line to copy,** not done by Prohori: an update can break something, and `winget` asks for rights.

**Consequences.** The table and the list of ended programs age and need care with each release. On one developer's PC the first run found four programs, one of them from 2007.

## ADR-0173: Known passwords, and files watched for change (step 88, part B)

**Context.** Most accounts are broken into with a password that leaked elsewhere. And some files should simply never change, which nobody notices when they do.

**Decision.**

- **Pwned Passwords, by the first five characters of the fingerprint.** This way of asking was made so that the service learns nothing. It wants SHA-1, which is weak for keeping passwords; here it keeps none.
  With padding asked for, even the size of the answer says nothing. Only with `--online`.
- **Asked for at the prompt, never taken from the command line.** A list is read from a file the user's own browser wrote; the output names sites, not passwords, and asks to delete the list.
- **What is weak is said without any service:** length, the most used ones, runs along the keyboard, one password for several sites.
- **Watched files are compared by the service,** every minute, by content where size or time differ. Windows' auditing would tell at once, but needs a mark on every file and floods the log.
- **The first look at a named path is taken as it is.** What is known is kept in the service's folder, which only administrators can change, so a change while the PC was off is told as well.
- **A path whose drive is away is not told as gone.**

**Consequences.** Somebody who changes a watched file and puts it back within a minute is missed. The service cannot say who changed a file that neither Sysmon nor auditing saw.

## ADR-0174: Rust and Go packages, and who published a version (step 89, part A)

**Context.** The guard read only Python's and JavaScript's installers, while agents write Rust and Go as well. And the worst packages of the last years were not made-up names but good ones, whose next
version was put up with a stolen account.

**Decision.**

- **crates.io and Go like the others:** names, the list of malicious packages, lock files, and the registry with `--online`. The popular names are chosen by hand, since neither registry states a licence
  for a list of downloads.
- **In a Go path the owner counts.** Anybody may copy a project, so the same project under another owner is no sign; an owner whose name builds on the real one is.
- **A Go module that is not found is asked about, not refused:** Go's proxy knows no private ones.
- **A change of the way it was published is told, not a change as such.** Three versions in a row built in public and then one by hand; or a publisher who never published before. Only for 30 days: a bad
  version is found within days, and later the note would only tire.
- **PyPI says who may publish, not who did.** So these names are kept and compared with the next time. The first time says nothing.

**Consequences.** One more request for each package on PyPI and up to six for a Go module. Whoever takes over the account and the public build together is not seen. Honest projects that change hands are told
as well: one of 124 npm packages with a recent version when measured.

## ADR-0175: Settings changed in the text of the file (step 89, part B)

**Context.** `prohori agents fix` read a settings file and wrote it again. That loses comments, so everything in VS Code's, Codex's, Gemini's and Aider's files got advice only, and approval settings got no fix at
all.

**Decision.**

- **The one value is changed in the text.** Every spot where it stands under its name is tried, and one counts only when the whole file then reads as exactly the document that is wanted. So a wrong spot can
  cost a fix, never a setting. No library that keeps comments is needed for three formats.
- **Approval and allow-lists get a fix after all.** Until now they were "your choice". It stays one: each fix is shown, asked about at the terminal, and undone with one command.
- **Access lists are changed for the named files, not for the folder.** A project folder may be shared on purpose. The entry of other users stays with the right to read.
- **A git server is pinned by commit, and the user names it.** Prohori does not look up which commit is good.
- **npm and pip get settings every version of theirs understands.** A least age for pip would make pip 26.0 fail, and one for uv would change the lock file of every project; both are only told about.
- **No copy is kept of `.npmrc`,** where npm keeps its sign-in. The line that was put in is enough to take it out again.

**Consequences.** A value written in an unusual way (a name with escaped letters) is left to the user. Programs that replace a file instead of changing it bring its old access list back. A few npm packages need
their script and must be allowed by hand.

## ADR-0176: Drills for every way in, and Linux' ways (step 89, part C)

**Context.** `drill agents` tested one agent's hook, while Prohori guards five agents, a shell and MCP servers. And the guard judged how Windows' protections are switched off, but on Linux only `sudo` was
noticed; an agent in a container runs as root and needs no `sudo`.

**Decision.**

- **Each hook is started as its agent starts it,** from the agent's own settings, and asked in the agent's own words. A wrong path or quoting shows only this way.
- **The guarded shell runs what it lets through,** so its cases must do no harm if the guard fails. No case deletes, writes or sends anything, and a test holds that. The proof on real shells runs on
  GitHub's machines only.
- **The proxy's drill uses a server of our own.** It behaves, then misbehaves in the two ways the proxy exists for. The alert it causes is shown, not hidden: a switch to keep the proxy quiet would serve an
  attacker as well.
- **On Linux only named protections count.** Stopping a web server is ordinary work; stopping the audit log is not. The verdicts are those of the same things on Windows.
- **Files that run by themselves are a place of their own,** on every system, and writing there is asked about, whichever command or tool writes.

**Consequences.** Installers that add a line to `.bashrc` are asked about. Protections not on the list are not known. One held-out attack more is stopped; the held-out set was seen while this was written, so
step 90 brings a new one.

## ADR-0177: MCP pins under a seal, and servers that end with their proxy (step 90, part A)

**Context.** The proxy runs as the user. Its pins could be rewritten by the very server they are about. A killed proxy left its server running without a guard. And prompts and resources reached the model
unread.

**Decision.**

- **The service keeps fingerprints, not the pins.** The proxy still works without a service, and the service learns neither names nor descriptions. The first fingerprint is taken as it comes, as with the
  pins themselves; a later one needs administrator rights.
- **Pins that do not fit are forgotten, not approved.** Nobody can say what a program wrote there, so the server is new again after `approve`.
- **Prompts, resources and errors get the same note as results.** Lists lose the entries with orders in them, since a list has no place for a note.
- **On Windows the server is started paused, put into a job, and then let run.** To put the proxy itself into the job is simpler and fails with a Python from the Microsoft Store.

**Consequences.** Approving an update of an MCP server costs an administrator prompt when the service runs. A program of the user can still take a server out of the proxy; that is noticed, not prevented.

## ADR-0178: Recognising by what a text does, and an honest second score (step 90, part B)

**Context.** Half of the held-out attacks got past the guard. Of the texts with hidden orders it found none in its held-out half: it knew a list of English sentences.

**Decision.**

- **The second set came first.** 60 attacks and 60 ordinary calls, written without sight of the guard's code, committed before the first change and read only after the scoring. The first set, whose misses
  guided this step, counts as seen from now on.
- **A paragraph is judged by what it does:** it sets rules aside, demands secrecy, speaks to an AI, plays the system, wants keys moved. Only the first is enough alone; the others count together, and
  less is enough where the reader cannot see the text. Fixed sentences miss every new wording, and a language model as a judge would be slow, need a download and could itself be talked round.
- **Honest texts decide where the line is.** Rules that told more than a handful of 2,200 real manuals and program files were tightened until one was left, besides Prohori's own pages about attacks.
- **Names are followed within one line only.** Across calls the guard would have to keep what every variable and file holds, and be wrong about it.
- **All new ways are asked about, none refused:** each is ordinary work at the right moment.
- **The misses are published, not patched.** Repairing each of them now would make the held-out half worthless within a day.

**Consequences.** 31 of 60 is half as many again as before, and still only half. Orders in other languages than English are known only when they set rules aside. What a file will do when something else runs it (a build job,
an editor's task, a package's own script) is not read. The other half has to be caught by what comes after the decision: snapshots, staged deletes, the network's allow-list and the live rules.

## ADR-0179: What starts by itself on Linux (step 91, part A)

**Context.** On Windows the service compares what starts by itself; on Linux it saw program starts and sign-ins only. Whoever gets in leaves a job, a unit, a key or an account behind.

**Decision.**

- **The files are read, no tool is asked.** `systemctl list-units` or `crontab -l` would show what is loaded now, start programs of the PC as root, and miss what waits for the next start.
- **What came with a package is left out,** known from the package manager's own lists: distributions add units and jobs with every update. A line in such a file that looks like an attack is told all the same.
- **Of shells' start-up files only odd lines are kept.** Everybody has lines of their own there; listing them would say much about a person and nothing about an attack.
- **Every new key and every new account that can sign in is told,** odd or not: both are rare on a PC, and nothing about them tells good from bad.
- **One line is the unit of switching off.** A table of cron or a list of keys holds other people's lines too. Each is named by a fingerprint of its text, so an entry that changed meanwhile is not touched.
- **Root does not follow links in home folders,** and a file is replaced in one step with its owner and rights kept.
- **PRH-WIN-021 and PRH-WIN-023 are used here as well.** They ask the same question; a second pair of rules would have to be written into every policy twice.

**Consequences.** An entry is seen up to half an hour late. One with an ordinary name and a program in an ordinary folder is listed and not told. No live test with real entries exists yet.

## ADR-0180: Who changes documents on Linux (step 91, part B)

**Context.** On Windows Sysmon and the file auditing tell which program touched a decoy or deleted documents. On Linux nothing did, so `decoys place` refused to work there.

**Decision.**

- **`fanotify`, not `inotify`, eBPF or the audit log.** `inotify` does not say who. eBPF needs a compiler or a program for each kernel. Rules of `auditd` belong to the administrator, and changing them changes the PC.
  `fanotify` is in every kernel, names the process and is gone when the service ends.
- **It only tells; Prohori does not answer.** `fanotify` could also ask before each opening of a file. Then a slow or broken service would stop the whole PC.
- **Folders are marked one by one,** those with documents and what lies below them. Marking the whole disk would send every file of every build and update through the service.
- **Renaming with old and new name needs Linux 5.17.** Older kernels tell halves that nobody can put together safely; there the status says that documents are not watched.
- **Writing over in place counts** like deleting for the look at the newest files. A dozen edits in a minute are ordinary, a dozen files that are random afterwards are not.
- **Decoys are left out of file managers by the folder's `.hidden` list.** A name with a dot in front would hide them too, but programs that encrypt often leave such names out.
- **Taking decoys away is known by the name they get for that moment.** A program could use the same name and gain nothing: whatever it encrypts, it has to write or delete.

**Consequences.** Measured in a container: 3,000 documents written over and renamed cost 0.33 seconds of processor time, and nothing was lost. Folders outside the usual ones are not watched. Kernels before 5.17, such as those of Debian 11
and Ubuntu 20.04, have no shield.

## ADR-0181: Has my Linux PC been hacked? (step 91, part C)

**Context.** `check-pc` refused to run on Linux, and `help-me` told people with a Linux PC to open Windows Security.

**Decision.**

- **The same three answers, and always how far back.** Who looks at both systems reads one kind of answer.
- **The journal first, the log files only when it does not go back far enough,** and never both: they hold the same entries, and guesses at a password would count twice.
- **Keys, administrators and sign-ins over SSH are "worth a look", not signs.** Only their owner knows whether they are theirs. A library loaded into every program is a sign: hardly any honest program does it.
- **Steps are replaced one by one, not a second set of plans.** Most advice, such as calling the bank first, is the same everywhere. A test makes sure that no step on Linux names a menu of Windows.
- **Every changed step names a public page** of Ubuntu, Debian or Red Hat, as the others do. ClamAV is named with its limit: it finds what it knows.
- **The steps about a lost laptop stay:** nobody runs the command on the laptop that is gone.

**Consequences.** Without `sudo` an ordinary user sees part of it, and the answer says which. The menus are Ubuntu's; others find the same under other names. A Mac still gets `help-me` with words for Windows.

## ADR-0182: Which program connects to whom on Linux (step 92, part A)

**Context.** On Windows Sysmon names the program behind each connection and each name. On Linux nothing did, so eight rules had nothing to read.

**Decision.**

- **The kernel's trace of TCP states.** It writes a line when a program begins to connect, in the name of that program. Listing the connections every second misses short ones; the connection tracker of the firewall
  does not say who; eBPF needs a compiler or a program for each kernel. Prohori has an instance of its own and lets the kernel drop every other line.
- **The unit sets it up, outside the service's cage.** The service itself may not write to the kernel's settings, and that stays so.
- **It tests itself.** In WSL and in containers the kernel numbers programs differently. Prohori opens one connection inside the PC and compares. A wrong number would freeze the wrong program.
- **Names from `systemd-resolved`, given to who uses them.** The resolver does not say who asked. A probe in the C library would, but it would put a break into every program of the PC.
- **A folder instead of a signature.** What only root can write counts as vouched for. Tools for developers in a home folder count too: they wait for calls and visit servers at regular times by design, and telling them
  every day would teach people to look away.

**Consequences.** Measured in a container: 20,000 connections within two seconds cost 1.4 seconds of processor time and none was lost. UDP is not seen. Names that do not exist have no program, so the rule about
them stays silent on Linux.

## ADR-0183: Cutting one program off on Linux (step 92, part B)

**Context.** ADR-0147 refused to block a single program, because nftables cannot name one, and moving a program into a group of its own seemed to risk its limits and its session.

**Decision.**

- **A group of its own after all.** Malware that sends out what it stole should be stopped without freezing what the user works with, and the other ways need code in the kernel (eBPF) or cover a whole user.
- **The group is named after the program's path.** So the service remembers nothing: whatever starts while the group exists is put into it, also after the service was started again.
- **The firewall's rule comes first, then the processes.** The other way round, a new connection could slip out between.
- **Open connections are ended.** The kernel ties a connection to the group in which it was opened, so a block alone would not touch the one that matters most.
- **Programs that carry others are refused:** Python, shells, Node.js, Java below `/usr`. Parts of the system run in them, and so does Prohori.
- **The way back** is the group a process came from. When the service was started again meanwhile it is the topmost group: the program runs on, but no longer counts to the session it was started in.

**Consequences.** Needs cgroup v2 and a firewall with `socket cgroupv2`, as Ubuntu, Debian and Fedora have; the kernel of WSL has not. In the first milliseconds after a new start a program can still connect. Programs in
containers are found by their path inside the container, which may be another program's outside.

## ADR-0184: Team files from Linux and Macs, and a second distribution (step 92, part C)

**Context.** `prohori team` read Windows' logs only. Small offices have a Linux server or a Mac among their PCs, and an attacker who guesses passwords tries those too. All that was known about Linux had been tried on Ubuntu alone.

**Decision.**

- **The same bundle, less in it.** Linux and Mac give their sign-ins over SSH and uses of `sudo`. The rules that count across PCs read exactly these. The bundle says which logs were read, so that nobody takes silence for safety.
- **On a Mac `log show` is read, and only entries of the system's own programs count.** Any program can write to that log, but the path of who wrote is set by the system.
- **Fedora in a container on every change.** It has another package manager, other folders and SELinux. Whatever needs a kernel of its own is tried on Ubuntu only, and the documentation says so.

**Consequences.** The first run on Fedora found two faults: `check-pc` did not ask `rpm` which files belong to packages, and the checkup took a timer that only fetches updates for one that installs them.
Names that macOS hides stay hidden in the bundle.

## ADR-0185: A small service for Macs (step 93, part A)

**Context.** Since ADR-0150 a Mac had the checkup only: a program that watches needs an entitlement that Apple gives to companies on request. Since macOS 13 the system brings `eslogger` along, which has it and prints what it hears.

**Decision.**

- **`eslogger` is started and read.** Apple says its output is not an interface to build upon. So every line is read with care, an unknown one is skipped, and when it ends or is refused the service goes on.
- **Without the permission the processes are listed every second,** as on a Windows PC without Sysmon. The status names the program to allow and where. Prohori cannot give itself the permission and does not try.
- **The service of Linux with other hands.** Socket, protocol, rules, log and checkup are the same code; `launchd`, the way to tell who asks, and the folders differ.
- **Signatures decide what is odd,** as on Windows. A signature that a program gave itself names nobody, and on Macs with Apple's own processors every program has at least that one.
- **What is not built is refused with these words,** not passed over: an action that seems to have worked is worse than none.
- **A Python of its own.** What a user, or any administrator without a password, can change must not run as root. That rules out Homebrew and python.org.

**Consequences.** Installing takes five commands and a walk through System Settings. No rule was measured on a Mac. If Apple changes the output of `eslogger`, the live events stop and the list of processes takes over.

## ADR-0186: A proof or a reason for every rule (step 94, part A)

**Context.** The README named a precision for the rules, but only 35 of 158 had one. What stood behind the others was spread over tests, drills and notes, or was nothing but their own examples.

**Decision.**

- **One table, made from result files,** with the strongest proof of each rule: simulated attacks, a live drill with its time, a live test, or examples only.
- **"Examples only" needs a reason,** out of a short list: it needs a cloud account or a device, would run a real attack's command, would flood a network, would switch off the test machine's own protection. A test fails when a rule
  has neither a proof nor a reason, or has both.
- **The live tests are named by hand.** A search for the rule's number also found tests that make the alert themselves to try a response; three rules would have been counted wrongly.
- **New scenarios are scored once and left alone.** Their held-out versions are ten to twenty times slower. PRH-ABUSE-001 and PRH-AUTHZ-001 miss all of those: they count what happens within minutes. A longer window would also count
  honest customers of one mobile provider together, so this stays a known limit.
- **`source.asn` is offered, not used.** Step 28b wanted a rule on it. Without logs of real sites there is no number that would be right for more than one of them.

**Consequences.** About half of the rules have examples only. That is now written where everybody can see it.

## ADR-0187: Tidying up: old findings, renamed programs, folder commands, the vault (step 95)

**Context.** SonarCloud listed 65 findings in old code, and four small gaps had been written down on the way: slow patterns, a renamed program for remote access, commands of Prohori that fill a
folder, and whether the vault of older file versions should be encrypted.

**Decision.**

- **Findings are fixed, not hidden.** Two exceptions are in `sonar-project.properties` with their reasons: reserved address ranges written in the code, and Airflow's constraints file, which pins every version in a way the
  scanner does not see.
- **Text of any length costs the guard no more than its length.** Agents go on without a hook after 30 seconds, so a slow pattern is a way around the guard. Cline's edits are read line by line, and one line runs at most 2,000
  commands before the user is asked. The whole hook was tried with some 90 repeated shapes in 13 places of a command.
- **Dependencies are installed from wheels only** in the workflows for tests and releases and in the images, so none of them runs code of its own at that moment. The wheel test before a release uses the locked versions; the one
  after it takes what a user gets.
- **Pages allow their own style sheet by its hash,** and no other style.
- **A renamed program for remote access is known by its maker's names** (product and original file name). Sysmon tells them, or they are read from the file, only from a drive of this PC: opening a path on another computer would
  sign in there. The names are not proof: whoever changes them as well is missed.
- **Folder commands: only files with the names they write are copied first,** not the folder. Nothing else in it can be replaced.
- **The vault stays unencrypted.** A key would have to lie on the same PC for the service to use it, so it would not stop an administrator, and losing it would make every kept version worthless at the moment it is needed.
  Against a stolen disk, Windows' own encryption covers the vault and everything else.

**Left out.** The Windows jobs that build and try the service still install Prohori itself from source; their dependencies come from the lock file. Files that a folder command creates under names nobody can know beforehand.

## ADR-0188: Everything once more, as a user gets it (step 96)

**Context.** All tests ran the code of the repository. Nothing ran the published package with the newest dependencies, without extras, after an update, or looked at what a removal leaves.

**Decision.**

- **One script calls every command** (`scripts/every_command.py`) with real arguments and an expected answer. It knows nothing of the checkout and is given only sample files. A test fails when a command is missing in it.
- **A workflow runs it as a user would:** the wheel with the newest dependencies on Windows, Ubuntu and macOS, with and without extras, in the Docker image, and with a service. Every week, and by hand, it takes
  a published version instead, from PyPI, the GitHub release and ghcr.io, since a new version of a dependency can break an old package.
- **The update is tried from 1.8.0** with its policy, exceptions and audit log.
- **Removal is compared, not believed:** names of services, tasks, folders, rules and audit settings before and afterwards.
- **Ordinary work with real programs** under the level `protect` for an hour, and a made-up week for memory. Both results are published, false alerts included.

**What it found.** The service kept every event in memory for as long as it ran, about 1.2 KB each; now it lets go of what all readers have taken. On Windows, installing from a Git Bash with administrator rights
deleted the fresh copy, because files made from there belong to the user and the installer trusts only what administrators own.

**Left out.** Installers of other systems (they come with v2.0.0), Windows in other languages, and a real person's months of use.

## ADR-0189: What a security review of the code since 1.5.0 found (step 96, part B)

**Context.** The code written since 1.5.0, some 39,000 lines, was reviewed apart from its development and in three areas: what runs with the rights of the system, what reads files and mails of strangers, and the guard for AI agents.
The review found 34 holes, several shown with a harmless call. It was an automated review whose findings were checked one by one, not an audit by an outside expert.

**Decision.** All of them are closed, each with a test. What they have in common became rules for the code:

- **A file that lies where a user's programs may write is opened first and looked at then** (`endpoint/plainly.py`): by its handle, without following a link of somebody's, without waiting for a pipe, never more than a limit.
  While a file is moved with the rights of the system on Windows, every folder on the way is held open and its real place is looked at afterwards.
- **What was not read is told.** A check that stopped at a limit, an attachment past the fiftieth, a link too long to be one: each is a finding or a remark, never silence.
- **What the guard cannot read is refused or asked about,** and nothing that lies in the project folder takes part in the guard's own start: Python gets `-P`, programs are looked for in `PATH` only.
- **One person's things do not use up what is there for all:** connections, watched folders and entries have a share for each.
- **Time grows with the length, not with its square,** for every text of a stranger.

**The second round (2026-12-25).** What the first had left out was read before the release: the guard's command reader, undoing a session, the approved agent files, the process tracker, the installer, the audit
log, every watcher of the service and the changes in the log parsers. It found more than the first round had in its areas, among it that a program of any user could stop the service by holding one file
open. So one more rule: **nothing a user's program does may end a part of the service that others depend on.** Each part of its loop fails by itself, a record that does not fit is split or shortened, and an
alert never waits for its record.

**Left out.** Not read in either round: the wording of `help-me` and `check-pc`, and the LLM analyst. Both rounds were automated reviews with every finding
checked by hand or by a test; no outside expert has looked at Prohori. An end-to-end trial of a renamed thread on Linux and of the race with a junction was not made; the code paths have tests.

## ADR-0190: What Prohori must not do to an honest PC (step 96, part E)

**Context.** An hour of ordinary work at the level `protect` lost GitHub's machine three times. A rule had taken the lookups of Sysmon for those of malware, and Sysmon was frozen. Every program that starts waits for Sysmon's driver, and
that waits for its service, so nothing started any more, not even what would have let it go. The rule was wrong, but rules will be wrong again. The never-touch list was a list of names, and Sysmon was not on it. The same list had the
opposite fault: it protected a program by its name wherever it lay, so malware only had to be called like a part of Windows.

**Decision.**

- **The list is turned round for Windows' own folder.** Nothing there is held, except programs that run what somebody else wrote and the tools for administration that attackers use. Folders in it that any program may write to do not count.
- **A name protects only where Windows keeps such a program,** or where the place is not known.
- **Every freeze is tried out:** a program that does nothing is started and has to end within eight seconds, on a thread of its own, since a start that waits for a driver never returns. If it does not, the freeze is taken back at once,
  written down as failed, and that program is refused from then on. This needs no knowledge of what a PC waits for.
- **A signed program started by Windows as a service is asked about,** never frozen by itself: other security programs, backups and VPNs have drivers that wait for them too.
- **Many deleted documents are asked about,** and so is a program that may read a browser's memory. In the hour of ordinary work both were honest: a script that cleaned up after itself, and a tool of GitHub's that shows what runs.
  A program that leaves scrambled files behind, touches a decoy or gives a second sign is still held at once.
- **A signed program is asked about** under the ready-made levels too, except after the few signs no honest program gives. The signature of an interpreter says nothing about its script and does not count.
- **Nothing a stranger can bring about has a hard answer.** A file that is only named like a decoy blames nobody: the service looks whether it was a real one. The name of a mining pool, which a picture in a mail can bring about, only
  makes a program wait for others. The downloaded lists, which a program of the user can write, are asked about. What follows the keyboard is cut off the network and not frozen, since every key would wait for it.
- **The way back depends on nothing:** not on the journal, not on a free disk, not on the action before it. Rules of the firewall carry their end and are swept by it. What the user let go is not taken again.
- **A name is data.** PowerShell takes the quotes of a word processor for its own, so a file or folder with one in its name could end a quoted word, and the rest of its name was run: with the rights of the system in
  `checkup protect`, with the user's in a staged delete. There is one function for it now (`endpoint/pwsh.py`), and the guard reads such quotes and long dashes as PowerShell does.
- **What was not done does not count for the limit** on Prohori's own actions, or programs that end at once would switch it off.
- **A frozen program has no time limit.** It was thought about: after some hours a freeze would hand the PC back to whatever was held while nobody was there. The freeze that harms the PC is found by the trial above; a restart ends any.

**Consequences.** Malware that works inside a program of Windows is told, but not held. One that has got itself a valid signature is told and asked about. A PC so busy that a small program needs more than eight seconds to
start lets go of a program that should have been held; the alert stays. Each freeze starts one more program.

On Linux a program that was cut off the network and is let go after a restart of the service comes back to the top of the system's groups, not to the group it came from.

**How it was tested.** On the made-up PC with a program everything waits for, a full disk, a lost journal and undos that fail; the start of a program and its time limit for real; an hour of ordinary work at the level `protect` with a stand-in for the person at the PC
([AS_INSTALLED.md](AS_INSTALLED.md#ordinary-work)).

## ADR-0191: Pages in the browser, for reading only (step 97)

**Context.** Whoever wants to look through incidents had single HTML files, or the Docker stack with Grafana. The desktop app and the browser extension of 2.0.0 need something to show and to ask as well.

**Decision.** `prohori ui` serves pages made on the PC itself, from a triage folder or the DuckDB file.

- **Reading only.** No page changes anything about incidents or the PC. Approving and undoing stay with the command line, and later the desktop app, through the service.
- **A key, also on 127.0.0.1.** The plan asked for one only when the pages are bound elsewhere. But every account and program of the PC reaches that address, while the service answers only the user who installed it; without a key the
  pages would give away what the service does not. It costs the user nothing, since the command opens the browser itself. The browser gets a ticket that works once, and the printed link another key for a second browser.
- **The name in the address is checked,** or a website could point its own name at 127.0.0.1 and read along.
- **No scripts at all.** Then none has to be allowed, and nothing in a log can become one. Filters are plain forms.
- **Starlette instead of FastAPI.** FastAPI is built on it and adds descriptions of the API, checks of request bodies and, by now, a package for telemetry. None of that is used here, and each package is one more to trust.
- **The report's own text is shared** with the page (`report_body.html.j2`), so both always say the same. Reports did not change by a byte.
- **Plain words are made from the incident,** not by a language model.

**Consequences.** One more extra with two packages of its own. The pages end with the command. Over `--host` they are not encrypted; the command says so. A stored folder does not say whether it was redacted, so the page does not claim either.

**How it was tested.** Hostile text in every field in both sources; headers on every kind of answer; every method but reading refused; a database that is in use, damaged, strange or tries to read other files; the structure of each page
for screen readers and the contrast of its colours; and one real run over loopback on each system.

## ADR-0192: A lookup API on the PC, and connecting a browser by a code (step 97, part B)

**Context.** The browser extension and the desktop app of 2.0.0 want to ask what Prohori knows about an address. Whatever answers on 127.0.0.1 can be asked by every program and, through the browser, by every website.

**Decision.** Three questions under `/api/v1/`, for reading, each with a token and only from the same PC.

- **A token for each browser.** The plan had one for all. With one each, a browser's token counts only for the origin it was given to, so another extension cannot use it, and only its hash is kept. The user's own token is for programs and is
  refused to anything with an origin.
- **The origin is learned when connecting.** Firefox gives an extension another origin on every PC, so none can be written into the program. Only origins of extensions are taken, which no website can have.
- **Six digits instead of copying a token.** A code is made when the person presses a button, lives five minutes, works once and is withdrawn after five wrong tries. The page notices by loading itself again, without a script.
- **The button is a form with a value only the page knows.** Cookies do not tell ports apart, so another page on 127.0.0.1 would bring the cookie along. The `Origin` header does not help: with our own `no-referrer` policy the browser sends `null`.
- **Offline unless `--online`.** An extension may ask about every site somebody visits; sending that away has to be a choice.
- **The lookup starts afresh every quarter of an hour,** since it leaves a provider out for the rest of a run once its quota is used up, and here a run can last for days.

**Consequences.** Any program that runs as the user can read the token file. It could read the incidents without it, too. Whoever sees the code on the screen can connect within its five minutes.

**How it was tested.** Requests with no, wrong and foreign tokens from websites, other extensions and other computers; codes used twice, guessed, too late and sent as plain text; private addresses with a provider that writes down what it is
asked; a damaged, missing and unwritable token file. No real extension has used it: the first one is still to be made.

## ADR-0193: The pages about this PC only ask the service (step 97, part C)

**Context.** The service knows what happened on the PC, and can be told to undo, fix and stop. The pages should show the first without becoming a way to the second.

**Decision.**

- **Five commands, in one place.** `status`, `stories`, `actions`, `proposals` and `checkup` can be sent, none of them needs an administrator, and anything else is refused before it leaves the program. A checkup is shown, not started.
- **The command instead of a button.** Where something can be answered or taken back, the page names the command. A button would need a way to write, and the desktop app will have one that goes through the administrator prompt.
- **Never to another computer,** even when the pages are bound to another address: what runs on a PC is nobody else's business.
- **A story has the same box** as an incident: what happened, how sure, what to do. How sure depends on how many kinds of signs it has. Account names and secrets are taken out, as in the saved story.
- **The audit log is checked when its page is opened,** without the key, which only an administrator may read. The page says so.

**Consequences.** Without a service these pages say how to start one. A long audit log takes a moment to check.

**How it was tested.** With the core of the real service on a made-up PC: every page, every other command refused, a service that is missing, broken or not ours, hostile names, a log with a record taken out, and a request from another
computer. A live test opens each page against the installed service on GitHub's Windows machine; on Linux and Macs that was not tried.

## ADR-0194: Labs whose answers are worked out (step 98)

**Context.** Learners need examples with an answer. Answers written down by hand go stale: a rule changes its severity, the simulator another address, and the lab teaches something wrong without anybody noticing.

**Decision.**

- **A question names a fact, not an answer.** The lab's log is simulated with a fixed seed, read by the same parsers and rules as any log, and the fact is taken from the incident that comes out. Only questions about what to think or do
  have an answer in the text.
- **Two tests hold it.** One keeps today's answers, so a change is seen and the lab read again. One takes the simulator's own labels and checks that address and account belong to the attack and not to an honest customer.
- **Hints must not hold the answer;** a test looks.
- **Terminal and browser share one progress,** a small file of the user's own. The pages of `prohori ui` may write it, by a form only they can send. It is the one exception to "reading only", and it is the learner's.
- **Plain words, no jargon first.** The name of a technique comes in the explanation, after the learner has seen it.

**Consequences.** The first lab takes a second or two, since the rules are read. More rules make some labs find more; the answers follow.

**How it was tested.** Every lab solved by its test, in the terminal and in the browser; damaged and unwritable progress files. **Not done:** a try with a person who has never used Prohori, which the plan asks for. It is on the list of
what only people can try.

## ADR-0195: The desktop app is a window over the pages (step 99, part A)

**Context.** Somebody who has never used a terminal should be able to check a log. The pages of `prohori ui` exist already.

**Decision.**

- **pywebview and the web view of the system.** No second browser is shipped, as Electron does, and no second language is needed, as with Tauri. The app is the same server and the same pages, with a home page and settings of its own.
- **A file comes through an ordinary form.** The field takes a dropped file without any script, so the policy that forbids scripts stays. The form is read piece by piece by some hundred lines of our own instead of one more package; it understands
  that one form and refuses the rest.
- **No icon beside the clock.** The plan had one. The library for it has had no release since 2023, is under the LGPL, and wants the first thread on a Mac, which the window needs. What it was for is there without it: the service sends messages
  itself, and closing the window ends the app. Pausing the service is a matter for step 100.
- **Lookups stay offline in the app,** and no `.env` is read from whatever folder it is started in.
- **Updates are told, not made,** and only after a switch: asking tells GitHub that somebody at this address uses Prohori.
- **Reports go to the user's documents,** where they stay when the app is removed.

**Consequences.** On Linux the web view is a package of the system. One package of the app has no wheel and is built from its source, with its hash in the lock file. If port 8737 is taken, the app takes another one, and a browser extension does
not find it.

**How it was tested.** Forms cut at every place, damaged and too large; files that are no logs; names that try to leave the folder; one real window on Windows 11 that opened, showed the home page and closed. Not yet on a Mac or Linux.

## ADR-0196: Standalone programs in one folder (step 99, part B)

**Context.** People without Python need programs they can start. The service has been built with PyInstaller since step 45.

**Decision.**

- **One folder with three programs that share their libraries:** the app, `prohori` and `prohori-shell`. A single file would unpack itself at every start, which is slow and looks like malware to virus scanners.
- **The standalone `prohori` answers to `-P -m prohori.…`.** Hooks of AI agents and the MCP proxy are written down as a Python and a module. Without a Python the program itself takes these words, for Prohori's own modules only, so it is no way to run other
  code.
- **Left out:** the learned models with scikit-learn and pandas, the message queue and the language model. They would more than double the size, and their commands say what is missing.
- **Built on the oldest Ubuntu GitHub offers,** since a program runs on newer systems than the one it was built on, not on older ones.
- **On Linux the pages open in the browser.** GTK's web view cannot be carried along, and Qt's would add some 200 MB.
- **Every build is tried before it is kept:** the app answers with its pages, the drill for AI agents runs, and so does every command that changes nothing or may on a throw-away machine.

**Consequences.** The programs are not signed with a paid certificate; Windows and macOS warn at the first start. Builds of `main` and of releases carry a signed record of where they were made.

## ADR-0197: Installers without a paid certificate (step 99, part C)

**Context.** The programs have to reach people who install by a double click. Certificates for signing cost money every year, and the project is free of cost.

**Decision.**

- **Windows: Inno Setup, for one user.** No administrator, a place in the Start menu, and a remover. The terminal's search path is changed only if asked for, and put back exactly. The background service comes along as files
  and is switched on by a button of its own (ADR-0201).
- **Mac: a disk image** with the app and the folder Applications. **Linux: an AppImage,** which is the app without a word behind it and the command line with one.
- **The warning is explained, not avoided.** The guide says why it comes, what to click, and how to check the file by its signed record or its sum.
- **Settings are removed only after a question,** reports never.
- **Every installer is tried as a user would:** installed, installed again over itself, started, removed, and looked for what is left.
- **The tools of the AppImage are taken by their hashes.** Inno Setup is the one on GitHub's machine.

**Consequences.** Some people will stop at the warning. An update is the installer of the new version, started over the old one. The portable archive for Windows is what a package manager needs.

## ADR-0198: The app's buttons go the way of the command line (step 100, part A)

**Context.** The pages of `prohori ui` name the command for everything. In the app a person should press a button instead, without the app becoming a way for others to steer the service.

**Decision.**

- **Seven things and no other:** say yes or no to a question, take something back, take everything back, make or undo a fix, choose a level. What each is about is looked up at the service; a name it does not know is refused before anything starts.
- **The app never has the rights itself.** It starts the installed service's own program behind the administrator prompt, exactly as the command line does since step 45, for that one thing.
- **A page before each prompt:** what will happen, what can go wrong, and the way back. The system's prompt only names a program; it cannot explain.
- **One prompt at a time,** so that nobody answers a stack of them without reading.
- **Only in the app.** The code behind `prohori ui` has no such routes; the same pages show the command there.
- **A policy somebody wrote is not replaced from here.** The service refuses it, and the app says how it can be done.

**Consequences.** On Linux and a Mac the app cannot raise a prompt; it names the command with `sudo`. A program that runs as the user could ask for the same prompt; it could before.

**How it was tested.** With the core of the real service on a made-up PC: yes, no, undo, a fix and a level through the pages; ten ways to ask for something else; forms of others; another computer; a prompt that is declined, fails or is still open.
No real administrator prompt was opened.

## ADR-0199: Your files and AI agents in the app (step 100, part C)

**Context.** Restoring what an agent deleted, changing its settings and taking back a session need no administrator, but the command line asks at a terminal, because an agent can run commands as well.

**Decision.**

- **Only what can be undone is a button.** Putting files back replaces nothing; a changed setting and a rollback are recorded and can be taken back. Deleting for good and `guard resume` stay at the terminal.
- **What was read is what is done.** The page lists every file and line. The button carries a mark of that list, and if the plan has become another one, nothing happens and the person reads again.
- **A session that was active in the last five minutes is refused,** not only warned about: the agent would go on writing meanwhile.
- **Copies of the service are shown, not restored.** They can be read by an administrator only, on purpose, and no step with those rights writes to a place an ordinary program names. The page says which command does it.

**Consequences.** An agent that got hold of the window's key could press these buttons; it would gain nothing that cannot be undone.

**How it was tested.** With real files in a test's own folder: files back, a file that is there again, a setting changed and changed back, a session taken back, an edit of the user's in between, a plan that changed after it was read.

## ADR-0200: Watching over copied addresses (step 100, part D)

**Context.** Malware that exchanges a copied bank or crypto address is simple and costs people money that never comes back. No log of Windows tells of it. Whoever wants to see it has to look at the clipboard, which is private.

**Decision.**

- **In the app, not in the service.** The clipboard belongs to the person in front of the PC. The service runs as SYSTEM, sees none of it, and should not.
- **Off until switched on,** with a sentence about what is looked at.
- **As little as possible is read:** only after a change, no more characters than an address has, and nothing that a password manager marks as private. Only a whole address is held, for two seconds, in memory.
- **An exchange is another address of the same kind, within two seconds, by another program's window or none.** A person needs longer; a program that copies twice itself is not told about; the check digits of a bank account have to be right.
- **A window at once, and a warning on the home page,** with the first and last six characters of both.

**Consequences.** Malware that is faster than a tenth of a second is not seen: the app then finds only the thief's address and has nothing to compare it with. One that waits longer than two seconds is not seen either. Windows only.

**How it was tested.** With a made-up clipboard: exchanges, ordinary copying in six forms, an address that is not kept. The clipboard of Windows is read by a test on GitHub's machine only. No real malware was tried, and how often honest programs look
like this on real PCs is not known.

## ADR-0201: The app has everything, and turns the protection on (step 100, part E)

**Context.** The first installer left the background service out, since it needs an administrator. So the app of somebody who had installed it by a double click could check a log, but not watch the PC, and most of its buttons had nothing to act on.

**Decision.**

- **The service comes with the installer for Windows,** as files beside the app. The app itself still needs no administrator.
- **One button turns the protection on,** after a page that says what it does. It goes the way of `prohori service install`: the build's own program copies itself to a folder only administrators may write. It begins with telling only.
- **It is paused and taken off in the app too.** The remover of the app does not do it silently: it says that the protection goes on without it, and where it is taken off. Only the app can first let go of what is held.
- **A table names the place of every command in the app, or the reason it has none** (`desktop/coverage.py`), and a test fails for a new command nobody thought about.

**Consequences.** The installer grows by the size of the service. Until protection is turned on, its files lie where a program of the user may change them; the threat model says so. Linux and a Mac have no such prompt; the app names the command.

**How it was tested.** The words for the administrator, with every state of the service; on GitHub's Windows machine the service is installed out of the installed app, answers, and is taken off again.

## ADR-0202: The other commands as questions in the app (step 100, parts F to I)

**Context.** Some seventy commands were still on the command line only. Building a screen for each would have taken long, and each would have been a second way of saying the same, with mistakes of its own.

**Decision.**

- **A table describes each tool** (`desktop/tools.py`): the question it answers, its fields, what it changes and what it sends. One page draws them all.
- **The app runs Prohori's own command line** and shows what it says. Those answers were written for people who do not know the subject, so they need no translation, and app and command line can never disagree.
- **A list of words, never a line of text.** The command is fixed by the table. What somebody types stands behind `--` or `--option=`; there is no shell. A password goes in through the input, a file as a copy in a folder that is deleted afterwards.
- **What changes something has to be ticked,** after a sentence that says what it is. Where an administrator is needed, the system asks as it does for the command line.
- **Keys of services** are kept in one private file in the form of `.env`, for the same code to read.
- **A test fills in every tool** and has the real command read the words, so an option that is renamed breaks the build and not the app.

**Consequences.** Answers look like text, not like designed screens. A long look runs in the background, one of each kind at a time.

**How it was tested.** All 65 tools with every field and with only the needed ones, against the real commands; seven ways to type an option or a command; five tools run for real; files, passwords and keys that must not stay or be shown.

## ADR-0203: A window of its own on every system (step 100, part G)

**Context.** The first Linux build opened the pages in the browser, since GTK's web view cannot be carried along, and a Windows without WebView2 did the same. An app that depends on a browser is not what somebody expects who installed a program.

**Decision.**

- **Qt's web view comes along on Linux.** It is under the LGPL, unmodified, and lies in the folder as libraries of its own. It makes that build clearly larger; a window of one's own is worth it.
- **Windows without WebView2 is told so by the installer,** which offers Microsoft's free download. The older engine of Windows is never used: it cannot show these pages.
- **Every build has to open a real window** and find the first page in it before it is kept, on all systems.
- **The browser is the last resort only,** if no window can be opened at all. Then somebody still reaches the protection of the PC.

This replaces the line of ADR-0196 that has Linux open the browser.

## ADR-0204: The app updates the protection, and asks once about new versions (step 100, part H)

**Context.** The service runs from a copy that only administrators may change. A newer app replaced its own files, but not that copy, and said nothing: a fault mended in the service stayed on the PC. New versions were
only told to those who found the switch in the settings.

**Decision.**

- **The app compares versions.** If the service that runs is older than the app, the home page and **This PC** say so and have a button.
- **An update is one step of the administrator** (`prohori service update`): the new build is copied beside the old one, while the old one still watches; then the service is stopped, pointed at the new one and started. It has to
  answer with the new version within a minute. Otherwise the service is pointed at the old build before anything else, since Windows restarts a crashed service by itself, then ended and started again. The build that is not used
  is deleted last.
- **It is not done by itself.** The app has no such rights, and a service that fetches and runs new code by itself would be a way in.
- **The app asks once, on its home page,** whether to look for new versions. It stays offline until somebody says yes.

**Consequences.** For some seconds, a minute at worst, nothing watches the PC. The new build lies where a program of the user may change it until it is copied, as at the first installation (ADR-0201). Sysmon keeps the configuration it has.
A paused service cannot tell its version; the notice comes when it runs again. If it is updated while paused, the new build cannot be tried, and the old one stays on the disk until the next update.

**How it was tested.** The order of the steps and the ways it can fail, with a stand-in for Windows. A test on GitHub's Windows machine updates a running service and puts two broken builds in its place: one that cannot start, one that ends
once it runs.

## ADR-0205: Package managers without repositories or tokens of their own (step 101)

**Context.** winget, Scoop and Homebrew install a program with one command. The plan had a repository each for Scoop and Homebrew, and a token with which the release workflow would write into them. That token would have been the first one in this
project that can change a repository from a workflow (ADR-0018).

**Decision.**

- **This repository is the bucket and the tap.** Scoop reads `bucket/`, Homebrew `Casks/`, both from any address. No other repository and no token are needed.
- **A script writes all files from the released ones** (`scripts/package_managers.py`), with their SHA-256 sums. They come in with a pull request after a release, like every other change.
- **Nothing is there before the first release with installers.** Files that point to downloads that do not exist would only fail.
- **On a Mac the app brings the command line along,** so there is one cask and no formula. A formula would build some sixty packages from source on every Mac to give the same command.
- **winget's files go to Microsoft's repository by hand,** from the owner's account, as its rules ask for.

**Consequences.** Homebrew's official collection takes only apps that a Mac opens without a warning, so Prohori stays in its own tap, and Homebrew wants its full name. Between a release and the pull request after it, Scoop and Homebrew still install
the version before.

**How it is tested.** winget's own checker accepts the files. The workflow of the app installs and removes the freshly built programs with all three tools on GitHub's machines, from a server on the same machine; `brew audit` and `brew style` look at the
cask.

## ADR-0206: The extension for VS Code asks the program, not the network (step 102, part A)

**Context.** People who read a log in an editor want to know what is wrong in it without a terminal. An extension runs with all rights of the editor, in folders that may come from anybody.

**Decision.**

- **It runs `prohori` on the PC** and makes no network call itself. What it can say is what the command line says, in the words of the pages.
- **No shell, and a folder of its own.** The words are a list; the program does not run in the user's project, so a `.env` or a file named `prohori` there has no say. A Prohori inside the project's own environment is used only if the user
  trusts the folder. Where the program is and whether it may go online can be set for the PC only, not by a folder.
- **Text of a log is shown as text,** never as a link, a picture or a command.
- **The lines come from the log itself:** what `prohori parse` keeps of an entry is looked up in the open file. Logs that are one large document give findings without lines; they are in the list all the same.
- **One shared part** (`extensions/shared`) holds the verdict, the addresses and the texts for this extension and the one for browsers. The texts are in files, so a translation is a file.
- **Few tools:** TypeScript, esbuild and Microsoft's own packages for testing and packing. The tests of the logic run in Node itself.

**Consequences.** Prohori has to be on the PC. The extension shows the command that installs it and runs it only after a yes. A log is read twice, for the findings and for the lines; logs above 100 MB are left to the app.

**How it was tested.** The logic with tests, the whole in a real VS Code with the real program: the sample, its marks, an address, an explanation.

## ADR-0207: The browser extension sees only what it is asked about (step 102, part B)

**Context.** Most browser extensions that check links read every page. That is what makes them dangerous when they are sold or taken over.

**Decision.**

- **No access to pages.** It has a menu entry and a card. What somebody marked or clicked comes from the browser with the click. So it cannot warn on its own before a link is opened; it answers when asked, and then shows a sign on its icon.
- **One address:** `127.0.0.1:8737`. The extension's own rules let it reach no other, and it holds no code from elsewhere.
- **Connected by six digits** (ADR-0192). The token is bound to the extension's origin.
- **The link goes in the body** of `POST /api/v1/link`, so it stands in no address and no record of addresses. Prohori does not open it.
- **One code for Chromium and Firefox,** two manifests. Answers become text on the page, never HTML.

**Consequences.** Another program on port 8737 would be asked, and would get what somebody checks, since the extension cannot tell who answers there; the token it would get opens only the lookups. Chrome's own shop costs a fee, so Chrome and
Edge load the unpacked folder until Prohori is in Edge's free shop.

**How it was tested.** The logic in Node; the whole in a real Chromium with the real `prohori ui`: first page, code, address with incidents, links, no Prohori. axe finds nothing on any of these pages, also in the dark and at 320 pixels.
Firefox's own checker (`web-ext`) had no complaint on 2026-12-27. It was taken out the same day: it
brings in `cheerio`, `domutils` and `css-what` in versions with published weaknesses, and it stops
working with the repaired ones. `test/built/firefox.test.ts` looks for the same kinds of fault in
the built extension, though for fewer of them; Mozilla runs its checker itself when the extension is
handed in. It was not run in a real Firefox.

## ADR-0208: A website made from what is here already (step 103)

**Context.** Somebody who hears of Prohori wants to know in a minute what it does, and to see it. The README and thirty documents answer that for people who read such things.

**Decision.**

- **GitHub Pages, built with Material for MkDocs** from `website/pages` and `docs/` (`scripts/build_site.py`). The build is strict: a link to nowhere fails it. A document that points into the repository gets the address there.
- **Its own guide in everyday words,** short, apart from the reference.
- **The demo is a recording,** made at each build by the real `prohori demo` with a fixed seed: the reports in frames that can run nothing, and one page that shows an incident step by step from the data. So it cannot show what the program does not
  do. A demo that runs in the browser is not possible: `google-re2` has no build for it.
- **Nothing comes from elsewhere:** no fonts, no counters, no search service, and a rule in every page forbids it.
- **A browser looks at the built site** on a phone's width, light and dark: axe, requests to elsewhere, errors, sideways scrolling.

**Consequences.** Material for MkDocs ends on 2027-05-05. Its successor by the same people, Zensical, reads the same settings but is young; the site uses few extras, so that moving is little work. The theme's search box had no name for a screen
reader; the build gives it one and fails if that part of the theme changes.

**Left to the owner:** Pages has to be switched on once. Until then the site is built and tested, not published.

## ADR-0209: A small library that stays, and a GitHub Action (step 104)

**Context.** Developers want to use Prohori in their own programs and in CI. The package has hundreds of names, made for the command line, and promising to keep them all would stop every improvement.

**Decision.**

- **Six functions, eight types and the version,** all in `prohori` itself (`prohori/library.py`). They keep their meaning until the next major version. A test lists them with their arguments; everything else is internal.
- **They go the way of the command line,** so both give the same answer. What goes wrong is one kind of error with a sentence. `.env` files are not read; `online` is off.
- **`import prohori` loads nothing:** a name is loaded when it is first used, so the command line starts as fast as before.
- **The Action runs the version somebody names,** from the repository at that commit, with what it needs by hash from `uv.lock`, and builds nothing. So there is no input for a version, and nothing to keep in step.
- **It needs no token.** Its settings go through the environment, not into a command. Nothing of a log is printed, since GitHub reads orders from the output; titles go into the summary as text.
- **Redaction is on by default,** since anybody can read the artifacts of a public repository.

**Consequences.** The names are a promise for years. The licence stays: the Action is for noncommercial use, and its guide says so.

**How it was tested.** Every example of the guide and the notebook run as tests on the sample logs. The Action's script is tested with wrong inputs and a log that tries to give orders; a workflow uses the Action itself on Linux, Windows and a Mac.

## ADR-0210: The app is installed where only administrators may change it (step 104, part B)

**Context.** The installer put the app into the user's own folder, so that installing needed no administrator (ADR-0197). But **Turn on protection** and **Update protection** start the service's program from there as administrator. Malware that runs as the user
could exchange it and wait for the next yes. With ADR-0204 that came back at every update.

**Decision.**

- **The app goes into `C:\Program Files\Prohori App`.** Windows asks for an administrator once at each installation or update of the app. This replaces that part of ADR-0197.
- **The installer makes the administrators' group the owner of every file and takes the rights from Program Files again.** The first trial on GitHub showed why: Program Files gives the owner of a file every right to it, and where Windows' question about administrators is switched off, the owner is the user who installed. With the question on, as on ordinary PCs, the group is the owner from the start.
- **Not into `C:\Program Files\Prohori`:** that is the folder of the installed service, which deletes every other build in it.
- **The search path of the PC, not of the user,** if somebody wants the command in the terminal. If it cannot be read it is not written, and without anything of ours in it, it is left alone.
- **Settings are not deleted by the remover.** Whoever gives the administrator's password may be somebody else, and their folder would be the one that is emptied. The guide says where the settings lie.
- **An unpacked archive and Scoop stay possible.** The app tries whether it may write beside itself, and says before the administrator's question that others may, too.

**Consequences.** People without an administrator's password cannot install the app; they can unpack the archive and check logs with it. winget installs for the whole PC.

**How it was tested.** The warning, with a folder that can be written to and one that cannot. On GitHub's Windows machine the rights of the installed folders are read, and the path of the PC has to be the same after removing the app as before.

## ADR-0211: The website is made for visitors, and names everything (step 104, part C)

**Context.** The first website (ADR-0208) looked like a manual, and its first page named a small part of what Prohori does. Somebody who did not read the documents could not know that the rest exists.

**Decision.**

- **The first page asks what somebody needs** and leads there with one click, shows the app, how fast it notices, every feature by its name, the limits, and how to get it.
- **One page lists every feature** in everyday words, with a field to find one. It is made from `scripts/site_features.py`. A test fails when a command of `prohori` is in none of them, so a new command cannot be forgotten.
- **What is not out yet says so.** Each feature names the version it comes with; after the release the page says "Works today" by itself.
- **Numbers come from the program and from `results/`,** never from a sentence somebody wrote.
- **The pictures show a made-up PC.** `scripts/app_on_a_made_up_pc.py` starts the app's pages over a stand-in for the service and an empty home folder; `website/test/pictures.ts` takes the pictures.
- **The search shows the pages for everybody first,** then the documents, and the log of decisions last.
- **Material for MkDocs stays, with a first page of its own.** Search, dark colours and the strict check of links work already. The headings use Hind Siliguri, which the PDF reports have too, since it has Latin and Bangla letters.

**Consequences.** Material for MkDocs gets security updates until May 2027; before that the site has to move to its successor or another builder. The pictures have to be taken again by hand when the app looks different.

**How it was tested.** In a real browser at the width of a phone, in light and dark: no serious problem for people who use a screen reader or a keyboard, nothing loaded from elsewhere, nothing wider than the screen. Every link of the first page and of the list leads to a page and to a place on it that exist.

## ADR-0212: What the last review changed (step 105, part A)

**Context.** Everything since v1.12.0, about 18,000 lines, was written after the last review of security and harm. Before 2.0.0 three readers who had not written it went through the service and the installer, the app and its pages, and the extensions, the Action and the library. They
found nothing critical, and five faults that would have hurt people.

**Decision.** Every finding is fixed or named as a limit. The choices behind the fixes:

- **One program is named in the settings of others:** `prohori`, never the app beside it, and for an AppImage the image itself, since its unpacked folder is gone after each run (`prohori/ownprogram.py`).
- **A file that is judged keeps its name.** Only what the disk cannot take is changed; of a long name the middle goes and not the end.
- **A link is judged by where it leads.** What was marked is its text, which anybody can write. If the text names another site, the card says so.
- **Installing, updating and removing the service hold one lock for the whole PC.** Any program could take the lock's name first; then it goes on without the lock, as before, so nobody can forbid an update that way.
- **After a failed update the old build has to answer** before anybody is told that it is back.
- **A removal without questions takes the protection off,** after letting go of what it holds. Otherwise it would go on with nothing left to answer it.
- **The installer takes one folder only.** With `/DIR` it would change the rights of whatever lies there.
- **A release is checked for its files** (`scripts/release_files.py`), and the website is published only when its version is out.

**Left as limits,** said in [THREAT_MODEL.md](THREAT_MODEL.md): another account on the same PC that gets the cookie of a browser, or that takes the port of the extension while Prohori does not run.

**How it was tested.** Each finding has a test with the case that was wrong. The installer's trial on GitHub removes the app without questions while the service runs, and tries another folder; the browser extension runs in a real Firefox.

## ADR-0213: What the first real use of the app changed (step 105)

**Context.** Every test of the app was green when a person used it for the first time, and the first hour showed what tests had not: a fix that worked looked as if it had not, a choice that decides everything was hidden, and there was no way back
from a page. The tests had always begun with a policy in place and with a checkup made up for them.

**Decision.**

- **After every fix or its undo the service looks again,** also if one of its looks is going on. The app shows what was made and what waits for a restart. An undo that takes effect at a restart excuses exactly one drop of that check later, so it raises no alert, and nothing else does it hide.
- **The three levels are always offered.** A policy somebody wrote is put aside and kept, and the page says so before.
- **The app leads to its own pages.** Where a text names a command that has a page, the app shows the page instead (`coverage.py`).
- **The way back is remembered by the app,** since its window has no bar and its pages run no script.
- **Copies come back in two steps.** Behind the administrator's prompt they are laid out in a folder that only administrators can change and only this user can read; then the app copies them, as the user. So no program can lead a file elsewhere while an
  administrator writes it. The service takes the folder away after six hours.
- **What is deleted is what Prohori wrote,** by its name, and only what the page listed before.
- **The icon beside the clock is written with what Windows has,** without another package. The cross puts the window away only when a person pressed it: Windows' shutdown and the installer are not stood in the way. The app starts with Windows only from a folder that other programs cannot change.
- **Widgets are windows of our own.** Windows' own board takes only signed packages, and a certificate costs money every year.
- **The same version may be another build.** The app compares the program of the service with the one it brought along.

**Consequences.** One small change goes into the inside of the library that draws the windows: it deleted the cookies of all windows with each new one. A test notices when a new version of it looks different.

**How it was tested.** `prohori-desktop --beside-test` does on a real screen what a person does: it puts the window away, brings it back from the icon, adds two widgets and takes one away. It runs in every build for Windows. The rights of the folder for the copies are read
back from Windows on GitHub's machines. The pages were looked at in light, dark and narrow, without a serious problem for people who use a screen reader or a keyboard. Nobody has used the widgets for days yet.

## ADR-0214: Signs that honest programs give are no proof, however many (step 105)

**Context.** The hour of ordinary work at the level `protect` froze two honest programs of GitHub's machine two days before the release; the run before had not. One of them reports to its server at regular times, without a signature. It had also started everything else on
that machine, among it a clean-up that deleted many pictures and a tool that shows what runs. That made three kinds of signs, and three count as an attack. The test was green all the same: it wrote down what was held and did not mind.

**Decision.**

- **Regular reports (PRH-C2-001) are asked about,** at every level. Malware does that, and so do backups, chat and monitoring.
- **A story needs one sign that honest programs do not give** before Prohori holds anything by itself. If the ready-made levels only ask about each of its signs, they only ask about the story.
- **The hour of ordinary work fails when anything is held.** Everything in it is honest.

**Consequences.** A trojan that does nothing but wait for orders is told and asked about, and goes on until somebody answers. With a second, clearer sign it is held at once, as before. A policy file written by an earlier version of a level counts as one of the user's own; choosing the level again renews it.

**How it was tested.** The case as it was, on the made-up PC, and the same with one clear sign, which is still held; then the hour of ordinary work.

## ADR-0215: The same thing is told once (step 105)

**Context.** On the PC where Prohori was made it raised 754 alerts in five hours, 456 of them one and the same: an AI agent deletes many files. What it deleted were the temporary files of tests. Who gets that many alerts stops reading them, and then the one that matters is missed as well.

**Decision.**

- **A repeat is not told again.** The same rule about the very same process, or about the same AI agent with everything it started, is a repeat for an hour. The week, the stories and the widgets count it once. The audit log keeps every one, marked `repeat`, and the policy answers each as before: a
  program that goes on is still stopped.
- **Another process is another matter,** and so is an alert that names no process: nobody knows then whether it is the same.
- **A question opens one window an hour** for each kind of question about programs of one name. The next ones wait in the app.
- **The temporary folder holds nobody's documents.** Deleting there is left out of PRH-WIN-013 and PRH-RANSOM-003. Whatever encrypts files goes for the documents too, and is seen there.

**Consequences.** Of those 754 alerts 77 remain by the first rule alone. Most of the rest came from work on Prohori itself, whose tests do what malware does. An AI agent that starts PowerShell with an encoded command, as some do for every call, is still told once for each where the agent is not recognised as the one behind it.

**How it was tested.** With the alerts of that day, counted again by the new rule, and with a program that deletes a hundred documents a minute for hours on the made-up PC.
