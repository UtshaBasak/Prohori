# Threat model

What Prohori protects, who might attack it, how, and what stops them. Every control named here
exists in the code, with the file it lives in. The residual risks are the ones the other
documents already admit. To report a problem, see [SECURITY.md](../SECURITY.md).

Reviewed for v1.12.0 on 2026-12-25.

## Contents

- [The system](#the-system)
- [Assets](#assets)
- [Trust boundaries](#trust-boundaries)
- [Threats and controls](#threats-and-controls)
- [Residual risks](#residual-risks)
- [Out of scope](#out-of-scope)

## The system

Prohori reads log files (or tails them), parses them into events, runs detection rules and
optional anomaly detectors, groups alerts into scored incidents, optionally enriches IP
addresses with outside services, and writes reports. Optional parts:

- a streaming pipeline (lite mode on one machine, or a Docker stack with a broker, PostgreSQL,
  dbt, Grafana and Airflow);
- flow models trained on public datasets;
- an LLM analyst that gives a redacted incident to a model: Gemini, an OpenAI-compatible server
  or a local Ollama model.

The command line runs as the user who starts it, on that user's machine. The log toolkit changes nothing outside its
own output.

**On a PC** Prohori can also act. A background service (installed on purpose, running as SYSTEM on Windows and as root on
Linux and macOS) watches events and acts only under the policy file or at the user's word; on a Mac it can do little more
than tell. Hooks check what AI coding agents do before it runs. What the service defends against is in
[ENDPOINT.md](ENDPOINT.md#threats-covered); this page is about attacks on Prohori itself.

## Assets

| Asset | Why it matters |
| ------- | ---------------- |
| The analyst's machine | Prohori runs on it with the user's rights |
| Log content | Holds account names, emails and addresses of real people |
| API keys (AbuseIPDB, VirusTotal, MaxMind, Gemini, an OpenAI-compatible server) | Quota and accounts belong to the user |
| Reports and shared outputs | Read by other people, in browsers, editors and spreadsheets |
| Detection results | An analyst acts on them; a hidden or invented finding misleads |
| The enrichment cache and the warehouse | Local copies of third-party data and of events |
| The released package and image | Installed by other people |
| The endpoint service | It runs as SYSTEM or root: whoever controls it controls the PC |
| The policy, the audit log and its key | They decide what Prohori does, and show what it did |

## Trust boundaries

1. **Log input.** Every log line is attacker-controlled: an attacker chooses the request path,
   the user agent and the username they try.
2. **Rule, mapping, model and dataset files.** Supplied by the user, possibly copied from
   elsewhere.
3. **Outside services.** Enrichment providers and LLM servers receive data from Prohori and send
   answers back; the answers are untrusted, a local model's too. An LLM server counts as local
   only at `localhost` or a loopback address; redirects are never followed and another machine
   needs https or `PROHORI_LLM_ALLOW_REMOTE=true` (`llm/endpoint.py`). Downloaded blocklists are untrusted too: fixed
   HTTPS URLs, no redirects, size caps, format and count checks, and a failed or malformed
   download never replaces a stored list (`intel/update.py`).
4. **Notification channels.** `prohori notify` and `--notify` send a redacted summary to a
   webhook, Slack or an SMTP server. The URLs carry tokens and are treated as secrets (read
   only from the environment, never printed; errors name only the host); https or TLS only,
   no redirects, a signed webhook body, Slack messages that cannot mention or link
   (`notify/channels.py`).
5. **Output consumers.** Browsers, Markdown viewers, spreadsheets and terminals render what
   Prohori writes.
6. **The Docker stack's network.** Services talk over a Compose network and publish ports on
   the host.
7. **The supply chain.** Dependencies, container base images, GitHub Actions and the release
   pipeline.
8. **The endpoint service.** Programs of ordinary users talk to a process that runs as SYSTEM (root on Linux and macOS).
9. **AI coding agents.** The guard judges what an agent proposes; the agent may have been misled by what it read.
10. **The pages in the browser.** `prohori ui` answers on a port of this PC, which every account, every program and,
    through the browser, every website can reach.

## Threats and controls

### Malicious log content (boundary 1)

| Threat | Controls |
| -------- | ---------- |
| Resource exhaustion from huge lines or files | Lines capped at 16 KiB (`parsers/base.py`, `MAX_LINE_LENGTH`); streaming parsers that never load a file whole; bounded state in the rule engine and incident builder (`incidents/builder.py`: shared-IP account cap, sign-in history limit) |
| Regular-expression denial of service | Rules match with RE2, linear in the input (`rules/regex_safety.py`) |
| Crashing the parser | Fuzzing with Atheris in CI, Hypothesis property tests, malformed lines counted and skipped, never fatal |
| Terminal escape sequences in output | Control characters stripped from every parsed value (`parsers.sanitize`) and from model answers (`llm/explain.py`, `clean_answer`) |
| Timestamps in the future to hide or reorder events | Events too far after the reference time are rejected (`rules/engine.py`, `max_future`); lateness window for out-of-order events |
| Instructions to an LLM hidden in logs | See [the LLM analyst](#the-llm-analyst-boundaries-1-and-3) below |
| Evading detection | Not prevented; see [Residual risks](#residual-risks) |

### Untrusted files from the user (boundary 2)

| Threat | Controls |
| -------- | ---------- |
| Code execution from YAML rules or mappings | `yaml.safe_load` only; rule files capped at 128 KiB and one document (`rules/loader.py`); rules validated before they run |
| Code execution from model files | Since 1.1 models are skops files, read without pickle into allowlisted types only; 1.0 joblib (pickle) files load through an unpickler limited to the classes a model needs (`ml/safety.py`). Loading checks the SHA-256 sidecar, an optional out-of-band `--sha256` and the library versions; the docs say to load only models you trained ([MODEL_CARD.md](MODEL_CARD.md)) |
| Tampered datasets | The download script pins and checks the size and SHA-256 of the CIC-IDS-2017 archive it fetches, and `verify` checks the pinned UNSW-NB15 files (`scripts/download_datasets.py`); training does not re-check hashes. Datasets are never committed or fetched at import time |
| Path traversal in outputs | Outputs are written only under the directory given; report file names are built from incident ids, not log content |
| A suppressions file that hides an attack (a careless `*` entry, or one written by someone who should not) | Loaded like a rule file (safe YAML, limits) and refused whole on any error; every entry needs a reason, an owner and an expiry date, and `*` needs field matchers. An entry only silences alerts whose every event matches it, never another alert in the same incident; suppressed alerts are still written, counted per entry in every output and stored in the warehouse, and expired entries warn on every run (ADR-0043). Who may edit the file is the deployment's decision: keep it under review like the rules |

### Outside services (boundary 3)

| Threat | Controls |
| -------- | ---------- |
| Leaking private addresses to third parties | Private, reserved, documentation and translated addresses are never sent (`enrich/` deny list, [ENRICHMENT.md](ENRICHMENT.md)) |
| Hostile or oversized responses | Fixed endpoints, no redirects, timeouts, 1 MiB response cap (`enrich/http.py`); responses parsed into typed fields |
| Key leakage | Keys read from the environment or a git-ignored `.env`; never logged, never in error messages (`enrich/http.py`, `llm/provider.py`), never cached |
| Quota exhaustion or bans | Daily budgets counted before each request, token buckets, bounded retries, provider disabled for the run on quota or auth errors |
| Personal data sent to the LLM provider | Off by default; allow-listed, redacted payload with no event descriptions; a leak check stops sending if a replaced value remains (`llm/payload.py`); a reminder on every free-tier request |

### The LLM analyst (boundaries 1 and 3)

| Threat | Controls |
| -------- | ---------- |
| Prompt injection from log values | Most log text is never sent (event descriptions dropped, usernames pseudonymised); what is sent is fenced with a per-request nonce that log text cannot forge or close (`llm/guard.py`) |
| A manipulated answer citing invented facts or links | Every IP, email, pseudonym, incident, rule and technique id must come from the incident's structured fields or the sources, and links only from attack.mitre.org; otherwise the answer is rejected and the local summary shown (`llm/guard.py`, `validate`) |
| Tool misuse | Three read-only tools, a call limit, argument and result caps (`llm/tools.py`) |
| Measured, not assumed | 31-case evaluation with 8 injection cases ([LLM_ANALYST.md](LLM_ANALYST.md#evaluation)) |

### Output consumers (boundary 5)

| Threat | Controls |
| -------- | ---------- |
| Script injection in HTML reports | Jinja2 autoescaping and a Content-Security-Policy with `default-src 'none'` (`reports/templates/report.html.j2`) |
| Link or markup injection in Markdown | Values escaped, code spans made safe (`reports/render.py`) |
| Spreadsheet formula injection in CSV | Cells starting with `=`, `+`, `-`, `@`, tab or carriage return are prefixed (`reports/render.py`) |
| Personal data in shared reports | `--redact` / `--redact-ips` replace values with keyed pseudonyms and fail closed if any remains (`reports/redact.py`) |

### The Docker stack (boundary 6)

| Threat | Controls |
| -------- | ---------- |
| Access from the network | Every port is published on 127.0.0.1 only (`pipeline/docker-compose.yml`) |
| Other users or containers on the same machine | Since 1.1 Grafana and Airflow need a login and Redpanda accepts only SASL/SCRAM clients, with per-user ACLs; the passwords are generated into git-ignored, owner-only `pipeline/.env` (ADR-0042). Not covered: TLS, and Redpanda's unpublished admin API |
| A compromised stage | Prohori's containers run as a non-root user with memory limits; Grafana reads the warehouse through a read-only role (`pipeline/postgres/warehouse-init.sql`) |
| Tampered images | Every image pinned by digest |

### Supply chain (boundary 7)

| Threat | Controls |
| -------- | ---------- |
| Compromised dependencies | `uv.lock` with hashes; Dependabot; the Airflow image's drivers installed with `--require-hashes` |
| Compromised CI actions | Every action pinned to a full commit SHA (repository policy); zizmor and actionlint; least-privilege workflow permissions |
| Secrets committed | gitleaks in pre-commit and CI, GitHub secret scanning |
| Vulnerable code | CodeQL, OpenSSF Scorecard, strict mypy |
| Tampered releases | PyPI trusted publishing (no stored token) with PyPI attestations, a TestPyPI rehearsal, a signed provenance attestation for the wheel and sdist (from 1.0.1, attached to the GitHub release) and for the container image (`gh attestation verify`) |
| Unknown release contents | CycloneDX SBOMs of the package's dependencies and of the image, attested and attached to each release (from 1.1, ADR-0042) |

### The endpoint service (boundary 8)

| Threat | Controls |
| -------- | ---------- |
| A program sends the service commands | Only SYSTEM, administrators and the user who installed it may connect, never over the network; who calls is read from the caller's own token (`endpoint/service/pipe.py`). Commands that act or weaken protection need an elevated caller (`endpoint/service/core.py`, `COMMANDS`) |
| A command points the service at a file of the caller's choice | No request names a file or folder; `contain` names processes by id and start time (`endpoint/service/protocol.py`, `contain.py`). Requests are at most 64 KiB |
| A program pretends to be the service | The client checks that the process behind the pipe is the installed service before it sends anything (`endpoint/service/pipe.py`) |
| A user's files run as administrator | The administrator prompt starts only Prohori's own executable, never the user's Python; it reports back by exit code alone (`endpoint/service/admin.py`). Installed files can only be changed by administrators |
| Prohori is turned against the PC | Observe mode by default; Windows' own programs, Defender and Prohori are never touched; more than 10 actions in a minute stop acting; blocks on the network end by themselves; the undo is written before the action (`endpoint/response/`) |
| A program hides behind Prohori's own work | The service ignores what it does itself. A program counts as its helper only while no other started with the same process number, and only under the same name (until 1.5.0 the number alone was enough, `endpoint/sensors/hub.py`) |
| Files are encrypted or destroyed | Older versions of the folders the policy names lie in a vault that only SYSTEM and administrators can open (`endpoint/vault.py`); decoy files give away a program that changes one file after the other (`endpoint/decoys.py`) |
| A folder is swapped for a link, so that Prohori moves a file with administrator rights to where its owner may not write | Before a file goes into the quarantine or comes back, every folder on the way is checked; behind a link nothing is moved (until 1.7.0 it was, `endpoint/response/actions.py`) |
| A freeze or a block is misused to harm the PC | Playbooks are off until the policy turns them on; routers and DNS servers are never blocked, whatever the policy says; a program is frozen once, so one undo lets it run (`endpoint/response/`) |
| A program reads saved passwords or keys | Windows records who reads the marked files, and the service alerts; browsers are told by where they are installed, not by name (`endpoint/credentials.py`). `prohori credentials find` never shows the key it found (`endpoint/plainkeys.py`) |
| Prohori itself is used to watch the user | It opens neither camera nor microphone and records no picture, sound or key; it reads Windows' own notes of who used them (`endpoint/senses.py`) |
| Somebody in the network gets between the PC and the internet | The router's hardware, the protection of known Wi-Fis and the trusted authorities are compared, without sending anything (`endpoint/service/netwatch.py`) |
| Something is changed below Windows | The firmware's log, the boot programs and the drivers are compared with the last look; read only (`endpoint/service/bootwatch.py`, `driverwatch.py`) |
| A device types or reads the memory | A new keyboard, disk or card is told; a policy can lock the screen, and no keyboard is ever blocked, so that nobody is locked out (`endpoint/service/devicewatch.py`) |
| The service on Linux is used to become root | It runs only code that nobody but root can change, checked at the install and at each start; the kernel tells who asks at its socket; files are moved without following links (`endpoint/service/linux.py`, `endpoint/os/linux.py`) |
| Somebody writes false sign-ins into Linux' journal to have an address blocked | Only entries that root or the system's `sudo` and `su` wrote count (`endpoint/sensors/linux.py`) |
| A program says yes in the user's place when Prohori asks | Questions are answered through the service by an administrator only, yes and no alike; an AI agent is refused; silence never acts (`endpoint/service/core.py`, `endpoint/guard/classify.py`) |
| A false Prohori window asks for a password or a "yes" | Prohori's windows only inform: one button, no answer, and each says that Prohori never asks for a password. Names an attacker chose are one short line without control characters (`endpoint/service/messages.py`) |
| Where the service sends messages is read or changed | `notify.env` lies with the keys, which only administrators read; https with certificate checks and signed bodies; no user name, folder or command line is sent (`endpoint/service/remote.py`) |
| A program changes the policy between the question and the administrator prompt | Only the name of a ready-made level crosses the prompt; the installed service writes the file itself (`endpoint/service/core.py`, `endpoint/policy/templates.py`) |
| Prohori is used to switch off what protects the PC | Windows' own services and tasks are refused by the owner of their file, Defender, the firewall, the event log and Prohori by name; each change is journaled and put back exactly (`endpoint/response/startup.py`) |
| The service, which runs as SYSTEM, is led by a link while it copies the log's state or reads files | The folder is refused when a link leads to it, the file is made new each time, and links are not followed when files are looked at (`endpoint/audit/log.py`, `endpoint/service/scramblewatch.py`) |
| A hostile file or mail attacks the checker that looks into it | Read as bytes in memory with limits on size, depth and number of entries; nothing is written, run or opened; damaged ones are told, never raised; fuzzed in the tests (`endpoint/content/files.py`, `endpoint/content/mails.py`) |
| A device in the network answers in the router's place, or sends the question elsewhere | Only answers from the router Windows uses count, only that address is asked further, no redirect is followed, and document types and entities are refused (`endpoint/router.py`) |
| A program changes the downloaded blocklists in the user's folder | A list only ever adds an alert; no other rule depends on it; size is limited and links are refused (`endpoint/service/listwatch.py`) |
| A check gives away what it asks about | `outdated` names no program in its one request, `password check` sends five characters of a fingerprint, `secrets scan` never shows a value, and none of the first two asks anybody without being told to (`endpoint/holes.py`, `endpoint/leaks.py`) |
| Watching the keyboard becomes the keylogger it warns of | Windows' reports hold no key; Prohori sets no hook and asks only for that one kind of report (`endpoint/keys.py`) |
| A program of the user approves an MCP server's change by itself | The service keeps a fingerprint of what was approved; changing it needs an administrator (`endpoint/service/mcpseals.py`) |
| A link in a home folder leads the service, which is root on Linux, to another file | Each folder on the way is opened from the one before, never through a link; files are replaced in one step with owner and rights kept (`endpoint/os/linux.py`) |
| The service names, freezes or blocks the wrong program because numbers differ | On Linux it opens one connection of its own and compares; in WSL and containers the channel stays off (`endpoint/sensors/linux_network.py`) |
| A path or name becomes a command of the firewall | Groups are named by a fingerprint, comments are checked letter by letter, everything else goes in as JSON (`endpoint/os/cages.py`) |
| Somebody changes the code that runs as root on Linux or a Mac | Every file and folder of the Python environment has to belong to root; checked at the install and at every start (`endpoint/service/linux.py`) |
| A file is swapped while the service looks at it or moves it | It is opened first, without following a link, and judged by its handle; on Windows every folder on the way is held open meanwhile (`endpoint/plainly.py`, `endpoint/os/held.py`) |
| One user takes up what is there for all | Connections, watched folders and entries have a share for each user (`endpoint/service/`) |
| A program holds the audit log open to stop the service | The head and the rotation wait, records go on, a signed checkpoint covers the gap; the lock lies where users cannot open it (`endpoint/audit/log.py`) |
| Many files or long names keep the service from telling something | Records are split by their size, and an alert never waits for its record (`endpoint/audit/fitting.py`) |
| Prohori itself is ended, blinded or loosened | The next start tells that the service was ended, a silent log is told after 30 seconds, and a policy that lets more through is told when it is read (`endpoint/service/selfwatch.py`) |
| A file with the records of a PC gets into wrong hands | Files for `prohori team` are encrypted and signed, and hold code words instead of names (`team/`) |
| Traces are removed | Audit records are chained by hash and signed, with a copy of the latest hash in a second folder; a gap in the heartbeat shows that the service was stopped (`endpoint/audit/`) |

### AI coding agents (boundary 9)

| Threat | Controls |
| -------- | ---------- |
| An agent hides a command in quoting, nested shells or encodings | Commands are parsed and looked into; what cannot be seen into is asked about, and the check never answers "allow" by itself (`endpoint/guard/`) |
| An agent switches the guard off | Turning Prohori off, taking its hook out and rolling back a session are refused to agents; the service alerts when the hook is removed. Only administrators can loosen the installed policy |
| An agent confirms in the user's place | `help-me` acts only after answers at a terminal and Windows' prompt; no option answers for the user (`cli/contain.py`) |
| Something in the project folder stands in for the guard, git or a server | Python starts with `-P`, and programs are looked for in `PATH` only (`endpoint/onpath.py`) |
| A made-up text keeps the guard busy until the agent goes on without it | Its patterns take time in step with the length; a line is judged up to 2,000 commands and the rest is asked about (`endpoint/guard/`) |
| Orders hidden in what an agent reads | Results of outside tools are scanned, and MCP servers run behind a proxy that pins their tools (`endpoint/content/`, `endpoint/mcp/`) |
| Measured, not assumed | A published benchmark with held-out attacks and every miss ([AGENT_BENCHMARK.md](AGENT_BENCHMARK.md)) |

### The pages in the browser (boundary 10)

| Threat | Controls |
| -------- | ---------- |
| Another account of the PC reads your incidents | Every page needs a key, on this PC too. The browser gets it as a ticket that works once, since command lines can be seen by others; it becomes a cookie that ends with the program (`ui/access.py`). See also what is not covered below |
| A website reads them through your browser | The cookie is `SameSite=Strict` and `HttpOnly`, no other origin is allowed, and a request under a name that is not this PC's is refused, which stops a website that points its own name at 127.0.0.1 |
| A log entry becomes part of the page | Everything is cleaned and escaped; the policy allows no script at all, no frame, and no style or picture but Prohori's own |
| The pages change something | Four addresses take something in: they make a code, make and end a token for reading, and take a learner's own answers in the labs. Every other answers reading only, the DuckDB file is opened read-only, and a test walks through them |
| The pages are a way to steer the service | They can send seven commands that only answer; everything else is refused before it is sent (`ui/pc.py`). Whoever is not the installed service is asked nothing |
| Another computer sees what happens on this PC | Those pages answer requests from the PC itself only, also with `--host` |
| A prepared DuckDB file reads other files | Access to files and extensions is switched off before it is opened (`ui/data.py`) |
| Another program takes the port first | On Windows the port is taken for Prohori alone; if it is taken already, the command says so and stops |

| A website or another program asks the lookup API | Every request needs a token, from this PC only. No website's origin is ever allowed; a browser's token counts only for the extension it was given to (`ui/api.py`) |
| Somebody guesses the six digits | A code exists only after a press on the button, for five minutes and five tries, and works once (`ui/tokens.py`) |
| Another local page presses the button | The form carries a value only Prohori's own page can read; a cookie alone is not enough, since ports do not count for cookies |
| The token file is read | It is made for its owner only and holds hashes of the browsers' tokens; `--forget-browsers` ends all at once |
| A lookup tells an outside service what you look at | Offline by default; with `--online` the rules of [outside services](#outside-services-boundary-3) hold |

| A file handed to the desktop app | Read as any other log, with a limit in size; its name is reduced to plain letters before a folder is made of it (`desktop/checks.py`), but a file that is to be judged keeps its own, since the name is judged as well; it is taken from the app's own form only |
| Something makes the app act | A fixed list of things can be done and no other; each is looked up at the service first, comes from the app's own form after a page that explains it, and runs only behind the administrator prompt of the system, in the installed service's own program (`desktop/acts.py`). `prohori ui` cannot do any of it |
| An AI agent uses the app to undo what holds it back | What the app does without an administrator can all be undone; deleting kept files for good and letting a paused agent go on are asked at a terminal only (`desktop/own.py`) |
| Something changes between reading and pressing | The button carries a mark of what was read; if the plan is another one by then, nothing is done |
| The watch over copied addresses becomes a spy itself | Off until switched on, only while the app is open; at most 122 characters are looked at, only a whole address is held, in memory and for two seconds; nothing is written or sent, and what is marked as private is not read (`desktop/copied.py`) |
| Something typed into the app becomes another command | A tool names its command. Values stand behind `--` or behind `--option=`, no shell takes part, and what changes something has to be ticked first (`desktop/running.py`). The program runs in a new folder of its own, so no settings file of another folder is read |
| Keys of services are read | They lie in one file that only the user can read, as the `.env` of the command line does, and are never shown again. A program that runs as the user can read them |
| Somebody exchanges the service's files before **Turn on protection** or **Update protection** starts them as administrator | The installer for Windows puts the app into `C:\Program Files\Prohori App`, which only administrators may change; a test on GitHub's machine reads its rights. An unpacked archive and Scoop's folder can be changed by every program of the user; the app says so before it goes on (`desktop/guardian.py`). The downloaded installer itself can be exchanged before it is opened; its sum and signature of origin can be checked ([APP.md](APP.md#why-does-my-computer-warn-me)). Malware that runs as the user can also show a false question of its own |
| The app asks for updates | Off until switched on; a fixed address, once a day, without anything about the user; the answer is only compared as numbers and never opened by itself (`desktop/updates.py`) |

Not covered:

- **Another account on the same PC that lures your browser to a page of its own.** Browsers give a cookie of 127.0.0.1 to every port of it, so a server of that account could take the cookie of a browser that has Prohori's pages open. The app's own window
  keeps its cookies to itself; this concerns `prohori ui`, and the app only where no window can be opened. On a PC you share, close them when you are done.
- **Another account that takes port 8737 while Prohori does not run.** The browser extension would show its token to that program and believe its answers. **End the connection**, or `prohori ui --forget-browsers`, ends the token.
- With `--host` the pages go through the network unencrypted. A program that runs as you can read what you can read.

## Residual risks

- **An administrator can defeat the service.** Whoever has administrator rights can stop it, change its policy or delete its
  log and key. It reacts within about a second of an event, not before it.
- **The vault is not encrypted,** on purpose (ADR-0187). It protects against a user's programs, not against somebody who takes the disk or is administrator; against a stolen disk, `prohori checkup` recommends Windows' own encryption.
- **The rules about malware, spyware, the network, the start, devices and Linux are new.** They were tried on GitHub's machines and on one PC; how
  often they are wrong elsewhere is not known. A new keyboard, a false Wi-Fi and a firmware update were never tried for real.
- **What was there first counts as known.** A driver, boot program, device or router that was already bad when the service looked for the
  first time is not told.
- **Passwords are read before the alert.** The service sees the first read, it does not prevent it. The firmware's log is believed: a
  firmware that lies about itself is not noticed.
- **The agent guard is not a sandbox.** It reads what an agent proposes. A script the agent runs can still do what the user
  may do, and about half of the held-out attacks of the benchmark still get through.

- **Detection can be evaded.** Slow or widely distributed attacks stay under the thresholds;
  the held-out evaluation measures this ([SIMULATOR.md](SIMULATOR.md)). Anything not in the
  logs is invisible.
- **Old model files.** Models of 1.0 are pickle files. They are read through a restricted loader, and the hash check only
  proves that the file is the one you trained; load none that you did not make.
- **The Docker stack is for one machine.** It has logins since 1.1, but no TLS, and it is bound to localhost; do not expose
  it.
- **Free-tier LLM data use.** On Gemini's free tier, Google may use and review what is sent,
  even redacted.
- **Injected claims made with real values.** An answer such as "no action needed" names no
  unknown value and passes the checks; the scripted adversary in the evaluation shows it.
- **Third-party data is evidence, not proof.** Reputation and geolocation can be wrong or stale.
- **The evaluation is synthetic**, and written by the rules' author.

## Out of scope

- Attackers who already control the analyst's machine or account.
- Denial of service against the outside services themselves.
- Making Prohori safe to expose as a network service: it is not one. `prohori ui --host` is for a network you trust.
