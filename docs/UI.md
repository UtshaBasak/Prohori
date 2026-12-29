# Pages in the browser

`prohori ui` shows what Prohori found as pages in your browser. They are made on your PC, from files on your PC, and
nothing can be changed there. It is there since 2.0.0 and needs the
extra `ui`: `pipx install "prohori[endpoint,ui]"`.

## Start

```bash
prohori demo                 # made-up attacks, if you have no log at hand
prohori ui prohori-demo
```

Installed from PyPI it will need the extra `ui`, and `pipeline` as well to read a DuckDB file:
`pip install "prohori[ui,pipeline]"`.

Your browser opens by itself, and one line says where the pages are and how to stop them:

```text
Prohori is open in your browser; the link is http://127.0.0.1:8737/open?key=... (Ctrl+C here stops it)
```

Without a name, `prohori ui` takes the folder `triage` here, or else the DuckDB file of `prohori pipeline`. With
nothing to show, the pages say what to do first. The options are in [CLI.md](CLI.md#prohori-ui).

![The overview: how many incidents of each severity, and the most serious ones](images/ui-overview.png)

## What the pages show

| Page | What it is for |
| ------ | ---------------- |
| Overview | How many incidents there are of each severity, and which to look at first |
| Incidents | All of them, the most serious first; search by name, address or rule |
| One incident | **What happened, how sure are we, what to do now** in everyday words, then the whole report, and the report as a file (Markdown, HTML, JSON, CSV or PDF) |
| Alerts | Single signs, the newest first, with the rule and the incident of each |
| Rules | What Prohori looks for: each built-in rule, its honest causes and what to do |

![An incident, beginning with what happened, how sure Prohori is and what to do now](images/ui-incident.png)

**Learn** has [16 short labs](LEARN.md) on made-up data, with hints and points.

![A lab: the story, a mail and the first question](images/ui-lab.png)

**Help** has what to do when you think you were hacked, step by step from public guidance, in English and Bangla, and
explains the words of the pages.

**This PC** shows what the [Prohori service](ENDPOINT.md) sees and does, if it runs (from PyPI this needs the extra
`endpoint` too):

| Page | What it is for |
| ------ | ---------------- |
| Protection | Whether Prohori watches this PC, what waits for your answer, what is wrong, the last seven days in short, and what it cannot see |
| What happened | Alerts that belong together as one story, in everyday words, with the programs, files, settings and connections it reached |
| What Prohori did | Every action, whether it is still in effect, and the command that takes it back |
| Checkup | Which protections of the PC are on, the last time the service looked, and what to do about the others |
| Audit log | Checks now whether anything in Prohori's own log was changed or removed |

![One story of this PC, on a made-up machine](images/ui-story.png)

Answering, undoing and fixing are not done here: the pages name the command for it. They ask the service seven
questions and can send it nothing else.

- The everyday words are put together from the incident. No language model writes them.
- A severity is always a colour, a sign and a word. The pages work with a keyboard, a screen reader and without
  scripts, and follow the light or dark style of your system.
- A triage folder keeps only alerts that belong to an incident. The DuckDB file has all.
- What cannot be read is left out, and the page says how many entries that were.
- The files are read again when they change: load the page again after a new triage.

## Who can read them

- **Only a browser that opened the link.** The link holds a key, made anew at every start. Other people with an
  account on the PC, and websites you visit, get nothing.
- **Only this PC,** unless you use `--host`. Then the pages go through your network unencrypted: do that only in a
  network you trust. The pages about this PC are never shown to another computer.
- **Only while the command runs.** Ctrl+C ends it.

The link is as good as the pages: do not send it to anybody. A browser keeps it in its history, where it is worth
nothing after the command has ended.

Reports you save hold account names and addresses as they were logged. To share them, make them with
`prohori triage --redact` or `prohori report --redact`; the pages then show the redacted ones. The details are in the
[threat model](THREAT_MODEL.md#the-pages-in-the-browser-boundary-10) and in
[ADR-0191](DECISIONS.md#adr-0191-pages-in-the-browser-for-reading-only-step-97).

## Connecting a browser extension

The page **Connect** is for Prohori's browser extension, which comes later, and for programs of your own. Press
**Show a code**, type the six digits into the extension, and the page says "Connected". The code works once, for five
minutes; after five wrong tries it is withdrawn.

What is connected can look up addresses and read the incidents they are part of. It can change nothing, and it only
works while `prohori ui` runs. `prohori ui --forget-browsers` ends every connection.

## The lookup API

For programs on the same PC. Each request needs `Authorization: Bearer TOKEN`; `prohori ui --show-token` prints
yours.

| Address | Answer |
| --------- | -------- |
| `GET /api/v1/status` | The version, and whether lookups may use the network |
| `GET /api/v1/enrich/{ip}` | What `prohori enrich` knows about the address |
| `GET /api/v1/incidents?ip=` | The incidents the address is part of, the most serious 20, each in everyday words |
| `POST /api/v1/link` | `{"url": "https://..."}` as JSON gives which site the link goes to and what is odd about it, as `prohori url check`; it is not opened |
| `POST /api/v1/leave` | Ends the token that asks: how a browser ends its own connection |
| `POST /api/v1/pair` | `{"code": "123456"}` as JSON gives `{"token": "..."}` |

```bash
curl -H "Authorization: Bearer $(prohori ui --show-token)" http://127.0.0.1:8737/api/v1/enrich/203.0.113.7
```

- **Offline unless you say so.** Lookups use the files on your PC. Only `prohori ui --online` lets them ask your
  configured providers, and private and reserved addresses are never sent, as with `prohori enrich`.
- **No website is answered.** An extension is answered only under the origin it was connected with. Every other
  origin gets no permission to read, with or without a token.
- **Other computers are never answered,** also with `--host`.
- Errors are `{"error": "..."}`: 400 not an address, 401 no valid token, 403 not from there, 503 cannot be read now.

Your token and the hashes of the others are in `ui.json` in Prohori's settings folder (`%LOCALAPPDATA%\prohori`, or
`~/.config/prohori`), readable by you only.

## Limits

- The audit log's signatures are not checked: their key is for administrators only. `prohori audit verify`, run as
  administrator, checks them.
- One source at a time; there are no accounts and no comments.
- While a pipeline writes to the DuckDB file, the pages may say that it is in use. Load them again a moment later.
- Rules of your own are listed with their alerts, but have no page.
- English only. Times are those of your PC; inside a full report they are in UTC, and it says so.
