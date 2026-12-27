# Prohori from Python

Everything Prohori does with a log you can do in your own program. Install it with `pip install prohori`; the functions
below come with the version after 1.12.0.

## In five lines

```python
import prohori

found = prohori.check_log("samples/logs/account-takeover.jsonl")
for incident in found.incidents:
    print(incident.severity.value, incident.title)
```

```text
critical Successful sign-in after many failures from one IP and 3 related alerts
```

Nothing is sent anywhere. Only a call with `online=True` asks the services you have set up, and private addresses are
never sent.

## What you can use

| Name | What it does |
| ---- | ------------ |
| `check_log(path)` | Reads a log, looks for attacks, and gives a `LogCheck` with the incidents, the worst first |
| `read_log(path)` | The entries of a log as `Event`, one after another, whatever kind of log it is |
| `load_rules(*paths)` | The built-in rules, and your own from files or folders |
| `find_alerts(events, rules)` | Looks for attacks in entries from anywhere, and gives each `Alert` as it is found |
| `look_up(address)` | What is known about an IP address, as an `EnrichmentReport` |
| `make_report(incident, format)` | A report as bytes: `html`, `md`, `json`, `csv` or `pdf` |
| `ProhoriError` | What goes wrong, in a sentence. It is a `ValueError` |

`Event`, `Alert`, `Incident`, `Severity` and `Confidence` are described in the [schema](SCHEMA.md).

## Your own rules

```python
import prohori

rules = prohori.load_rules()  # add paths of your own: load_rules("my-rules/")
events = prohori.read_log("samples/logs/auth.log")
for alert in prohori.find_alerts(events, rules):
    print(alert.severity.value, alert.title, dict(alert.entities))
```

How to write one is in [RULES.md](RULES.md).

## Reports, and nothing personal in them

```python
from pathlib import Path
import tempfile

import prohori

found = prohori.check_log("samples/logs/account-takeover.jsonl")
folder = Path(tempfile.mkdtemp())
for incident in found.incidents:
    report = prohori.make_report(incident, "html", redact=True, redact_ips=True)
    (folder / f"{incident.id}.html").write_bytes(report)
```

If something personal would be left in a redacted report, there is no report but a `ProhoriError`.

## An address

```python
import prohori

known = prohori.look_up("203.0.113.7")
for source in known.indicator.enrichment:
    print(source.provider, source.data.get("abuse_score"))
```

## What stays and what does not

The names in `prohori.__all__` keep their meaning until the next major version, and a test watches over them. New names,
new arguments with a default, and new fields may come at any time. Everything else, such as `prohori.rules.engine`, is
the inside of Prohori and may change with every version.

A [notebook](../notebooks/use-prohori-from-python.ipynb) shows the same with the sample logs.

Prohori is under the [PolyForm Strict licence](../LICENSE): free for personal and other noncommercial use, and your
program may use it, but may not contain a changed copy of it.
