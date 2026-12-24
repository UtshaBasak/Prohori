# Notifications

`prohori notify` sends incidents where analysts work: a signed JSON webhook, Slack or email.
`prohori triage --notify` and the lite pipeline (`prohori pipeline replay|tail|run --notify`) send
each incident as it is built. Nothing is sent unless a channel is configured.

```bash
export PROHORI_NOTIFY_SLACK_URL=https://hooks.slack.com/services/...   # or put it in .env
prohori notify samples/incidents/INC-50346218c2074354.json --dry-run   # what would be sent
prohori notify samples/incidents/INC-50346218c2074354.json             # send it
prohori triage auth.log --year 2026 --notify                           # triage and notify
```

## Contents

- [What is sent](#what-is-sent)
- [Channels](#channels)
- [Settings](#settings)
- [Once per incident, and rate limits](#once-per-incident-and-rate-limits)
- [Failures and retries](#failures-and-retries)
- [Commands](#commands)
- [Checking the webhook signature](#checking-the-webhook-signature)
- [From the service on your PC](#from-the-service-on-your-pc)
- [Limitations](#limitations)

## What is sent

A short summary, built from an allow-list of incident fields:

| Sent | Not sent |
| ------ | ---------- |
| Id, title, severity, score, confidence, first and last time | The timeline: its descriptions carry request paths, user agents and other text an attacker controls |
| The generated summary and the main score factors | Enrichment data |
| The rules that fired and the ATT&CK techniques | Event ids, input file names and hashes |
| Up to five recommended actions | |

- **Redacted by default.** Account names, ids, email hashes and email addresses become keyed
  pseudonyms such as `[user:3f2a9c1e07]`, as with `prohori report --redact`. The key is random for
  each run, so an account keeps one pseudonym within a run and cannot be traced across runs. IP
  addresses are kept, since they are usually the evidence. `PROHORI_NOTIFY_REDACT=all` also
  replaces them; `none` sends values as logged.
- **Fail closed.** If an original value would remain, nothing is sent for that incident, and
  `prohori notify` exits 1.
- **Severity.** Only incidents at or above `PROHORI_NOTIFY_MIN_SEVERITY` (default `high`) are
  sent; `--min-severity` overrides it for one run.
- **Check first.** `--dry-run` prints exactly what each channel would receive and sends nothing.

## Channels

| Channel | Setting | What it gets |
| --------- | --------- | -------------- |
| `webhook` | `PROHORI_NOTIFY_WEBHOOK_URL` and `PROHORI_NOTIFY_WEBHOOK_SECRET` | `POST` of a JSON document (`format: prohori.notification/1`), signed |
| `slack` | `PROHORI_NOTIFY_SLACK_URL` | A plain-text message through a Slack incoming webhook |
| `email` | `PROHORI_NOTIFY_SMTP_HOST`, `PROHORI_NOTIFY_EMAIL_FROM`, `PROHORI_NOTIFY_EMAIL_TO` | A plain-text email over TLS |

Every configured channel is used unless `--channel` names some.

- **Webhook.** The body is serialised once and signed: `X-Prohori-Signature: t=<unix
  time>,v1=<hex>`, where `<hex>` is HMAC-SHA256 of `<t>.<body>` with the secret
  ([how to check it](#checking-the-webhook-signature)). `X-Prohori-Delivery` is a random id that
  stays the same across retries, so the receiver can drop a duplicate. The secret must be at
  least 32 characters; unsigned delivery is not offered.
- **Slack.** Only `https://hooks.slack.com/services/...` URLs are accepted. The message is a
  `plain_text` block, so nothing in an incident can format text, make a link or mention
  `@channel`; the notification preview escapes `<`, `>` and `&`. Link previews are turned off, so
  Slack never fetches an address an attacker put in a title. Messages are cut at 3,000
  characters.
- **Email.** Implicit TLS on port 465 (`PROHORI_NOTIFY_SMTP_TLS=ssl`, the default) or STARTTLS on
  port 587 (`starttls`), with certificate checks. A server that does not offer STARTTLS is
  refused before any login; plain SMTP is not offered. The subject is one line, so an incident
  title cannot add a header.
- **HTTP rules.** https only, no user name or password in the URL, and redirects are never
  followed. The URL is a secret (it holds the Slack token or the receiver's key), so messages
  name only its host: `webhook (hooks.example.com)`.

## Settings

Settings come from the environment or `.env` (the environment wins), never from command-line
flags, which other users of the machine could see. See `.env.example`.

| Variable | Default | Meaning |
| ---------- | --------- | --------- |
| `PROHORI_NOTIFY_WEBHOOK_URL` | | https URL that receives the JSON document |
| `PROHORI_NOTIFY_WEBHOOK_SECRET` | | Signing key, at least 32 characters |
| `PROHORI_NOTIFY_SLACK_URL` | | Slack incoming-webhook URL |
| `PROHORI_NOTIFY_SMTP_HOST` | | SMTP server |
| `PROHORI_NOTIFY_SMTP_PORT` | 465 (`ssl`), 587 (`starttls`) | SMTP port |
| `PROHORI_NOTIFY_SMTP_TLS` | `ssl` | `ssl` or `starttls` |
| `PROHORI_NOTIFY_SMTP_USER` | | Login (optional) |
| `PROHORI_NOTIFY_SMTP_PASSWORD` | | Password (optional) |
| `PROHORI_NOTIFY_EMAIL_FROM` | | Sender address |
| `PROHORI_NOTIFY_EMAIL_TO` | | Recipients, separated by commas |
| `PROHORI_NOTIFY_MIN_SEVERITY` | `high` | `low`, `medium`, `high` or `critical` |
| `PROHORI_NOTIFY_REDACT` | `accounts` | `accounts`, `all` (accounts and IP addresses) or `none` |
| `PROHORI_NOTIFY_MAX_PER_HOUR` | 20 | Notifications per channel per hour |
| `PROHORI_NOTIFY_TIMEOUT` | 10 | Seconds for one delivery attempt |
| `PROHORI_NOTIFY_CA_FILE` | | PEM file of an authority of your own, trusted besides the usual ones (webhook, SMTP) |
| `PROHORI_NOTIFY_LABEL` | | A name for this PC in messages of the service, up to 60 characters |
| `PROHORI_NOTIFY_STATE` | `notify.sqlite3` in the cache folder | Record of sent notifications |

## Once per incident, and rate limits

A small SQLite file records which incident went to which channel, and when. An incident is sent
to a channel once: running `notify` or `triage --notify` again, or restarting the pipeline (which
rebuilds the same incidents with the same ids), skips it as `already sent`. `--again` sends it
anyway. An entry is written only after a successful delivery, so a failed one is tried again
next time.

The file is the cache folder's `notify.sqlite3`, or, for the pipeline, `notify.sqlite3` in its
`--state` folder. `PROHORI_NOTIFY_STATE` overrides both.

The same file holds the hourly limit: once `PROHORI_NOTIFY_MAX_PER_HOUR` notifications went to a
channel in the last hour, further incidents are skipped (`over 20 per hour`) and reported, not
queued.

## Failures and retries

Each delivery is tried at most three times: again after a connection error, a timeout, HTTP 429
or 5xx, or a temporary SMTP error (4xx), waiting 1 and then 3 seconds, or as long as
`Retry-After` asks, up to 15 seconds. Other HTTP statuses, redirects, permanent SMTP errors (5xx)
and refused logins fail at once. A delivery can therefore take up to about three timeouts plus 18
seconds.

Every result is printed on stderr, one line per incident and channel:

```text
notify INC-50346218c2074354 webhook: sent
notify INC-50346218c2074354 slack: skipped: already sent
notify INC-50346218c2074354 email: failed: email (smtp.example.com:465, 1 recipient(s)): the login was refused
```

## Commands

```bash
prohori notify INCIDENT [--incident ID] [--channel webhook|slack|email]... [--min-severity LEVEL]
               [--dry-run] [--again] [--env-file PATH]
```

`INCIDENT` is an incident JSON file, a JSON array or the JSON Lines of `prohori incidents -f
json`; every incident in it is sent unless `--incident` picks one. Exit codes: `0` every delivery
sent or skipped, `1` a delivery failed or redaction could not remove every personal value
(nothing is sent for that incident), `2` invalid usage, input or settings (including no channel
configured).

`--notify` on `prohori triage` and `prohori pipeline replay|tail|run` checks the settings before
any work (exit 2 if they are missing). A failed notification is reported on stderr and does not
change the command's exit code. In the pipeline, the incidents stage publishes each incident
first and then notifies; an error while notifying is counted as `notify_errors` in the stage's
metrics and never stops the pipeline. `pipeline run --notify` notifies only in the `incidents`
stage (or `all`).

## Checking the webhook signature

```python
import hashlib, hmac, time


def verify(body: bytes, header: str, secret: bytes, max_age: int = 300) -> bool:
    fields = dict(part.split("=", 1) for part in header.split(","))
    timestamp = int(fields["t"])
    expected = hmac.new(secret, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    fresh = abs(time.time() - timestamp) <= max_age
    return fresh and hmac.compare_digest(expected, fields["v1"])
```

Verify the raw request body before parsing it.

## From the service on your PC

The [background service](ENDPOINT.md#the-service) sends the messages it also [shows on the screen](ENDPOINT.md#messages-on-your-screen): what it froze or
blocked, what it asks, and alerts. That is for somebody who looks after another person's PC, or is away from their own.

1. Write a file `notify.env` with the [settings](#settings) above, for example:

   ```text
   PROHORI_NOTIFY_SLACK_URL=https://hooks.slack.com/services/...
   PROHORI_NOTIFY_LABEL=Shop counter
   ```

2. Put it where only administrators can read it, from a terminal opened as administrator, and have the service read it:

   ```powershell
   Copy-Item notify.env C:\ProgramData\Prohori\keys\notify.env
   prohori policy reload
   prohori service test-message
   prohori service status
   ```

   On Linux: `sudo install -m 600 notify.env /var/lib/prohori/keys/notify.env`, and the commands with `sudo`.

3. Delete your own copy: it holds the addresses and passwords.

- **What is sent:** the last part of a program's path, the rule's id, title and severity, the time, and the id to undo or answer with. No user name, folder,
  command line or name of the PC. `PROHORI_NOTIFY_REDACT=all` leaves out addresses too.
- **The webhook** gets `format: prohori.message/1` with a list `messages`, signed as [above](#checking-the-webhook-signature).
- **A flood is summed up:** over `PROHORI_NOTIFY_MAX_PER_HOUR`, or while a channel fails, messages wait up to 24 hours (at most 50) and go together. It tries
  again every 5 minutes. A restart of the service forgets what waits.
- **Turn it off** with `messages: {send: false}` in the policy, or by deleting the file.
- **Only this file counts:** no environment variable and no `.env` elsewhere.

## Limitations

- **The Docker stack does not notify yet.** The compose file does not pass `PROHORI_NOTIFY_*` to
  its incidents container, and the container's cache folder does not outlive it. Use the lite
  pipeline or `triage --notify`.
- **Deliveries are synchronous.** In the pipeline, a slow or unreachable channel holds the
  incidents stage for up to about a minute per incident.
- **Skipped is not queued.** Incidents over the hourly limit are reported and dropped; send them
  later with `prohori notify`.
- **Pseudonyms differ from the reports.** `triage --redact --notify` redacts the report files and
  the notifications with separate random keys, so one account has different pseudonyms in each.
- **A resend counts once.** `--again` replaces the incident's earlier record for that channel, so
  sending the same incident twice within an hour counts as one notification towards the limit.
- **Redaction has the limits of [report redaction](REPORTS.md#redaction).** Titles and summaries
  still describe the attack.
- **Not tested against live services.** Slack, SMTP and webhook delivery are tested with fake
  servers that follow the documented interfaces.
