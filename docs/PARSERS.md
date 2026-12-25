# Parsers

Parsers turn raw log lines into [common-schema events](SCHEMA.md). They live in
`prohori.parsers` and share one framework.

| Parser | Registry name | Input | Status |
| -------- | --------------- | ------- | -------- |
| Linux `auth.log` / `secure` | `auth_log` | sshd, sudo and PAM lines from syslog | Available |
| nginx / Apache access logs | `access_log` | Combined or common log format, or a custom pattern | Available |
| App security events | `app_json` | JSON Lines in the documented application format | Available |
| Generic JSON Lines | `generic_json` | Any JSON Lines, with a YAML field-mapping file | Available |
| Suricata EVE | `suricata_eve` | `eve.json`: alert, http, dns, tls, ssh and flow records | Since 1.2 |
| Zeek connections | `zeek_conn` | `conn.log` as tab-separated values with a `#fields` header, or Zeek JSON | Since 1.2 |
| Windows Security events | `windows_security` | Winlogbeat, NXLog or PowerShell JSON, evtx_dump JSON, event XML; native `.evtx` with the `evtx` extra; Sysmon events too | Since 1.2 |
| Sysmon | `sysmon` | The same layouts, Sysmon's channel only | Since 1.2 |
| systemd journal | `journald` | `journalctl -o json` (sshd, sudo and PAM messages) | Since 1.2 |
| AWS CloudTrail | `cloudtrail` | Trail files as CloudTrail writes them to S3 (`{"Records": [...]}`, gzip), Event history (`aws cloudtrail lookup-events`), CloudWatch Logs or EventBridge JSON Lines | Since 1.2 |
| Azure Activity Logs | `azure_activity` | Storage or Event Hubs exports, Log Analytics `AzureActivity` rows | Since 1.3 |
| Google Cloud audit logs | `gcp_audit` | Cloud Audit Logs entries | Since 1.3 |
| Microsoft Entra ID | `entra_id` | Sign-in, audit and risk-detection records: diagnostic-settings exports or Log Analytics rows | Since 1.3 |
| Linux audit log | `auditd` | `audit.log` records (raw or enriched format, `node=` prefixes, inside syslog) | Since 1.3 |

## Command line

```bash
prohori parse samples/logs/auth.log                 # format detected, table output
prohori parse samples/logs/access.log --format json # one event per line (JSON Lines)
cat samples/logs/auth.log | prohori parse - --year 2026
prohori parse samples/logs/payments.jsonl --parser generic_json \
    --mapping samples/mappings/payments.yaml
prohori detect samples/logs/suricata-eve.json        # IDS alerts, web scanning seen on the wire
prohori detect samples/logs/zeek-conn.log --lateness 15m  # port scan, large and long connections
prohori detect samples/logs/windows-security.jsonl   # Windows password guessing, admin group, log cleared
prohori detect Security.evtx                         # native .evtx (pip install "prohori[evtx]")
journalctl -o json -u ssh --since today | prohori detect -
prohori detect samples/logs/aws-cloudtrail.json       # a CloudTrail trail file (S3 layout)
prohori detect 111122223333_CloudTrail_ap-southeast-1_20261024T0300Z_x.json.gz  # gzip as stored
aws cloudtrail lookup-events --max-results 500 | prohori detect -  # the last 90 days, free
```

| Option | Applies to | Meaning |
| -------- | ------------ | --------- |
| `--parser`, `-p` | all | `auto` (default) or a parser name |
| `--format`, `-f` | all | `table` (summary and the first `--limit` events) or `json` (events on standard output as JSON Lines, summary as JSON on standard error) |
| `--year` | `auth_log` | Year of the first line (default: from the file date) |
| `--timezone` | `auth_log`, `windows_security`, `sysmon` | IANA timezone for timestamps without an offset (default `UTC`) |
| `--pattern` | `access_log` | Custom regular expression |
| `--keep-query` | `access_log`, `suricata_eve` | Keep the query string in `http.path` |
| `--mapping` | `generic_json` | YAML field-mapping file |
| `--limit` | `table` | Events to show (default 20; counts always cover the whole input) |

Exit codes: `0` success, `1` no events and at least one malformed line (every line failed),
`2` invalid usage or input (unknown parser, missing file, undetectable format, bad options).

Table output never interprets log content as formatting: cell text is rendered literally.

### Format detection

With `--parser auto`, up to 20 non-blank lines are classified and the most common format wins
(ties go to the first in this order):

1. `suricata_eve`: a JSON object with an `event_type` and a `timestamp` string.
2. `zeek_conn`: a JSON object with `uid`, `conn_state` and the originator address (`id.orig_h`,
   or a nested `id` object); a Zeek header line (`#separator`, `#path conn`, `#fields ts ...`);
   or a tab-separated line that starts with epoch seconds and a connection uid (`C...`).
3. `windows_security`: a JSON object from Winlogbeat (`winlog`), NXLog (`EventID` with
   `SourceName`, `ProviderName` or `Channel`), `Get-WinEvent` (`Id`, `TimeCreated`,
   `ProviderName`) or evtx_dump (`Event.System`), or a line starting `<Event` or `<?xml`.
4. `cloudtrail`: a JSON object with `eventTime`, `eventSource`, `eventName` and `eventVersion`
   or `userIdentity`; an Event history item (`CloudTrailEvent`); or an EventBridge event whose
   `detail-type` ends in "via CloudTrail". A CloudTrail file in the `{"Records": [...]}` or
   `{"Events": [...]}` layout is recognised when it is opened (see
   [Compressed and CloudTrail files](#compressed-and-cloudtrail-files)).
5. `journald`: a JSON object with `__REALTIME_TIMESTAMP` and `MESSAGE`.
6. `app_json`: a JSON object with a `time` string and an `event` object containing `action`.
7. `generic_json`: any other JSON object. This needs a mapping file, so detection stops with a
   message asking for `--parser generic_json --mapping FILE`.
8. `auth_log`: a syslog line (RFC 3164 or RFC 3339 timestamp, host, program).
9. `access_log`: a combined or common log format line.

Detection is a convenience. Use `--parser` in scripts.

## Framework guarantees

- **Streaming.** Parsers are generators; memory use does not grow with input size.
- **Bounded lines.** Files are read in binary with a per-line limit of 16,384 characters. Longer
  lines are counted as errors without being matched (which also bounds regular-expression work),
  and the remainder of such a line is discarded in chunks rather than loaded into memory.
- **Tolerant.** A malformed line is counted and reported; it never stops the run.
- **Sanitised.** Line endings (`\n` and `\r\n`), ANSI escape sequences, control characters and
  invisible formatting characters (zero-width, bidirectional overrides, byte-order marks) are
  removed before parsing. Tabs become spaces, except for `zeek_conn`, which splits on them and
  sanitises each column instead.
- **Any encoding damage is survivable.** Input is decoded as UTF-8; invalid bytes become `U+FFFD`
  and the line is counted in `decode_errors`.
- **UTF-16 files** (since 1.2): a file that starts with a UTF-16 byte-order mark, as Windows
  PowerShell 5.1 writes with `>` or `Out-File`, is read as UTF-16 by `parse`, `detect`,
  `incidents`, `triage` and `pipeline replay` (not from standard input or by `pipeline tail`).
  The reported SHA-256 and size are the file's as stored.
- **Compressed files** (since 1.2): a gzip file (recognised by its first two bytes, not its
  name) is decompressed as it is read, by the same commands and from standard input. Corrupt or
  truncated compressed data stops the command with exit code 2. The reported SHA-256 and size
  are those of the compressed file.

### Statistics

Every run fills a `ParseStats`. Each line read is counted in exactly one of:

| Counter | Meaning |
| --------- | --------- |
| `events` | Parsed into an event |
| `skipped` | Well-formed but not relevant to this parser (for example a `CRON` line in `auth.log`) |
| `blank` | Empty or whitespace only |
| `errors` | Malformed: no timestamp, invalid date, line too long, and so on |

`decode_errors` counts lines that contained invalid UTF-8 (they may still parse),
`ambiguous_times` counts `auth_log` lines whose local time fell in the hour repeated when daylight
saving time ends (see [Timestamps](#timestamps); `prohori parse` shows it when it is not zero),
and `error_examples` keeps the first ten errors with line numbers and reasons.

### Event ids

Each event id includes the input name and line number (`auth.log:1042`), so two identical lines
in the same second remain two events, and re-parsing the same file gives the same ids.

## `auth_log`

### Supported messages

| Program | Message | `event.action` | Outcome | `event.reason` |
| --------- | --------- | ---------------- | --------- | ---------------- |
| sshd | `Failed <method> for <user> from <ip> port <n>` | `ssh.login.failure` | failure | `bad_password`, `bad_key` or `auth_failed` |
| sshd | `Failed <method> for invalid user <user> from ...` | `ssh.login.failure` | failure | `unknown_user` |
| sshd | `Accepted <method> for <user> from ...` | `ssh.login.success` | success | |
| sshd | `Invalid user <user> from <ip> [port <n>]` | `ssh.invalid_user` | failure | `unknown_user` |
| sshd | `error: maximum authentication attempts exceeded for ...` | `ssh.auth.too_many_failures` | failure | `too_many_failures` or `unknown_user` |
| sshd | `Disconnecting ... : Too many authentication failures` | `ssh.auth.too_many_failures` | failure | as above |
| sshd | `Disconnected from ...`, `Received disconnect from ...`, `Connection closed by ...` | `ssh.disconnect` | unknown | |
| any | `pam_unix(<service>:auth): authentication failure; ...` | `pam.auth.failure` | failure | `auth_failed` |
| any | `pam_unix(<service>:session): session opened/closed for user ...` | `session.opened` / `session.closed` | success | |
| sudo | `<user> : TTY=... ; PWD=... ; USER=... ; COMMAND=...` | `sudo.command` | success | |
| sudo | `<user> : N incorrect password attempts ; ...` | `sudo.auth.failure` | failure | `bad_password` |
| sudo | `<user> : user NOT in sudoers ; ...` | `sudo.denied` | failure | `not_permitted` |

`sshd-session` (OpenSSH 9.8+) is treated as `sshd`. Other programs and unrecognised messages are
counted as `skipped`. Useful details go into `extra`: `pid`, `source_port`, `auth_method`,
`pam_service`, `by_user`, `target_user`, `command`, `tty`, `cwd`, `attempts`.

### Untrusted usernames

sshd writes attacker-chosen usernames verbatim, including spaces and text such as
`x from 192.0.2.1 port 1`. The parser takes the address and port that sshd appends **last**, so a
crafted username cannot change `source.ip`. When sshd logs a host name instead of an address
(`UseDNS yes`), `source.ip` is empty and the name is kept in `extra.source_host` as logged.
Since 1.1 a valid fully qualified name is also put in `source.host`, in lower case and without a
trailing dot, so the SSH and sign-in rules can group by it; a placeholder such as `UNKNOWN` is
not a host name and stays only in `extra`. The other parsers do the same for a name in the
address field.
IPv4-mapped IPv6 addresses (`::ffff:203.0.113.7`) are stored as IPv4.

### Timestamps

Two syslog header formats are accepted:

| Format | Example | Year | Timezone |
| -------- | --------- | ------ | ---------- |
| RFC 3164 (traditional) | `Oct 24 13:50:12 web01 sshd[1]: ...` | Not in the line | Not in the line |
| RFC 3339 (rsyslog high precision, default on recent distributions) | `2026-10-24T13:50:12.345678+06:00 web01 sshd[1]: ...` | In the line | In the line |

For RFC 3164 lines:

- **Timezone:** the `timezone` option (an IANA name such as `Asia/Dhaka`, default `UTC`).
- **The repeated hour.** When daylight saving time ends, an hour of local times happens twice
  (01:00 to 01:59 in America/New_York on the first Sunday of November). Such a time is read as
  its first occurrence, unless that would put it more than ten minutes before the previous line;
  then it is the second occurrence. A log that runs through the repeated hour therefore keeps
  moving forward, and the rule engine does not drop its second half as late (since 1.1;
  `samples/logs/auth-dst.log` is an example). The same applies to RFC 3339 lines without an
  offset. Lines are counted in `ambiguous_times`. A time skipped when the clocks go forward
  keeps the offset from before the change.
- **Year:** the `year` option is the year of the **first** line. Without it, the year is
  inferred from a reference time: the file's modification time for `parse_file`, otherwise the
  current time. The first line is assumed to be no later than one day after the reference time,
  so a file written on 3 January that starts on 30 December is dated correctly.
- **New Year rollover:** when the month goes back by six or more (December to January), the year
  advances. A line that jumps forward by six or more months (a late December line after January
  lines) is dated in the previous year without changing the running year.

Invalid dates (for example `Feb 29` in a non-leap year) are counted as errors.

### Limitations

- Year inference is a heuristic. A file whose first line is more than a year older than its
  modification time is dated a year late; pass `year` explicitly for archived logs.
- Logs that span more than one New Year without lines in December or January are not detected
  as rolling over.
- Only the sshd, sudo and `pam_unix` messages listed above produce events.
- Throughput and memory on logs of a million lines are measured in
  [PERFORMANCE.md](PERFORMANCE.md).
- In the repeated daylight-saving hour, the choice between the two occurrences depends on the
  previous line. A log whose first line falls in the second occurrence, or that is silent for
  the whole first occurrence, is read as the first; and a line more than ten minutes out of
  order inside the repeated hour is read as the second. Use `--timezone UTC` for hosts that log
  in UTC.
- The choice depends on the previous line, and the event id contains the timestamp. If the
  streaming pipeline's normaliser restarts in the middle of the repeated hour with a batch not
  yet committed, a redelivered line is read without the line before it, can land in the other
  occurrence and is then stored as a second event. The window is one hour a year and needs a
  restart inside it.

### Example

```python
from pathlib import Path

from prohori.parsers import ParseStats, get_parser

parser = get_parser("auth_log", timezone="Asia/Dhaka")
stats = ParseStats()
for event in parser.parse_file(Path("samples/logs/auth.log"), stats=stats):
    print(event.timestamp, event.event.action, event.source.ip, event.user.name)
print(stats.as_dict())
```

## `access_log`

Every line becomes a `web.request` event in category `web`; the outcome is `failure` for
status 400 and above, `success` otherwise.

| Source | Field |
| -------- | ------- |
| Remote address | `source.ip`; a host name goes to `source.host` (and as logged to `extra.source_host`) |
| Authenticated user (`-` means none) | `user.name` |
| `[24/Oct/2026:13:50:12 +0600]` | `timestamp` (converted to UTC; month names are parsed independently of the locale) |
| Request line `GET /path?query HTTP/1.1` | `http.method`, `http.path`, `extra.query`, `extra.protocol` |
| Status, bytes (`-` means none) | `http.status`, `http.bytes` |
| Referer, user agent | `extra.referer`, `user_agent` |

- **Query strings** are removed from `http.path` and kept in `extra.query`, so paths group cleanly
  while injection rules can still inspect the query. `--keep-query` keeps them in the path.
- **Unparseable request lines** (for example a TLS handshake sent to a plain-HTTP port) leave
  method and path empty and keep the request text in `extra.request` as written, escapes and
  all (`\x16\x03...`).
- **Escapes** written by nginx (`\x22`) and Apache (`\"`) are decoded in the request, referer
  and user agent. Control characters an escape decodes to (`\x1B`) are removed again, as are
  those decoded from JSON escapes (`\u001b`) by the JSON parsers, so no log value can reach a
  terminal as an escape sequence.
- **Custom formats:** pass a regular expression with named groups `ip`, `time`, `status`, and
  either `request` or `method` and `path`; `user`, `bytes`, `referer`, `agent`, `host` and
  `protocol` are optional.
- Fields after the user agent (for example `$http_x_forwarded_for` or timings) are ignored by
  the default pattern.

## `app_json`

Parses application security events, one JSON object per line:

```json
{"time": "2026-10-24T13:50:12.345Z", "log_type": "security",
 "event": {"action": "auth.signin.failure", "category": "authentication",
           "outcome": "failure", "severity": "low", "reason": "bad_password"},
 "request_id": "9f3c0a", "source": {"ip": "203.0.113.7"}, "user_agent": "Mozilla/5.0",
 "client": "web", "http": {"method": "POST", "route": "/api/auth/signin"},
 "user": {"id": "665f1c", "email_hash": "3a91d0"}}
```

- `time` must be ISO 8601 **with** a timezone (`Z` or an offset).
- Records with a `log_type` other than `security` are skipped; records without `log_type` are
  accepted.
- `http.route` (or `http.path`) becomes `http.path`.
- If `event.category` is missing or not a schema category, it is derived from the action prefix:

| Prefix | Category |
| -------- | ---------- |
| `auth.` | `authentication` |
| `session.` | `session` |
| `account.` | `account` |
| `authz.` | `authorization` |
| `ratelimit.`, `turnstile.`, `upload.` | `abuse` |
| `admin.` | `admin` |

- Invalid JSON, non-object records, deeply nested input, missing `time` or `event.action`, and
  values that do not fit the schema are counted as errors.

## `generic_json`

Maps any JSON Lines layout onto the schema with a YAML file (loaded with `yaml.safe_load`,
at most 64 KiB):

```yaml
log_source: payments-api
timestamp:
  field: ts                     # dotted path in each record
  format: "%Y-%m-%d %H:%M:%S"   # iso8601 (default), epoch, epoch_ms or a strptime pattern
  timezone: Asia/Dhaka          # used when the timestamp has no offset
fields:                         # schema field: dotted path in the record
  event.action: kind
  event.outcome: result
  source.ip: client.addr
  user.name: actor
constants:                      # schema field: fixed value
  event.category: authentication
values:                         # optional value translation per schema field
  event.outcome: {ok: success, denied: failure}
extra:                          # extra key: dotted path in the record (scalars only)
  merchant: merchant.id
```

- `event.action` and `event.category` must come from `fields` or `constants`.
- Targets must be schema fields; `id`, `timestamp`, `log_source` and `raw` are set by the parser.
- Mapped values must still satisfy the schema (for example `event.action` must be a dotted
  lower-case name); use `values` to translate.
- The mapping file is validated when the parser is created, so mistakes fail before any input is
  read.

## `suricata_eve`

Parses Suricata's EVE JSON output (`eve.json`), one record per line. The layout follows the
**Suricata 7.0** EVE documentation, plus the one change **Suricata 8.0** made to these record
types: DNS logging version 3, which lists the question in a `queries` array (version 2's
top-level `rrname` and `rrtype` are read too). The samples were written by hand from the
documentation, not copied from real traffic.

| `event_type` | `event.action` | `event.category` | What is kept |
| ------------ | -------------- | ---------------- | ------------ |
| `alert` | `ids.alert` | `network` | `event.severity` from the signature's severity (below); the signature in `event.reason` and `extra.signature`, with `extra.signature_id`, `extra.signature_rev`, `extra.alert_gid`, `extra.alert_category`, `extra.alert_action` (`allowed` or `blocked`) and `extra.alert_severity`; from the signature metadata `extra.mitre_technique_id`, `extra.mitre_tactic_id` and `extra.signature_severity`. HTTP details when the record has them |
| `http` | `web.request` | `web` | As `access_log`: `http.method`, `http.path` (query in `extra.query`), `http.status`, `http.bytes`, `user_agent`, `extra.http_host`, `extra.protocol`, `extra.referer`, `extra.content_type`. Outcome `failure` for status 400 and above |
| `dns` | `network.dns` | `network` | `dns.question` (as logged), `extra.dns_type`, `extra.dns_rcode`, `extra.dns_message` (`query`, `answer`, ...) |
| `tls` | `network.tls` | `network` | `destination.domain`, `extra.tls_sni`, `extra.tls_version`, `extra.tls_subject`, `extra.tls_issuer`, `extra.ja3_hash`, `extra.ja3s_hash` |
| `ssh` | `network.ssh` | `network` | `extra.ssh_client_software`, `extra.ssh_server_software`, `extra.ssh_client_protocol`, `extra.ssh_server_protocol` |
| `flow` | `network.flow` | `network` | The connection fields below, plus `extra.flow_state` and `extra.flow_reason` |

Other record types (`stats`, `fileinfo`, `anomaly`, `netflow`, `smb`, ...) are counted as
skipped.

- **Severity.** Suricata's alert severity runs the other way round: 1 is the most severe.
  1 becomes `high`, 2 `medium`, and 3 or above (or none) `low`. `critical` is never set on
  events; it is reserved for Prohori's own alerts and incidents.
- **Times.** `timestamp` must carry an offset (`+0000` without a colon is accepted, as Suricata
  writes it). A `flow` record is dated at its last packet (`flow.end`), because Suricata writes
  it when the flow ends; `extra.start_time` keeps `flow.start`, and `extra.duration` is the time
  between them (or `flow.age` when they are missing).
- **Run with a longer `--lateness`.** Suricata writes a flow record only when the flow times
  out, a while after its last packet (`flow-timeouts` in `suricata.yaml`; for an idle
  established TCP connection the shipped configuration waits minutes). Records of other types
  are written as packets arrive, so in one `eve.json` a flow record can be dated further back
  than the default 5-minute `--lateness` allows, and is then dropped and counted as late. Use a
  lateness above the sensor's longest flow timeout, for example `--lateness 15m`.
- **Web rules apply.** `http` records become `web.request` events like access-log lines, so the
  web rules (PRH-WEB-001 to PRH-WEB-004) work on what Suricata saw on the wire, for any web
  server behind it. `--keep-query` works as for `access_log`.
- **Long lines.** Alerts with `payload` or `packet` logging turned on can exceed the
  16,384-character line limit and are then counted as errors. Turn those options off for the
  file Prohori reads; the rules use the signature and the addresses.
- `src_ip` and `dest_ip` must be valid addresses, ports 0-65535 and counts non-negative whole
  numbers; flows longer than a year are rejected as corrupt. Anything else is counted as an
  error for that line only.

### Connection fields (both network parsers)

`suricata_eve` and `zeek_conn` describe a connection with the same keys, so one rule works on
either sensor's output. The originator is `source.ip`.

| Key | Meaning |
| --- | ------- |
| `destination.ip`, `destination.port` | The responder |
| `extra.source_port` | The originator's port |
| `extra.transport` | `tcp`, `udp`, `icmp`, ... (lower case) |
| `extra.app_protocol` | The application protocol the sensor recognised (`http`, `dns`, `ssl` or `tls`, ...) |
| `extra.bytes_out`, `extra.packets_out` | Sent by the originator (Zeek `orig_bytes`, Suricata `bytes_toserver`) |
| `extra.bytes_in`, `extra.packets_in` | Sent by the responder |
| `extra.duration` | Seconds from the first to the last packet |
| `extra.start_time` | The first packet (ISO 8601, UTC); the event's `timestamp` is the last |
| `extra.direction` | `outbound`, `inbound`, `internal` or `external` (Zeek only, from `local_orig` and `local_resp`) |
| `extra.flow_id` (Suricata), `extra.uid` and `extra.community_id` (Zeek) | Ids that tie the records of one connection together |

Suricata also sets `destination.domain` (the TLS SNI or the HTTP host, when it is a valid name)
and `dns.question` (the name looked up); the rest are `extra` fields.

## `zeek_conn`

Parses Zeek's connection log, `conn.log`. The layout follows the `Conn::Info` record of
**Zeek 6 and 7** (`ip_proto` was added in 7.1); the samples were written by hand.

- **Tab-separated logs** are read by their `#fields` header, so column order, extra columns
  added by policy scripts (`community_id`, `vlan`, ...) and missing optional columns all work.
  `#separator` (any one character, written as `\x09`), `#unset_field` (`-`), `#empty_field`
  (`(empty)`) and `#path` are honoured; Zeek's `\xNN` escapes are decoded and the result is
  sanitised again. Header lines are counted as skipped.
- **Lines before any header** (following a log from the middle) are read in Zeek 7.1's default
  column order when they have 21 or 22 columns, and are errors otherwise.
- **Other logs** (`#path dns`, or a JSON record whose `_path` is not `conn`) are skipped line by
  line, not parsed as connections.
- **Zeek JSON** with flat dotted keys (`"id.orig_h"`, Zeek's default) or a nested `id` object is
  accepted; `ts` may be epoch seconds or ISO 8601.
- **Times.** Zeek writes a connection's line when the connection ends, but `ts` is its first
  packet. Each event is dated at `ts + duration`, the **last** packet, so a nine-hour connection
  written after hours of later lines is still in order for the rules (it would otherwise be
  dropped as late). `extra.start_time` keeps `ts`. Zeek also waits for an idle connection's
  inactivity timeout (5 minutes for TCP by default) before writing it, so use a `--lateness`
  above that, for example `--lateness 15m`, as for Suricata.
- **Outcome** from `conn_state`: `success` for established connections (`SF`, `S1`, `S2`, `S3`,
  `RSTO`, `RSTR`), `failure` for unanswered, rejected or half-open attempts (`S0`, `REJ`,
  `RSTOS0`, `RSTRH`, `SH`, `SHR`), `unknown` otherwise (`OTH`, missing).
- **Direction** from `local_orig` and `local_resp`, which Zeek fills only when
  `Site::local_nets` is configured: `T`/`F` is `outbound`, `F`/`T` `inbound`, `T`/`T`
  `internal`, `F`/`F` `external`.
- `extra` also keeps `conn_state`, `history`, `uid` and `community_id`. Invalid addresses,
  ports, counts, flags and durations are counted as errors for their line. A `#fields` header
  with more than 64 columns, duplicate or invalid names, or without `ts`, `id.orig_h` and
  `id.resp_h` is an error, and data lines after it are errors until a valid header comes.

## `windows_security`

Parses Windows Security events exported from a computer or a log collector. Each line is
recognised on its own, so one file may mix layouts:

| Layout | How to get it | Recognised by |
| ------ | ------------- | ------------- |
| Winlogbeat or Elastic Agent JSON | the `winlog` input, written to a file or exported from Elasticsearch | `winlog.event_id`, `winlog.event_data` (`winlog.user_data` for 1102) |
| NXLog JSON | `im_msvistalog` with `xm_json` (`to_json()`) | `EventID` and the event data as top-level keys; `EventTime` without an offset is read in `--timezone` |
| PowerShell JSON | `Get-WinEvent -LogName Security \| ForEach-Object { $_ \| ConvertTo-Json -Compress }` (one event per line; the default `ConvertTo-Json` output of a whole array is not line-based) | `Id`, `ProviderName`, `TimeCreated` (`/Date(ms)/` from Windows PowerShell 5.1, ISO 8601 from PowerShell 7) and `Properties`, named by the event's documented template |
| evtx_dump JSON | `evtx_dump -o jsonl` (the `evtx` project's tool) | `{"Event": {"System": ..., "EventData": ...}}` |
| Event XML | `Get-WinEvent ... \| ForEach-Object { $_.ToXml() }` (one event per line), or Event Viewer's "Save as XML" (one event over several lines) | a line starting `<Event` |
| Native `.evtx` | the file itself, with `pip install "prohori[evtx]"` | the `.evtx` file extension (`parse`, `detect`, `incidents` and `triage`) |

| Event | `event.action` | Category | Notes |
| ----- | -------------- | -------- | ----- |
| 4624 | `windows.logon.success` | `authentication` | `user.name`/`user.id` the account signed in; `source.ip` the client; `extra.logon_type` and `extra.logon_type_name` (`network`, `remote_interactive`, ...), `extra.workstation`, `extra.auth_package` |
| 4625 | `windows.logon.failure` | `authentication` | as 4624; `event.reason` from `Status`/`SubStatus`: `bad_password`, `unknown_user`, `locked`, `disabled`, `expired`, ... (`auth_failed` otherwise) |
| 4634, 4647 | `windows.logoff` | `session` | 4647 (the user logged off) has `extra.user_initiated` |
| 4672 | `windows.logon.special_privileges` | `authorization` | `extra.privileges` |
| 4720, 4722, 4726 | `windows.account.created`, `.enabled`, `.deleted` | `account` | `user.name` the account; `extra.subject_user` who did it |
| 4728, 4732, 4756 | `windows.group.member_added` | `account` | `user.name` who did it; `extra.group_name`, `extra.group_sid`, `extra.group_scope` (`global`, `local`, `universal`), `extra.member_name`, `extra.member_sid` |
| 4740 | `windows.account.locked_out` | `authentication` | `user.name` the account; `extra.caller_computer` the computer the failures came from |
| 1102 | `windows.log.cleared` | `admin` | `user.name` who cleared it (from `UserData`) |
| 4688 | `process.created` | `process` | Since step 34b. `process.*` and `process.parent.*` as for Sysmon event 1 (the command line only when "Include command line in process creation events" is on); `process.integrity_level` from `MandatoryLabel`; `extra.elevation_type` (`full`, `elevated`, `limited`) |
| 4663 | `file.accessed`, or `registry.accessed` for a registry key | `file`, `registry` | Since 1.3. `file.*` or `registry.path` the object; `process.*` the program; `extra.access_mask`, `extra.access_list`, `extra.object_type` |

Other event ids, and the same ids from another provider, are counted as skipped. `host` is the
computer name in lower case and `log_source` is `windows-security`; every event keeps
`extra.event_id`, `extra.record_id` and `extra.channel`.

- **One mapping.** Every layout first becomes a format-independent record (provider, event id,
  time, computer and the event data by name), which `prohori.parsers.windows` maps to an
  event. The service's live Windows readers use it too
  ([ENDPOINT.md](ENDPOINT.md#live-windows-events)).
- **Templates.** Field names follow Microsoft's event documentation (Windows 10 and Server 2016
  or later; 4624 version 2). Templates only add fields at the end, so older versions map too.
  The PowerShell layout gives values by position only, so they are named by these templates.
- **Empty values.** `-`, the null SID `S-1-0-0` and `%%1793` mean "none" and are left out.
- **XML safety.** XML with a `DOCTYPE` or an entity declaration is refused before it is
  parsed. An event spread over lines may be at most 65,536 characters; a line holding more than
  one event is an error (write one event per line).
- **`.evtx` files** are read record by record by the `evtx` package (MIT licence; wheels for
  Windows, macOS and Linux; ADR-0045) and parsed like evtx_dump JSON. A damaged record is
  counted as an error and the rest of the file is still read; the report's SHA-256 is that of
  the `.evtx` file. `pipeline replay` reads `.evtx` files the same way; `pipeline tail` follows
  text logs only.
- Names are kept as Windows logged them; Windows compares account names without regard to case,
  so `Administrator` and `administrator` are one account to Windows but two values to a rule.

## Sysmon (`windows_security` and `sysmon`)

Sysmon events go through the same layouts as Windows Security events (Winlogbeat, NXLog,
evtx_dump JSON, event XML, `.evtx`) and the same format-independent record. A record whose
provider is `Microsoft-Windows-Sysmon` (or, without a provider, whose channel is
`Microsoft-Windows-Sysmon/Operational`) is mapped by `prohori.parsers.sysmon` with `log_source`
`sysmon`. `windows_security` reads both, so a Winlogbeat file holding both channels needs no
choice; the `sysmon` parser reads Sysmon events only and skips the rest.

The field names are Sysmon's own, as Sysmon 13 to 15 write them (schema 4.50 to 4.91). Older
versions leave some fields out (`RuleName`, `User`, ...), which only leaves the matching event
fields unset; checked against the public `sysmon.evtx` sample of the evtx project. Which events
exist at all is up to the Sysmon configuration, so a missing event type is never an error.

| Event | `event.action` | Category | Fields |
| ----- | -------------- | -------- | ------ |
| 1 | `process.created` | `process` | `process.pid`, `.name`, `.executable`, `.command_line`, `.hash` (the SHA-256 in `Hashes`), `.integrity_level`; `process.parent.*`; `extra.original_file_name`, `extra.current_directory`, `extra.hashes`, `extra.description`, `extra.company`, `extra.product` |
| 3 | `network.connection` | `network` | `process.*`, `source.ip`, `destination.ip`, `.port`, `.domain`, `extra.transport`, `extra.source_port` |
| 6 | `driver.loaded` (from 1.6) | `process` | `file.path` (the driver), `extra.signed`, `extra.signature`, `extra.signature_status` |
| 7 | `process.image_loaded` | `process` | `process.*`, `file.path` (the DLL), `extra.signed`, `extra.signature` |
| 8 | `process.remote_thread_created` | `process` | `process.*` (the source), `extra.target_image`, `extra.target_name`, `extra.start_module` |
| 10 | `process.accessed` | `process` | `process.*` (the source), `extra.target_name`, `extra.granted_access`, `extra.call_trace` (first 1,024 characters) |
| 11 | `file.created` | `file` | `process.*`, `file.path`, `.name`, `.extension` |
| 12 | `registry.key_created`, `registry.key_deleted`, `registry.value_created`, `registry.value_deleted` | `registry` | `process.*`, `registry.path` |
| 13 | `registry.value_set` | `registry` | `process.*`, `registry.path`, `.value` (the value's name), `.data` (`Details`) |
| 14 | `registry.renamed` | `registry` | `process.*`, `registry.path`, `extra.new_name` |
| 22 | `dns.query` | `dns` | `process.*`, `dns.question`, `extra.query_status`, `extra.query_results` |
| 23, 26 | `file.deleted` | `file` | `process.*`, `file.*`, `extra.archived` (`true` for 23, `false` for 26) |

Every event has `user.name` (from `User`, `DOMAIN\` removed into `extra.user_domain`), `host`
(the computer, lower case), `extra.event_id`, `extra.record_id` and `extra.process_guid`. Other
event ids are counted as skipped.

- **Only process creation describes the process itself.** In the other events `Hashes` belongs
  to a file or a loaded image, so `process.hash` is set from event 1 only.
- **PowerShell's `Get-WinEvent ... | ConvertTo-Json`** gives a Sysmon event's values without their
  names, and Sysmon's field order changes between versions, so such a line is counted as an error
  that says to export with `ToXml()` instead. Security events keep their documented templates.
- Registry paths are kept as logged: recent Sysmon versions write `HKLM\...`, older ones
  `\REGISTRY\MACHINE\...`; the built-in rules match both.

## PowerShell, the System log and Sysmon for Linux (`windows_security`)

From 1.3 the `windows_security` parser (and its Winlogbeat, NXLog, PowerShell JSON, XML and
`.evtx` inputs) also reads:

| Source | Events | `event.action` | Log source | Fields |
| ------ | ------ | -------------- | ---------- | ------ |
| PowerShell (`Microsoft-Windows-PowerShell/Operational`), PowerShell 7 (`PowerShellCore/Operational`, from 1.10) | 4104 script block logging | `powershell.script_block` | `windows-powershell` | `script.text` (at most 8,192 characters; `extra.script_cut` when cut), `script.block_id`, `script.part` / `script.parts`, `script.path` |
| | 4103 module logging | `powershell.module` | `windows-powershell` | the payload in `script.text`, `extra.context_info`, the `User` of the context in `user.name` |
| System log, Service Control Manager | 7045 a service was installed | `windows.service.installed` | `windows-system` | `extra.service_name`, `extra.service_image` (`ImagePath`), `extra.service_type`, `extra.start_type`, `extra.service_account` |
| System log, `Microsoft-Windows-Eventlog` | 104 a log was cleared | `windows.log.cleared` (category `admin`) | `windows-system` | `user.name`, `extra.cleared_log` |
| Task Scheduler (`Microsoft-Windows-TaskScheduler/Operational`) | 106, 140, 141 a task was created, changed, deleted | `windows.task.created`, `.updated`, `.deleted` (category `process`) | `windows-taskscheduler` | `extra.task_name`, `user.name` |
| Microsoft Defender (`Microsoft-Windows-Windows Defender/Operational`) | 1116 malware detected, 1117 action taken | `defender.malware.detected`, `defender.malware.action_taken` (category `file`) | `windows-defender` | the first file of `Path` in `file.*`, `process.*`, `extra.threat_name`, `extra.threat_severity`, `extra.threat_category`, `extra.defender_action`, `user.name` |
| | 5001 real-time protection off, 5007 a setting changed, 5010 and 5012 scanning off | `defender.realtime.disabled`, `defender.setting.changed`, `defender.scanning.disabled` (category `admin`) | `windows-defender` | 5007: `extra.old_value`, `extra.new_value` |
| WMI (`Microsoft-Windows-WMI-Activity/Operational`, from 1.10) | 5861 a command was bound to an event of Windows for good | `windows.wmi.subscribed` (category `process`) | `windows-wmi` | `extra.wmi_filter`, `extra.wmi_consumer`, `extra.wmi_command`, `extra.wmi_binding` |
| Remote Desktop (`Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`, from 1.10) | 21 a session began, 25 it was taken up again | `windows.session.started`, `windows.session.resumed` (category `session`) | `windows-remote-desktop` | `user.name`, `extra.session_id`, `source.ip` unless somebody sat at the PC itself |
| System log, `Microsoft-Windows-Kernel-Power` | 42 entering sleep, 107 resumed | `host.sleep`, `host.wake` (category `host`) | `windows-system` | `power.state`; 42: `extra.target_state`, `extra.sleep_reason` |
| System log, `Microsoft-Windows-Kernel-General` | 12 start-up, 13 shutdown | `host.startup`, `host.shutdown` (category `host`) | `windows-system` | `power.state` |

Every one has `extra.provider` and `extra.event_id`. Events are matched by provider (or by
channel when the export has none), so another provider's 7045 is not read. Script block
logging must be turned on (Group Policy: *Turn on PowerShell Script Block Logging*); long blocks
arrive in parts, each its own event. So that text split between two parts is matched, each part
(from the second) starts with the last 1,024 characters of the part before it
(`extra.script_overlap` says how many), when that part was read just before in the same input;
at most 64 blocks wait for their next part. Of a part longer than 8,192 characters, only the
first 8,192 (including that overlap) are kept, so the middle of a very long part is still not
matched.

**Sysmon for Linux** (provider `Linux-Sysmon`) writes the same event ids and fields as Sysmon on
Windows, as XML in syslog (`... sysmon: <Event ...>...</Event>`) or exported JSON. The parser
takes the XML out of a syslog line, so `/var/log/syslog` lines from Sysmon are read with
`--parser windows_security` (or `sysmon`); `process.created` and the other Sysmon events map as
on Windows.

## `cloudtrail`

Parses AWS CloudTrail records: every call to an AWS API in an account, and console sign-ins.
Each line is recognised on its own, so one file may mix layouts:

| Layout | How to get it | Recognised by |
| ------ | ------------- | ------------- |
| Trail file | the `.json.gz` files a trail writes to S3 (`aws s3 cp --recursive`), compressed or not | `{"Records": [...]}`, read record by record |
| Event history | `aws cloudtrail lookup-events` (the last 90 days of management events; free, no trail needed) | `{"Events": [...]}`; the record is the JSON text in `CloudTrailEvent` |
| JSON Lines | CloudWatch Logs (a trail sent to a log group), Athena or `jq -c '.Records[]'` | `eventTime`, `eventSource`, `eventName` |
| EventBridge | a rule on "AWS API Call via CloudTrail" written to a file | `detail-type` ending in "via CloudTrail"; the record in `detail` |

| CloudTrail field | Event field |
| ---------------- | ----------- |
| `eventTime` | `timestamp` |
| `eventSource`, `eventName` | `event.action`: `aws.<service>.<name in snake case>` (`aws.signin.console_login`, `aws.iam.create_access_key`, `aws.ec2.authorize_security_group_ingress`); `cloud.service` the source as written (`iam.amazonaws.com`); `extra.event_name` the name as written (`CreateAccessKey`) |
| `errorCode`, `errorMessage` | `event.outcome` failure; `event.reason` is `access_denied` for every denial code (`AccessDenied`, `AccessDeniedException`, `UnauthorizedOperation`, `Client.UnauthorizedOperation`, `AuthorizationError`, `AuthorizationErrorException`) and the code otherwise; `extra.error_code` and `extra.error_message` as written |
| `responseElements.ConsoleLogin` | the outcome of a console sign-in (`Success` or `Failure`); a failure's reason is its message (`Failed authentication`) |
| `userIdentity` | see below |
| `sourceIPAddress` | `source.ip`; a service name (`lambda.amazonaws.com`, `AWS Internal`) goes to `extra.source_service`, never to `source.host`, so service calls do not link incidents |
| `userAgent` | `user_agent` |
| `awsRegion`, `recipientAccountId` | `cloud.region`, `cloud.account_id` (`cloud.provider` is `aws`) |
| `requestID`, `eventID` | `request_id`, `extra.event_id` |
| `eventType`, `readOnly` | `extra.event_type`, `extra.read_only` |
| `additionalEventData.MFAUsed` | `extra.mfa_used` (console sign-ins) |

| `userIdentity.type` | `user.name` | Notes |
| ------------------- | ----------- | ----- |
| `IAMUser` | `userName` | CloudTrail writes `HIDDEN_DUE_TO_SECURITY_REASONS` for a failed sign-in with a name that does not exist: `user.name` is then empty and `extra.user_hidden` true |
| `Root` | `root` | |
| `AssumedRole` | role and session, from the ARN (`ci-deploy/gh-actions-9101`) | `extra.session_issuer` the role; for a web-identity session (a CI/CD pipeline signed in through OpenID Connect) `extra.web_identity_provider`, the provider (`token.actions.githubusercontent.com`, from 1.3) |
| `FederatedUser` | the name, from the ARN | |
| `IdentityCenterUser` | `userName`, or the user id it acted for | |
| `AWSService`, `AWSAccount` | none | `extra.invoked_by` the service |

`user.id` is the ARN (or the principal id when there is none). Every event keeps
`extra.identity_type`, and `extra.access_key_id` with `extra.access_key_type`: `long_term` for
`AKIA...` keys, `temporary` for `ASIA...` (console sessions and roles). `extra.mfa_authenticated`
says whether the session signed in with MFA.

Categories: console sign-ins (`signin`) and STS calls that hand out credentials (`AssumeRole`,
`GetSessionToken`, ...) are `authentication`; IAM calls that change identities, keys, MFA or
permissions (`Create...`, `Delete...`, `Attach...`, `Deactivate...`, ...) are `account`;
everything else is `cloud`. No AWS event is `admin`, so the admin rules (PRH-ADMIN-001 and 002,
written for the web app) never see them.

Values a rule would have to compare across fields are worked out by the parser:

- `extra.target_user`: the user an IAM call names (`requestParameters.userName`), and
  `extra.for_other_user`: whether that is not the caller (always true when the caller is root or
  a role).
- `extra.ingress_cidrs`: the address ranges a security-group change allows (ranges open to
  everyone first), and `extra.world_ports`: the ports it opens to `0.0.0.0/0` or `::/0` (`22`,
  `8000-8080`, `all`, or the protocol such as `icmp`), from both request forms
  (`ipPermissions` and the older single `cidrIp`); `extra.security_group` the group.
- `extra.trail`: the trail a CloudTrail call names.
- From 1.3: `ModifySecurityGroupRules` (changing an existing rule) is read the same way, with the
  caveat that the request does not say whether the rule is for incoming or outgoing traffic;
  S3 and Lambda data events (`eventCategory` Data) have `extra.data_event` true, and S3 calls
  `extra.bucket` and `extra.object_key` (at most 300 characters), Lambda calls
  `extra.function`.

Insights events (`AwsCloudTrailInsight`) and EventBridge events from other services are counted
as skipped.

### Compressed and CloudTrail files

Trail files are usually one line many megabytes long, and `lookup-events` prints one JSON
document over many lines; neither can be read line by line. When a file (or standard input)
starts with `{"Records": [` or `{"Events": [` (from 1.3 also `{"records": [`, Azure's export, or
a plain JSON array such as `gcloud logging read --format=json`), or its first line looks like a
CloudTrail record,
the reader scans the bytes for the end of each record (counting brackets outside strings, 64 KiB
at a time) and passes each record on as one line of compact JSON. Records are numbered from 1 in
place of line numbers. Memory stays bounded:

- At most 4 MiB of one record is held; a longer record is skipped and counted as an error.
- A record longer than a line may be (16,384 characters) is shortened instead of refused: its
  response, additional data and resource lists go first (keeping the sign-in result and
  `MFAUsed`), then the request parameters the mapping does not read (security-group rules are
  kept, those open to everyone first, at most 32 rules of 8 ranges), then the end of every string
  over 1,024 characters. The event has `extra.trimmed` true; `raw` is the shortened record.
- Invalid JSON, a list element that is not an object, or a file that ends inside a record is an
  error; the rest of the file is still read.

`parse`, `detect`, `incidents`, `triage` and `pipeline replay` read these files; `pipeline tail`
follows CloudTrail JSON Lines (CloudWatch Logs exports) line by line.

## `azure_activity`

From 1.3. Azure Activity Log records: control-plane operations on Azure resources (creating a
virtual machine, assigning a role, deleting a diagnostic setting). Each line is one record, in
either of Microsoft's layouts:

- the export to a storage account or Event Hubs (`time`, `resourceId`, `operationName`,
  `category`, `resultType`, `resultSignature`, `callerIpAddress`, `correlationId`,
  `identity.claims`), also inside a `{"records": [...]}` file;
- a row of the Log Analytics `AzureActivity` table (`TimeGenerated`, `OperationNameValue`,
  `Caller`, `CallerIpAddress`, `ActivityStatusValue`, `ResourceId`, `SubscriptionId`,
  `CategoryValue`, `Claims_d`).

Schemas: [Activity Log schema](https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log-schema)
and the [AzureActivity table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azureactivity).
The parser was written from these documents and synthetic records; no real tenant's logs were
available, so check it on yours.

| Activity Log | Event |
| ------------ | ----- |
| `time` / `TimeGenerated` | `timestamp` |
| `operationName` / `OperationNameValue` | `event.action` `azure.<provider>.<path>` in lower case (`Microsoft.Authorization/roleAssignments/write` -> `azure.authorization.roleassignments.write`); `extra.operation_name` as written |
| `resultType` / `ActivityStatusValue` | `event.outcome`: success (Success, Succeeded), failure (Failure, Failed) or unknown (Start, Accept and others); a failure's `resultSignature` in `event.reason`, `access_denied` for AuthorizationFailed and Forbidden |
| `identity.claims` UPN, or `Caller` with an `@` | `user.name`; the object id (or a `Caller` GUID) in `user.id`; `appid` in `extra.app_id` |
| `callerIpAddress` / `CallerIpAddress` | `source.ip` |
| `resourceId` / `ResourceId` | `extra.resource_id` (and `extra.resource_group`); its subscription in `cloud.account_id` |
| `category` / `CategoryValue` | `extra.azure_category` |
| `correlationId` | `request_id` |

`cloud.provider` is `azure` and `cloud.service` the resource provider (`Microsoft.Compute`);
`event.category` is `cloud`.

## `gcp_audit`

From 1.3. Google Cloud audit logs: `LogEntry` records whose `protoPayload` is an `AuditLog`, from
an export to Cloud Storage or Pub/Sub (one entry per line) or `gcloud logging read --format=json`
(a JSON array, split into one entry per line when the file is opened). Entries with another
payload are skipped.

Schemas: [LogEntry](https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry) and
[AuditLog](https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog).
Written from these documents and synthetic entries; check it on your own logs.

| LogEntry / AuditLog | Event |
| ------------------- | ----- |
| `timestamp` | `timestamp` |
| `protoPayload.serviceName` | `cloud.service`, and the service in `event.action` |
| `protoPayload.methodName` | `event.action` `gcp.<service>.<method>` (the method's last part in snake case: `google.iam.admin.v1.CreateServiceAccountKey` -> `gcp.iam.create_service_account_key`); `extra.method_name` as written |
| `protoPayload.status.code` | `event.outcome` failure when not 0; `event.reason` `access_denied` for 7 (PERMISSION_DENIED) and 16 (UNAUTHENTICATED), else the status message |
| `authenticationInfo.principalEmail` | `user.name` |
| `requestMetadata.callerIp` | `source.ip` (`private` and `gce-internal-ip` give none) |
| `requestMetadata.callerSuppliedUserAgent` | `user_agent` |
| `resource.labels.project_id` | `cloud.account_id` |
| `protoPayload.resourceName`, `resource.type` | `extra.resource_name`, `extra.resource_type` |
| `logName` | `extra.audit_log`: `activity`, `data_access`, `system_event` or `policy` |

`cloud.provider` is `gcp`. IAM and Resource Manager writes (`Set...`, `Create...`, `Delete...`)
and every `SetIamPolicy` are `account` events; everything else is `cloud`.

## `auditd`

From 1.3: the Linux audit log, `/var/log/audit/audit.log`, as auditd writes it (`log_format =
RAW` or `ENRICHED`), also with a `node=<host>` prefix (remote logging) and inside syslog lines
(`... audisp-syslog: type=...`). Kernel console lines with numeric types (`audit: type=1300`)
are not read.

auditd writes one **record** per line and one audit event as several records that share the
`msg=audit(<time>:<serial>)` stamp: `SYSCALL`, then `EXECVE`, `CWD`, `PATH` (one per file),
`PROCTITLE` and `EOE`. SigmaHQ's auditd rules match single records (each selection names its
`type`), so the parser makes **one event per record** and copies the context of the event's
`SYSCALL` record (program, process ids, user, system call, key) into the records that follow it.
A record that arrives before its `SYSCALL` (auditd writes `SYSCALL` first) has no context; at
most 256 recent contexts are kept. `PROCTITLE` and `EOE` records are skipped: `EXECVE` has the
arguments.

| Record field | Event field |
| ------------ | ----------- |
| `type` | `extra.audit_type`; `event.action` is `audit.<type>` in lower case (`audit.syscall`, `audit.path`, `audit.user_login`), and an `EXECVE` record is `process.created` |
| `msg=audit(t:n)` | `timestamp` (`t`, UTC), `extra.audit_id` (`n`) |
| `a0` ... `a19` | `extra.a0` ...: an `EXECVE` record's arguments, decoded from hex when auditd wrote them so (long ones written in pieces are joined), and all of them in `process.command_line`; a `SYSCALL` record's are the raw hexadecimal values, as Sigma's rules expect |
| `syscall` | `extra.syscall`: the name from the enriched format (`SYSCALL=execve`) or, for x86-64, a table of common calls; otherwise the number |
| `exe`, `comm`, `pid`, `ppid` | `process.executable`, `process.name`, `process.pid`, `process.parent.pid` |
| `auid` (or `uid` when unset) | `user.id`; the enriched `AUID` / `UID` names in `user.name` |
| `name` (`PATH`), `nametype` | `file.path`, `extra.nametype` |
| `cwd` (`CWD`) | `extra.cwd` |
| `key` | `extra.audit_key` |
| `success`, `res` | `event.outcome` |
| User records (`USER_AUTH`, `USER_LOGIN`, `ADD_USER`, `SERVICE_STOP`, ...) | `acct` in `user.name`, `id` (the account's uid) or `auid` in `user.id`, `addr` in `source.ip`, `op`, `unit` and `terminal` in `extra`; category `authentication` for sign-in records, `account` for account changes, `admin` for the rest |

Sign-ins in the audit log are not `ssh.login.*` events: sshd's own lines in `auth.log` are, so
the built-in rules count each sign-in once.

## `entra_id`

From 1.3: Microsoft Entra ID (Azure AD) **sign-in**, **audit** and **risk-detection** logs, in
the diagnostic-settings export to a storage account or Event Hubs (the Azure Monitor envelope,
`time`, `category`, `operationName`, `resultType`, `callerIpAddress`, with the record in
`properties`, named as in Microsoft Graph's `signIn`, `directoryAudit` and `riskDetection`
resources; `{"records": [...]}` files are split into one record per line when opened) and as
Log Analytics rows (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`,
`AADUserRiskEvents`). The kind of record comes from `category` (`SignInLogs`,
`NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs`,
`AuditLogs`, `UserRiskEvents`) or the row's `Type`; Azure Activity records go to
`azure_activity`. Field names are matched without regard to case. The time is when the record
was logged (`time` / `TimeGenerated`), so records stay in order; a risk detection's own times
are in `extra.activity_time` and `extra.detected_time`.

| Record | `event.action` | Fields |
| ------ | -------------- | ------ |
| Sign-in | `auth.signin.success` (`resultType` / `status.errorCode` 0) or `auth.signin.failure` | `user.name` (`userPrincipalName`), `user.id`, `source.ip` (`ipAddress`), `user_agent`, `event.reason` and `extra.result_description` (the failure reason), `extra.result_type` (the error code), `extra.app_display_name`, `app_id`, `client_app`, `resource_display_name`, `authentication_requirement`, `conditional_access_status`, `risk_state`, `risk_level_during_signin`, `interactive`, `device_id`, `device_trust_type`, `device_compliant`, `device_os`, `device_browser`, `country`, `home_tenant_id`, `resource_tenant_id` |
| Audit | `entra.audit.<activity>` (`entra.audit.add_member_to_role`), category `admin` | `extra.activity` (`activityDisplayName` as written), `audit_category`, `logged_by_service`, `operation_type`, `result_reason`; `event.outcome` from `result`; the initiator (a user's UPN and id, or an app's name and id) in `user.name` / `user.id`, its address in `source.ip`; the first target in `extra.target_name`, `target_type`, `target_upn`, and the names of its modified properties in `extra.modified_properties` |
| Risk detection | `entra.risk.<type>` (`entra.risk.unfamiliarfeatures`), category `authentication` | `extra.risk_event_type` as written, `risk_level`, `risk_state`, `risk_detail`, `detection_timing`, `risk_source`; `user.name`, `user.id`, `source.ip` |

Every event has `extra.entra_category` and `extra.tenant_id`, and the correlation id in
`request_id`. Sign-ins are `auth.signin.*` events, so the built-in sign-in rules (brute force,
spraying, success after failures) and the account baselines apply to them. The samples were
written from Microsoft's published schemas, not taken from a real tenant.

## `journald`

Parses the systemd journal exported as JSON, one entry per line (`journalctl -o json`, also
with `-u ssh`, `--since`, `-f`). sshd, sudo and PAM messages go through the **same message
parsers as `auth_log`**, so the same sshd message gives the same event whether it was read from
`/var/log/auth.log` or from the journal (only the event id differs), and the same alerts: a
test checks this on the samples.

| Journal field | Use |
| ------------- | --- |
| `__REALTIME_TIMESTAMP` | the time, in microseconds since the Unix epoch (always UTC, so no `--year` or `--timezone` is needed) |
| `SYSLOG_IDENTIFIER` (or `_COMM`) | the program: `sshd`, `sshd-session` (OpenSSH 9.8 and later), `sudo` |
| `SYSLOG_PID` (or `_PID`) | the process id |
| `_HOSTNAME` | `host` |
| `MESSAGE` | the message; journalctl writes a message that is not valid UTF-8 as a list of byte values, which is decoded with replacement characters |

Entries of other programs are counted as skipped. The Linux sensors of a later step read the
journal live with the same mapping.

## Testing and fuzzing

Parser tests cover every supported message, malformed and oversized lines, invalid UTF-8, CRLF
files, IPv6, New Year rollover and username injection; for the network parsers also every
record type, hostile values (bad addresses, ports, counts and durations, escapes, oversized
headers) and column orders. Hypothesis property tests check that
arbitrary text never raises and that the statistics always add up. An
[Atheris](https://github.com/google/atheris) harness in `fuzz/` runs coverage-guided fuzzing of
every line parser and of whole CloudTrail files in CI (Linux only). Not fuzzed: reading binary `.evtx` files, which a library does.
