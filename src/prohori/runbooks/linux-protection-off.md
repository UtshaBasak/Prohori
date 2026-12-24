# A protection was switched off

**Rules:** PRH-LNX-005

## What it means

A command stopped the firewall, the limits for programs, the audit log or Prohori itself, or threw all firewall rules away.

## Triage

1. Look at the command line and at what started it (`process.parent.name`). Did you, or an installation you were doing, start it?
2. Was it part of an update or of Docker, which rebuild their rules and are done a moment later?
3. What happened right after it? Attackers switch protections off to do something else.

## Recommended actions

- Switch it on again: `sudo ufw enable`, `sudo systemctl start NAME`. `prohori checkup` shows what is off.
- If it was not you, somebody has root on this PC. Cut it off the network and follow `prohori help-me`.
- Before you restart or delete anything, copy the logs: `journalctl > journal.txt` and `/var/lib/prohori/audit`.

## False positives

- You changed the firewall or updated one of these programs yourself.
- Docker and other tools that rebuild their firewall rules.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
- T1685.004 Disable or Modify Linux Audit System Log (Defense Impairment)
