# Logs or the command history were removed

**Rules:** PRH-LNX-006

## What it means

A command deleted or emptied system logs, or the list of commands somebody typed. The system shortens its logs by itself, so this is
seldom needed by hand.

## Triage

1. Look at the command line and at what started it (`process.parent.name`). Did you, or an installation you were doing, start it?
2. Was the disk full? `df -h` shows it.
3. What is missing? Prohori's own log still has the program starts: `sudo prohori audit show`.

## Recommended actions

- If it was not you, somebody wants to hide something. Cut the PC off the network.
- Before you restart or delete anything, copy the logs: `journalctl > journal.txt` and `/var/lib/prohori/audit`.
- Look at the alerts and stories of the hours before.

## False positives

- You made room on a full disk.
- Preparing an image of a system for others.

## ATT&CK

- T1685.006 Clear Linux or Mac System Logs (Defense Impairment)
- T1070.003 Clear Command History (Stealth)
