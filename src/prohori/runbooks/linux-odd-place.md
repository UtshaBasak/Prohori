# A program started from memory or a hidden folder

**Rules:** PRH-LNX-004

## What it means

The program lies in shared memory, only in memory, or in a hidden folder among the temporary files. Any user may write there, and nobody
installs programs there.

## Triage

1. Look at the command line and at what started it (`process.parent.name`). Did you, or an installation you were doing, start it?
2. Is the file still there? `ls -la` of the folder shows its owner and when it was made.
3. Does the program connect to other computers? `sudo ss -tunp` shows it.

## Recommended actions

- If you cannot explain it, freeze the program (`kill -STOP PID`) and copy it before it is gone: `sudo cp /proc/PID/exe copy`.
- Before you restart or delete anything, copy the logs: `journalctl > journal.txt` and `/var/lib/prohori/audit`.
- Then end it and look for what started it: `crontab -l`, `systemctl list-timers`, `~/.config/autostart`.
- A policy can freeze the program until you decide (`docs/ENDPOINT.md`, "Linux").

## False positives

- Build tools and tests that keep their files in shared memory for speed.

## ATT&CK

- T1564.001 Hidden Files and Directories (Stealth)
- T1620 Reflective Code Loading (Stealth)
