# The file with the passwords was read or copied

**Rules:** PRH-LNX-009

## What it means

A command named the file in which Linux keeps the passwords of its accounts in scrambled form. Whoever has a copy can guess them at leisure on
another computer.

## Triage

1. Look at the command line and at what started it (`process.parent.name`). Did you, or an installation you were doing, start it?
2. Did it work? Only root can read the file, so the same command by a user fails.
3. Did a copy leave the PC? Look at what ran after it: `prohori story list`.

## Recommended actions

- If it was not you, change the passwords of all accounts on this PC, and everywhere else you used them.
- Somebody who could read the file was root; follow `prohori help-me`.
- Before you restart or delete anything, copy the logs: `journalctl > journal.txt` and `/var/lib/prohori/audit`.

## False positives

- A backup you made yourself of single files in /etc.
- Checking by hand whether an account has a password.

## ATT&CK

- T1003.008 /etc/passwd and /etc/shadow (Credential Access)
