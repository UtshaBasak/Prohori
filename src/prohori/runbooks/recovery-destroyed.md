# Windows' own backups or repair tools were being destroyed

**Rules:** PRH-RANSOM-001

## What it means

A command deletes the copies of files that Windows keeps, deletes the list of backups, or stops
Windows from repairing itself at start-up. Ransomware does this in the moments before it encrypts
files, so that nothing can be brought back. Hardly anybody else does.

## Triage

1. Act first, look later: if you did not start this yourself, take the PC off the network now.
2. Which program started the command (`process.parent.name`)? Backup software explains it.
3. Do files in Documents or on the Desktop have new endings, or no longer open?

## Recommended actions

- Cut the PC off the network, and unplug backup drives. `prohori help-me` leads through the rest.
- Freeze the program that started the command; do not switch the PC off before you know which
  ransomware it is, since some keys can be found in memory.
- Never delete the encrypted files: for some ransomware there are free keys (nomoreransom.org).
- If it was stopped in time, turn the repair back on and make a new backup.

## False positives

- Backup software and administrators that make room by deleting old copies.

## ATT&CK

- T1490 Inhibit System Recovery (Impact)
