# A program was made to run as its owner

**Rules:** PRH-LNX-007

## What it means

A command set the mark with which a program runs with the rights of its owner, whoever starts it. If the owner is root, everybody who starts
it is root for as long as it runs.

## Triage

1. Look at the command line and at what started it (`process.parent.name`). Did you, or an installation you were doing, start it?
2. Who owns the file, and what is it? A shell or a copy of one has no reason to carry the mark.
3. Which other programs carry it? `find / -perm -4000 -type f` lists them.

## Recommended actions

- Take the mark away: `sudo chmod u-s FILE`.
- If you cannot explain it, somebody was root on this PC; follow `prohori help-me`.

## False positives

- Installing a program from its source.
- Installation scripts of packages, which run in a shell of their own.

## ATT&CK

- T1548.001 Setuid and Setgid (Privilege Escalation)
