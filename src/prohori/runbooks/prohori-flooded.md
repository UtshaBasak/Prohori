# So many events came at once that Prohori missed some

**Rules:** PRH-SELF-002

## What it means

More events arrived than Prohori can judge, so some were dropped. That can hide an attack in the
crowd. Much more often a build, a backup or an update writes a great many files at once.

## Triage

1. What was the PC doing at that time? `extra.logs` names the log that ran over.
2. Were other alerts raised shortly before or after?

## Recommended actions

- If a program you do not know caused it, stop it and scan the PC.
- If it is one of yours and happens often, tell us which.

## False positives

- Builds, backups, updates and games that install.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
