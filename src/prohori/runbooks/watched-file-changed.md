# A file you watch was changed

**Rules:** PRH-FILE-001

## What it means

A file or folder that you named under `watch` in the policy is not as it was: changed, new or gone (`extra.change`). `extra.changes` says how many files that look found.

## Triage

1. Did you change it, or a program you use? Then nothing has to be done; the new state is known from now on.
2. `extra.by` names the program, if Sysmon or Windows' auditing saw it.
3. Many changes at once can be ransomware: look at `prohori story list`.

## Recommended actions

- Compare it with a copy you trust, such as the one in your backup, `prohori vault list`, or the mail it came with.
- If it was not you, find out who else can write there, and change the password of the account.

## False positives

- You changed it yourself, or a program you use did.

## ATT&CK

- T1565.001 Data Manipulation: Stored Data Manipulation (Impact)
