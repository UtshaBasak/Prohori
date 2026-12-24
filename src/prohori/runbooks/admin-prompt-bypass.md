# Windows' administrator prompt was bypassed

**Rules:** PRH-PRIV-002

## What it means

Some of Windows' own tools get administrator rights without a prompt and look in the user's part
of the registry for what to start. Either a program wrote a command there, or such a tool started
a shell. Both are a known way to become administrator without anybody saying yes.

## Triage

1. Which program wrote the registry entry, or what does the command line of the shell say?
2. Did you change how Windows settings or program files open? Hardly anybody does.
3. Look at what ran with administrator rights in the next minutes.

## Recommended actions

- Freeze the program, and remove the registry entry the alert names.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.
- In "User Account Control settings", choose "Always notify"; these tools then ask as well.

## False positives

- Tools that change how settings or program files open for one user (rare).

## ATT&CK

- T1548.002 Bypass User Account Control (Privilege Escalation)
