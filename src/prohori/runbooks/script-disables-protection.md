# PowerShell script tampered with Windows' protection

**Rules:** PRH-EXEC-011

## What it means

A script that PowerShell ran switched a part of Microsoft Defender off, told it to ignore a folder or
program, or reached into the interface through which Windows has scripts scanned. Malware does this
first, so that what follows is not seen. Cracked programs and games often ask for it too.

## Triage

1. Did you or an installer you trust add an exclusion just now? Which folder?
2. Is Defender still on? `prohori checkup` shows it; `prohori check-pc` lists what it was told to ignore.
3. Look at what the same process did next.

## Recommended actions

- Turn the protection back on: `prohori checkup fix`, or Windows Security > Virus & threat
  protection.
- Remove exclusions you did not add, then run a full scan.
- If the script came with a cracked program, remove that program.

## False positives

- A developer or a program's installer that adds an exclusion on purpose.
- Security tools and tests.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
