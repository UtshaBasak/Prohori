# Another program than Windows' own started this PC

**Rules:** PRH-BOOT-001

## What it means

The firmware wrote down that it started a program which is not one of Windows' own boot programs.
Malware that starts before Windows (a bootkit) sees everything and survives a new installation.
A second operating system, or a stick the PC was started from, does the same.

## Triage

1. Did you start the PC from a stick, or install or update a second operating system?
2. Is `extra.file` named? Then the program lies on the EFI partition under that name.
3. Look for PRH-BOOT-002 and for alerts of the days before.

## Recommended actions

- If you cannot explain it, take the PC off the network and do not type passwords on it.
- Turn Secure Boot on in the PC's firmware settings, and run Microsoft Defender Offline scan.
- If it stays, reinstall Windows from a stick made on another PC and let it delete all partitions.

## False positives

- You started the PC from a stick or a CD.
- A second operating system such as Linux, after its installation or an update.

## ATT&CK

- T1542.003 Pre-OS Boot: Bootkit (Persistence, Stealth)
