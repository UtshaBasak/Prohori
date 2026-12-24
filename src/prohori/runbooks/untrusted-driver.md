# Driver without a valid signature loaded

**Rules:** PRH-DRV-001

## What it means

A driver without a signature, or with one that was withdrawn, was loaded into the core of Windows.
Code there can hide programs and switch protections off. Windows normally refuses such drivers.

## Triage

1. Which file is it (`file.path`), and what did you install just before?
2. Is Memory integrity on? `prohori checkup` shows it, and whether Windows is in test mode.
3. Old hardware tools and game cheats bring such drivers.

## Recommended actions

- Remove the program the driver came with, then restart the PC.
- Turn on Memory integrity (Windows Security > Device security > Core isolation).
- Run the offline scan of Microsoft Defender; it starts before the driver does.

## False positives

- Driver developers who switched Windows' signature check off.

## ATT&CK

- T1543.003 Windows Service (Persistence, Privilege Escalation)
- T1014 Rootkit (Stealth)
