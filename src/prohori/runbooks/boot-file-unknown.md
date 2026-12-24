# A program nobody vouches for lies where the PC starts from

**Rules:** PRH-BOOT-002

## What it means

A program for the start of the PC was added or changed on the EFI partition. It is not one of
Windows' own, and it has no signature that Windows trusts. It could run before Windows the next
time the PC starts.

## Triage

1. Did you just install or update a second operating system, a boot menu or a tool of the PC's maker?
2. `extra.file` tells where it lies: `ubuntu\...`, `fedora\...` and the like belong to Linux.

## Recommended actions

- If you cannot explain it, do not restart the PC before a scan: it may not have run yet.
- Run a full scan with your antivirus, then Microsoft Defender Offline scan.
- Check that Secure Boot is on (`prohori checkup`): it refuses programs without a trusted signature.

## False positives

- A second operating system such as Linux, or a boot menu you installed.
- Tools of the PC's maker that are not signed.

## ATT&CK

- T1542.003 Pre-OS Boot: Bootkit (Persistence, Stealth)
