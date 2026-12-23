# Program written to another computer or drive start

**Rules:** PRH-SPREAD-003

## What it means

A program wrote a program or script to a shared folder of another computer, or an `autorun.inf`
file to a drive. Worms copy themselves like that. What a person copies with Explorer is left out.

## Triage

1. Which program wrote it (`process.executable`), and where to (`file.path`)?
2. Is it a build, a backup or a synchronisation program?
3. Was the file started on the other computer?

## Recommended actions

- If you cannot explain it, freeze the program and delete the file before somebody opens it.
- Scan both computers, or the USB drive, with Microsoft Defender.
- Give shared folders write access only for those who need it.

## False positives

- Build and deployment tools that publish to a shared folder.
- Backup programs that copy to a network drive.

## ATT&CK

- T1570 Lateral Tool Transfer (Lateral Movement)
- T1080 Taint Shared Content (Lateral Movement)
- T1091 Replication Through Removable Media (Lateral Movement)
