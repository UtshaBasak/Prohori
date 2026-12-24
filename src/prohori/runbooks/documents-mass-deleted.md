# One program deleted many documents and pictures

**Rules:** PRH-RANSOM-003

## What it means

One program deleted at least 100 documents, pictures or films from users' folders within a minute.
Ransomware that writes encrypted copies deletes the originals like that. A clean-up you asked for
looks the same.

## Triage

1. Which program was it (`process.executable`)? Were you cleaning up with it?
2. Are there new files with strange endings beside the deleted ones?
3. Is a synchronisation program catching up with another device?

## Recommended actions

- If you cannot explain it, freeze the program and cut the PC off the network.
- Do not save new files on that drive; deleted files can sometimes be brought back.
- Look for a copy in your backup, in File History or in the online recycle bin of OneDrive.

## False positives

- A clean-up or photo program deleting what you chose.
- Synchronisation after many files were deleted on another device.

## ATT&CK

- T1486 Data Encrypted for Impact (Impact)
- T1485 Data Destruction (Impact)
