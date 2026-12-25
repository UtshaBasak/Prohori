# A program was started from a stick or a disk image

**Rules:** PRH-SPREAD-006

## What it means

A program without a trusted signature ran from a stick, card, USB disk or mounted disk image (`extra.from_drive`), or a script there was started with a program of Windows. Images such as
`.iso` files in mails are a common wrapping for malware.

## Triage

1. Whose stick is it? One that was found or given away should not be opened at all.
2. Did you open an attachment or a downloaded image just before?
3. Did you mean to start a program, or did you think it was a picture or a document?

## Recommended actions

- If you did not mean to start it, freeze it (`prohori help-me program`) and pull the stick out, or eject the image.
- Scan the stick with Microsoft Defender before you open anything on it again.
- Run `prohori check-pc`.

## False positives

- Small tools you carry on a stick yourself.

## ATT&CK

- T1091 Replication Through Removable Media (Lateral Movement, Initial Access)
- T1204.002 User Execution: Malicious File (Execution)
