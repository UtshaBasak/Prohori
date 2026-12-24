# A program replaces documents by unreadable files

**Rules:** PRH-RANSOM-005

## What it means

One program deleted a dozen of your documents or pictures within a minute, and the new files beside them look encrypted:
random from the first byte, and no known kind of file. That is what ransomware does.

## Triage

1. Act first: take the PC off the network and unplug backup drives.
2. Which program was it (`process.executable`)? Did you start an encryption program yourself just now?
3. Open one of your own files in that folder. Does it still open?

## Recommended actions

- Freeze the program: with the level `protect` Prohori did it already. `prohori help-me ransomware` leads through the
  rest.
- Do not turn the PC off and do not delete the encrypted files: for some ransomware there are free keys
  (nomoreransom.org).
- Bring files back from a backup or with `prohori vault restore`, on a clean PC.

## False positives

- You encrypt files yourself with a program that removes the originals.

## ATT&CK

- T1486 Data Encrypted for Impact (Impact)
