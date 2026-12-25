# Many documents were made unreadable and renamed

**Rules:** PRH-RANSOM-007

## What it means

A dozen or more of your documents got a new ending within a minute, and they look encrypted: random from the first byte, and no known kind of file. That is what ransomware does.

## Triage

1. Act first: take the PC off the network and unplug backup drives.
2. Did you start an encryption program yourself just now?
3. Prohori cannot see which program it was. The one that wrote most to the disk at that moment is named as a hint (`extra.busiest_writer`).

## Recommended actions

- Run `prohori help-me ransomware`. It can cut the PC off and freeze a program after your yes.
- Do not turn the PC off and do not delete the encrypted files: for some ransomware there are free keys (nomoreransom.org).
- Bring files back from a backup or with `prohori vault restore`, on a clean PC.

## False positives

- You encrypt files yourself with a program that gives them its own ending.

## ATT&CK

- T1486 Data Encrypted for Impact (Impact)
