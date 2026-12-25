# Program changed or deleted a decoy file

**Rules:** PRH-RANSOM-002

## What it means

A program wrote, renamed or deleted one of the hidden files that `prohori decoys place` puts among your
own. Nobody has a reason to touch them. A program that goes through a folder and encrypts
everything does.

## Triage

1. Act first: if you did not delete the file yourself, take the PC off the network now.
2. Which program was it (`process.executable`)? A synchronisation or backup program explains it.
3. `prohori decoys list` shows which decoys were changed. Do your own files still open?

## Recommended actions

- Freeze the program, or end it in Task Manager.
- Cut the PC off the network and unplug backup drives. `prohori help-me` leads through the rest.
- Never delete encrypted files: for some ransomware there are free keys (nomoreransom.org).
- Afterwards, put new decoys there with `prohori decoys refresh`.

## False positives

- A person deleting the hidden files by hand; use `prohori decoys remove`.
- Synchronisation and backup programs that restore a folder.

## ATT&CK

- T1486 Data Encrypted for Impact (Impact)
