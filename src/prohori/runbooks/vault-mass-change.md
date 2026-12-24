# Most of your protected files changed or vanished at once

**Rules:** PRH-RANSOM-004

## What it means

Between two runs of the vault, more than half of the known files were gone or different. Encryption
looks like that, also when nothing else noticed it. So does moving a folder. The copies made before
are kept.

## Triage

1. Did you move, rename or convert many files since the last run?
2. Open some files of the folder. Do they still open, or do they have a strange ending?
3. Is there a note that asks for money?

## Recommended actions

- If they were encrypted, cut the PC off the network and follow `prohori help-me`.
- Restore only on a clean PC: `prohori vault list`, then `prohori vault restore RUN --to FOLDER` with
  the run before the change.
- If you moved the folder, name the new place in the policy.

## False positives

- You moved, renamed or converted most files of a folder.

## ATT&CK

- T1486 Data Encrypted for Impact (Impact)
