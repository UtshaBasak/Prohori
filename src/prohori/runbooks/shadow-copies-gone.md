# All of Windows' shadow copies vanished at once

**Rules:** PRH-RANSOM-006

## What it means

Windows keeps older versions of files in shadow copies (restore points, previous versions). At the last look there were
some, now there is none. Ransomware removes them before it encrypts, so that nothing can be brought back without paying.

## Triage

1. Did you switch System Protection off, or run a clean-up of the drive? Is the drive nearly full? Then that explains it.
2. `prohori story list` and `prohori decoys list` show whether files were touched as well.

## Recommended actions

- If nothing explains it: cut the PC off the network, unplug backup drives, and follow `prohori help-me ransomware`.
- Make a copy of your most important files on a drive that you unplug afterwards.
- When all is well, make a new restore point: System Protection > Create.

## False positives

- You switched System Protection off, or cleaned up the drive.
- Very little room is left on the drive.

## ATT&CK

- T1490 Inhibit System Recovery (Impact)
