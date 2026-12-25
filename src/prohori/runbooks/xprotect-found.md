# The Mac's own scanner found malware

**Rules:** PRH-MAC-001

## What it means

XProtect, which comes with macOS, recognised a file as malware. It normally stops or removes it at once.

## Triage

1. Do you know the file? The alert names it. Think of what you opened or installed shortly before.
2. Look for other alerts of the same hour: `prohori story`.
3. `prohori startup list --new --odd` shows whether something was set to start by itself.

## Recommended actions

- Move the file to the Trash and empty it, if it is still there.
- Remove what you do not know from System Settings > General > Login Items & Extensions.
- If you typed a password after the file was opened, change it from another device.
- If it had run for some time, erase the Mac and set it up anew: System Settings > General > Transfer or Reset.

## False positives

- A file made to test scanners.

## ATT&CK

- T1204.002 Malicious File (Execution)
