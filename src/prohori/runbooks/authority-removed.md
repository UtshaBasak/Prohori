# A certificate authority your PC trusted was removed

**Rules:** PRH-LAN-005

## What it means

An authority that had been added to this PC (`extra.authority`), not one Windows brings along, is no longer trusted. Whoever holds its key can no longer pretend to be other websites here.

## Triage

1. Did you or an uninstaller remove it? Then nothing has to be done.
2. Did it belong to your company or to a security program you still use? Then ask there.

## Recommended actions

- If pages of your company show a warning now, tell the people who look after your PC. Do not click the warning away.
- If you did not expect any added authority, look at what else happened then: `prohori story list`.

## False positives

- You or an uninstaller removed it.
- Your company replaced it by a new one.

## ATT&CK

- T1553.004 Subvert Trust Controls: Install Root Certificate (Defense Impairment)
