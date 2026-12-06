# Defender real-time protection turned off

**Rules:** PRH-WIN-007

## What it means

Microsoft Defender reported that its real-time protection was turned off (event 5001 in the
Defender log). While it is off, files are not scanned when they are opened, downloaded or run.
Malware and attackers turn it off before running their tools.

## Triage

1. When did it happen (`first_seen`), and was anyone at the PC changing settings then?
2. Is another antivirus installed? Defender turns its own protection off when another product
   takes over; Windows Security then names that product.
3. Look at what followed: new programs started, encoded PowerShell, new services or scheduled
   tasks (`prohori audit show --kind alert`).
4. Is Tamper Protection on (`prohori checkup -c defender-tamper`)? With it on, only someone at
   the PC (or malware with SYSTEM rights) can turn real-time protection off.

## Recommended actions

- Turn it back on: Windows Security > Virus & threat protection > Manage settings > Real-time
  protection.
- If nobody turned it off on purpose, run a full or offline scan (Microsoft Defender Offline)
  and treat the PC as possibly compromised.
- Turn on Tamper Protection so programs cannot switch Defender off.

## False positives

- Someone turning it off by hand for a moment, for example to install trusted software.
- Another antivirus taking over.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
