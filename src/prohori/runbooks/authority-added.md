# Certificate authority added to those your PC trusts

**Rules:** PRH-LAN-003

## What it means

Somebody added an authority whose certificates this PC trusts from now on. Whoever holds its key can
pretend to be any website without a warning.

## Triage

1. Do you know the name (`extra.authority`)? What did you install just before?
2. Is it your antivirus, your company or a tool for developers?

## Recommended actions

- If you do not know it, remove it: run `certmgr.msc` > Trusted Root Certification Authorities, and look
  for the name. For all users of the PC it is `certlm.msc`, as administrator.
- Remove the program that brought it, or it comes back.
- Change passwords you used since then, from another device.

## False positives

- Antivirus programs that look into encrypted connections.
- Your company, and tools for developers such as mkcert or Fiddler.

## ATT&CK

- T1553.004 Subvert Trust Controls: Install Root Certificate (Defense Impairment)
