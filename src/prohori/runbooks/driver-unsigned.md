# A driver nobody vouches for was added to this PC

**Rules:** PRH-DRV-002

## What it means

A driver was registered, or took the place of another, and neither the file nor a catalogue of
Windows has a signature that Windows trusts. Drivers run in the core of Windows and can hide
programs and switch protections off. Told before the driver has to be loaded.

## Triage

1. What did you install just before? `extra.driver` and `extra.path` name the driver.
2. Was another driver replaced (`extra.before`)?
3. Look for PRH-DRV-001: then it was loaded as well.

## Recommended actions

- If you cannot explain it, restart into Safe Mode and remove the program that brought it.
- Turn on memory integrity (`prohori checkup`): Windows then refuses such drivers.
- Run Microsoft Defender Offline scan.

## False positives

- Driver developers who switched Windows' signature check off.
- Very old hardware whose driver was never signed.

## ATT&CK

- T1543.003 Create or Modify System Process: Windows Service; T1014 Rootkit
