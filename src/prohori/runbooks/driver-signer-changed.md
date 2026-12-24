# A driver you had is now signed by somebody new

**Rules:** PRH-DRV-003

## What it means

The file of a driver this PC already had was replaced, and its new signer has vouched for no other
driver here. Updates mostly keep their maker, so this is worth a look.

## Triage

1. Compare `extra.before` and `extra.signer`: do both belong to the maker of the device?
2. Did you or Windows Update install a driver just before?

## Recommended actions

- If you cannot explain it: Device Manager > the device > Driver > Roll Back Driver.
- Search for the signer's name together with the word vulnerable: attackers bring signed drivers with known holes.

## False positives

- The maker was bought or changed its name.
- Another maker's driver for the same device.

## ATT&CK

- T1543.003 Create or Modify System Process: Windows Service (Persistence, Privilege Escalation)
