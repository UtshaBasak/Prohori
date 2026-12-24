# The PC's firmware changed without an update

**Rules:** PRH-BOOT-003

## What it means

The firmware measured itself differently than before although its version stayed the same, or the
master key of Secure Boot was replaced. Firmware that was tampered with survives a new disk.
This is rare; most often somebody reset or changed the firmware's settings.

## Triage

1. `extra.part` tells which it was: the firmware, or the master key.
2. Did you, or a repair shop, change something in the firmware settings (BIOS)?
3. Did a tool of the PC's maker, or Windows Update, install firmware?

## Recommended actions

- If you cannot explain it, install the newest firmware from the maker's website: that overwrites it.
- Set the keys of Secure Boot back to the factory's in the firmware settings.
- Keep the PC off the network until then.

## False positives

- The firmware's settings or the keys of Secure Boot were reset.
- An update of a part of the firmware that keeps the version number.
- The PC came back from a repair with another mainboard.

## ATT&CK

- T1542.001 Pre-OS Boot: System Firmware (Persistence, Stealth)
