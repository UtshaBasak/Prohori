# The firmware was updated, or a new card takes part in the start

**Rules:** PRH-BOOT-004

## What it means

The firmware has another version than before, or a card or device brought a program along that runs
before Windows. Both are mostly wanted. Told once for each, so that you can say whether it was you.

## Triage

1. `extra.part` is `firmware`: does the new version (`extra.after`) exist on the maker's website?
2. `extra.part` is `card`: did you add a card, a disk or a docking station?

## Recommended actions

- If it was you, nothing.
- If not, look at what was plugged in, and install the maker's newest firmware.

## False positives

- An update of the firmware by you, Windows Update or a tool of the PC's maker.
- A new graphics or network card, or a docking station.

## ATT&CK

- T1542.001 and T1542.002 Pre-OS Boot: System Firmware, Component Firmware (Persistence, Stealth)
