# A keyboard this PC has never seen was plugged in

**Rules:** PRH-DEV-001

## What it means

A device that says it is a keyboard was plugged in while the PC was running. Sticks sold for attacks
do this: they type commands within seconds. A real new keyboard, a receiver for one, or a dock
looks the same. Told once for each model.

## Triage

1. Did you just plug in a keyboard, a receiver or a dock? `extra.name` is what the device claims to be.
2. Did the alerts that follow name a program that was started just after?

## Recommended actions

- If it was not you, or it looks like a memory stick: pull it out and lock the screen (Windows key + L).
- Do not plug in sticks you found.

## False positives

- A new keyboard, a receiver for a wireless one, a docking station.
- Mice, scanners and security keys that also present themselves as a keyboard.

## ATT&CK

- T1200 Hardware Additions (Initial Access); T1674 Input Injection (Execution)
