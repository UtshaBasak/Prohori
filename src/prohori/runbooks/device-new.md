# A device was used with this PC for the first time

**Rules:** PRH-DEV-003

## What it means

A disk, a USB network card or a card was plugged in that this PC has not seen before, or a keyboard
was added while the PC was off. Told once for each model, so that you can say whether it was you.

## Triage

1. Did you plug it in? `extra.kind`, `extra.name` and `extra.when` tell what and when.

## Recommended actions

- If it was you, nothing.
- If not, look for it on the PC and take it out. A network card you do not know can lead your traffic elsewhere.

## False positives

- Every new stick, disk, network adapter, dock or graphics card.

## ATT&CK

- T1200 Hardware Additions; T1091 Replication Through Removable Media (Initial Access)
