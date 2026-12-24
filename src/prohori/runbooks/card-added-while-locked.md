# A card was added while the screen was locked

**Rules:** PRH-DEV-002

## What it means

A new device on the PCI bus appeared while nobody was signed in at the screen. Such devices, also
through a Thunderbolt or USB4 socket, can read the PC's memory. Somebody may be at the PC.

## Triage

1. Was it you, or somebody you know, who plugged something in?
2. Is Kernel DMA protection on? `prohori checkup` tells.

## Recommended actions

- If it was not you, unplug it and shut the PC down.
- Turn on Kernel DMA protection and drive encryption, and require a sign-in after sleep.

## False positives

- You plugged in a dock or an external graphics card while the screen was locked.

## ATT&CK

- T1200 Hardware Additions (Initial Access)
