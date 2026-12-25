# You are in a Wi-Fi without a password

**Rules:** PRH-LAN-004

## What it means

The Wi-Fi (`extra.wifi`) is not protected. Pages with a lock (`https`) stay secret; which pages you visit, and what old programs send, does not. Anybody can set up another Wi-Fi with the
same name. Each name is told once.

## Triage

1. Did you join it on purpose, and does it belong to the place you are in?

## Recommended actions

- Do not do your banking there, or use your phone's own connection for it.
- `prohori neighbours refuse` keeps other devices of the Wi-Fi away from this PC.
- When you leave, let Windows forget it: Settings > Network & internet > Wi-Fi > Manage known networks. Otherwise the PC joins any Wi-Fi with that name by itself.

## False positives

- The Wi-Fi of a cafe, hotel or train that you joined on purpose.

## ATT&CK

- T1557 Adversary-in-the-Middle (Credential Access, Collection)
