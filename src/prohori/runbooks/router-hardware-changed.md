# Router answers from other hardware

**Rules:** PRH-LAN-001

## What it means

Within a minute, and without a change of network, the address of your router began to belong to other
hardware. That is how somebody in the same network puts their device between you and the internet to
read along.

## Triage

1. Was the router just replaced or restarted?
2. `extra.shared_with` names another device with the same hardware. Whose is it?
3. Are you in a public network? Then it is likely an attack.

## Recommended actions

- Leave the network, or use mobile data. Do not sign in anywhere until then.
- Never click away a certificate warning in the browser: it is the sign that somebody reads along.
- At home, look at the list of devices in the router, and change the Wi-Fi password.

## False positives

- Two routers that stand in for each other.
- A router that was just replaced or restarted with other settings.

## ATT&CK

- T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning (Credential Access)
