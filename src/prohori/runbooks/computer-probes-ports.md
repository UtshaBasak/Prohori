# Another computer tried many ports of this PC

**Rules:** PRH-SPREAD-004

## What it means

Windows Firewall turned away connections from one address to at least 15 different ports within 5
minutes. Somebody, or an infected device, looks for a way in. The firewall did its work: these
connections were refused.

## Triage

1. Whose address is it (`source.ip`)? Your router's list of devices shows the ones at home.
2. Is it a phone, a camera or another PC of yours? Then that device may be infected.
3. Are you in a public network, such as a cafe? Then it is a stranger's.

## Recommended actions

- In a public network, leave it, or set it to "Public" in Settings > Network & internet.
- At home, take the device off the network and update or reset it.
- A playbook can block the address for a while; Prohori never blocks your router or DNS server.

## False positives

- A router or security program that checks the devices of your network.
- Your own network scanner on another computer.

## ATT&CK

- T1046 Network Service Discovery (Discovery)
