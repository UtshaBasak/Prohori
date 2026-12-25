# One computer opened very many connections to a service of this PC

**Rules:** PRH-SPREAD-008

## What it means

Another computer (`source.ip`) opened at least a hundred connections within two minutes to one program of this PC (`process.executable`), and the firewall let them through. Somebody tries
passwords by the hundred, or wants to keep the service busy.

## Triage

1. Whose computer is it? One of your own home or company may do this for a backup.
2. Which service is it? Remote Desktop and file sharing are what is tried most.
3. Are there wrong passwords at the same time (PRH-WIN-001)?

## Recommended actions

- Block the address for a while: a playbook with `block_address`, or `prohori contain`.
- If you do not need the service from outside, close it: `prohori checkup fix remote-desktop`, `prohori neighbours refuse`.
- Use a long password for every account of this PC.

## False positives

- A backup, sync or monitoring program of your own network.
- Your own server under real load.

## ATT&CK

- T1110 Brute Force (Credential Access)
- T1499.002 Endpoint Denial of Service: Service Exhaustion Flood (Impact)
