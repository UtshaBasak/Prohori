# The first driver of a maker new to this PC

**Rules:** PRH-DRV-004

## What it means

A driver was added whose signer has vouched for no driver here before. That is normal with new
hardware, games and tools that look deep into the PC. Attackers also bring signed drivers of
others that have known holes. Told once for each maker.

## Triage

1. Do you know the maker (`extra.signer`) and what brought the driver?

## Recommended actions

- If you installed it, nothing.
- If not, remove the program that brought it, and check that the list of refused drivers is on (`prohori checkup`).

## False positives

- New hardware, and programs with a driver of their own: games, virtual machines, disk tools.

## ATT&CK

- T1543.003 Create or Modify System Process: Windows Service (Persistence, Privilege Escalation)
