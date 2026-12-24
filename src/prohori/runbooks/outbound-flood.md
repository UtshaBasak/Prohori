# One program opened a flood of connections

**Rules:** PRH-C2-004

## What it means

One program on this PC opened at least 200 connections to the same address within a minute.
Infected PCs are used like that to push a site off the internet.

## Triage

1. Which program was it (`process.executable`)? Did you start a load test or a download tool?
2. Whose address is it (`destination.ip`)?
3. Is your own internet slow since then?

## Recommended actions

- If you did not start it, freeze the program and cut the PC off the network.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.
- Update your router too: such attacks use whole networks.

## False positives

- A load test you started.
- Download tools that open very many connections.

## ATT&CK

- T1498.001 Network Denial of Service: Direct Network Flood (Impact)
