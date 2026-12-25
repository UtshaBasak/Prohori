# A program nobody vouches for waits for calls from the network

**Rules:** PRH-NET-004

## What it means

A program opened a port (`extra.port`) that other devices can reach, and nobody vouches for it, or it is a program of Windows that runs what somebody else wrote. A back door waits like that
for its master. Whether anybody gets through also depends on Windows Firewall and your router.

## Triage

1. Do you know the program (`process.executable`)? Did you start a server, a game or a tool for developers?
2. `prohori connections` shows who is connected to it now.
3. Did Windows ask you whether to let it through the firewall? What did you answer?

## Recommended actions

- If you do not know it, freeze it: `prohori help-me program`. Then run a scan with Microsoft Defender Offline.
- If you know it and need it only on this PC, set it to listen at `127.0.0.1`.
- `prohori neighbours refuse` closes the doors of Windows itself to your local network.

## False positives

- A server, game or tool for developers without a signature.
- A program you built yourself.

## ATT&CK

- T1571 Non-Standard Port (Command and Control)
