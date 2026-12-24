# Many computers tried to reach this PC at once

**Rules:** PRH-SPREAD-005

## What it means

Windows Firewall turned away connections from at least 20 different addresses within a minute. At
home the router keeps strangers out, so either the PC is open to the internet, or several devices of
the network act together.

## Triage

1. Are the addresses from your network (such as 192.168...) or from the internet?
2. Is the PC connected without a router, or did somebody open a port or a "DMZ" for it there?
3. Did you just close a file-sharing program? Others keep knocking for a while.

## Recommended actions

- Close opened ports in the router, and switch off its automatic port opening (UPnP).
- Keep Windows Firewall on, and Remote Desktop off if you do not use it: `prohori checkup`.
- For addresses of your own network, look for infected devices.

## False positives

- A PC connected to the internet without a router, where strangers knock all day.
- A file-sharing program that was closed a moment ago.

## ATT&CK

- T1595 Active Scanning (Reconnaissance)
