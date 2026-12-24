# One program connected to several computers

**Rules:** PRH-SPREAD-001

## What it means

One program connected to at least 5 different addresses of the local network within 5 minutes, on
the ports for file sharing, remote control and remote administration. Worms look for the next
computer like that.

## Triage

1. Which program was it (`process.executable`)? Did you start a scanner or an administration tool?
2. Do the other computers show alerts too? Then the source may be one of them.
3. Look at what the program wrote to shared folders afterwards (PRH-SPREAD-003).

## Recommended actions

- If you cannot explain it, freeze the program or cut this PC off the network at once: the others
  are at risk.
- Install the Windows updates on every computer; worms use holes that are closed already.
- Switch off file sharing and Remote Desktop where nobody needs them.

## False positives

- A network scanner or administration tool you started.
- Company software that looks after many computers.

## ATT&CK

- T1021 Remote Services (Lateral Movement)
- T1210 Exploitation of Remote Services (Lateral Movement)
- T1046 Network Service Discovery (Discovery)
