# Program nobody vouches for started

**Rules:** PRH-WIN-019

## What it means

A program without a signature Windows trusts was started from a folder where any program may put
files, for the first time from there. `extra.trust_reasons` says what speaks against it. That
alone is no attack: small honest tools and programs you build yourself look the same.

## Triage

1. Do you know the program, and did you put it there?
2. Which program started it (`process.parent.name`)? An installer or your own build tool explains
   it.
3. Did other alerts come with it, such as a start-up entry or hidden PowerShell? Then take it
   seriously.

## Recommended actions

- If you do not know it, scan its folder with Microsoft Defender.
- To set it aside until you know more, run `prohori help-me` and choose the unknown program: it is
  frozen and moved to the quarantine after your yes, and can be put back.
- For a tool of your own, nothing is needed: it is alerted once for each place.

## False positives

- Tools of small projects, which often have no signature.
- Programs you built yourself.

## ATT&CK

- T1204.002 User Execution: Malicious File (Execution)
