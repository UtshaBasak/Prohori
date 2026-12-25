# A program for remote access runs here for the first time

**Rules:** PRH-WIN-027

## What it means

A program started that lets somebody else see and use this PC over the internet. Support staff use such programs. Scammers who say that they call from Microsoft, your
bank or the police have people install the same ones.

## Triage

1. Did somebody on the telephone or in a message ask you to install it? Then hang up now. Microsoft, banks and the police never do that.
2. Do you use the program yourself, or did you call your own support? Then all is well.

## Recommended actions

- Take the PC off the internet, or run `prohori help-me scam`: it cuts the PC off and freezes the program after your yes.
- Remove the program in Settings > Apps > Installed apps.
- If you signed in to your bank or paid while somebody was connected, call the bank now, with the number on your card.

## False positives

- You use the program yourself, or your support asked you to and you called them.

## ATT&CK

- T1219.002 Remote Desktop Software (Command and Control)
