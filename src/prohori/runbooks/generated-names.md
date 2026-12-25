# A program nobody vouches for looked up names a machine made up

**Rules:** PRH-C2-007

## What it means

Some malware makes up new names every day and looks them up until one belongs to its controller, so that taking one name away does not help. A program without a trusted signature looked up
five such names within ten minutes. Whether a name looks made up is judged by its letters; about half of those of ten to fourteen letters are recognised.

## Triage

1. Which program was it (`process.executable`), and which names (`extra.generated_name`)?
2. Did you start it, and from where did you get it?
3. `prohori story list` shows what else it did.

## Recommended actions

- If you do not know it, freeze it (`prohori help-me program`), and take the PC off the network until you know more.
- Scan the PC with Microsoft Defender Offline and run `prohori check-pc`.

## False positives

- A small tool of your own that checks many addresses.

## ATT&CK

- T1568.002 Dynamic Resolution: Domain Generation Algorithms (Command and Control)
