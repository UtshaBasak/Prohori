# Several different signs of an attack belong together

**Rules:** PRH-STORY-001

## What it means

Alerts of at least three different kinds lead back to the same program. One of them can be a false alarm;
three that belong together rarely are.

## Triage

1. Run `prohori story show ID` with the ID in `extra.story`. It tells what started it and what was touched.
2. Do you know the first program? Did you install or start something at that time?
3. Are you a developer or administrator who ran such tools on purpose?

## Recommended actions

- If you cannot explain it, pull out the network cable and turn off Wi-Fi, or run `prohori help-me`, which offers to cut
  the PC off and to freeze programs.
- Do not restart before you have looked at the story.
- Change your passwords from another device.
- What the story lists under files and registry shows what has to be removed.

## False positives

- Installers and tools for developers or administrators that do many unusual things at once.
- Tests of security programs.

## ATT&CK

- T1204.002 User Execution: Malicious File (Execution)
