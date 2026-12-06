# A Windows protection was switched off or weakened

**Rules:** PRH-WIN-008 (high-risk protections), PRH-WIN-009 (medium and low-risk ones)

## What it means

The Prohori service runs the security checkup a few minutes after it starts and once a day.
A protection is weaker than at the last run: it was on and is now off or only partly on
(`extra.before` and `extra.after`, with the check in `extra.check` and what was found in
`extra.state`). Malware and attackers switch protections off to work unseen, and weaken
logging so that what they do next leaves no trace.

Changes made with `prohori checkup fix` (or its undo), checks that only went out of date
(antivirus signatures, Windows Update) and Defender's real-time protection when Defender's own
event already raised PRH-WIN-007 do not alert.

## Triage

1. Which protection (`extra.check`), and when was the last run that found it on? A run after a
   start covers the time Prohori was stopped.
2. Did anyone change it on purpose: you, an installer, a group policy, another security product?
3. Run `prohori checkup -c <check> --details` to see its state now and why it matters.
4. Look at what happened around that time: alerts, new services, new programs, a Defender
   setting change (event 5007 in the Defender log).

## Recommended actions

- If the change was not planned, switch the protection back on (`prohori checkup` says how; many
  have `prohori checkup fix <check>`) and treat the PC as possibly compromised: run a full
  Defender scan and review recent alerts.
- If it was planned, nothing to do; the next run takes the new state as known.

## False positives

- Someone changing the setting on purpose (Windows Security, a group policy, an installer or
  another security product).

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
