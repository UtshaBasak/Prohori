# A command that hides or fetches something was put into the Run window

**Rules:** PRH-WIN-028

## What it means

A web page showed a false "I am not a robot" or an error and told somebody to press Windows+R, Ctrl+V and Enter. What was in the clipboard by then was a command that
fetches a program and runs it. No real page asks for that.

## Triage

1. Did you just paste something because a page told you to? Then act now.
2. `prohori story list` shows what the command started and where it connected to.
3. Did you type the command yourself? Then nothing happened.

## Recommended actions

- Cut the PC off the network: `prohori help-me program`.
- From another device, change the passwords you have in the browser, first your mail and bank, and sign out everywhere: such commands mostly bring a password thief.
- Run a scan with Microsoft Defender Offline, then `prohori check-pc`.

## False positives

- Administrators and developers who type such commands into the Run window themselves.

## ATT&CK

- T1204.004 User Execution: Malicious Copy and Paste (Execution)
