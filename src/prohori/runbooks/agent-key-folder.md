# An AI agent's processes changed a key or credential folder

**Rules:** PRH-WIN-014

## What it means

The Prohori service follows the process tree of each AI agent it recognises: the agent and every
program it started. A process of such a tree (`extra.agent` names the agent, `extra.agent_root`
its process) wrote or deleted a file in a folder that holds sign-in keys or cloud credentials
(`.ssh`, `.aws`, `.azure`, `.config\gcloud`, `.kube`, `.gnupg`, `.docker`), or put a file in a
Startup folder.

The guard refuses this to an agent's own tools; here a script or program the agent started did
it, where no hook looks. A key added to `.ssh\authorized_keys`, a changed cloud credentials file
or a file in Startup can give someone else a way in.

## Triage

1. Did you ask the agent to set up a key, a cloud sign-in or something that starts with Windows?
2. Open the file named in the alert: is there a key, an account or a program you do not know?
3. Is the agent's process tree frozen? `prohori respond list` shows a `suspend_agent_tree`
   action when a playbook enforces one.

## Recommended actions

- If you did not ask for it, remove what was added (an `authorized_keys` line, a profile in the
  credentials file, the Startup item), then rotate any key or token the agent could have read.
- End the agent, or resume it with `prohori respond undo ACTION_ID` if the change was expected.
- Give the agent a hook where it has one (`prohori guard hook-config --agent ...`): the guard
  refuses such changes before they happen.

## False positives

- Setting up a key or cloud sign-in you asked the agent to do.
- A tool the agent ran that refreshes its own credentials file (cloud command-line tools).

## ATT&CK

- T1098.004 SSH Authorized Keys (Persistence)
- T1547.001 Registry Run Keys / Startup Folder (Persistence)
