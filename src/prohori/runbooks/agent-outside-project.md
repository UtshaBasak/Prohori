# An AI agent's processes changed files outside its project folder

**Rules:** PRH-WIN-015

## What it means

The Prohori service follows the process tree of each AI agent it recognises: the agent and every
program it started. A process of such a tree (`extra.agent` names the agent, `extra.agent_root`
its process) deleted a file, or created a program or script, outside the agent's project folder
(`extra.agent_outside`): the folder the agent started in, widened to the git work tree around
it. Temporary folders, `AppData`, package caches and the agents' own folders do not count.

An agent working on one project has little reason to touch your Documents or another project.
The guard asks before an agent's own tools do this (step 53b); here a script or program the
agent started did it, or an agent without a hook. One alert is raised per folder.

## Triage

1. Did you ask the agent to work in that folder (move files, clean up, install something)?
2. Look at the file named in the alert: was it deleted, or is a new program or script there?
3. Check for more: `prohori audit show --kind alert` lists the tree's other alerts.

## Recommended actions

- If you did not ask for it, stop the agent. A playbook can freeze its whole tree
  (`suspend_agent_tree`) and put deleted files back (`restore_agent_files`, for files in the
  agent's own folder).
- Restore deleted files from the Recycle Bin, File History or a backup; delete a program or
  script you do not recognise after checking it.
- Give the agent a hook where it has one (`prohori guard hook-config --agent ...`), so its own
  tools are asked about first.

## False positives

- Work you asked the agent to do in another folder.
- A tool the agent ran that keeps its files in a folder of its own outside `AppData`.

## ATT&CK

- T1485 Data Destruction (Impact)
