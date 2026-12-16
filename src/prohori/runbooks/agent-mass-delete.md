# An AI agent's processes deleted many files

**Rules:** PRH-WIN-013

## What it means

The Prohori service follows the process tree of each AI agent it recognises (Claude Code, Codex
CLI, Gemini CLI, Cursor CLI, aider, opencode, Qwen Code, Amp): the agent's own process and every
program it started, such as `cmd.exe` running `python.exe`. At least 100 files were deleted
within a minute by processes of one such tree. `extra.agent` names the agent and
`extra.agent_root` its process (`pid@start time`).

This is the case no hook sees: an agent without a hook, or a script the agent wrote and then
started, deleting files directly.

## Triage

1. Was the agent doing a clean-up you asked for? Read its session in the agent's own window.
2. Look at which files went: `prohori audit show --kind alert` lists the alert; the deleted
   paths are in the events of the agent's processes.
3. Is the agent's process tree frozen? `prohori respond list` shows a
   `suspend_agent_tree` action when a playbook enforces one.

## Recommended actions

- If the deletes were not wanted, leave the tree frozen, and put the files back: a playbook
  with `restore_agent_files` copies them back from the copy of the agent's working folder taken
  when it started (only files that were there then; see the limits in `docs/ENDPOINT.md`).
- Then end the agent yourself, or resume it with `prohori respond undo ACTION_ID` if the deletes
  were expected.
- Give the agent a hook (`prohori guard hook-config --agent ...`) where it has one, so deletes are
  staged before they happen.

## False positives

- A clean-up you asked the agent for (removing build output, an old folder).
- A build tool the agent started that clears its own output folder.

## ATT&CK

- T1485 Data Destruction (Impact)
