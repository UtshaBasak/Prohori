# An AI agent's instruction or settings file was tampered with

**Rules:** PRH-WIN-011

## What it means

The Prohori service looks at the AI agent's files in the installing user's profile every half
hour: its instruction files (`CLAUDE.md`, `AGENTS.md`, editor rule files), the memory Claude
Code keeps per project, and the Claude Code settings files that hold Prohori's hook.
`extra.why` says what it found in `extra.path`:

- **Prohori's hook removed from settings**, or the settings file gone: the guard is no longer
  asked before the agent's tool calls. A script the agent ran, or another program, may have
  switched the guard off.
- **Settings no longer valid JSON**: Claude Code may ignore the file, and the hook with it.
- **Signs of hidden instructions** (`extra.signs` names the kinds): text in an instruction or
  memory file that steers every later session of the agent. It may have been planted through a
  web page, an issue or a file the agent read.

## Triage

1. Run `prohori guard integrity` in the user's own prompt: it lists the files, what was found
   (with the text) and the approved copies.
2. Did you edit the file yourself at that time, or install or update a plugin?
3. Read the agent's records around that time (`prohori audit show --kind agent`): which tool
   call or command wrote the file.

## Recommended actions

- If you did not make the change, put the approved copy back: `prohori guard integrity
  --restore PATH` (it snapshots what is there first).
- For a removed hook, add it again (`prohori guard hook-config`), and consider putting it in
  the administrator-only `managed-settings.json`, which the agent cannot change.
- Look at what the agent did since the change: it may have followed the planted instructions.

## False positives

- Removing the hook on purpose, by editing the settings file by hand.
- A half-saved settings file while it is being edited.
- Documentation about prompt injection kept in an instruction or memory file.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
