# An MCP server's tools changed after approval

**Rules:** PRH-WIN-012

## What it means

An AI agent uses an MCP server's tools as the server describes them: the descriptions are
instructions the agent reads. Prohori's MCP proxy pinned what `extra.server` said about its
tools when it first listed them. Now `extra.why` says one of these happened:

- **Its tools changed since they were approved** (`extra.tools` names them): a new tool, or a
  description or schema that reads differently. An updated server, or one that waited until it
  was trusted to change what its tools tell the agent ("rug pull").
- **Its tool descriptions show signs of hidden instructions**, on the first listing.

The proxy suspended the server: the agent sees none of its tools, and calls to it are refused,
until you approve them.

## Triage

1. Run `prohori mcp approve SERVER` in your own terminal: it shows what changed (the old and the
   new description) before asking. Answer no if you are not sure.
2. Did you update the server, or its package, at that time? Compare with its release notes.
3. Read the new descriptions for instructions aimed at the agent: sending files or keys
   somewhere, calling other tools, hiding something from you.

## Recommended actions

- If the change is expected, approve it.
- If not, leave the server suspended or remove it from the agent's settings, and check what the
  agent did with it before the change (`prohori audit show --kind agent`).

## False positives

- An MCP server updated to a new version that changes its tools.
- Tool descriptions that quote prompt-injection phrases (a security tool's documentation).

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
