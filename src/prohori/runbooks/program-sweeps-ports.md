# One program connected to many ports of one computer

**Rules:** PRH-SPREAD-002

## What it means

One program on this PC connected to at least 10 different ports of another address within a
minute. That is how a program, or an AI agent that was led astray, looks for a weak service.

## Triage

1. Which program was it (`process.executable`), and which address did it try (`destination.ip`)?
2. Were you testing something, or did you ask an AI agent to?
3. Is the address your router, another PC of yours, or somebody else's?

## Recommended actions

- If you did not ask for it, freeze the program and look at what started it.
- For an AI agent, look at its session: `prohori agents sessions`.
- Never scan addresses that are not yours; it can be against the law.

## False positives

- A port scanner you started yourself.
- Administration tools that look after one computer through many ports.

## ATT&CK

- T1046 Network Service Discovery (Discovery)
