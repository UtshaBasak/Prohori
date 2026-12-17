# An AI agent's processes reached a host off its network allow-list

**Rules:** PRH-WIN-016

## What it means

The Prohori service follows the process tree of each AI agent it recognises: the agent and every
program it started. A process of such a tree (`extra.agent` names the agent, `extra.agent_root`
its process) looked up, or connected to, a host (`extra.agent_destination`) that is not on the
agent's network allow-list: model services, package registries and code hosts, plus the hosts in
the policy's `guard.network`. A prompt-injected agent sending code, keys or files to an
attacker's server looks like this.

The guard asks about such hosts before a hooked agent's command runs (step 53a). This alert
comes from Sysmon's DNS and network events, after the fact: from a script the agent started, or
an agent without a hook. One alert is raised per tree and host.

## Triage

1. Is the host one the agent's work needs (a documentation site, a mirror, an API you use)?
2. What did the tree send? A lookup of a long or random-looking name (`<data>.example`) can carry
   data in the name itself.
3. Which process was it? The alert's `process` fields name it; `prohori service status` lists the
   agent's trees.

## Recommended actions

- If you do not know the host, stop the agent (a playbook can freeze its tree with
  `suspend_agent_tree`) and rotate keys the agent could read.
- If the host is fine, add it to the policy's `guard.network.allow` (or the agent's own list).

## False positives

- Sites or APIs the agent's work really needs.
- A tool the agent ran that reports to its own service (telemetry, update checks).

## ATT&CK

- T1048 Exfiltration Over Alternative Protocol (Exfiltration)
- T1071 Application Layer Protocol (Command and Control)
