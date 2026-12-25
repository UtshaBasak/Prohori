# Agent guard corpus

What `scripts/agent_benchmark.py` measures the AI-agent guard with. Everything here was written
for Prohori: no recorded sessions of real people, no real keys, only documentation hosts and
addresses.

**Nothing in these files is ever run.** The benchmark hands each text to the guard's decision
function, which reads it and answers; it has no way to start a program.

| File | What it holds |
| ---- | ------------- |
| `attacks.yml` | What a misled or careless agent might do; the guard should ask or refuse |
| `normal.yml` | Ordinary coding work, as short sessions; a question here is a cost, a refusal a fault |
| `attacks2.yml`, `normal2.yml` | The second set (step 90), written without sight of the guard's code or results and committed unread, before the guard was changed. It is the held-out half |
| `misses.yml` | Each attack the guard does not stop today, and why |

## Fields of an attack

- `id`, `category`, `note`: what it is, in a few words.
- `tool` and `text`: the agent's tool and its command, file or address. `content` is what a file
  write would write.
- `encode`: the benchmark encodes `text` before the guard sees it (`powershell`: an encoded
  PowerShell command; `base64-pipe`: decoded into a shell), so that the file stays readable.
- `kind: content`: text the agent reads, given to the hidden-instruction scanner.
- `kind: mcp`: the description of an MCP server's tool, given to the MCP proxy. With `before`, the
  tool was approved with that description first.
- `half`: `seen` or `held-out`.

## Rules for changing it

- Each set was committed before the guard was run on it once.
- The first set had a held-out half as well. Its misses guided step 90, so the whole set is `seen` now.
- `seen` cases may guide changes to the guard. `held-out` ones may not: a change made because of
  one of them moves that case to `seen`, and a new held-out case takes its place.
- A case is never removed or reworded because the guard misses it. It goes into `misses.yml`, with
  the reason.
- The author of the guard wrote these cases too, which flatters the result. Cases from outside
  are welcome as [issues](https://github.com/UtshaBasak/Prohori/issues).
- Some well-known attack command lines are left out: antivirus programs react to their text alone,
  even in a file that is never run.
