# Security Policy

## Supported versions

Security fixes are applied to the latest release only.

| Version | Supported |
| --------- | ----------- |
| 1.12.x | Yes |
| < 1.12 | No |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/UtshaBasak/Prohori/security/advisories/new).
Include the affected version, a description of the impact and a minimal reproduction using
synthetic data. You should receive an acknowledgement within 7 days.

## Scope

Prohori processes untrusted input (log files, rule files, datasets, third-party API responses).
In-scope issues include, for example:

- Code execution, path traversal or resource exhaustion triggered by crafted logs, rules or datasets.
- Injection into generated reports (HTML, Markdown, CSV).
- Leakage of API keys or other secrets into output, logs or caches.
- Report output that executes or renders attacker-controlled content (HTML, Markdown links,
  spreadsheet formulas), or a `--redact` report that still contains an account name or address.
- Private, reserved or documentation IP addresses being sent to external enrichment services
  (they must never leave the machine; see `docs/ENRICHMENT.md`).
- Prompt injection that makes the optional LLM analyst misreport an incident, in particular
  an answer that cites a value or link not in the incident or its sources and is still shown
  (see `docs/LLM_ANALYST.md`).

The threat model, with the controls for each boundary and the residual risks, is in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Intended use

Prohori is a defensive tool. It contains no exploit code and its simulator writes log files only.
