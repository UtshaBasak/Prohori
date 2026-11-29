# AWS Lambda function code or configuration changed

**Rules:** PRH-AWS-012

## What it means

A Lambda function was created, or its code or configuration changed. Attackers run their own
code as functions, or change an existing function to steal the data or credentials it
handles. Deployments do the same, so look at who did it.

## Triage

1. Who (`user.name`), from where (`source.ip`, `user_agent`) and which function (`extra.function`)?
2. Was it a deployment from your pipeline, with its usual role and tools?
3. What role does the function run with, and what can that role reach?

## Recommended actions

- If it was not a deployment, roll the function back to a known version and disable the caller's credentials.
- Allow function changes only from the deployment role.

## False positives

- Deployments from a CI/CD pipeline or by developers.

## ATT&CK

- T1648 Serverless Execution (Execution)
