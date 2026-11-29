# AWS Lambda function code or configuration changed

**Rules:** PRH-AWS-012

## What it means

A Lambda function was created, or its code or configuration changed. Attackers run their own
code as functions, or change an existing function to steal the data or credentials it
handles. Deployments do the same, so look at who did it. Changes by a CI/CD pipeline that
signs in through web identity federation (OpenID Connect, as GitHub Actions and GitLab do) and
by CloudFormation are not flagged.

## Triage

1. Who (`user.name`), from where (`source.ip`, `user_agent`) and which function (`extra.function`)?
2. Was it a deployment from your pipeline, with its usual role and tools?
3. What role does the function run with, and what can that role reach?

## Recommended actions

- If it was not a deployment, roll the function back to a known version and disable the caller's credentials.
- Allow function changes only from the deployment role.

## False positives

- Deployments by developers, or by a pipeline that uses an IAM user's long-lived keys:
  suppress that user, or move the pipeline to web identity federation.

## ATT&CK

- T1648 Serverless Execution (Execution)
