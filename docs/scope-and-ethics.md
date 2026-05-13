# Scope and Ethics

This project is for defensive security work only.

## Authorized targets only

Run scans only against:

- your own local network;
- a dedicated lab VM;
- a training environment;
- a system or network with explicit authorization.

Do not use this project against public IP ranges, third-party networks, employer assets or student platforms unless the scope is documented and approved.

## What the project does

- Runs controlled Nmap scans with fixed profiles.
- Parses XML output locally.
- Classifies exposed services with simple defensive rules.
- Generates a remediation-oriented Markdown report.

## What the project does not do

- No credential storage.
- No password guessing.
- No exploitation.
- No persistence.
- No evasion.
- No aggressive scan profile by default.

## Operator responsibilities

The operator must confirm scope, timing and permission before scanning. The generated report is a decision-support document, not proof of compromise or exploitability.

For professional use, keep evidence of authorization, scan dates, target ranges, profiles used and report recipients.
