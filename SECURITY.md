# Security policy

## Supported releases

Security fixes are maintained for the latest `3.x` release. Use the latest tagged release before reporting an issue.

## Reporting a vulnerability

Please report suspected vulnerabilities through GitHub's private vulnerability reporting feature for this repository when it is enabled. If private reporting is unavailable, contact the repository maintainers privately before opening a public issue.

Include the affected version or commit, deployment mode, impact, and a minimal reproduction that does not expose real credentials or customer data. Do not include live tokens, API keys, personal data, or production prompts in a report.

We will acknowledge a report as soon as practical, coordinate a fix and disclosure timeline with the reporter, and credit the reporter unless they prefer to remain anonymous. This project is maintained on a best-effort basis; no response-time or remediation SLA is implied.

## Scope and safe use

The demo sandbox is intentionally vulnerable and must stay on loopback or an isolated private container network. Red-team probes must only target systems for which the operator has explicit authorization. The project is an engineering starter and does not claim certification or complete prevention of prompt injection, data leakage, or unsafe tool behavior.
