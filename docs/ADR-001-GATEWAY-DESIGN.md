# ADR-001: Sidecar gateway as the enforcement point

- **Status:** Accepted
- **Date:** 2026-11-13
- **Updated:** 2026-11-14

## Context

AI applications need consistent request limits, identity and tenant context, prompt checks, tool authorization, retrieval scope, output sanitization, and audit. An in-process SDK can access richer application state, but each application can omit or drift from its controls. A sidecar gateway centralizes policy and telemetry and gives operators one network boundary to observe and enforce.

The tradeoff is an additional network hop and a high-value service dependency. Its overhead must be measured independently from provider latency. The local deterministic mock keeps development and regression measurements reproducible without a provider credential.

## Decision

Use an OpenAI-compatible FastAPI sidecar as the primary control point. It verifies configured JWT identity, derives tenant scope from the signed claim, applies bounded L1/L2 checks before forwarding model requests, sanitizes provider output, and records metadata-only decisions. Streaming and provider-managed function tools are rejected. A provider response that unexpectedly contains a tool call is not returned to the application.

Tool operations use a separate MCP route. The gateway selects an operator-configured endpoint by allowlisted tool name, validates identity, role, argument schema and tenant binding, verifies action-bound approval for critical actions, then performs the JSON-RPC call using that tool's dedicated service credential. Approval replay state uses SQLite for a single host or atomic Redis for shared deployments. RAG operations use a Chroma adapter that adds the verified tenant predicate and validates returned tenant metadata.

Production policy uses OIDC/JWKS and a detached Ed25519 policy signature. Policy revision, canonical digest, active integrations, and measured control evidence are exposed via the security posture endpoint. Policy replacement and rollback happen through a signed deployment bundle and controlled restart; the gateway does not expose unauthenticated policy mutation.

## Consequences

- One proxy hop adds latency. `/metrics` separates total request time from gateway overhead, provider/vector wait, and tool policy time. Percentiles are in-memory rolling samples per worker and tenant; they are not a durable SLO history.
- There is no claimed p99 SLA until representative concurrency, payload sizes, upstream behavior, and cold/warm conditions have been measured. The local filter benchmark does not measure full HTTP or provider latency.
- Redis coordinates tenant rate limits and approval replay across workers. Required-store loss fails closed. The gateway still needs high availability, backup/restore, and an operator-run deployment strategy.
- The local audit JSONL chain serializes POSIX multi-worker appends and detects edits/reordering. A privileged operator can rewrite the whole file; a separate SIEM/WORM sink and independent chain-head anchor are still required for stronger forensic retention.
- OIDC delegates identity lifecycle, user provisioning, MFA, and credential rotation to the configured identity provider. This repository has no SSO console, SCIM workflow, or secret manager.
- The Chroma and MCP adapters execute real configured integrations. Operators own index tenant metadata, tool server safety, service credentials, TLS, availability, and least-privilege scopes.
- The semantic guard and output detector are deterministic heuristics. Dataset results are regressions over explicitly synthetic, unreviewed labels; they do not establish real-world detection quality.
- An SDK can complement the gateway where application context cannot cross the proxy boundary, but downstream applications must not execute tools returned outside the MCP firewall.

## Alternatives considered

1. **SDK-only middleware:** less network overhead and richer local context, but every service must install and keep controls current.
2. **Gateway plus optional SDK:** the gateway provides the mandatory baseline; an SDK may add typed context and local tracing without becoming a policy bypass.
3. **Provider-native tool execution:** convenient, but it gives the provider's tool loop a path around local role, tenant, and approval enforcement. This is disabled in the current gateway.
