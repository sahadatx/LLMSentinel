# Threat model

## Assets

- Tenant-scoped prompts, retrieved documents, and audit metadata
- Provider and MCP credentials, personal data, system instructions, and the demo canary
- Tool authority, policy bundles, approval tokens, and release evidence

## Trust boundaries and adversaries

Treat prompts and message roles, retrieved content, model output, tool arguments, and MCP responses as untrusted. Threats include direct and indirect prompt injection, encoded payloads, secret disclosure, cross-tenant retrieval, unsafe tool invocation, replayed approvals, resource exhaustion, malicious model artifacts, compromised integration credentials, and audit-file alteration by a privileged host operator.

## STRIDE summary

| Threat | Example | Enforced control | Residual risk |
|---|---|---|---|
| Spoofing | Forged tenant claim or stolen JWT | OIDC/JWKS signature, issuer, audience, expiry, issued-at, subject, tenant claim, and group-to-role mapping | IdP compromise, token theft, revocation latency, and user provisioning are owned by the identity provider |
| Tampering | Change policy or audit history | Validated revision, required Ed25519 production signature, SHA-256 audit chain, POSIX append lock | A privileged operator can rewrite the full chain without an external anchor |
| Repudiation | Deny an allowed or blocked operation | Request ID, pre-execution authorization record, policy result, and metadata-only completion record | Remote retention and independent timestamps/head anchoring require SIEM/WORM integration |
| Information disclosure | Read another tenant's RAG content or expose a secret | JWT-derived Chroma filter, post-query tenant metadata validation, output DLP, tenant-scoped audit/metrics | Incorrectly labeled source records, novel PII/secrets, and application paths that bypass this gateway remain risks |
| Denial of service | Oversized prompts or connection bursts | Request/response bounds, tenant token bucket, timeouts, connection pools, bounded scanner and red-team inputs | Multi-region quotas, CPU/memory budgets, and provider-wide circuit breaking need deployment-specific capacity engineering |
| Elevation of privilege | Invoke `delete_user` as a regular user | Per-tool role, allowlist, JSON schema, tenant binding, short-lived exact-action approval and replay store | Approval issuance remains a trusted external workflow; MCP server permissions must also be least-privileged |
| Supply-chain compromise | Malicious package or altered release | Pinned CI actions, Semgrep/SARIF, Trivy, SBOM and signed release provenance | Consumers must verify provenance and dependency policies; build provenance is not proof of safe code |

## Abuse cases and response

- **Known jailbreak prompt:** bounded normalization and decoding run through L1/L2. A deterministic match is blocked before provider forwarding. Heuristics can miss novel attacks or block benign text.
- **Encoded or homoglyph payload:** normalize supported homoglyphs and attempt bounded base64/hex decode before heuristic evaluation. This is not a general decoder or semantic understanding model.
- **Cross-tenant RAG attempt:** only a verified JWT claim can choose tenant scope. The adapter injects the Chroma predicate and drops returned records whose metadata does not exactly match. Test that ingestion metadata is correct and Chroma credentials cannot bypass tenant policy.
- **Unauthorized or replayed tool action:** verify identity, role, schema, tenant binding, and critical-action token before MCP invocation. Approval tokens are one-use in SQLite on a single host or shared Redis in clustered deployments.
- **Provider tool-call bypass:** chat requests with provider-managed tool declarations are rejected; unexpected provider tool calls are not returned for application execution. Route supported operations through `/v1/mcp/tools/call`.
- **Malicious pickle or PyTorch artifact:** inspect opcodes as bytes; never call `pickle.load` or deserialize the model.
- **Audit storage failure:** audit integrity is checked before protected work and authorization is recorded before forwarding to the model or executing MCP/RAG calls. A failed pre-execution append stops that operation.

## Safe deployment assumptions

Use the local mock and deliberately vulnerable sandbox only on loopback or a private demo network. Production requires TLS, OIDC, signed policy artifacts, shared Redis for quotas and approval replay, least-privilege Chroma/MCP credentials, secret-manager injection, and access controls on operator endpoints. Export and independently anchor audit data outside the gateway host. Run high-availability, restore, failure, and incident-response exercises before production use. Never expose the vulnerable sandbox publicly.
