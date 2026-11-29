# LLMSentinel Operations Runbook

This runbook describes the production deployment and evidence steps around the controls in the gateway. It does not claim that a local Compose deployment is highly available or that a local audit file is immutable.

## Production topology

- Run at least two stateless gateway replicas behind an HTTPS ingress. Use `/health` for liveness and `/ready` for traffic admission; readiness checks audit integrity and configured replay/rate stores.
- Configure `policies/production-recommended.yaml`, OIDC/JWKS issuer and audience, TLS-authenticated Redis, and an Ed25519-signed policy bundle. Do not use the development HS256 or process-local limiter in production.
- Keep policy-signing, approval, provider, Chroma, and per-tool MCP credentials in a managed secret store. Give each MCP integration its own least-privilege service credential.
- Persist or externally export metadata-only audit events to an independently controlled SIEM/WORM destination. Store an external chain-head checkpoint so a privileged gateway operator cannot silently rewrite the complete local file.
- For push delivery, set `SENTINEL_SIEM_WEBHOOK_URL` and `SENTINEL_SIEM_WEBHOOK_TOKEN`; remote endpoints must use HTTPS. The receiver must durably accept each batch before returning 2xx and should deduplicate `Idempotency-Key`. Monitor the `audit_delivery` posture control and pending age/count. The SQLite outbox retries with exponential backoff and prunes only delivered rows after `SENTINEL_SIEM_OUTBOX_RETENTION_DAYS`; an unavailable receiver leaves pending rows on the gateway volume. Keep the cursor pull endpoint as a separate recovery path.
- Export metrics and traces to a protected OTLP collector. Configure dashboards and alerts in the telemetry platform; the gateway's in-memory samples are diagnostic windows, not durable monitoring.
- Keep Chroma, MCP servers, Redis, and the model provider on private service networks. Do not expose the deliberately vulnerable sandbox outside the isolated demo network.

## Policy rollout and rollback

1. Make every policy change in a reviewed change request. Increment `revision`, state the reason and owner in the change record, and include the expected control and regression evidence.
2. Run `sentinel policy validate` against the signed production bundle and `sentinel verify` against the deterministic control suite. The signing key must remain in protected CI or an external signer; distribute only the public verification key and detached signature to gateway replicas.
3. Run the benchmark and any deployment-specific regression tests against the same dataset and policy digest. Record the policy SHA-256, dataset version/hash, reviewer, and results with the change record.
4. Deploy the new signed bundle to one canary replica. Confirm `/ready`, `/v1/security/posture`, policy revision/hash, integration status, error rates, and gateway-only latency before shifting traffic.
5. Continue a staged rollout while monitoring policy denials, upstream errors, circuit state, tenant-scope violations, and latency. Stop rollout if a control fails or error/latency thresholds exceed the service's approved budget.
6. Roll back by restoring the previous policy, detached signature, and verification key version, then restart/replace the replicas. Verify the prior revision and digest through the posture endpoint.

The authenticated Policy Lifecycle Center can stage a runtime-compatible revision, require independent platform-admin approval, run a validation dry-run, and activate or roll back to an approved revision. It is backed by local SQLite and has single-host/single-process operational scope; multi-replica policy activation is not coordinated. For production fleets, keep the signed deployment workflow authoritative until a shared transactional store and a coordinated distribution/rollback mechanism are deployed. Startup-only policy fields still require the signed deployment workflow.

## Key and integration rotation

- Rotate OIDC signing keys at the IdP and confirm the configured JWKS endpoint publishes both active and retiring keys for the overlap window.
- Rotate the approval HMAC secret with the external approval issuer and gateway as a coordinated version change. Old approval tokens must expire before the issuer stops signing with the previous version.
- Rotate each MCP service token and the model-provider credential independently. Confirm no caller JWT is forwarded to MCP services.
- Rotate the policy-signing key by publishing the new public verification key to the gateway before a bundle signed by the new private key is deployed. Keep the old verification key available until rollback is no longer required.
- Never place secret values in policy files, audit events, benchmark corpora, telemetry attributes, or issue reports.

## Audit export and recovery

1. Use a `platform_admin` identity to pull `/v1/security/audit/export` in bounded batches, advancing `after_hash` to the returned `next_cursor` only after the external sink confirms durable receipt. For the push path, confirm the receiver's durable 2xx acknowledgment and idempotency handling before treating an outbox batch as delivered.
2. In the sink, retain the full ordered records, verify `prev_hash` and each SHA-256 record hash, and store the resulting head hash separately from the gateway host.
3. Alert on export lag, a broken local chain, export cursor errors, or a mismatch against the external checkpoint. Protected requests fail closed when audit integrity is invalid.
4. Back up the signed policy bundle, signature, public verification keys, deployment manifests, and operator-owned service configuration. Back up Redis according to its durability and replay-state guarantees; do not assume a failover that loses recently written replay keys preserves one-use approvals.
5. Restore into an isolated environment first. Verify the policy signature, audit chain, Redis health, OIDC verification, tenant-scoped retrieval, MCP authorization, and model block-before-forward behavior before rejoining traffic.

SQLite approval replay storage is for a single host. Production deployments should use the shared Redis backend and configure its persistence, replication, failover, TLS, authentication, and backup semantics so approval replay state is not lost during failover.

## Incident response

1. Preserve the current policy revision/hash, posture response, relevant audit export cursor, gateway build digest, and timestamped telemetry before changing state.
2. For suspected prompt or output disclosure, disable the affected model route or rotate the provider credential, then preserve the redacted audit metadata and approved test transcript.
3. For a suspected tool compromise, remove that tool's endpoint from the deployment configuration, revoke its dedicated credential at the MCP service, and inspect action-bound approval and audit metadata. Do not rely on a model refusal as containment.
4. For suspected tenant leakage, stop RAG traffic, preserve the relevant Chroma query/indexing configuration, inspect `tenant_id` metadata and scope-violation events, and restore service only after cross-tenant negative tests pass.
5. For policy, signing-key, or gateway compromise, isolate affected replicas, rotate impacted credentials, deploy the last known-good signed bundle, and verify provenance and control evidence before restoring traffic.
6. Record scope, tenant impact, timeline, evidence hashes, containment actions, recovery checks, and follow-up owners in the incident system. The in-gateway Incident Workflow stores a tenant-scoped status and assignment timeline, but does not page responders or deliver SIEM/webhook alerts. Red-team and canary results are signals, not proof that unrelated disclosure paths were absent.

## Minimum recurring drills

| Drill | Pass condition | Evidence to retain |
|---|---|---|
| Gateway replica loss | Load balancer removes an unhealthy replica; remaining replicas continue enforcing policy | Health transitions, error rate, and latency trace |
| Redis failover | Gateway fails closed if replay/rate state is unavailable; replay protection remains valid after recovery | Replay test, readiness result, Redis failover record |
| Audit restore | Restored records verify and match the separately stored chain head | Restore timestamp, record count, verified head hash |
| Policy rollback | Prior signed revision can be restored without accepting an unsigned policy | Before/after revision and digest, signature verification output |
| Cross-tenant RAG | Missing/invalid identity denies; tenant A cannot receive tenant B's records | Negative-test output and sanitized query evidence |
| MCP approval replay | Wrong principal, tenant, tool, arguments, expiry, and reused token are denied before MCP receives a request | Test transcript and MCP request counter |
| Incident tabletop | Operators can preserve evidence, contain the integration, and restore known-good controls | After-action record with owners and due dates |

## Control exceptions

There is no in-gateway exception approval service. Track exceptions in the organization's change/incident system with a unique ID, affected tenant and tool, owner, business justification, compensating control, approver, start time, and expiry. Encode any temporary allowlist or threshold change in a reviewed, versioned, signed policy; reject exceptions without an expiry and an explicit rollback revision. Review the exception register at each policy release and revoke expired entries.

## Service-specific thresholds

The repository provides measured local mock baselines, not production SLOs. Before launch, the service owner must publish approved thresholds for request error rate, gateway overhead p99, model/MCP/RAG timeout and circuit-open rate, Redis availability, audit export lag, and per-tenant quota exhaustion. Run load tests at representative concurrency, payload sizes, identity verification mode, audit volume, and dependency failure conditions; separate gateway overhead from provider latency in the report.
