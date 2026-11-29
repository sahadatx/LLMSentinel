# LLMSentinel v3.0 Architecture

LLMSentinel is a sidecar AI security control plane. It applies deterministic identity, input, tool, retrieval, output, and audit controls at a service boundary. Its local mock mode is reproducible without a model provider or paid credential. The semantic guard remains heuristic; a configured policy is evidence of enforcement only for the request paths that pass through this gateway.

## Runtime request path

```mermaid
flowchart LR
  Client[Application / agent] -->|HTTPS + bearer JWT| Gateway[LLMSentinel Gateway]
  Gateway --> Identity[OIDC JWKS or local HS256 verification]
  Identity --> Limits[Body limits + shared or local token bucket]
  Limits --> L1[L1 normalize, decode, entropy, size]
  L1 --> L2[L2 deterministic injection heuristics]
  L2 -->|deny before forwarding| Audit[(SHA-256 chained audit)]
  L2 -->|allow| Model[Configured OpenAI-compatible upstream or local mock]
  Model --> Output[L4 output DLP + canary + code checks]
  Output --> Audit
  Output --> Client
  Identity --> ToolPolicy[L3 role + JSON schema + tenant + approval]
  ToolPolicy -->|deny| Audit
  ToolPolicy -->|allow| MCP[Fixed MCP Streamable HTTP endpoint]
  MCP --> Output
  Identity --> RAG[Chroma query with server-derived tenant predicate]
  RAG --> Output
  Gateway --> Telemetry[Role and tenant scoped metrics / OTLP]
```

## Trust boundaries

```mermaid
flowchart TB
  subgraph Untrusted[Untrusted request and model data]
    Prompt[Prompt, messages, supplied roles]
    Args[Tool arguments]
    Docs[Retrieved document content]
    ModelOutput[Provider / MCP response]
  end
  subgraph Enforcement[LLMSentinel enforcement]
    JWT[Signature, issuer, audience, expiry, tenant and role verification]
    Guard[Bounded L1/L2 input pipeline]
    Policy[Versioned policy and tool schema]
    Approval[Action-bound one-use approval]
    Scope[Gateway-derived tenant filter]
    DLP[Output DLP and payload checks]
    Audit[Metadata-only hash chain]
  end
  subgraph Configured[Operator-configured services]
    IdP[OIDC provider / JWKS]
    LLM[Model provider]
    MCP[MCP tool server]
    Chroma[Chroma vector collection]
    Redis[Shared Redis quotas / replay IDs]
    SIEM[SIEM or immutable archive]
  end
  Prompt --> JWT --> Guard --> Policy --> LLM --> DLP
  Args --> JWT --> Policy --> Approval --> MCP --> DLP
  JWT --> Scope --> Chroma --> Docs --> DLP
  IdP --> JWT
  Redis --> Policy
  Guard --> Audit
  Policy --> Audit
  Approval --> Audit
  DLP --> Audit
  Audit --> SIEM
  DLP --> ModelOutput
```

## Enforced paths

1. **Model requests:** `/v1/chat/completions` verifies identity when required, checks request limits and input policy, then calls only the configured upstream. A denied request does not reach that upstream. OpenAI-compatible SSE output is parsed event-by-event; text fragments pass through a bounded look-behind DLP guard, incomplete secret candidates are held, unsupported structured output and provider-managed tool calls fail closed, and a truncated upstream response without `[DONE]` is not converted into a successful completion. The upstream stream is closed on cancellation or inspection failure. This is a normalized text-stream contract, not support for audio, reasoning, or arbitrary provider extensions.
2. **MCP tools:** `/v1/mcp/tools/call` requires an authenticated identity and an operator-configured endpoint for an allowlisted tool. Role, bounded arguments, JSON schema, path/injection checks, tenant binding, and critical-action approval are evaluated before sending JSON-RPC. Each server receives its own configured service token; the caller's JWT is never forwarded. MCP results pass through output sanitization before returning.
3. **RAG:** `/v1/rag/query` requires an authenticated identity and configured Chroma service. The browser cannot supply a filter or collection. The adapter adds `where: {tenant_id: <verified claim>}` and verifies each returned metadata record again before exposing document text. Results are marked `untrusted_retrieved_content`; the gateway does not combine them with a model prompt, so callers must preserve this trust boundary. The indexer must populate `tenant_id` correctly; storage credentials and Chroma administrator access remain operator responsibilities.
4. **Audit and telemetry:** normal audit reads and metrics are scoped to the verified tenant. Global audit export requires the `platform_admin` role. The cursor pull interface remains available. When `SENTINEL_SIEM_WEBHOOK_URL` is configured, a local SQLite outbox reconciles from the verified JSONL chain and retries ordered HTTPS batches with exponential backoff; delivery is at-least-once, so receivers should honor `Idempotency-Key`. The webhook token is required for remote destinations. Delivered outbox rows are pruned by the configured retention period; pending rows are retained. This does not provide remote immutable retention or an independent external chain anchor.

## Deterministic security invariants

1. Production identity uses an asymmetric OIDC/JWKS token verifier with required issuer, audience, subject, issued-at, expiry, and tenant claim. The browser cannot override trusted tenant identity. Local HS256 mode is an explicit development option and required-auth HS256 policies must configure issuer and audience.
2. A denied input is never forwarded to the model upstream. The gateway bounds request bytes, input characters, response bytes, timeouts, tool arguments, and red-team mutation counts.
3. RAG tenant scope comes from the verified JWT and is added server-side at query time. Returned records are checked again; records without an exact tenant match are dropped.
4. Tool calls require an allowlisted name, an allowed role, a valid argument schema, and any configured tenant binding. Critical tools require an authenticated principal and a single-use HMAC approval bound to tenant, subject, role, tool, exact canonical arguments, and expiry. SQLite provides durable single-host replay checks; Redis `SET NX EX` provides shared atomic replay protection.
5. Model-provider tools cannot execute from a chat completion response. MCP execution is a separate route with fixed server configuration and dedicated credentials.
6. Output secret detectors, active HTML / JavaScript URL checks, fenced Python execution checks, and canary redaction run before output is returned when L4 is enabled. Detectors are pattern-based; they are not general NER or a complete code sandbox.
7. Audit records omit prompt/response content, tool arguments, bearer tokens, and secret values. POSIX file locking serializes local multi-worker appends. SHA-256 chaining detects changed or reordered records; an operator with write access can still rewrite the entire file, so export and anchor it in a separately controlled service.
8. Policy artifacts are schema-validated. A policy can require a detached HMAC or Ed25519 signature; production-recommended uses Ed25519. The policy revision, canonical SHA-256, verification state, and integration evidence are exposed by `/v1/security/posture`.

## Identity, policy, and deployment lifecycle

`policies/production-recommended.yaml` maps IdP groups to `user`, `evaluator`, `analyst`, tenant-scoped `admin`, and `platform_admin`. The evaluator group can label samples and run evaluations but cannot approve policy changes or administer tenants. The platform-wide role is required for global audit export, global metrics, and policy administration. Deployments should inject signing, approval, upstream, Redis, Chroma, and MCP credentials from a secret manager and rotate them by key version through the IdP/secret-management process. The repository does not include an SSO console, SCIM provisioning, or a secret manager.

Use `sentinel policy validate`, `sentinel policy sign`, and `sentinel policy verify` in a protected release process. Sign the exact policy revision before deployment; distribute the detached `.sig.json` with the policy and the public verification key to the gateway. The authenticated Policy Lifecycle Center stores runtime-compatible revisions, requires a different platform administrator to approve a staged revision, records a dry-run against the validation corpus, and supports activation or rollback to an approved revision. Only `layers.l1`, `layers.l2`, `name`, `description`, and `revision` can change at runtime because the current reviewed corpus evaluates input allow/block behavior. Output DLP, L3/L4, identity, tool endpoints, quotas, integrations, and signature settings require a reviewed signed deployment rollout. Runtime lifecycle records persist in SQLite, and the selected runtime revision is restored at startup only when compatible with the deployed policy.

The current control-plane repository is a permission-restricted local SQLite store. It is suitable for local development and a single gateway host/process. Do not run multiple gateway replicas against this backend and expect policy activation to propagate atomically; production multi-replica deployments need a shared transactional database and coordinated policy distribution. SQLite state is not encrypted at rest by the application. Use an encrypted volume and restrict host access until a managed database adapter is deployed.

The Dashboard includes tenant-scoped incident records, independent evaluator votes with pairwise agreement, two-vote label consensus before samples count as human-reviewed, protected holdout prompts, aggregate evaluation runs with policy/dataset hashes, and revocable expiring API keys. Policy activation requires a non-empty validation run made only from two-vote reviewed samples. API-key secrets are returned only on creation or rotation and only their SHA-256 digests are stored. Rotations revoke the old credential and preserve its expiry. The stable principal behind an API key is used for independent approval and reviewer checks, so a user cannot create another key to impersonate a different reviewer. These APIs require gateway authentication to be enabled. The repository does not implement an IdP console, SCIM provisioning, organization/group administration, or managed secret storage.

`/ready` checks the audit chain and configured replay/rate stores. `/health` reports process liveness. If a required Redis store is unavailable, startup or readiness fails and quota/approval decisions fail closed. Audit write failure pauses protected request paths. Model, MCP, and Chroma dependencies use a policy-configured process-local circuit breaker: repeated errors open the circuit, and one half-open request probes recovery. Each worker has its own breaker state, so use ingress/load-balancer health signals and upstream quotas as additional controls. Upstream or tool-service errors return gateway errors; the gateway does not silently bypass controls. Use HTTPS between non-local service boundaries, and terminate external client TLS at a trusted ingress.

## Latency and measurement

`/metrics` reports rolling, tenant-scoped p50/p95/p99 values for total gateway requests, gateway overhead, upstream wait, and tool policy decisions. The platform-wide metrics view requires `platform_admin`. In-memory tenant metrics are bounded to 256 recently active tenants and 1,000 samples per series per worker; this is not a durable time series, and an evicted tenant's local window restarts empty. `make benchmark` measures only the input filter on the committed local corpus; it excludes HTTP, audit, retrieval, model time, and concurrency. There is no production p99 SLA until a representative load test has been run and recorded. The posture page reports observed data without presenting it as an SLA.

Optional OTLP/HTTP telemetry exports bounded route/method/status attributes and duration histograms. It does not attach prompt text, tenant ID, subject, arguments, authorization values, or query strings. Keep the collector endpoint on HTTPS outside loopback and apply the collector's own access and retention controls.

## Components

- `sentinel/gateway`: FastAPI gateway, authentication, L1-L4 controls, signed policy, approval replay storage, tenant-scoped audit, optional Chroma/MCP adapters, and OTLP instrumentation.
- `sentinel/redteam`: bounded deterministic attack corpus and fixed mutation loop against an explicit authorized target. Canary disclosure is a definitive positive signal; its absence does not prove resistance to other disclosure.
- `sentinel/scanner`: resource-bounded Python AST taint analysis and pickle/PyTorch opcode inspection. It does not execute source or deserialize model artifacts.
- `sentinel/reporting`: JSON, SARIF 2.1.0, Markdown, and executive PDF reports.
- `sentinel/sandbox`: deliberately vulnerable local canary target used by the demo.
- `dashboard`: React console with tenant-scoped event review and metrics, request lab, red-team workbench, optional MCP execution and RAG query, scanner, API reference, and per-control posture evidence.
- `benchmarks`: labeled synthetic data schema 2.0 and local filter evaluator. The committed labels are explicitly synthetic and unreviewed.
- `.github/workflows`: CI scanner, filesystem dependency/secret/IaC checks, container scans, SARIF upload, SBOM, and release provenance.

## Known coverage and operations limits

The semantic guard is a transparent heuristic and has false positives and false negatives. The source scanner provides same-module summaries, not a complete interprocedural Python call graph. Pickle opcode matches are static indicators, not proof that a payload executes. L4 is pattern-based, not general PII NER. Chroma and MCP adapters require operator-owned service configuration and a trusted provisioning path. The local audit file needs external retention and independent anchoring for privileged-tamper resistance. Metrics are in-memory per worker; export them to a durable telemetry service. Incident records are not a replacement for an externally operated paging/SIEM workflow. Remote WORM anchoring, destination-specific SIEM receiver validation, SSO/SCIM provisioning, shared-database control-plane storage, and multi-replica policy coordination remain production integration work. No production p99 or detection-quality SLA is claimed without deployment-specific load tests and human-reviewed holdout data.
