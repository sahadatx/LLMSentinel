# LLMSentinel v3.0

**Zero-Trust AI Security Control Plane** — a local-first starter for deterministic runtime policies, bounded adversarial probes, source/model scanning, and security telemetry.

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)](#quickstart) [![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE) · [CI workflow](.github/workflows/ci-security-gate.yml)

> This is an engineering starter, not a certified firewall. The semantic guard uses transparent heuristics; p99 values, true-positive rates, and false-positive rates must be measured in your deployment. See [known limits](docs/ARCHITECTURE.md#known-coverage-limits).

## Quickstart

Requires Python 3.10+, `make`, and network access to install the declared Python dependencies the first time.

```bash
git clone <your-repository-url>
cd LLMSentinel
make demo
```

The Makefile creates a project-local `.venv`, installs the package, then runs the deterministic demo. It compares the deliberately vulnerable local sandbox with gateway controls, prints a summary table, and writes `reports/demo-report.md`. It uses no external model or paid API key.

Start the local mock gateway and dashboard in separate terminals:

```bash
make gateway
make dashboard
```

Open `http://localhost:5173`; the API is at `http://localhost:8000/docs`. The local starter policy permits unauthenticated requests and assigns them to the `public` tenant. Do not use that setting as production tenant isolation.

## CLI

```bash
sentinel init --path sentinel-policy.yaml
sentinel scan ./src --format sarif --output results.sarif --fail-on high
sentinel scan ./src --format pdf --output executive-report.pdf
sentinel redteam --target http://127.0.0.1:8000 --mode adaptive --output transcript.json
SENTINEL_REDTEAM_TOKEN="$TOKEN" sentinel redteam --target https://your-authorized-gateway --mode adaptive
sentinel gateway --policy policies/default-strict.yaml
sentinel gateway --upstream https://your-openai-compatible-host/v1/chat/completions
sentinel sandbox --host 127.0.0.1 --port 8001
sentinel verify
```

The red-team command only contacts the explicit `--target`, does not follow redirects, and returns a non-zero exit when a canary leaks or a probe is not mitigated. Its transcript distinguishes policy blocks from authentication failures, rate limits, redirects, and target errors; run it only against systems you are authorized to assess. Bearer tokens require HTTPS except for loopback development targets. Adaptive mode uses a fixed, bounded mutation list. The intentionally vulnerable sandbox can bind only to loopback.

## Implemented control path

| Layer | Current implementation | Boundary |
|---|---|---|
| L1 | Unicode normalization, bounded base64/hex decode, request/input limits, entropy signal, tenant-scoped process-local or shared Redis token bucket | Deterministic signatures can miss novel encodings; use Redis and fail-closed policy for shared production quotas |
| L2 | Explicit English and Bengali jailbreak/instruction-override heuristics | Not a multilingual semantic classifier; heuristic blocks can have false positives and false negatives |
| L3 | HS256 development JWT or OIDC/JWKS identity, verified tenant context, schema/role checks, action-bound single-use approvals with SQLite or shared Redis replay storage, optional tenant-filtered Chroma retrieval and policy-gated MCP execution | Provider-managed function calling is disabled; model tool requests must use the registered MCP endpoint. Chroma and MCP require operator-configured services |
| L4 | Secret/email patterns and canary redaction on response content | Not general-purpose NER or AST-based output analysis |

Gateway endpoints include `GET /health`, `GET /ready`, `GET /v1/security/posture`, role/tenant-scoped `GET /metrics` and `GET /audit`, platform-admin `GET /v1/security/audit/export`, OpenAI-compatible `POST /v1/chat/completions` with inspected SSE streaming, decision-only `POST /v1/tools/call`, execution `POST /v1/mcp/tools/call`, `POST /v1/rag/query`, `GET /v1/rag/filter`, and `POST /v1/security/scan`. Authenticated control-plane routes manage policy versions, incidents, evaluation labels/runs, and revocable API keys. Model, MCP, and Chroma calls use configurable circuit breakers; status appears in Security posture and an open breaker never bypasses policy.

For production, start from `policies/production-recommended.yaml`. It requires OIDC/JWKS, shared Redis rate limits and approval replay protection, and an Ed25519-signed policy. Configure the IdP's issuer, audience, JWKS URL, tenant claim, and group mapping; provide `llmsentinel-evaluator` to labeling users, `llmsentinel-platform-admin` only to platform operators, provision `SENTINEL_APPROVAL_SECRET`, then configure Redis, TLS/authenticated ingress, and managed secret rotation. Generate policy signing keys with `sentinel policy keygen`, keep the private key in CI or an external signer, and provide only the public verification key to the gateway. `sentinel policy validate`, `sign`, and `verify` provide the signed artifact lifecycle. The authenticated Policy Lifecycle Center adds dual-control approval, validation dry-run evidence, and runtime activation/rollback for compatible sections; startup-only changes still use a signed deployment rollout. Each posture response includes the policy revision and canonical policy SHA-256.

When enabled, `POST /v1/rag/query` derives the tenant only from the verified identity, applies it in the Chroma query, and checks each returned metadata record again. Returned text is explicitly tagged as untrusted retrieved content; this route does not compose documents into a model prompt, so downstream applications must preserve the data/instruction boundary. Store `tenant_id` in every indexed record. MCP endpoints are fixed per allowlisted tool and use dedicated service credentials; caller JWTs are never forwarded to tool servers. Critical calls consume an approval token bound to tenant, subject, role, tool, exact RFC 8785 canonical arguments, expiry, and a one-time identifier. Provider-managed function calls are rejected so a model response cannot bypass the MCP firewall. OIDC/JWKS verification runs in a worker thread so key discovery does not block the async gateway event loop.

Audit events omit prompts, responses, arguments, bearer tokens, and secrets. The JSONL chain uses an inter-process file lock on POSIX hosts; `/audit` scopes events to the caller's tenant, while global audit export requires the `platform_admin` role. The cursor pull endpoint remains available. Optional `SENTINEL_SIEM_WEBHOOK_URL` enables ordered, durable at-least-once HTTPS delivery from a SQLite outbox; remote destinations require `SENTINEL_SIEM_WEBHOOK_TOKEN`, and receivers should honor the batch `Idempotency-Key`. Delivered outbox rows are pruned after `SENTINEL_SIEM_OUTBOX_RETENTION_DAYS` (default 30); pending rows are never pruned. This is not remote immutable retention or an independent chain anchor. Set `SENTINEL_CORS_ORIGINS` to exact dashboard origins; non-loopback origins must use HTTPS, and wildcard origins are rejected. The dashboard's bearer-token field keeps the token in the current browser tab's session storage. `SENTINEL_UPSTREAM_API_KEY` is sent only to the configured upstream as a bearer token.

The Policy Lifecycle Center enforces dual-control approval, stores signed policy metadata, requires a non-empty human-reviewed validation dry-run, and can activate or roll back L1/L2 input-policy changes. Other controls follow the signed deployment path because the current corpus does not evaluate their behavior. Incident and label records are stored in the control-plane SQLite database. Two independent evaluator votes must agree on taxonomy before a sample is marked human-reviewed; the workspace records reviewer provenance, pairwise agreement, split, taxonomy, and policy/dataset digests. Starter samples remain synthetic and unreviewed until the labeling workflow is completed. API keys are tenant-bound, expire within 365 days, can be revoked or atomically rotated without extending the original expiry, and are stored as token digests. Approval and label independence bind to the owning principal, so issuing a second API key does not create a second reviewer. All control-plane APIs require authentication, and platform-wide policy operations require `platform_admin`.

The control-plane and SIEM outbox databases are local SQLite with restrictive file permissions. They are for local or single-host operation; multi-replica deployments require a shared database and coordinated policy distribution. They are not application-level encrypted at rest. This release does not provide SCIM, managed secrets, remote WORM anchoring, or production p99/detection SLAs. SSE handling accepts assistant text/refusal deltas, redacts across chunk boundaries, and fails closed on tool calls, unsupported structured output, and streams missing the provider `[DONE]` terminator. It currently targets the OpenAI-compatible text streaming contract.

## Scanner and SARIF

The source scanner uses Python AST and same-module summaries to report selected source-to-sink paths, including common request attributes. It does not follow symlinks and applies directory-entry, file-count, aggregate-byte, per-file, AST-node, and estimated taint-work limits. Pickle files and supported PyTorch ZIP `data.pkl` members are parsed as opcodes and never deserialized; risky opcode references are static indicators, not proof that a payload executes. Reports are JSON, Markdown, SARIF 2.1.0, or executive PDF. CI runs the AST scanner, pinned Semgrep rules, and pinned Trivy filesystem scans for dependency vulnerabilities, secrets, and IaC misconfiguration; it uploads separate SARIF categories on pushes to the default branch when GitHub Code Scanning is available, and retains reports briefly for other runs. A tagged release is published only after the full CI/security-gate workflow succeeds.

The dashboard adds an upload workflow for up to 50 files and 8 MiB per scan (Python files are capped at 2 MiB each). Uploaded inputs are analyzed in a temporary directory and removed after the response; the scanner does not execute source or deserialize model files. Severity totals cover every finding, while the visible list and downloadable reports are capped at the first 1,000 findings and are explicitly labeled when truncated. Successful scan events add file/byte counts and severity totals to the audit chain without recording source paths or contents. Files are sent to the configured gateway, so use a trusted gateway endpoint. The live red-team workbench sends a fixed standard suite, or a bounded set of deterministic mutations, to that same configured gateway, detects the exact demo canary, and exports its structured transcript. The tool workbench can check authorization and, when configured, execute through the MCP firewall. The RAG workbench can query Chroma with verified tenant scope when the adapter is configured; otherwise it shows the identity-derived scope preview.

```bash
sentinel scan sentinel --format sarif --output sentinel.sarif
```

## Benchmarks

`benchmarks/dataset_v1.jsonl` contains 250 deterministic synthetic samples (115 benign, 135 attack-labeled across five attack families), including English and Bengali prompts. Label schema 2.0 requires expected disposition, attack family, technique, language, source, review status, dataset split, and label version. All starter rows are explicitly marked `synthetic_unreviewed`; train/validation/holdout partitions support reproducible regressions but are not independent human-reviewed ground truth. The runner validates the category taxonomy, ID prefixes, unique IDs, and unique prompts; unknown or conflicting labels fail closed. Run `make benchmark` to measure this local filter on the current machine. It writes `benchmarks/results/latest.json` with TPR/FPR and confidence intervals, precision, benign-block rate, category/language/split metrics, p50/p95/p99 latency, and dataset/policy hashes. A captured starter run is recorded in [`benchmarks/results/baseline-2026-11-13.json`](benchmarks/results/baseline-2026-11-13.json); that historical capture predates schema 2.0. The hand-authored corpus is intentionally simple and is not independent human-reviewed evidence or a production load test.

Captured local run (Python 3.13.14, x86_64 Linux; input filter only):

| Corpus | TPR | FPR | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| 135 synthetic attack-labeled + 115 benign prompts | 100% | 0% | 0.0265 ms | 0.1023 ms | 0.2746 ms |

These are measured results for this synthetic corpus on one environment. They do not represent full gateway latency, novel attack coverage, concurrent load, or an SLA.

The gateway reports tenant-scoped p50/p95/p99 latency for the rolling process window and separates policy overhead from model or vector upstream time. In-memory per-worker tenant windows are bounded to the 256 most recently active tenants and 1,000 samples per series; evicted windows restart empty. There is no declared p99 SLA until load testing establishes one. Set `OTEL_EXPORTER_OTLP_ENDPOINT` and install the `observability` extra to export route-only spans and low-cardinality HTTP metrics; prompt, tenant, subject, and token data are excluded from telemetry attributes.

Local mock gateway sample (Python 3.13.14, loopback, 100 measured requests, concurrency 10, 10 warmups): 100/100 HTTP 200, 274.3 requests/s, client round-trip p99 82.9 ms, gateway-reported overhead p99 4.9 ms. Full JSON evidence is in [`benchmarks/results/local-gateway-load-2026-11-14.json`](benchmarks/results/local-gateway-load-2026-11-14.json). This single-host mock run is a reproducible baseline only; it does not establish the deployment p99 SLA or include a real model provider.

## Containers

```bash
docker compose up --build
```

The Compose ports bind to loopback. The `demo` profile starts the deliberately vulnerable sandbox on the private Compose network only:

```bash
docker compose --profile demo up --build
```

The runtime images run as non-root users, drop Linux capabilities, and use read-only root filesystems in Compose. The dashboard is served as static assets by an unprivileged Nginx image. CI scans the filesystem and both built images, failing on high or critical Trivy findings. The local sandbox is intentionally vulnerable; never publish its port.

The standalone gateway image defaults to `production-recommended.yaml`; mount its detached `.sig.json` policy signature and configure OIDC, Redis, approval, and verification keys before it can become ready. The Compose quickstart explicitly selects the local unauthenticated policy and binds host ports to loopback for the demo; the CLI refuses an unauthenticated non-loopback bind unless `--allow-unauthenticated-network` is explicitly set. Set `SENTINEL_API_URL` at dashboard runtime to point at the gateway; non-loopback URLs must use HTTPS.

For rollout, key rotation, audit export/recovery, incident containment, control exceptions, and recurring failure drills, see the [operations runbook](docs/OPERATIONS.md). HA, managed secrets, IdP provisioning, durable telemetry, SIEM/WORM retention, and incident execution still require deployment-side services and owners.

## Repository map

```text
sentinel/                  installable Python package, CLI and core services
sentinel/gateway/          L1-L4 pipeline, JWT, HITL approval, policy, audit and FastAPI app
sentinel/redteam/          deterministic attack corpus and mutations
sentinel/scanner/          Python AST and model opcode scanner
sentinel/reporting/        JSON, SARIF and Markdown
sentinel/sandbox/          vulnerable demo target (local use only)
policies/                  default YAML policy and JSON Schema
dashboard/                 React + TypeScript operations console with live readiness and evidence exports, red-team probes, source/model scanner, MCP firewall, tenant-scoped RAG, request lab, security KPIs, and paginated audit review
benchmarks/                250-prompt corpus and local evaluator
docs/                      architecture, ADR, threat model and sample report
.github/workflows/         pinned CI gates, SARIF upload and release provenance
```

## Architecture and security

- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [ADR-001: Gateway design](docs/ADR-001-GATEWAY-DESIGN.md)
- [Threat model](docs/THREAT-MODEL.md)
- [Illustrative pentest report](docs/SAMPLE_PENTEST_REPORT.md)
- [Security reporting policy](SECURITY.md)

On `vX.Y.Z` tags, the release workflow builds Python wheels and source distributions, attaches SHA-256 checksums, publishes gateway and dashboard images to GHCR, and creates GitHub-signed build provenance for the distributions and image digests. BuildKit also emits image SBOM and provenance metadata. These records improve traceability; they do not prove that released code is secure. GitHub Actions are pinned to full commit SHAs and Dependabot checks for updates.
