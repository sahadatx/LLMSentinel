<h1 align="center">
🔐 LLMSentinel
</h1>

<p align="center">
<strong>Deterministic security controls for AI application traffic</strong>
</p>

<p align="center">
Inspect requests · Verify identity · Authorize tools · Screen outputs · Preserve evidence
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#features">Features</a> ·
  <a href="#framework-architecture">Architecture</a> ·
  <a href="#supported-modules">Modules</a> ·
  <a href="#installation">Install</a>
</p>

<p align="center">
  <img src="images/banner.png" alt="LLMSentinel AI security control plane banner" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Version-3.0.0-2563EB?style=flat-square" alt="Version 3.0.0">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-16A34A?style=flat-square" alt="Apache-2.0 License"></a>
  <a href="https://github.com/sahadatx/LLMSentinel/actions/workflows/ci-security-gate.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/sahadatx/LLMSentinel/ci-security-gate.yml?branch=main&style=flat-square&label=CI" alt="LLMSentinel CI workflow status">
  </a>
</p>

<a id="overview"></a>
## 📖 Overview

LLMSentinel is a local-first gateway and security operations console for AI applications. It applies deterministic checks around OpenAI-compatible chat requests, optional model-provider traffic, tool calls, retrieval, and generated output. The repository also includes policy governance, a source and model-artifact scanner, bounded red-team probes, audit telemetry, and reports.

The gateway uses a deterministic local mock when no model upstream is configured, so you can explore the request path without an external model service or paid API key.

<table align="center">
  <tr>
    <td width="33%" align="center"><strong>🛡️ Runtime controls</strong><br>Bound requests, inspect prompts, and check outputs before they reach an application.</td>
    <td width="33%" align="center"><strong>🪪 Identity and action policy</strong><br>Apply tenant and role scope, validate tool calls, and gate critical actions with approvals.</td>
    <td width="33%" align="center"><strong>📜 Security evidence</strong><br>Review metadata-only audit events, posture, scanner results, and operator workflows.</td>
  </tr>
</table>

> LLMSentinel is an engineering starter, not a certified firewall. Prompt and output guards use explicit rules and heuristics, so they can miss novel attacks or block benign content. Review the [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT-MODEL.md), and [known coverage and operations limits](docs/ARCHITECTURE.md#known-coverage-and-operations-limits) before deployment.

<a id="quickstart"></a>
## ⚡ Quickstart

Start the local gateway and dashboard with Python 3.10+, Node.js 20.19+ or 22.12+, and `make`.

**Terminal 1 — gateway**

```sh
git clone https://github.com/sahadatx/LLMSentinel.git
cd LLMSentinel
make gateway
```

**Terminal 2 — dashboard (from the repository directory)**

```sh
make dashboard
```

Open the [dashboard](http://localhost:5173) or the [API docs](http://localhost:8000/docs). The default local policy allows unauthenticated loopback requests; keep the gateway on loopback and do not use that policy as production tenant isolation. See [Installation](#installation) for virtual environments, optional integrations, and container setup.

<a id="table-of-contents"></a>
## 📑 Table of Contents

- [Overview](#overview)
- [Quickstart](#quickstart)
- [Features](#features)
- Framework design
  - [Framework architecture](#framework-architecture)
  - [Policy lifecycle](#policy-lifecycle)
  - [AI request pipeline](#ai-request-pipeline)
- [Supported modules](#supported-modules)
  - [Phase 1 — Runtime Gateway](#phase-1--runtime-gateway)
  - [Phase 2 — Security Workbench](#phase-2--security-workbench)
  - [Phase 3 — Governance and Integrations](#phase-3--governance-and-integrations)
  - [Phase 4 — Reporting and Evidence](#phase-4--reporting-and-evidence)
  - [Framework services](#framework-services)
- [Project structure](#project-structure)
- Setup and usage
  - [Installation](#installation)
  - [Configuration](#configuration)
  - [CLI usage](#usage)
  - [Output](#output)
- Project information
  - [Roadmap](#roadmap)
  - [FAQ](#frequently-asked-questions)
  - [Contributing](#contributing)
  - [License](#license)
  - [Acknowledgements](#acknowledgements)
  - [Author](#author)

<a id="features"></a>
## ✨ Features

LLMSentinel places deterministic controls around AI application traffic and provides an operations interface for reviewing decisions and configuration evidence.

### ⚙️ Framework Capabilities

- OpenAI-compatible chat gateway with a deterministic local mock or configured upstream
- L1 request bounds, normalization, bounded decoding, and tenant rate limits
- L2 English and Bengali prompt-injection and instruction-override heuristics
- L3 verified identity, tenant scope, role checks, tool schemas, and action-bound approvals
- L4 output secret and canary checks, sanitization, and inspected streaming responses
- Separate policy-gated MCP tool execution; provider-managed chat tool calls are disabled
- Optional tenant-filtered Chroma retrieval with returned-record scope checks
- Hash-chained metadata audit, readiness checks, posture evidence, and scoped metrics
- Dashboard workflows for request lab, red-team, source scanning, policies, incidents, labels, and API keys
- CLI, JSON/Markdown/SARIF/PDF reporting, Docker Compose, and a bounded deterministic demo

<a id="framework-architecture"></a>
## 🏗️ Framework Architecture

The gateway verifies request context, applies input policy, and routes allowed work to a local mock, an optional model provider, or separately configured tool and retrieval services.

~~~mermaid
flowchart LR
    User([AI application]) --> Gateway[FastAPI gateway]
    Gateway --> Identity[Verified identity and tenant context]
    Identity --> Input[L1 request bounds and L2 prompt checks]
    Input -->|blocked| Audit[Metadata-only hash-chained audit]
    Input -->|allowed| Route{Request route}
    Route --> Chat[OpenAI-compatible chat]
    Chat --> Model[Local mock or configured model upstream]
    Model --> Output[L4 output and stream inspection]
    Output --> User
    Route --> Tool[L3 tool authorization and approval]
    Tool --> MCP[Optional fixed MCP endpoints]
    Route --> Retrieval[Verified tenant filter]
    Retrieval --> Chroma[Optional Chroma adapter]
    Gateway --> Audit
    Gateway --> Ops[Readiness, posture, and metrics]
~~~

The gateway does not execute tools returned by a model-provider chat response. MCP execution uses a separate route. Retrieved text is treated as untrusted content and is not automatically composed into a model prompt.

<a id="policy-lifecycle"></a>
## 🔐 Policy Lifecycle

Policy files are schema-validated and can require detached HMAC or Ed25519 signatures. The authenticated Policy Lifecycle Center stages compatible revisions, requires an independent platform administrator to approve them, records a validation dry-run, and supports activation or rollback.

~~~mermaid
flowchart TB
    Candidate[Candidate policy] --> Validate[Schema and signature validation]
    Validate --> Stage[Stage immutable revision]
    Stage --> Review[Independent platform-admin approval]
    Review --> DryRun[Validation-corpus dry-run]
    DryRun -->|passed| Activate[Activate compatible revision]
    DryRun -->|failed| Hold[Keep inactive and record evidence]
    Activate --> Audit[Audit revision and digest]
~~~

Runtime activation is limited to compatible input-policy fields currently covered by reviewed validation data. Output controls, identity, quotas, integrations, and startup-only settings use the signed deployment workflow.

<a id="ai-request-pipeline"></a>
## 🔄 AI Request Pipeline

The request pipeline records authorization before forwarding an allowed chat request. Denied requests are audited and returned without reaching the model upstream.

~~~mermaid
flowchart TB
    Client([Authorized client]) --> Gateway[Gateway route]
    Gateway --> Context[Identity and tenant context]
    Context --> Bounds[L1 request limits and normalization]
    Bounds --> Prompt[L2 prompt inspection]
    Prompt -->|blocked| Deny[Record denial and return]
    Prompt -->|allowed| Decision[Record allow decision]
    Decision --> Model[Local mock or model upstream]
    Model --> Inspect[L4 response and SSE inspection]
    Inspect --> Response([Return response])
    Gateway --> Tool[Separate MCP tool route]
    Tool --> L3[Role, schema, and approval policy]
    L3 --> MCP[Configured MCP service]
    Gateway --> RAG[Separate retrieval route]
    RAG --> Tenant[Verified tenant filter]
    Tenant --> Chroma[Configured Chroma service]
    Gateway --> Audit[(Hash-chained metadata audit)]
~~~

### Phase Breakdown

| Phase | Areas | Included components |
|---|---|---|
| **Phase 1 — Runtime Gateway** | Request and response enforcement | OpenAI-compatible chat, L1–L4 controls, identity and tenant context, inspected SSE |
| **Phase 2 — Security Workbench** | Assessment and scanning | Request lab, red-team probes, source/model scanner, tool authorization, RAG scope preview |
| **Phase 3 — Governance and Integrations** | Identity, policy, and optional services | OIDC/JWKS, Redis, Chroma, MCP, policy lifecycle, incidents, evaluation labels, API keys |
| **Phase 4 — Reporting and Evidence** | Audit and operational review | JSON, Markdown, SARIF, PDF, security posture, readiness, metrics, dashboard |
| **Framework Services** | Shared runtime | CLI, policy schema, control-plane storage, audit delivery, circuit breakers, container workflows |

<a id="project-structure"></a>
## 📁 Project Structure

The repository separates gateway enforcement, security workbenches, reporting, policy files, and the React dashboard. Runtime reports and local state are created when the relevant commands run.

~~~text
LLMSentinel/
├── sentinel/
│   ├── gateway/       # FastAPI, identity, policies, audit, MCP, RAG, telemetry
│   ├── scanner/       # Python AST and model-artifact inspection
│   ├── redteam/       # Bounded adversarial prompt corpus and mutations
│   ├── reporting/     # JSON, Markdown, SARIF, and PDF
│   ├── sandbox/       # Deliberately vulnerable local demo target
│   └── policies/      # Packaged policy defaults
├── dashboard/         # React and TypeScript security operations console
├── policies/          # Default and production policy files plus schema
├── benchmarks/        # Synthetic dataset and local evaluator
├── tests/             # Gateway and enterprise-control tests
├── docs/              # Architecture, threat model, operations, and ADRs
├── images/            # README screenshots
├── .github/workflows/ # CI security gate and release workflow
├── pyproject.toml
├── docker-compose.yml
├── Makefile
└── README.md
~~~

| Component | Responsibility |
|---|---|
| `sentinel/gateway/` | Runtime request controls, authentication, policy, audit, and optional integrations |
| `sentinel/scanner/` | Bounded static analysis for Python source and supported model artifacts |
| `sentinel/redteam/` | Fixed prompt-injection cases and bounded deterministic mutations |
| `sentinel/reporting/` | Security reports in JSON, Markdown, SARIF, and PDF |
| `dashboard/` | Live telemetry and operator workbenches |
| `policies/` | Policy YAML and validation schema |
| `benchmarks/` | Synthetic evaluation dataset and input-filter benchmark |
| `docs/` | Architecture, threat model, operations guidance, and design records |
| `images/` | Dashboard screenshots used by this README |

<a id="supported-modules"></a>
## 📦 Supported Modules

LLMSentinel groups runtime enforcement, security assessment, governance, and reporting into four phases. Optional service adapters must be configured by the operator.

| Phase | Areas | Included capabilities |
|---|---|---|
| **Phase 1 — Runtime Gateway** | Chat and policy controls | L1 request limits, L2 prompt heuristics, L3 identity/tool authorization, L4 output inspection, SSE |
| **Phase 2 — Security Workbench** | Assessment and analysis | Request lab, red-team assessment, source/model scanning, tool firewall, retrieval-scope preview |
| **Phase 3 — Governance and Integrations** | Identity and operator workflows | Policy lifecycle, incidents, evaluator labels, API keys, OIDC, Redis, MCP, Chroma |
| **Phase 4 — Reporting and Evidence** | Reports and telemetry | Hash-chained audit, security posture, readiness, metrics, OTLP, SIEM outbox, JSON/Markdown/SARIF/PDF |
| **Framework Services** | Shared operations | CLI, policy validation/signatures, bounded storage, circuit breakers, Docker Compose |

<a id="phase-1--runtime-gateway"></a>
### Phase 1 — Runtime Gateway

#### 🌐 OpenAI-Compatible Chat Gateway

The gateway accepts OpenAI-compatible chat completion requests. With no upstream URL configured, it returns a deterministic local mock response.

##### Features

- Chat completions through `POST /v1/chat/completions`
- Optional HTTPS model upstream and dedicated upstream API key
- Request-size, JSON-complexity, timeout, and response-size bounds
- Authorization decision recorded before an allowed request is forwarded

##### Example

~~~bash
curl -sS http://127.0.0.1:8000/v1/chat/completions -H "Content-Type: application/json" -d '{"model":"sentinel-mock","messages":[{"role":"user","content":"Summarize this public note."}]}'
~~~

#### 🧱 L1 Request Boundaries

L1 normalizes input and applies bounded request checks before prompt inspection.

##### Features

- Input-size and JSON-complexity limits
- Unicode normalization and bounded base64/hex decoding
- Entropy signals and tenant-scoped token-bucket rate limiting
- Optional shared Redis rate-limit storage

##### Example

~~~bash
sentinel verify
~~~

#### 🧠 L2 Prompt Inspection

L2 uses explicit signatures and heuristics for prompt-injection and instruction-override patterns.

##### Features

- English and Bengali pattern coverage
- Normalization before matching
- Deny decisions recorded with the policy layer and reason
- The heuristic can have false positives and false negatives

##### Example

~~~bash
sentinel demo
~~~

The demo compares the gateway with a deliberately vulnerable local sandbox using a fixed synthetic attack corpus.

#### 🪪 L3 Identity and Tool Authorization

L3 binds requests to verified identity and applies tenant, role, schema, and approval checks to protected tool calls.

##### Features

- Development HS256 tokens or OIDC/JWKS verification
- Role and tenant context derived from verified claims
- Tool-name allowlists and argument-schema validation
- Critical actions can require short-lived, action-bound, single-use approval
- Provider-managed model tool calls are rejected

##### Example

~~~bash
sentinel gateway --policy policies/default-strict.yaml
~~~

The default local policy permits unauthenticated loopback requests. Production deployments should use `policies/production-recommended.yaml` and configure OIDC/JWKS.

#### 🛡️ L4 Output and Streaming Inspection

L4 inspects generated output before it is returned when enabled by policy.

##### Features

- Secret and canary-pattern detection and redaction
- Active HTML and JavaScript URL checks
- Supported OpenAI-compatible SSE deltas inspected across chunk boundaries
- Fail-closed behavior for unsupported structured output and incomplete streams

##### Boundary

Pattern-based checks are not general-purpose PII detection, a semantic classifier, or a complete code sandbox.

<a id="phase-2--security-workbench"></a>
### Phase 2 — Security Workbench

#### 🧪 Request Lab

The dashboard Request Lab sends a single chat request through the configured gateway and shows the policy decision.

##### Features

- Local mock or configured upstream request path
- Benign and injection sample prompts
- Decision, response, and request-latency evidence
- Data is sent to the configured gateway; do not paste production secrets

##### Example

Open the dashboard at `http://localhost:5173`, select **Request lab**, and use a sample prompt.

<p align="center">
  <img src="images/request-lab.png" alt="LLMSentinel request lab with a sample prompt and gateway decision" width="85%">
</p>

#### 🧬 Red-Team Assessment

The red-team module sends a fixed prompt-injection suite to an explicitly supplied target.

##### Features

- Standard suite or bounded deterministic adaptive mutations
- No redirect following
- Distinguishes policy blocks, authentication failures, rate limits, and target errors
- JSON transcript export
- A clean run is regression evidence, not proof against novel attacks

##### Example

~~~bash
sentinel redteam --target http://127.0.0.1:8000 --mode standard --output reports/redteam.json
~~~

Only assess systems you own or are explicitly authorized to test. Bearer tokens require HTTPS except for loopback development targets.

<p align="center">
  <img src="images/redteam..png" alt="LLMSentinel bounded red-team assessment workbench" width="85%">
</p>

#### 🔎 Source and Model-Artifact Scanner

The scanner analyzes source and supported model artifacts without executing source code or deserializing models.

##### Features

- Python AST analysis and same-module source-to-sink summaries
- Pickle and supported PyTorch ZIP opcode inspection
- Limits on directories, file counts, file sizes, aggregate bytes, AST nodes, and analysis work
- JSON, Markdown, SARIF 2.1.0, and executive PDF reports
- Severity threshold exit with `--fail-on`

##### Example

~~~bash
sentinel scan sentinel --format sarif --output reports/scan.sarif
sentinel scan ./model.pt --format pdf --output reports/model-scan.pdf --fail-on high
~~~

Static findings are review leads, not proof that a payload executes or a vulnerability is exploitable.

<p align="center">
  <img src="images/scanner.png" alt="LLMSentinel source and model-artifact scanner results" width="85%">
</p>

#### 🔐 Tool Firewall

The Tool Firewall evaluates a proposed call against the configured tool allowlist and authorization rules. Execution is separate and only available through an operator-configured MCP endpoint.

##### Features

- Tool-name, role, tenant, argument-schema, and path-safety checks
- Action-bound approval tokens for configured critical actions
- Dedicated service credentials for configured MCP servers
- Caller JWTs are not forwarded to MCP services
- No provider-managed function execution from chat responses

##### Example

~~~bash
curl -sS http://127.0.0.1:8000/v1/tools/call -H "Content-Type: application/json" -d '{"tool":"search_documents","arguments":{"query":"security policy","limit":5}}'
~~~

<p align="center">
  <img src="images/tool-firewall.png" alt="LLMSentinel tool authorization and tenant-scope workbench" width="85%">
</p>

#### 📚 Tenant-Scoped RAG

The optional RAG adapter queries Chroma using tenant scope derived from verified identity and checks each returned record again.

##### Features

- Tenant filter applied by the gateway
- Returned records without an exact tenant match are dropped
- Retrieval text is marked untrusted
- Chroma URL, credentials, tenant, database, and collection are operator-configured

The RAG route does not compose returned documents into a model prompt. Downstream applications must maintain that instruction/data boundary.

<a id="phase-3--governance-and-integrations"></a>
### Phase 3 — Governance and Integrations

#### 🗂️ Policy Lifecycle

The Policy Lifecycle Center manages compatible runtime policy revisions with dual control.

##### Features

- Policy schema validation and optional detached HMAC or Ed25519 signature verification
- Immutable staged revisions and policy digests
- Independent platform-admin approval
- Dry-run evidence against reviewed validation samples
- Activation or rollback for supported L1/L2 input-policy fields

##### Example

~~~bash
sentinel policy validate policies/default-strict.yaml
sentinel policy keygen
~~~

The runtime lifecycle does not replace signed deployment for controls outside the currently validated input-policy projection.

#### 🧾 Incidents, Evaluation Labels, and API Keys

Authenticated control-plane routes support tenant-scoped incident tracking, evaluation evidence, and expiring API keys.

##### Features

- Incident records with ownership, severity, status, and timeline
- Independent evaluator votes and two-vote consensus for reviewed labels
- Protected holdout data and reproducible evaluation runs with policy/dataset digests
- Tenant-bound API keys with expiry, revocation, and rotation
- Platform-wide policy and audit operations require the `platform_admin` role

Control-plane APIs require gateway authentication to be enabled.

#### 🔌 Optional Service Integrations

External integrations are disabled until the operator configures their endpoints and credentials.

##### Supported Integrations

- OpenAI-compatible HTTPS model upstream
- OIDC/JWKS identity provider
- Redis for shared rate limits and approval replay protection
- Chroma for tenant-scoped retrieval
- Fixed MCP tool endpoints with dedicated service tokens
- OTLP/HTTP collector for low-cardinality traces and metrics
- HTTPS SIEM webhook with a durable SQLite outbox

Model, MCP, Chroma, Redis, and audit-delivery dependencies use circuit breakers or fail-closed health checks where configured.

<a id="phase-4--reporting-and-evidence"></a>
### Phase 4 — Reporting and Evidence

#### 📜 Audit and Security Events

The gateway records metadata-only audit events in a local JSONL hash chain.

##### Features

- Prompt text, model responses, tool arguments, bearer tokens, and secret values are omitted
- Tenant-scoped event review and audit access
- Chain-integrity checks before protected work
- Cursor-based export for external retention
- Optional ordered, at-least-once HTTPS SIEM delivery

A local hash chain detects changed or reordered records but is not independent immutable storage. Export and anchor evidence in a separately controlled system.

<p align="center">
  <img src="images/events.png" alt="LLMSentinel security events and audit-chain status" width="85%">
</p>

#### 📊 Reports and Dashboard

The dashboard presents live posture, request decisions, event history, scanner findings, and operator workflows.

<p align="center">
  <img src="images/overview.png" alt="LLMSentinel security operations dashboard overview" width="85%">
</p>

##### Supported Formats

| Format | Use |
|---|---|
| JSON | Machine-readable findings and demo transcripts |
| Markdown | Human-readable scan and demo reports |
| SARIF 2.1.0 | Static-analysis and CI integration |
| PDF | Executive scanner report |

The scanner dashboard accepts up to 50 files and 8 MiB total, with Python files capped at 2 MiB each. Inputs are analyzed in a temporary directory and removed after the request. The displayed finding list and downloadable reports are capped at 1,000 findings.

#### 📈 Readiness, Metrics, and Observability

The gateway exposes liveness, readiness, posture, and scoped operational evidence.

##### Features

- `/health` for process liveness and `/ready` for readiness checks
- Tenant-scoped request counters and rolling latency percentiles
- Security posture with policy digest and control status
- Optional OTLP/HTTP export without prompt, tenant, subject, or token attributes
- Dashboard snapshot exports omit prompts, responses, bearer tokens, and tool arguments

Metrics are in-memory per worker and are not a durable time-series backend or a production SLA.

<a id="framework-services"></a>
### 🧰 Framework Services

The CLI, policy loader, control-plane store, and dashboard coordinate security operations across the gateway and optional integrations.

##### Components

- FastAPI gateway and local deterministic mock
- Typer CLI for scans, red-team probes, policy operations, demos, and verification
- Policy YAML schema validation and detached signatures
- SQLite audit/control-plane/outbox storage for single-host deployments
- Optional Redis stores for shared rate limits and approval replay
- React/TypeScript dashboard and hardened Docker images

##### Responsibilities

- Apply policy before model, retrieval, or tool actions
- Keep identity, approval, tenant-scope, and audit boundaries explicit
- Bound request, scanner, red-team, and response processing
- Export reviewable evidence without logging prompt or response content

<a id="installation"></a>
## 🛠️ Installation

Install the Python package and, when needed, the dashboard dependencies and optional integrations.

### Requirements

- Python 3.10+
- Git
- `make` for the repository shortcuts
- Node.js 20.19+ or 22.12+ and npm for the dashboard
- Docker Compose for container deployment only

### Clone the Repository

~~~bash
git clone https://github.com/sahadatx/LLMSentinel.git
cd LLMSentinel
~~~

### Create a Virtual Environment

#### Linux and macOS

~~~bash
python3 -m venv .venv
source .venv/bin/activate
~~~

#### Windows PowerShell

~~~powershell
py -3 -m venv .venv
.venv/Scripts/Activate.ps1
~~~

### Install Dependencies

~~~bash
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
~~~

Optional integrations are installed separately:

~~~bash
python -m pip install -e '.[enterprise]'
python -m pip install -e '.[observability]'
~~~

The enterprise extra provides PyJWT/cryptography, Chroma, and Redis client libraries. The observability extra provides OpenTelemetry packages.

### Build the Dashboard

~~~bash
cd dashboard
npm ci
npm run build
cd ..
~~~

### Verify Installation

~~~bash
sentinel --help
sentinel verify
~~~

<a id="configuration"></a>
## ⚙️ Configuration

Configure policy, identity, upstreams, integrations, and storage through environment variables. `.env.example` lists the available settings; local shell commands read exported environment variables, and Docker Compose reads its `.env` file.

### Environment Variables

Set only the values required by the enabled integrations.

| Area | Variables |
|---|---|
| Policy and model upstream | `SENTINEL_POLICY`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_UPSTREAM_API_KEY` |
| Local identity and OIDC | `SENTINEL_JWT_SECRET`, `SENTINEL_OIDC_JWKS_URL`, `SENTINEL_OIDC_ISSUER`, `SENTINEL_OIDC_AUDIENCE` |
| Approvals and rate limits | `SENTINEL_APPROVAL_SECRET`, `SENTINEL_APPROVAL_REPLAY_DB`, `SENTINEL_APPROVAL_REPLAY_REDIS_URL`, `SENTINEL_RATE_LIMIT_REDIS_URL` |
| Policy signatures | `SENTINEL_POLICY_SIGNING_KEY`, `SENTINEL_POLICY_VERIFY_KEY` |
| Chroma and MCP | `SENTINEL_CHROMA_URL`, `SENTINEL_CHROMA_TOKEN`, `SENTINEL_MCP_TOOL_ENDPOINTS`, `SENTINEL_MCP_TOOL_TOKENS` |
| Audit and control plane | `SENTINEL_AUDIT_PATH`, `SENTINEL_CONTROL_DB` |
| SIEM delivery | `SENTINEL_SIEM_WEBHOOK_URL`, `SENTINEL_SIEM_WEBHOOK_TOKEN`, `SENTINEL_SIEM_OUTBOX_RETENTION_DAYS` |
| Observability | `OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS` |
| Dashboard and CORS | `SENTINEL_API_URL`, `SENTINEL_CORS_ORIGINS` |

Keep credentials out of policy files, source control, prompts, audit records, and telemetry. Remote model, collector, and SIEM endpoints must use HTTPS.

### Configuration Files

- `policies/default-strict.yaml` is the local starter policy.
- `policies/production-recommended.yaml` is the production-oriented policy baseline.
- `policies/schema.json` validates policy structure.
- `dashboard/public/runtime-config.js` and `SENTINEL_API_URL` set the dashboard gateway URL at runtime.
- `.env.example` documents environment-variable names without credential values.

### Supported Providers

- Any OpenAI-compatible chat completions upstream
- OIDC providers that expose JWKS and configured issuer/audience claims
- Redis for shared quota and approval-replay state
- Chroma for optional tenant-scoped RAG
- MCP services configured as fixed, allowlisted HTTP endpoints
- OTLP/HTTP collectors and HTTPS SIEM webhook receivers

<a id="usage"></a>
## 🚀 Usage

Run the gateway locally, use the dashboard to inspect decisions, or invoke a single CLI capability.

### Local Mock and Demo

The [Quickstart](#quickstart) starts the local gateway and dashboard. The starter policy permits unauthenticated local requests and assigns them to the `public` tenant. Keep the default gateway on loopback; this policy does not provide production tenant isolation.

Run the deterministic demonstration to compare the local mock gateway with the intentionally vulnerable sandbox:

~~~bash
make demo
~~~

The demo writes `reports/demo-report.md`. It does not call an external model provider.

### Run Individual Capabilities

~~~bash
# Create a starter policy
sentinel init --path sentinel-policy.yaml

# Scan source or a supported model artifact
sentinel scan sentinel --format sarif --output reports/findings.sarif

# Run an authorized, bounded red-team assessment
sentinel redteam --target http://127.0.0.1:8000 --mode standard --output reports/redteam.json

# Validate and verify a policy
sentinel policy validate policies/default-strict.yaml
sentinel verify

# Start a gateway with the local mock
sentinel gateway --policy policies/default-strict.yaml
~~~

Use `sentinel --help` and `sentinel <command> --help` to see command options.

### Tune a Scan

~~~bash
sentinel scan ./src --format sarif --output reports/findings.sarif --fail-on high
sentinel redteam --target https://your-authorized-gateway --mode adaptive
~~~

The scanner can fail a CI job at a selected finding severity. Adaptive red-team mode adds only the bounded deterministic mutations included by the tool.

### Help

~~~bash
sentinel --help
sentinel scan --help
sentinel redteam --help
~~~

<a id="output"></a>
## 📂 Output

Reports are written to the path supplied with --output. The demo writes a Markdown report, while gateway audit and governance state use local storage by default.

~~~text
reports/
└── demo-report.md

.sentinel/
├── audit.jsonl
├── control-plane.sqlite3
└── approval-replays.sqlite3

benchmarks/results/
└── latest.json
~~~

| Output | Contents |
|---|---|
| Scan report | Findings in JSON, Markdown, SARIF, or PDF |
| Red-team transcript | Probe disposition, policy result, and bounded response excerpt |
| Audit JSONL | Metadata-only hash-chained events; no prompts or responses |
| Control-plane SQLite | Policy revisions, incidents, API-key digests, and evaluation state |
| Benchmark result | Synthetic corpus metrics and policy/dataset digests |

Local SQLite is for single-host development. Protect the host and provide separate retention, backups, and encryption at the storage layer.

<a id="roadmap"></a>
## 🗺️ Roadmap

The repository documents the following deployment work as known gaps; these are integration needs, not release commitments.

### Planned Deployment Work

- Shared transactional storage and coordinated policy distribution for multi-replica deployments
- Independent human-reviewed evaluation data and deployment-specific load/SLO measurements
- External immutable audit anchoring and receiver-side SIEM delivery validation
- Operator-owned secret management, identity lifecycle, and service-level incident response

<a id="frequently-asked-questions"></a>
## ❓ Frequently Asked Questions

#### Which operating systems are supported?

The package targets Python 3.10+. CI validates Ubuntu Linux; the repository does not publish a formal operating-system compatibility matrix.

#### Are API keys required?

No API key is needed for the local deterministic mock. A configured model provider, MCP tool server, or other external service may require its own credential.

#### Does LLMSentinel support custom plugins?

LLMSentinel does not use a generic plugin loader. Model upstreams follow the OpenAI-compatible chat interface; tools and retrieval adapters are explicitly configured through MCP and Chroma integrations.

#### What output formats are supported?

Scanner reports are available as JSON, Markdown, SARIF 2.1.0, and PDF. The deterministic demo also writes a Markdown summary.

#### Is LLMSentinel intended for production?

The repository is an engineering starter. Production use requires deployment-specific identity, signed policy, shared state, secret management, TLS, audit retention, and load/security validation. The default local policy is not production tenant isolation.

#### Does the gateway log prompts or model responses?

Gateway audit events omit prompt and response content. A configured external model provider may have its own retention behavior, so review that provider's terms and settings.

<a id="contributing"></a>
## 🤝 Contributing

Contributions are welcome. Open an issue or merge request with a concise description and evidence for behavior changes.

### Getting Started

1. Fork or create a branch from the project repository.
2. Make a focused change.
3. Add or update tests for security behavior.
4. Run the checks below.
5. Open a merge request with the expected control impact and known limitations.

### Guidelines

- Keep security boundaries and limitations explicit.
- Do not add tests that contact external targets without a controlled local fixture.
- Run Ruff, MyPy, Pytest, sentinel verify, and the dashboard build for relevant changes.
- Never commit credentials, customer prompts, or generated local state.

<a id="license"></a>
## 📄 License

This project is licensed under the **Apache License 2.0**.

See the [LICENSE](LICENSE) file for license terms.

<a id="acknowledgements"></a>
## 🙏 Acknowledgements

LLMSentinel builds on open-source tools maintained by their respective communities.

### Python and Security Libraries

- **FastAPI** and **Uvicorn** — asynchronous API and gateway hosting
- **Typer** and **Rich** — command-line interface
- **HTTPX** and **PyYAML** — HTTP operations and policy parsing
- **ReportLab** — executive PDF reports
- Optional **PyJWT**, **Chroma**, **Redis**, and **OpenTelemetry** integrations

### Dashboard Libraries

- **React**
- **TypeScript**
- **Vite**

<a id="author"></a>
## Author

**Sahadat Hossain**

Cybersecurity Researcher • Penetration Tester • Python Developer

### Contact

- 📧 **Email:** [pentester.sahadathossain@gmail.com](mailto:pentester.sahadathossain@gmail.com)
- 💼 **LinkedIn:** [linkedin.com/in/pentester-sahadat-hossain](https://www.linkedin.com/in/pentester-sahadat-hossain/)
- 🐙 **GitHub:** [github.com/sahadatx](https://github.com/sahadatx)
- 🌐 **Portfolio:** [sahadatx.github.io/Personal-Portfolio](https://sahadatx.github.io/Personal-Portfolio/)

> Feel free to connect for collaboration, security research, or open-source contributions.

---

If you found this project useful, consider supporting it by:

- ⭐ Starring the repository
- 🍴 Forking the project
- 🤝 Contributing improvements
- 📢 Sharing it with others

---

<p align="center">
Made with ❤️ by <strong>Sahadat Hossain</strong>
</p>

<p align="right">
<a href="#overview">⬆️ Back to Top</a>
</p>
