# System architecture — proposed

## Context (C4 level 1)
```mermaid
flowchart LR
  Analyst[Analyst / Admin] -->|HTTPS OIDC session| AEGIS[AEGIS Sentinel]
  Fixture[Synthetic lab connector] -->|Authenticated events| AEGIS
  AEGIS -->|Minimized redacted context| LLM[Optional LLM API]
  IDP[OIDC identity provider] <-->|Authentication| AEGIS
  AEGIS -->|Encrypted backups| Backup[Approved backup storage]
```

## Containers (C4 level 2)
```mermaid
flowchart TB
  Browser --> Proxy[HTTPS reverse proxy]
  Proxy --> Web[Next.js web]
  Proxy --> API[FastAPI modular monolith]
  API --> PG[(PostgreSQL)]
  Worker[Worker from backend image] --> PG
  Worker -->|Optional redacted requests| LLM[LLM provider]
  API --> IDP[OIDC provider]
  Worker --> Metrics[Structured metrics and logs]
  API --> Metrics
```

Only proxy has a public listener; API, worker, database and metrics use private network bindings. The OIDC provider endpoint may be external or separately exposed as required, explicitly reviewed. Development uses separate credentials. Workers claim durable jobs transactionally; no separate broker required for MVP.

## Components (C4 level 3)
```mermaid
flowchart LR
  Auth[Identity and policy] --> Ingest[Ingestion]
  Auth --> Cases[Case management]
  Ingest --> Events[Normalized event store]
  Events --> Rules[Detection registry and evaluator]
  Rules --> Alerts[Alerts and evidence]
  Alerts --> Cases
  Cases --> AI[AI workflow]
  AI --> Evidence[Scoped evidence reader]
  Evidence --> Events
  AI --> Proposals[Response proposals]
  Proposals --> Cases
  Cases --> Audit[Audit journal]
  AI --> Audit
```

## Boundaries and implementation approach
- One monorepo; API and worker share Python packages, database schema and migrations. UI consumes versioned REST; no DB credentials.
- Inside modules: domain entities, application services, ports, adapters; import shared contracts rather than another module's internal tables/interfaces. Transactional service calls are preferred to distribution.
- Use PostgreSQL outbox/jobs for bounded worker execution. Claim rows with concurrency control, mark leases, recover expired claims, cap retries, deduplicate side effects; alert on dead letters. No exactly-once delivery claim.
- Use PostgreSQL indexes and partitioning only when justified; optional pgvector later. Separate immutable raw references (sanitized) from normalized facts. Store tenant and UTC timestamps in every event-related table.
- Capture request ID, tenant scope, latency and non-sensitive errors; avoid raw evidence in application logs.
- Future extraction criteria: measured storage/search limits, scaling or isolation needs, not module count.

## Repository layout after implementation
```text
apps/web/                 Next.js UI
apps/api/                 FastAPI entrypoint, worker entrypoint
backend/aegis/core/       auth, policies, config, audit, jobs
backend/aegis/sentinel/   ingest, normalize, detection, cases
backend/aegis/ai/         provider, tools, workflow, evaluation
backend/migrations/       versioned database migrations
contracts/                shared schemas and fixtures
infrastructure/           reviewed Docker and Terraform
tests/                    unit, integration, e2e, security
labs/                     synthetic datasets only
docs/                     design and decisions
```
Application packages do not exist yet. Exact tool versions, packaging and naming conventions will be approved in AEGIS-001.

## Technology decisions
Baseline FastAPI/Python, Next.js/TypeScript, PostgreSQL, Docker Compose, OIDC, Terraform and GitHub Actions. Choose supported releases and reproducible lockfiles after checking official docs. Keep SQL migrations and ORM choice explicit. Use a provider interface with offline fake implementation first; graph orchestration framework is optional. Reject additions to baseline absent an ADR. OpenSearch, Redis, Qdrant, NATS, Kubernetes and full telemetry stacks are deferred.

## Failure behavior
Database unavailable: return service unavailable; do not accept data silently. Invalid input: explicit validation error. Worker crash: leased job becomes retryable. Duplicate delivery: deterministic idempotency. Provider outage: display degraded AI state while deterministic features continue. Disk high-water: stop/reject ingestion with visible warning; do not delete incident evidence silently. Tenant boundary failure: block request and log sanitized security alert.
