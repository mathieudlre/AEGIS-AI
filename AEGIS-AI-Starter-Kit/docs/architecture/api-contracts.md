# REST API contract — design draft

Base: `/api/v1`. JSON except exports. Mutating requests use authenticated context (OIDC for users, scoped ingestion credential for connectors). Use stable UUID server IDs and ISO 8601 UTC. Server-side tenant scope and permissions on every object and operation. Never accept tenant override via query/body.

| Method and route | Permission | Result |
|---|---|---|
| GET /health/live | limited public, no details | liveness only |
| GET /health/ready | internal | DB readiness, worker status internal |
| GET /api/v1/me | authenticated | identity and permitted scope |
| POST /api/v1/events/batch | connector:ingest | validated atomic batch summary |
| GET /api/v1/events | event:read | cursor paginated, tenant filtered |
| GET /api/v1/alerts | alert:read | paginated alerts with severity/status |
| GET /api/v1/alerts/{id} | alert:read | evidence references |
| GET /api/v1/incidents | incident:read | paginated list |
| GET /api/v1/incidents/{id} | incident:read | evidence timeline, status, AI runs |
| PATCH /api/v1/incidents/{id}/state | incident:write | authorized transition, version check |
| POST /api/v1/incidents/{id}/investigations | investigation:run | 202, async job/run ID |
| GET /api/v1/investigations/{id} | incident:read | state and validated result |
| POST /api/v1/incidents/{id}/proposals | proposal:create | simulation proposal only |
| POST /api/v1/proposals/{id}/decisions | proposal:approve | record approval or rejection (not execution) |
| GET /api/v1/incidents/{id}/report | incident:read | report with citations |
| GET /api/v1/audit | audit:read | redacted journal, cursor pagination |

## Conventions
- Batch cap initially 100 events and 256 KiB body; whole batch validated before committing, duplicates counted. Unique source-event keys cause safe deduplication; same key/different content is conflict, not overwritten.
- Success includes request ID in header; list returns `items`, `next_cursor`. Cursor must be tenant/query-bound and opaque. Default page 50, cap 100. Filter whitelist and parameterized queries.
- Errors: 400 invalid syntax, 401 missing/expired authentication, 403 forbidden operation, 404 absent or unauthorized object (avoid existence leak), 409 version or idempotency conflict, 422 schema/transition violation, 429 rate/queue exhausted, 503 temporary dependency unavailable.
- Error shape: `{"error":{"code":"VALIDATION_ERROR","message":"Invalid input","request_id":"..."}}`; no sensitive raw payload, stack trace or tokens.
- Idempotency key for investigation/proposal creation, scoped to tenant+actor+operation+body digest. A reused key with different digest returns 409. Protect cookie-auth mutations against CSRF.
- Incident update includes expected row version; stale state returns 409. Proposal decision includes exact proposal digest and policy version; revalidate expiry and permission.
- Canonical schema files and fixture validation become CI contract tests. Generate OpenAPI from working FastAPI later and check compatibility against this design. Do not claim an executable API yet.
