# API contract — design draft

The imported `engine/crates/siem-api/openapi.json` is the baseline contract. Existing tests check it; they have not been run in AEGIS yet. This page lists the AEGIS changes; none is implemented.

## Existing routes to preserve

| Area | Routes |
|---|---|
| Identity | `/login`, `/logout`, `/api/whoami` |
| Alerts | `/api/alerts`, `/api/alerts/{id}`, transition, assignment, priority and counts |
| Incidents | `/api/incidents` and its detail, timeline, task, evidence and metrics routes |
| Search | `/api/search` |
| AI | alert, incident and search assistance; `/api/ai/analyses` |
| Response | `/api/actions`, detail and decisions |
| Operations | `/api/live`, `/api/assets`, `/api/reports/soc`, `/api/audit/verify` |

Ingestion goes through Vector, not `siem-api`.

## Required changes

| Change | Issue |
|---|---|
| Every route takes its tenant from the authenticated session or token | AEGIS-009 |
| A user with several memberships selects a tenant explicitly; the server checks membership on every request | AEGIS-009 |
| Membership and connector administration | AEGIS-006, AEGIS-007 |
| AI requests return `202` and a job ID; add job status and cancellation | AEGIS-012 |
| Provider, model, usage and budget status, without secrets | AEGIS-011 |
| Audit reading by period, and verification in batches | AEGIS-023 |

## Conventions
- **Tenant:** never accepted from a body, query or event. Selecting a membership is an authorization check, not trusted input.
- **Errors:** `400` syntax, `401` authentication, `403` missing permission, `404` unknown or other tenant's object, `409` version or idempotency conflict, `422` invalid transition, `429` quota, `503` dependency unavailable.
- **Messages:** English, with a stable error code. No stack trace, raw payload or secret.
- **Concurrency:** state changes include the expected version.
- **CSRF:** preserve the required custom header and strict cookies.
- **Lists:** bounded page size and time range. Search fields come from an allowlist.
- **Idempotency:** the key is scoped to tenant, actor and operation. The body digest is stored beside it. The same key with a different digest returns `409`.
