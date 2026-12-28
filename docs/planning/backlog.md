# Issue backlog

All tasks are TODO. P0 = design/foundation/Sentinel; M4 requires separate cloud approval. IDs are local planning IDs, not GitHub issue numbers. Estimates: split any issue that cannot be reviewed as a small change. Dependencies must be completed or explicitly waived by an approved ADR.

| ID | Milestone | Task | Dependencies |
|---|---|---|---|
| AEGIS-000 | M0 | Approve design review | — |
| AEGIS-001 | M1 | Initialize repo and tooling | AEGIS-000 |
| AEGIS-002 | M1 | Local infrastructure and health | AEGIS-001 |
| AEGIS-003 | M1 | Database and tenant model | AEGIS-002 |
| AEGIS-004 | M1 | Identity and policy | AEGIS-003 |
| AEGIS-005 | M1 | Audit and connector credentials | AEGIS-004 |
| AEGIS-006 | M2 | Event ingestion and normalization | AEGIS-005 |
| AEGIS-007 | M2 | Jobs and worker | AEGIS-006 |
| AEGIS-008 | M2 | Deterministic detection | AEGIS-007 |
| AEGIS-009 | M2 | Incident and evidence model | AEGIS-008 |
| AEGIS-010 | M2 | Analyst dashboard vertical slice | AEGIS-009 |
| AEGIS-011 | M3 | Fake LLM and schema | AEGIS-009 |
| AEGIS-012 | M3 | AI workflow and budget | AEGIS-011, AEGIS-007 |
| AEGIS-013 | M3 | Investigation UI and report | AEGIS-010, AEGIS-012 |
| AEGIS-014 | M3 | Simulation response proposals | AEGIS-009, AEGIS-013 |
| AEGIS-015 | M3 | Security and evaluation suite | AEGIS-014 |
| AEGIS-016 | M4 | OCI design and IaC | AEGIS-002, AEGIS-000 |
| AEGIS-017 | M4 | Deploy foundation | AEGIS-016, AEGIS-015 |
| AEGIS-018 | M4 | Monitoring and restore | AEGIS-017 |
| AEGIS-019 | M4 | Read-only demo and portfolio | AEGIS-018, AEGIS-015 |
| AEGIS-020 | M5 | Benchmark and ADR review | AEGIS-019 |

## AEGIS-000 — Approve design review
- Status: TODO; milestone: M0; dependencies: none
- Scope: Read specs, threat model, ADRs and owner decisions; record resolutions.
- Acceptance: Owner approves scoped MVP and design; unresolved items explicitly deferred.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-001 — Initialize repo and tooling
- Status: TODO; milestone: M1; dependencies: AEGIS-000
- Scope: Scaffold backend/frontend, package locks, local lint/test commands and CI foundation.
- Acceptance: Fresh clone installs approved dependencies; lint/test scaffolds run; no secrets.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-002 — Local infrastructure and health
- Status: TODO; milestone: M1; dependencies: AEGIS-001
- Scope: Compose local API, web, DB; document commands and health endpoints.
- Acceptance: Local startup reproducible; DB private; readiness reflects unavailable DB.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-003 — Database and tenant model
- Status: TODO; milestone: M1; dependencies: AEGIS-002
- Scope: Migrations for identity, memberships, audit, events; composite tenant-aware keys.
- Acceptance: Migration on empty DB and isolation constraints pass integration tests.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-004 — Identity and policy
- Status: TODO; milestone: M1; dependencies: AEGIS-003
- Scope: Integrate chosen OIDC provider and server-side role/membership policy.
- Acceptance: 401/403 and cross-tenant negative tests; demo cannot mutate.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-005 — Audit and connector credentials
- Status: TODO; milestone: M1; dependencies: AEGIS-004
- Scope: Audited connector creation/revocation, secret digest/storage, sanitized journal.
- Acceptance: Revoked connector rejected; never log token; audit permissions tested.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-006 — Event ingestion and normalization
- Status: TODO; milestone: M2; dependencies: AEGIS-005
- Scope: Validate event schema, batch cap, dedup and atomic persist/outbox.
- Acceptance: S-01/S-02 pass, same key changed body returns conflict.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-007 — Jobs and worker
- Status: TODO; milestone: M2; dependencies: AEGIS-006
- Scope: Lease durable work, bounded retries, dead letters, idempotent handlers.
- Acceptance: Concurrent and crash recovery integration tests; no duplicate effect.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-008 — Deterministic detection
- Status: TODO; milestone: M2; dependencies: AEGIS-007
- Scope: Versioned auth-correlation rule using synthetic fixture.
- Acceptance: S-03 expected single alert, no benign match, rerun safe.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-009 — Incident and evidence model
- Status: TODO; milestone: M2; dependencies: AEGIS-008
- Scope: Create incidents, link evidence, authorized lifecycle with optimistic versions.
- Acceptance: S-04/S-05; linked evidence and histories preserved.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-010 — Analyst dashboard vertical slice
- Status: TODO; milestone: M2; dependencies: AEGIS-009
- Scope: Implement event, alert and incident screens, filters and states.
- Acceptance: Synthetic incident shown with server permissions; user can navigate evidence.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-011 — Fake LLM and schema
- Status: TODO; milestone: M3; dependencies: AEGIS-009
- Scope: Provider interface, fake responses, typed outputs and evidence allowlist.
- Acceptance: S-06/S-07; fake success/failure/unknown IDs validated.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-012 — AI workflow and budget
- Status: TODO; milestone: M3; dependencies: AEGIS-011, AEGIS-007
- Scope: Bounded triage, redaction, job states, quotas, prompt injection fixtures; optional provider only after owner consent.
- Acceptance: S-08; no external calls by demo, budget exhaustion abstains.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-013 — Investigation UI and report
- Status: TODO; milestone: M3; dependencies: AEGIS-010, AEGIS-012
- Scope: Show run states uncertainty and evidence-linked template report.
- Acceptance: No AI output rendered as verified fact; degraded state clear.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-014 — Simulation response proposals
- Status: TODO; milestone: M3; dependencies: AEGIS-009, AEGIS-013
- Scope: Typed proposal digest, expiry, reviewer authorization, audited decision.
- Acceptance: S-09; stale/self approval rejected, no live execution.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-015 — Security and evaluation suite
- Status: TODO; milestone: M3; dependencies: AEGIS-014
- Scope: Execute matrix, AI evaluations, dependency review and E2E.
- Acceptance: Actual results with failures recorded; no unreviewed critical blockers.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-016 — OCI design and IaC
- Status: TODO; milestone: M4; dependencies: AEGIS-002, AEGIS-000
- Scope: Confirm resources and cost; write Terraform and review plan only.
- Acceptance: Owner reviews exact plan, ARM64 compatibility and cost; no apply yet.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-017 — Deploy foundation
- Status: TODO; milestone: M4; dependencies: AEGIS-016, AEGIS-015
- Scope: After explicit deployment approval provision and deploy image digests.
- Acceptance: HTTPS/health, private DB, least-privilege admin, rollback documented.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-018 — Monitoring and restore
- Status: TODO; milestone: M4; dependencies: AEGIS-017
- Scope: Resource/queue metrics, budget warnings, backup and isolated restore.
- Acceptance: Measured RPO/RTO, alarms and runbook verified.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-019 — Read-only demo and portfolio
- Status: TODO; milestone: M4; dependencies: AEGIS-018, AEGIS-015
- Scope: Sanitized fixture, public read-only demo after approval, docs and recording.
- Acceptance: S-10; public no paid calls, no credentials or real data; claims supported.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.

## AEGIS-020 — Benchmark and ADR review
- Status: TODO; milestone: M5; dependencies: AEGIS-019
- Scope: Measure baselines and compare AI variants; review resource bottlenecks.
- Acceptance: Results reproducible with environment versions, counts and limitations.
- Required: follow Definition of Done; record actual validation, risks and reviewer instructions.
