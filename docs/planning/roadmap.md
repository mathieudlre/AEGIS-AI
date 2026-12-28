# Release milestones

Dates are not commitments. Complete one slice and validate it before expanding.

| Milestone | Outcome | Gate |
|---|---|---|
| M0 Design | Assessment, accepted ADRs, backlog, threat model | Approved on 2026-12-28 (D09) |
| M1 Import | SIEM imported unchanged, green CI, Linux integration suite, stable identities | Existing tests pass; NATS rebuild loses no alert |
| M2 Tenant isolation | Tenant enforced in every component, database identities, audit retention | Two-tenant negative matrix passes |
| M3 AI | Local-first providers, budgets, queue, evaluation | No external call by default; SIEM works with AI offline |
| M4 Cloud Lite | Native ARM64 validation, encrypted backup, rebuild, deployment, static demo | Restore test passed before deployment; cost 0 confirmed |
| M5 Publication | License, attribution, secrets and language review | Owner approves publication |
| M6 After the MVP | Professional interface redesign, OIDC | Separate ADRs approved |
| M7+ Expansion | Hunter, then Cloud, then Forge; other modules after review | Each module has its own requirements, ADRs and gates |

The MVP is M1 to M4. See the [migration roadmap](../assessment/migration-roadmap.md) for transition and rollback rules.
