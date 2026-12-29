# Migration roadmap

Goal: move from the existing SIEM to AEGIS Sentinel without losing detection capability. Issue details are in the [backlog](../planning/backlog.md).

## Rules

1. The original SIEM repository is never modified.
2. Existing tests stay green at every step. Removing or weakening a test needs a written reason and owner approval.
3. A commit changes behavior or translates text, never both.
4. SOAR stays in `dry-run` throughout the MVP.
5. No secrets or real telemetry are imported.
6. Every issue that touches a component adds its own negative cross-tenant tests, from M2 onward.

## Stages

| Stage | Change | Exit condition | Rollback |
|---|---|---|---|
| M1 Import | Clean repository, one snapshot at the pinned commit, green CI, Linux integration suite, stable identities | Imported content matches the source; rebuilding NATS neither drops nor duplicates alerts | Revert the import commit; the SIEM is unaffected |
| M2 Tenant isolation | Tenant in identities, storage, bus, engine, API, audit and sessions | Two-tenant negative matrix passes for every component | Restore the pre-migration backup; synthetic data only |
| M3 AI | Provider routing, budgets, cache, queue, evaluation | Zero external calls by default; the SIEM works with AI offline | Disable the AI feature flag |
| M4 Cloud Lite | ARM64 images, native benchmark, backup and rebuild, Terraform plan, deployment, static demo | Restore test and native ARM64 results reviewed before deployment | Destroy and rebuild from backup, or stay local |
| M5 Publication | License, attribution, secrets and language review | Owner approves publication | Owner decision; the repository has been public since 2026-12-28 |
| M6 After the MVP | Interface redesign, OIDC | Separate ADRs | Existing interface and local accounts remain |

M4 does not depend on M3, except for remote inference (AEGIS-017) and the precomputed investigations in the demo (AEGIS-020).

## Import method

One snapshot commit, as described in [ADR-009](../adr/009.md). History stays in the public SIEM repository. Before import: confirm the AEGIS repository is private, scan the source for secrets, and record the source commit, tree hash and third-party notices.

Any later SIEM fix is ported deliberately and references its source commit. There is no automatic synchronization.

## Compatibility

- ECS field names, Sigma rule IDs and detection cases are preserved.
- Existing API routes are kept where tenant scope can be added without changing their meaning.
- Alert IDs change once, in AEGIS-005. Existing lab data is synthetic, so it is replayed, not converted.
- Internal names (`siem-*` crates and services) are kept. Renaming them brings no functional benefit and is reconsidered in AEGIS-021.
