# Release milestones

Dates are not commitments. Complete one vertical slice and validate before expansion.

| Milestone | Outcome | Gate |
|---|---|---|
| M0 Design | Approved ADRs, MVP, backlog, budgets, threat model | Owner signs decisions |
| M1 Foundation | Local UI/API/DB + identity and audit | Auth/tenant tests pass |
| M2 Sentinel deterministic | Ingest, normalize, rule, alert, incident, UI | Synthetic E2E and duplicate tests pass |
| M3 AI-assisted | Fake/provider-adapter, validated triage, simulation proposals, report | AI security/evaluation gates pass |
| M4 Demo OCI | Reproducible reviewed deployment, backups, metrics | Budget, firewall, restore and demo isolation validated |
| M5 Optimization | Benchmark and improve Sentinel | Evidence-backed measurements |
| M6+ Expand | Hunter then Cloud then Forge; Nexus/Shields and other modules after review | Each module gets its own PRD, ADRs, scope and release gates |

Focus M0–M4 for CV. Do not promise completion of entire AEGIS suite before one real demo.
