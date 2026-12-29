# AEGIS AI

**Defensive cybersecurity platform | SIEM foundation imported | Validation in progress**

AEGIS AI's first product is **AEGIS Sentinel**, an AI-assisted SOC. It evolves the owner's existing Rust SIEM with tenant isolation, local-first AI investigation and a small, reproducible cloud deployment.

The SIEM snapshot is imported and its later changes are listed in [PROVENANCE.md](PROVENANCE.md). CI runs its tests on pull requests ([CI results](docs/assessment/ci-baseline-report.md)). The [integration suite](docs/quality/testing.md#integration-suite) tests the running stack. Tenant isolation does not exist, and nothing is deployed.

## Start here
- [Getting started](START-HERE.md)
- [Documentation map](docs/index.md)
- [SIEM assessment](docs/assessment/siem-assessment.md)
- [Architecture](docs/architecture/system.md)
- [Architecture decisions](docs/adr/index.md), accepted on 2026-12-28
- [Owner decisions](docs/planning/owner-decisions.md)
- [Backlog](docs/planning/backlog.md)

## Principles
- Detection works without AI.
- No paid service is required. External AI providers are off by default.
- Every component enforces tenant isolation (planned; not present in the current SIEM).
- Response actions are simulated during the MVP.
- Measured results are kept separate from estimates.

## Roadmap
Import → tenant isolation → local AI → Cloud Lite → publication → interface redesign and OIDC. See the [milestones](docs/planning/roadmap.md).

Future modules, not started: Hunter, Cloud, Forge, Nexus, Strike, Shield, Governance and Decoy.

## Repository and license
This repository has been public since 2026-12-28, but its publication review (AEGIS-021) is not done. The license is undecided, so no reuse rights are granted yet. Third-party components keep their own licenses, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Claude Code is a development tool here. The product uses its own AI providers and budget.
