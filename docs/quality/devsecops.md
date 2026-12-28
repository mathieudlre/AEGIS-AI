# DevSecOps design

## Pipeline stages
PR: formatting/lint (Ruff/ESLint), typing, unit, PostgreSQL integration, JSON schema validation, dependency and secret scans (e.g. Trivy, Semgrep, Gitleaks where appropriate), build, E2E smoke. Main branch: produce tested immutable ARM64-compatible image, record digest, SBOM, migration status and release manifest. Production: manually approved environment; reviewed Terraform plan separately; deploy exact digest, health checks and rollback decision.

Use version-pinned dependencies/lockfiles and pinned GitHub Actions commit SHAs verified against upstream; minimize CI token permissions. Do not pass deployment secrets to untrusted PRs; no auto merge by Claude. Branch protection and review required when supported by plan. All public demo data synthetic. Terraform validate/plan without apply; cost reviewed. Security tool findings triaged, not blindly suppressed.

This starter deliberately includes no executable CI workflow until build commands and dependencies are approved in AEGIS-001.
