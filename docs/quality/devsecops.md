# DevSecOps design

The imported SIEM workflow is the baseline. No workflow runs in AEGIS until AEGIS-002 and AEGIS-003.

## Pull requests

| Stage | Checks |
|---|---|
| Rust | Format, clippy, tests with PostgreSQL, `cargo-deny` |
| Python | Tests, hash-locked install, `pip-audit` |
| Detection | Sigma, correlation and statistical cases |
| Configuration | Vector tests at the deployed version, Compose and promtool validation |
| Security | gitleaks, Trivy |
| Integration | End-to-end synthetic scenario on Linux |
| Isolation | Two-tenant negative matrix, from M2 |

## Release
Build AMD64 and ARM64 images, scan both, and record digests, SBOM and migration version. Deploy exact digests after manual approval. Native ARM64 tests are required before a Cloud Lite release.

## Rules
- Pin actions by commit SHA and images by digest. Use minimal token permissions.
- Never expose deployment secrets to pull requests from forks.
- Terraform is limited to validation and plan in CI. No automatic apply.
- No automatic merge by coding agents.
- Security exceptions follow the [maintenance policy](../engineering/maintenance-policy.md).
- All CI data is synthetic.
