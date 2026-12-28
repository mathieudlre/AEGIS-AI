# DevSecOps design

The workflow is `.github/workflows/ci.yml`, derived from the archived SIEM workflow. It runs only on pull requests to `main`. Other triggers will be proposed after the first run is measured. The isolation stage below is not implemented yet.

## Pull requests

| Stage | Checks |
|---|---|
| Rust | Format, clippy, tests with PostgreSQL, `cargo-deny` |
| Python | Tests, hash-locked install, `pip-audit` |
| Detection | Sigma, correlation and statistical cases |
| Configuration | Vector tests at the deployed version, Compose and promtool validation |
| Security | gitleaks, Trivy |
| Integration | Core, scenarios S-03 and S-04, former Windows checks and part of the lab, in a disposable project |
| Isolation | Two-tenant negative matrix, from M2 |

## Release
Build AMD64 and ARM64 images, scan both, and record digests, SBOM and migration version. Deploy exact digests after manual approval. Native ARM64 tests are required before a Cloud Lite release.

## Rules
- Pin actions by commit SHA and images by digest. Use minimal token permissions.
- Never expose deployment secrets to pull requests from forks.
- Terraform is limited to validation and plan in CI. No automatic apply.
- No automatic merge by coding agents.
- Security exceptions follow the [maintenance policy](../engineering/maintenance-policy.md).
- CI data is synthetic, except the OTRF extracts in [PROVENANCE.md](../../PROVENANCE.md#public-laboratory-test-data).
- Suites that read these extracts run through `scripts/ci/run_filtered.sh`. It prints test names, results and counts, keeps the exit code, and deletes the raw output. Never upload raw output as an artifact.
- A check that processed nothing fails.
- `scripts/ci/check_compose.py` reads the rendered Compose configuration and refuses any name, volume, image or host port that could touch the original SIEM stack, and any service that uses the network or processes of the host, privileged mode or the Docker socket. With a profile name, it also requires the exact list of services of that profile, and for `lab` an isolated network. Run it before starting AEGIS after a Compose change.
- The integration job prints the last lines of failed steps and services, with the secrets of the run removed. Its raw logs are never uploaded.
- `scripts/ci/tests/selftest.sh` tests the control scripts on synthetic data, with failing cases. Run it after changing them.
