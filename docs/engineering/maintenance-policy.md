# Maintenance and upgrade policy

Decision D06: preserve compatible versions, on supported and security-patched releases.

## Baseline
From SIEM commit `e0d9088`. Support status checked on 2026-12-28.

| Component | Version | Support note |
|---|---|---|
| Rust | 1.100 | Pinned toolchain |
| Python | 3.12 | Security fixes only; plan a tested upgrade |
| PostgreSQL | 17 | Supported until November 2029; use the latest 17.x patch |
| ECS | 8.17 | Changes follow [ADR-006](../adr/006.md) |
| Sigma engine | `rsigma` 0.31.0, pinned exactly | Upgrade manually with all detection cases |
| Vector | 0.64.0 | Version set in `deploy/docker-compose.yml` only; CI and `scripts/test_vector.ps1` read it there |
| Host system | Ubuntu Server 24.04 LTS | Security updates enabled |

## Rules
- Commit lockfiles. Python dependencies, including transitive ones, are locked with hashes.
- Pin container images by digest and GitHub Actions by commit SHA.
- CI tests the same versions that are deployed.
- To change a Python version, edit the `.in` file in `ai/` and run `scripts/ci/lock_python.sh`. For a transitive package, pass `--upgrade-package NAME`.

## Schedule

| Change | Handling |
|---|---|
| Patch and minor updates | Weekly automated proposals; merged after review and green CI |
| Critical, reachable vulnerability | Triage within 2 days; fix or mitigate as soon as possible |
| Other vulnerability | Triage within 7 days |
| Major version | Dedicated issue with migration and rollback test |
| End of support | Plan the upgrade at least 6 months ahead |
| Full review | Quarterly |

The triage periods are working targets for a one-person project, not a service commitment.

## Security exceptions
An exception needs owner approval and records:

- advisory identifier and affected dependency path;
- why the vulnerable code is or is not reachable;
- available fixes and alternatives;
- expiry date, at most 90 days away, and removal condition.

It must cover one identifier only. CI must fail again when it expires.

| Advisory | Component | State |
|---|---|---|
| CVE-2026-137940 | Pillow, through PyOD and matplotlib | **No exception granted.** On 2026-12-28 the owner chose to wait for Pillow 13.1.0, planned upstream for 2027-01-02. `pip-audit` fails until then. See the [analysis](../assessment/siem-assessment.md#pillow-advisory) |
| RUSTSEC-2026-0543 | `chrono`, direct and transitive | Approved 2026-12-28, expires 2027-03-01. Unmaintained, no reported vulnerability and no fixed release. Alternative and removal condition: migrate to `jiff` or `time` |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3, through `async-nats` and `nkeys` | Approved 2026-12-28, expires 2027-03-01. Affects only the AVX-512 backend, which needs a nightly compiler for this version; AEGIS builds on stable. Fixed in 5.1.0. Remove when an `async-nats` release uses it |

Active exceptions are listed in `.github/security-exceptions.tsv`. `scripts/ci/check_exceptions.sh` fails from the expiry date, for a duration over 90 days, and when the list differs from `engine/deny.toml`. While CI runs only on pull requests, an expiry is noticed at the next pull request.
