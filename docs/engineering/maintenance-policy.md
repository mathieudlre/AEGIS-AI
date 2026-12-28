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
| Vector | 0.64 at runtime, 0.63 in CI | Align in AEGIS-003 |
| Host system | Ubuntu Server 24.04 LTS | Security updates enabled |

## Rules
- Commit lockfiles. Python dependencies, including transitive ones, are locked with hashes.
- Pin container images by digest and GitHub Actions by commit SHA.
- CI tests the same versions that are deployed.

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
| CVE-2026-137940 | Pillow, through PyOD and matplotlib | **No exception granted.** Separate approval needed in AEGIS-003. See the [analysis](../assessment/siem-assessment.md#pillow-advisory) |
| RUSTSEC-2026-0543 | `chrono` | Existing SIEM exception, review by 2027-03-01 |
| RUSTSEC-2026-0620 | `curve25519-dalek` | Existing SIEM exception, review by 2027-03-01 |

The two inherited exceptions must be confirmed by the owner in AEGIS-003.
