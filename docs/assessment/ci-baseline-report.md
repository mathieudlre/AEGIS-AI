# CI and dependency baseline report

Issue: AEGIS-003. Status: in progress. Commit IDs below predate the [history rewrite](../../PROVENANCE.md#history-rewrite).

## Initial results

First execution of the imported code in AEGIS, on 2026-12-28 from 15:53 to 15:59 UTC, before any correction. **This section is not edited after the fact.** Later results go in separate sections.

- **Subject:** clean copy of commit `0aa35dc`, without `.git`.
- **Environment:** Windows 11, Docker 29.10.1, Linux AMD64 containers limited to 5 CPUs and 4 GB each. The owner's SIEM stack was running at the same time, so durations are not benchmarks.
- **Isolation:** tests ran without Internet access. Containers with Internet access saw only manifests, requirement files, the AI Dockerfile and the `siem_ai` package.
- **Overall result: failed.** 26 of 29 checks passed.

| Check | Version | Result |
|---|---|---|
| `cargo fmt` | Rust 1.100.1 | Pass |
| `cargo clippy`, warnings denied | Rust 1.100.1 | Pass, 0 warnings |
| `cargo test --workspace`, no database | Rust 1.100.1 | 205 reported as passed. **14 of them are PostgreSQL tests that return early without a database** |
| `siem-api` tests with PostgreSQL | PostgreSQL 17 | 49 reported as passed |
| Proof that the 14 database tests used PostgreSQL | — | **Failed: 0 of 14 proven.** See below |
| `pytest` | Python 3.12, pytest 9.2.0 | 46 passed |
| `pip-audit` | 2.10.1 | **Failed: 1 vulnerability**, CVE-2026-137940 in `pillow` 13.0.0 |
| Vector tests | 0.63.0 and 0.64.0 | 43 passed on each version, same tests |
| Vector configuration | 0.63.0 and 0.64.0 | Valid on both |
| `promtool check config` | Prometheus 3.17.0 | Pass, 15 rules |
| `promtool test rules` | Prometheus 3.17.0 | Pass |
| Compose files, three variants | — | Valid |
| `pg-backup.sh` without a server | PostgreSQL 17 | Reports the failure and leaves no file, as expected |
| `cargo deny check` | 0.22.2 | **Failed: did not run.** See below |

Image builds, Trivy and SBOM were not part of this run.

### Failures

- **`pip-audit`:** expected. At baseline, no fixed release or exception was available. On 2026-12-29 the owner approved a [temporary exception](../engineering/maintenance-policy.md#security-exceptions) for Pillow 13.0.0 only.
- **Database proof:** defect of the AEGIS control script, not evidence about the tests. The script searched the server log for `statement:`, but PostgreSQL logs prepared statements as `execute NAME:`. Reproduced on an empty PostgreSQL.
- **`cargo deny check`:** defect of the test environment. The container had no `git`, so the RustSec database could not be downloaded. Advisories, bans and sources were not checked.

### Resolved Python versions

Transitive versions were not locked. They resolved to:

`anyio` 4.16.0, `certifi` 2026.11.20, `cloudpickle` 3.1.3, `contourpy` 1.4.0, `cycler` 0.12.1, `fonttools` 4.69.1, `h11` 0.16.0, `httpcore` 1.0.9, `httpx` 0.29.0, `idna` 3.22, `iniconfig` 2.3.1, `joblib` 1.6.0, `kiwisolver` 1.5.1, `llvmlite` 0.50.0, `matplotlib` 3.11.2, `narwhals` 2.31.0, `nats-py` 2.17.0, `numba` 0.68.1, `numpy` 2.5.5, `packaging` 26.4, `pillow` 13.0.0, `pluggy` 1.7.0, `pygments` 2.21.1, `pyod` 3.6.10, `pyparsing` 3.3.4, `pytest` 9.2.0, `python-dateutil` 4.0.0, `scikit-learn` 1.10.0, `scipy` 1.18.1, `threadpoolctl` 3.8.0, `typing-extensions` 4.16.0, `tzdata` 2026.6.

## Repeated checks

On 2026-12-28, still on commit `0aa35dc`, after correcting the two control defects. No imported file was changed. 7 of 7 checks passed.

| Check | Result |
|---|---|
| Database proof | 14 of 14. Each test was run alone, returned 0, and created and dropped exactly one database on the server |
| `cargo deny check` 0.22.2, all features | Advisories, bans, licenses and sources pass, with 17 duplicate-version warnings. The two approved RUSTSEC exceptions are active |

## Results after changes

Measured on 2026-12-28 on the uncommitted AEGIS-003 branch.

| Check | Result |
|---|---|
| Python locks compared with the versions above | Identical versions, 28 runtime and 5 test entries |
| Locked wheels for AMD64 and ARM64, Python 3.12, glibc 2.17 to 2.41 | 28 of 28 runtime packages on both; 5 of 5 test packages on ARM64. Download only, **nothing ran on ARM64** |
| Altered hash, unknown platform | Both refused |
| `pip-audit` on the locks | **Fails**: CVE-2026-137940 only |
| Control script self-test, synthetic data | 77 of 77 |

### Images

Run locally on 2026-12-28, AMD64. 8 of 8 checks passed. The run also validated the workflow with `actionlint` 1.7.12 and ran 46 `pytest` tests against the locked dependencies.

| Image | Packages in the SBOM | HIGH or CRITICAL with a fix (Trivy 0.77.0) |
|---|---:|---:|
| `siem-engine`, `siem-notify`, `siem-soar`, `siem-api` | 80 each | 0 |
| `init` | 100 | 0 |
| `siem-ai` | 116 | 0 |

Trivy does not see the crates inside the stripped Rust binaries. `cargo deny` covers them from `Cargo.lock`. Vulnerabilities without a fix are not blocking and are not listed here.

### Secrets and rollback

- **Gitleaks 8.30.1:** 10 commits and 2.9 MB of history, plus 2.9 MB of working tree. No finding beyond the two reviewed exceptions. The other 2 of 12 commits are merges without changes of their own.
- **Rollback:** four commits were created and reverted in a disposable clone. The tree was identical to `0aa35dc`.
- **Defect found:** on Windows, the first scan read 0 commits while Gitleaks returned 0. The volume check rejected it. The path was corrected and the case added to the self-test.

## First CI run

Run 52336742593 on 2026-12-28, GitHub-hosted `ubuntu-24.04`, public repository. **10 of 11 jobs passed.** The run was deleted with the previous GitHub repository; this table is its record.

| Job | Duration | Evidence |
|---|---:|---|
| Rust | 159 s | 205 reported as passed, 14 of them skipped without a database |
| `siem-api` on PostgreSQL | 106 s | 49 passed; 14 of 14 proven |
| Dependencies | 28 s | `cargo deny` passes; 2 exceptions valid |
| Python | 67 s | 46 passed; locks valid on both architectures; **`pip-audit` fails on CVE-2026-137940 only** |
| Vector | 24 s | Self-test 77 of 77; 43 tests passed |
| Prometheus | 14 s | 15 rules |
| Compose | 18 s | Valid; backup failure reported |
| Gitleaks | 8 s | 14 commits, 3.1 MB of history |
| Rust images | 373 s | 4 images, 80 packages each, 0 blocking vulnerability |
| `init` image | 73 s | 100 packages, 0 blocking vulnerability |
| `siem-ai` image | 59 s | 116 packages, 0 blocking vulnerability |

Rounded up per job, this is 22 minutes. A search of the logs found no OTRF event field.

An earlier attempt did not start, because the private repository had used up its monthly quota. Standard runners are free for public repositories.

## Current CI state

Run [52342471919](https://github.com/mathieudlre/AEGIS-AI/actions/runs/52342471919) on 2026-12-28, commit `651b857`, after the history rewrite and the removal of the MIT declaration. **10 of 11 jobs passed.** The counts below were read in the job logs.

| Job | Duration | Evidence |
|---|---:|---|
| Rust | 76 s | 205 reported as passed, 14 of them skipped without a database |
| `siem-api` on PostgreSQL | 66 s | 49 passed; 14 of 14 proven |
| Dependencies | 28 s | Advisories, bans, licenses and sources pass; 2 exceptions valid |
| Python | 64 s | 46 passed; 28 runtime and 5 test wheels on both architectures; **`pip-audit` fails on CVE-2026-137940 only** |
| Prometheus | 13 s | 15 rules |
| Vector, Compose, Gitleaks | 29 s, 17 s, 12 s | Pass |
| Rust images, `init`, `siem-ai` | 471 s, 70 s, 57 s | Pass |

The failing job is a required check, so `main` refuses the merge, for administrators too.

## Effect of removing the MIT declaration

Measured on 2026-12-28 with `cargo deny check licenses` 0.22.2, on temporary copies. No manifest was changed in the repository.

| Case | MIT declared | `private.ignore` | Result |
|---|---|---|---|
| A, current state | Yes | No | Pass |
| B | No | No | Fails: 13 unlicensed crates, all from the workspace |
| C | Yes | Yes | Pass |
| D | No | Yes | Pass |
| E, `ISC` also removed from the allowlist | No | Yes | Fails: 5 third-party crates rejected |

Removing the declaration therefore requires `private = { ignore = true }`. Case E shows that third-party licenses are still checked with that setting.

The owner approved the removal on 2026-12-28. The repository now matches case D.
