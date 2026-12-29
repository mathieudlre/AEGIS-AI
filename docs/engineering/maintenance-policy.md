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
| CVE-2026-137940 | Pillow 13.0.0 through PyOD and matplotlib | Owner approved a temporary exception on 2026-12-29. It expires on 2027-01-05 at 00:00 UTC or stops applying as soon as the audit lists a fix. The AI service does not process images or call ImageMath. See the [exposure analysis and alternatives](../assessment/siem-assessment.md#pillow-advisory) and [upgrade procedure](#upgrade-of-pillow). |
| RUSTSEC-2026-0543 | `chrono`, direct and transitive | Approved 2026-12-28, expires 2027-03-01. Unmaintained, no reported vulnerability and no fixed release. Alternative and removal condition: migrate to `jiff` or `time` |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3, through `async-nats` and `nkeys` | Approved 2026-12-28, expires 2027-03-01. Affects only the AVX-512 backend, which needs a nightly compiler for this version; AEGIS builds on stable. Fixed in 5.1.0. Remove when an `async-nats` release uses it |

Active exceptions are listed in `.github/security-exceptions.tsv`. `scripts/ci/check_exceptions.sh` fails from the expiry date, for a duration over 90 days, and when the Rust entries differ from `engine/deny.toml`. While CI runs only on pull requests, an expiry is noticed at the next pull request.

The Python job runs the full audit. `scripts/ci/audit_python.py` checks the report against both lock files and accepts only the single registered finding with no fix listed. Any other finding, missing package or audit error blocks CI. Remove the exception if image processing is introduced. Do not extend it automatically.

## Upgrade of Pillow

Written on 2026-12-29 and **not rehearsed**: no fixed release exists yet. Checked that day: the [advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) names 13.1.0 as the patched version, the fix (pull request 10641) is merged upstream, and OSV lists 13.0.0 as the last affected version.

**1. Before starting.** PyPI lists 13.1.0, not yanked. The advisory still names it as patched. If the fix ships under another number, use that number below.

**2. Lock.** On `chore/aegis-003-ci-baseline`, with Docker running, in Bash from the repository root:

```bash
bash scripts/ci/lock_python.sh --upgrade-package pillow==13.1.0
git diff --stat -- ai/
git diff -U0 -- ai/ | grep -E '^[-+][a-z0-9_.-]+=='
```

Expected: only `ai/requirements.txt` changes, with one version removed (`pillow==13.0.0`) and one added (`pillow==13.1.0`). Stop if another package moves.

**3. Revalidate locally.** These are the commands of the CI jobs:

```bash
export MSYS_NO_PATHCONV=1
src=$(pwd -W 2> /dev/null || pwd)
python_image=$(sed -nE 's/^FROM (python:[^ ]+@sha256:[0-9a-f]{64}) AS base\r?$/\1/p' ai/Dockerfile)
trivy_image=$(sed -nE 's/^ +TRIVY_IMAGE: ([^ \r]+)\r?$/\1/p' .github/workflows/ci.yml)
out=$(mktemp -d)

docker build --progress plain --no-cache-filter test --target test ai/
for arch in x86_64 aarch64; do
  docker run --rm -v "$src/ai:/ai:ro" -v "$src/scripts/ci:/tools:ro" -w /ai "$python_image" \
    sh /tools/check_python_lock.sh "$arch" requirements.txt
done
docker run --rm -v "$src/ai:/ai:ro" "$python_image" sh -c '
  pip install -q --root-user-action=ignore --require-hashes --only-binary=:all: -r /ai/requirements-audit.txt &&
  exec pip-audit --progress-spinner off --require-hashes --disable-pip -r /ai/requirements.txt -r /ai/requirements-dev.txt'
TRIVY_CACHE="$out/trivy" bash scripts/ci/build_image.sh siem-ai ai "$out/sbom" "$trivy_image"
```

| Check | Expected |
|---|---|
| `pytest` | 46 passed, as before |
| Wheels | 28 of 28 on both architectures |
| `pip-audit` | No known vulnerability, exit code 0 |
| `siem-ai` image | Builds; no HIGH or CRITICAL vulnerability with a fix |

**4. Record.** Remove the Pillow row from the register and the temporary policy from the audit wrapper and registry validator. Update their tests, keeping the Rust expiry checks. Update the Pillow row above, the [analysis](../assessment/siem-assessment.md#pillow-advisory), the [CI report](../assessment/ci-baseline-report.md), the Pillow entry in the [owner decisions](../planning/owner-decisions.md) and the backlog. Check that the Pillow license is still MIT-CMU in `THIRD_PARTY_NOTICES.md`.

**5. Validate in CI.** Commit and push, each with owner approval. **All** required jobs must pass on the final commit, including those unrelated to Python: advisories may have appeared since the last run.

**6. Merge.** Take the pull request out of draft and merge it with a merge commit, only after the owner approves.

**If it fails:** do not add `--ignore-vuln`, an exception, or a downgrade; older versions are affected too. Report the output to the owner. To roll back, revert the lock commit: this restores 13.0.0 and the `pip-audit` failure.
