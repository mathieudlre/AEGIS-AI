# Integration suite report

Issue: AEGIS-004. Date: 2026-12-28. Status: complete locally, not run on GitHub yet.

## Results
Windows 11, Docker Desktop with 16 GB, Linux AMD64 containers. The original SIEM was running at the same time, so durations are not benchmarks.

| Check | Result |
|---|---|
| Required suite, from a clean clone | 39 of 39 steps, 86 tests |
| Suite with the optional AI part, without the language model | 43 of 43 steps, 87 tests |
| Suite on a copy with four deliberate defects | Refused. Brute-force threshold, NATS on the lab network, API without init process and hidden dump failure: each one made its own steps fail, 6 in all. Run before the review corrections |
| Self-test of the control scripts | 184 checks, 0 failed |
| Memory of the test containers at the end | About 2.7 GiB, of which 1.9 for OpenSearch (measured) |
| Containers of the original SIEM | 24, unchanged after every run |
| Rollback in a disposable clone | Reverting every commit since `651b857` gives exactly the same tree |

Not run again: Rust, Python, Vector, Prometheus and Sigma suites. The files they test did not change since their last run on this branch or in AEGIS-003.

## CI job
`Integration (core, S-03, S-04)`, 45-minute limit. Estimate for a GitHub runner, without any image cache: 12 to 25 minutes, 4.5 GiB of memory and 12 GB of disk, mostly for images. The job prints memory and disk use, so the first run replaces this estimate. The job must be added to the protection of `main`, with owner approval.

## Findings

| Finding | Status |
|---|---|
| `siem-api`, `siem-notify`, `siem-soar`, `siem-ai` and `pg-backup` ignored the stop signal and were killed | Fixed in Compose with an init process |
| `siem-api`, `siem-notify` and `siem-soar` still do not finish their current work on stop | Open, see the [assessment](siem-assessment.md) |
| The lab network can reach the Vector API (8686) and the metrics of Vector (9598) and `siem-soar` (9103) without a password | Open, no issue assigned. The lab is local only |
| `siem-engine` does not verify the TLS certificate of MISP by default (`MISP_TLS_INSECURE`, imported code). MISP is off unless `MISP_URL` is set | Open, no issue assigned |
| The alert ID depends on the NATS sequence (S1) | AEGIS-005; NATS was not recreated here |

## Independent review
A read-only reviewer that did not write the code reported 11 points; all were handled. The main one: the suite checked only the default profile before starting, so a volume with a foreign name in another profile was accepted. This was reproduced with an invented volume. A refused configuration also still reached `docker compose down -v`. The feared deletion was not reproduced: Compose 5.8.1 skips a volume that belongs to another project, or that it did not create. Every profile is now checked before the first start, and a refused configuration is never passed to `down`, so safety no longer depends on the Compose version.

The other corrections: stricter host and Docker socket rules, a TLS check that cannot pass empty, more exact mail and map assertions, caller variables ignored, disk thresholds of OpenSearch off in the test stack, and a longer CI limit.

## Not covered
- Real response actions, see the [mapping](legacy-checks-mapping.md#response-actions).
- Answers of the language model: AEGIS-013.
- Suricata, lab firewall and attacker: configuration only.
- `scripts/run_bench.ps1` and `scripts/simulate_attacks.sh` refuse to run and have no replacement.
- Rejecting `CHANGE_ME` passwords at startup: approved as a separate issue, to finish before AEGIS-015.

## Rollback
Revert the commits of the branch, or the merge commit once merged. Nothing is deployed and no data format changed. Before a rollback, run `docker compose --profile '*' down` in AEGIS: earlier versions use the names of the original SIEM and must not be started next to it.
