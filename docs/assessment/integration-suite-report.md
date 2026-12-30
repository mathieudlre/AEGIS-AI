# Integration suite report

Issue: AEGIS-004. Updated 2026-12-30. The suite is merged and runs on every pull request to `main`.

## December 29 verification

The [documentation run](https://github.com/mathieudlre/AEGIS-AI/actions/runs/52531324166) covers `c0cd715`. The [mount policy run](https://github.com/mathieudlre/AEGIS-AI/actions/runs/52531329362) covers `4706d58`. Neither includes the subsequent network preflight changes. The [documentation integration job](https://github.com/mathieudlre/AEGIS-AI/actions/runs/52531324166/job/162525244002) passed all 39 steps, including S-04, S-03 and the lab checks. Both Python jobs passed 46 tests and failed the separate Pillow audit tracked in AEGIS-003.

The [mount policy integration job](https://github.com/mathieudlre/AEGIS-AI/actions/runs/52531329362/job/162525261668) passed 38 of 39 steps, including S-04, S-03, lab isolation and lab event ingestion. The only failure was `verified-tls`. Compose 2.38.2 parsed the colon in the required `IT_DIR` expression as a mount separator during `config --no-interpolate`. It stopped before checking the TLS settings.

The long bind syntax fixes this parsing failure. The original check failed on Compose 2.38.2 and passed on 5.8.1. With the fix it passed on both versions. Within each version, the interpolated JSON remained identical for all 29 services. Two synthetic changes disabling verification in OpenSearch and Vector each failed the check as expected. The Compose validation job now renders the overlay without interpolation before the stack is needed.

On top of `4706d58`, Docker Compose 5.8.1 rendered all 29 test services without starting containers. The checker accepted the unchanged configuration and refused all seven mutations individually. These introduced unauthorized namespace sharing, bridge mode, probe credentials, a second probe network, a published port, private certificates or an external route. All 15 offline policy tests passed, including independent checks on source directories, Docker API access, external providers and privileged lifecycle hooks. The Compose validation job now includes these tests.

The follow-up review identified missing checks on named volumes, secrets, PID and IPC sharing, and environment variables. The checker also rejects sharing PID or IPC in the reverse direction, inherited mounts, Compose configs, unexpected lab binds, remapped token sources and lab lifecycle hooks. Six mutations of rendered configurations were each rejected for the expected reason in all three modes (`lab`, `lab-network` and `integration`). Compose 2.38.2 accepted the lab profile (20 services) and the integration configuration using the overlay from `2656921` (29 services). Both passed the local policy checker. The overlay also rendered with `--no-interpolate`. These results are local and do not replace a CI run.

An independent review reproduced the namespace defect with `siem-api-migrate` sharing the network of `victim-linux`. Both lab and integration checks refused that change after the fix. The final local checks repeated all 82 Compose assertions and 25 launcher assertions successfully. These checks do not establish runtime reachability. Run the required suite again on the combined revision before sign-off.

## December 28 local results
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
`Integration (core, S-03, S-04)`, 45-minute limit. Estimate for a GitHub runner, without any image cache: 12 to 25 minutes, 4.5 GiB of memory and 12 GB of disk, mostly for images. The first mount policy job ran for 12 minutes 35 seconds including setup and cleanup. The resource figures remain estimates. The job is required on `main`. On `fa8135b` it passed all 40 steps in about 16 minutes ([run](https://github.com/mathieudlre/AEGIS-AI/actions/runs/52650927586)).

## Findings

| Finding | Status |
|---|---|
| `siem-api`, `siem-notify`, `siem-soar`, `siem-ai` and `pg-backup` ignored the stop signal and were killed | Fixed in Compose with an init process |
| `siem-api`, `siem-notify` and `siem-soar` still do not finish their current work on stop | Open, AEGIS-027. See the [assessment](siem-assessment.md) |
| The lab network can reach the Vector API (8686) and the metrics of Vector (9598) and `siem-soar` (9103) without a password | Open, AEGIS-028. The lab is local only |
| `siem-engine` does not verify the TLS certificate of MISP by default (`MISP_TLS_INSECURE`, imported code). MISP is off unless `MISP_URL` is set | Open, AEGIS-028 |
| The alert ID depends on the NATS sequence (S1) | Merged in AEGIS-005: IDs no longer use the sequence, and the `recovery` step recreates the stream. Lost correlation state is still open, see the [backlog](../planning/backlog.md) |

## Independent review
A read-only reviewer that did not write the code reported 11 points; all were handled. The main one: the suite checked only the default profile before starting, so a volume with a foreign name in another profile was accepted. This was reproduced with an invented volume. A refused configuration also still reached `docker compose down -v`. The feared deletion was not reproduced: Compose 5.8.1 skips a volume that belongs to another project, or that it did not create. Every profile is now checked before the first start, and a refused configuration is never passed to `down`, so safety no longer depends on the Compose version.

The other corrections: stricter host and Docker socket rules, a TLS check that cannot pass empty, more exact mail and map assertions, caller variables ignored, disk thresholds of OpenSearch off in the test stack, and a longer CI limit.

## Not covered
- Real response actions, see the [mapping](legacy-checks-mapping.md#response-actions).
- Answers of the language model: AEGIS-013.
- Suricata, lab firewall and attacker: configuration only.
- `scripts/run_bench.ps1` and `scripts/simulate_attacks.sh` refuse to run and have no replacement. AEGIS-015 replaces the first one.
- Rejecting `CHANGE_ME` passwords at startup: approved as a separate issue, AEGIS-026, to finish before AEGIS-015.

## Rollback
Revert the commits of the branch, or the merge commit once merged. Nothing is deployed and no data format changed. Before a rollback, run `docker compose --profile '*' down` in AEGIS: earlier versions use the names of the original SIEM and must not be started next to it.
