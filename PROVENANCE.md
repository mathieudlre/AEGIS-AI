# Provenance of the imported SIEM

AEGIS Sentinel is built on a snapshot of the owner's public SIEM repository, imported without its history ([AEGIS-ADR-009](docs/adr/009.md)).

| Item | Value |
|---|---|
| Source | https://github.com/mathieudlre/SIEM |
| Source commit (SHA-256) | `e0d90888894b64a88ce69831a46bd4d83343e8eb104ff5232df8fa55982d7099` |
| Source tree (SHA-256) | `1b547a2a43257ec32289a8dc6210733d8617fee70c5dfba9efafd056dc19fd30` |
| Import date | 2026-12-28 |
| Import commit in AEGIS (SHA-1) | `129df1a`, "feat: import SIEM snapshot e0d90888" (`f0929bf` before the [history rewrite](#history-rewrite)) |
| Tracked files in the source | 457 |
| Retained, byte-identical | 447 (402 in use, 45 archived) |
| Excluded | 10 |

The source repository uses the SHA-256 Git object format and AEGIS uses SHA-1. Git objects and history cannot be shared between them, so file contents were copied and checked individually. Object IDs therefore differ between the two repositories.

- [Import manifest](docs/assessment/siem-import-manifest.tsv): one line for each of the 457 source files.
- [Import verification report](docs/assessment/siem-import-report.md): checks, results and limits.
- [Third-party notices](THIRD_PARTY_NOTICES.md).

## Where files went

| Source | Destination |
|---|---|
| Application code, rules, configuration, scripts, tests, benchmarks, lab, Compose files, `.env.example` | Same path |
| `docs/`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LEARNING.md` | [`docs/legacy/siem/`](docs/legacy/siem/INDEX.md) |
| `.github/`, `.gitignore`, `.gitattributes`, `.gitleaksignore` | `docs/legacy/siem/repository-config/`, renamed so that they stay inactive |
| `deploy/kubernetes/` | Not imported |

## Exclusions

The 10 excluded files are all under `deploy/kubernetes/`: `README.md`, `api.yaml`, `config.yaml`, `engine.yaml`, `kustomization.yaml`, `namespace.yaml`, `networkpolicy.yaml`, `rules-volume.patch.yaml`, `rules/kustomization.yaml` and `sync-rules.sh`.

Reason: Kubernetes is outside the MVP ([AEGIS-ADR-001](docs/adr/001.md)). Consequences:

- The `kubernetes` job of the archived CI workflow cannot run. The AEGIS workflow does not include it.
- Four links in the archived documentation are dead.
- No imported code, test or Compose file depends on this folder.

Untracked files of the owner's working copy, such as `.env`, `secrets/` and downloaded datasets, were never read or copied by the import. It reads committed Git objects only.

## Public laboratory test data

Exception approved by the owner on 2026-12-28. It covers these items only:

| File | Content |
|---|---|
| `collectors/vector/tests/windows_test.yaml` | The first two test inputs are real Windows events (Security 4688 and Sysmon 10) |
| `tests/detection/win_lsass_dump_comsvcs/match_otrf_rundll32_minidump.json` | A synthetic event that reuses the command line of the first one |

- **Origin:** OTRF Security-Datasets, commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`, `datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip`, MIT License.
- **Checked on 2026-12-28:** the archive matches the Git object of that commit. All 23 original fields match, one message being truncated by the SIEM author. The files contain no secret, e-mail address or account SID. Host and account names belong to the public lab recording.
- **Classification:** public laboratory test data.
- **Permitted use:** testing and validation only. Never execute the embedded command lines. Never send these events to an external LLM provider.
- **Downloads are not covered:** AEGIS-004 removed the scripts that downloaded two full OTRF datasets. Do not download them for AEGIS.

All other samples are described as synthetic by the SIEM. A pattern search for public IP addresses, e-mail addresses, user paths and the owner's name found only example domains, documentation or test constants, and fictitious users.

## Licensing status

- The SIEM declares `MIT` in `engine/Cargo.toml`, inherited by its 13 crates. It has no `LICENSE` file.
- AEGIS removed that declaration on 2026-12-28 with owner approval, because the AEGIS license is undecided. `engine/deny.toml` now skips unpublished workspace crates only; third-party licenses are still checked ([results](docs/assessment/ci-baseline-report.md#effect-of-removing-the-mit-declaration)). Copies already published under the SIEM declaration are unaffected.
- The AEGIS license is undecided until AEGIS-021. Until then, no reuse rights are granted for AEGIS. The copy already published in the SIEM repository is unaffected.

## Reading imported references

Comments in the imported code keep their original wording. `ADR-0001` to `ADR-0012` in that code mean the legacy SIEM decisions, not the AEGIS ones. New documents write `SIEM-ADR-0001` and `AEGIS-ADR-001`. Paths such as `docs/AI_ENGINE.md` in imported files now point to `docs/legacy/siem/docs/`.

## Before running the stack

- Since AEGIS-004, AEGIS shares no project, container, network, volume, image name or default host port with the original SIEM, so both can exist on one computer. `scripts/ci/check_compose.py` verifies it in CI. Do not set `COMPOSE_PROJECT_NAME` to `siem-lab`.
- A plain `docker compose up` starts the core only. AI, observability and the lab need `--profile`; see [the profiles](docs/architecture/system.md#deployment-profiles). The lab network is internal and SOAR stays in `dry-run`.
- Copying `.env.example` without editing it leaves `CHANGE_ME` passwords that Compose accepts. `scripts/init_env.ps1` generates random values.

## Later changes

Later SIEM fixes are ported by hand and cite their source commit. There is no automatic synchronization. The SIEM repository is never modified from here.

Imported files changed in AEGIS since the import commit. Integrity checks against the manifest must target `129df1a`, not `main`:

| Issue | Files | Change |
|---|---|---|
| AEGIS-003 | `ai/requirements.txt`, `ai/requirements-dev.txt` | Now generated locks with hashes; direct versions moved to `.in` files, unchanged |
| AEGIS-003 | `ai/Dockerfile` | Installs from the locks, wheels only |
| AEGIS-003 | `scripts/test_vector.ps1` | Reads the Vector image from the Compose file |
| AEGIS-003 | `engine/Cargo.toml` and the 13 `engine/crates/*/Cargo.toml` | MIT declaration removed |
| AEGIS-003 | `engine/deny.toml` | `private = { ignore = true }` added; comment updated |
| AEGIS-004 | `docker-compose.yml`, `.env.example` | Project `aegis`; no fixed container or network name; images `aegis/*`; configurable host ports, default usual port + 10000 |
| AEGIS-004 | `engine/Dockerfile`, `lab/victim-linux/Dockerfile` | BuildKit caches named `aegis-*`, no longer shared with SIEM builds |
| AEGIS-004 | `engine/crates/siemctl/src/main.rs`, `engine/crates/siem-api/static/index.html`, `config/`, `dashboards/`, `scripts/add_os_user.ps1`, `scripts/pull_model.ps1` | Default ports, links, comments and volume name follow the new names |
| AEGIS-004 | `docker-compose.yml`, `docker-compose.ai-remote.yml` | Moved to `deploy/`; relative paths start with `../`. `COMPOSE_FILE` in `.env.example`, `.github/workflows/ci.yml`, `scripts/pull_model.ps1`, `scripts/test_vector.ps1` and comments follow |
| AEGIS-004 | `deploy/docker-compose.yml`, `.env.example` | Profiles `lab` and `observability` added; `SMTP_URL` and `AI_URL` empty by default |
| AEGIS-004 | `deploy/docker-compose.yml` | `siem-api`, `siem-notify`, `siem-soar`, `siem-ai` and `pg-backup` run under an init process, and `pg-backup` stops on SIGTERM. Before, all five were killed after the stop delay |
| AEGIS-004 | `scripts/check_{phase0,phase1,phase2,phase4,phase5,phase6,phase7,ingestion,engine,phase3,api,incidents,assets,search,backup,observability,ai,assistant}.ps1` | Deleted, replaced by the integration suite ([mapping](docs/assessment/legacy-checks-mapping.md)) |
| AEGIS-004 | `scripts/lib/SiemUsers.ps1` | Deleted: only the former checks used it |
| AEGIS-004 | `benchmarks/results/2026-12-20-f1f3e8f/REPORT.md` | Link to the protocol follows its move to `docs/legacy/` |
| AEGIS-004 | `scripts/fetch_datasets.ps1` | Deleted with its download of OTRF datasets; `tests/samples/windows/lsass_dump.json` is synthetic |
| AEGIS-004 | `scripts/run_bench.ps1`, `scripts/simulate_attacks.sh` | Refuse to run: they target the containers and ports of the original SIEM stack |

## History rewrite

On 2026-12-28 the owner made the repository public, then asked to remove a personal e-mail address from two early commits. Author and committer addresses were replaced by the GitHub noreply address. File contents, dates and messages are unchanged, but every commit ID changed because the first commit was affected. The GitHub repository was recreated, so earlier pull requests and CI runs no longer exist there.

| Commit | Before | After |
|---|---|---|
| Import of the SIEM snapshot | `f0929bf` | `129df1a` |
| Merge of AEGIS-002, subject of the AEGIS-003 baseline | `0aa35dc` | `8759dfe` |

Reports written before the rewrite keep the old IDs as historical facts.
