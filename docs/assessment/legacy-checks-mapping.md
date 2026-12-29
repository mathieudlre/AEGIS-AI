# Mapping of the former Windows checks

AEGIS-004 replaces the 18 `scripts/check_*.ps1` of the original SIEM (DEBT-04). The debt register counted eight: only `check_phase0` to `check_phase7`. Each script is deleted in the commit that adds its replacement; the originals stay in commit `129df1a`.

Modules are in `tests/integration/`. Steps are in `scripts/ci/integration.sh`. Unless noted, assertions use exact counts where the scripts used minimums.

| Former check | Replacement | Not replaced, and why |
|---|---|---|
| `check_phase0` | `test_core`; ports by `scripts/ci/check_compose.py`; Dashboards by `test_observability` | Memory use was only displayed; the suite writes it to `logs/memory.log` |
| `check_phase1` | `test_sources` (same 10 kinds of event, exact counts) | Real SSH sessions: events are injected with the same formats. `test_lab_events` checks rsyslog and nginx in the real victim |
| `check_phase2` | `test_sources`, `test_engine_after`, Prometheus targets in `test_core` | None |
| `check_phase3` | `test_sources` (Windows, cloud, web, IDS and LSASS cases) | OTRF downloads: replaced by the synthetic `lsass_dump.json`. nmap, and the ET Open signatures of Suricata: not deterministic, the suite writes one EVE alert in the log read by Vector |
| `check_phase4` | `test_bruteforce`, `test_sources`, `test_engine_after` | hydra and nmap: not deterministic. Port scan lines are written to the firewall log read by Vector |
| `check_phase5` | `test_notify`, `test_observability` | Drawing of the Vega map: needs a browser; the same query, with its saved index and fields, is tested. Discord delivery: external service; its format has Rust tests |
| `check_phase6` | `test_soar`, `test_lab`, step `audited` | See [response actions](#response-actions) |
| `check_phase7` | `test_hardening`, `test_init`, steps `verified-tls` and `tampered` | cargo and Vector tests, and secrets in files: already separate CI jobs |
| `check_ingestion` | `test_ingestion` | Size of the raw event: a measure, not a check |
| `check_engine` | `test_bruteforce`, `test_engine_before`, `test_engine_after` | None. One brute force now crosses both the restart and the rule reload |
| `check_api` | `test_api`, steps `append-only` and `audited` | None |
| `check_incidents` | `test_bruteforce`, `test_incidents`, steps `append-only` and `audited` | None |
| `check_assets` | `test_api`, step `audited` | None |
| `check_search` | Priority and refusals in `test_api` | Answers of the language model: AEGIS-013. Rules on the search plan have Python and Rust tests |
| `check_backup` | `test_backup`, `test_init`, steps `failed-backup` and `restored-backup` | None |
| `check_observability` | `test_observability` | Port limited to 127.0.0.1: `scripts/ci/check_compose.py` |
| `check_ai` | `integration.sh WORK_ROOT ai`: `ai_probe.py`, `test_ai` | Outside the required checks: the image is about 1 GB |
| `check_assistant` | Refusals in `test_api`; certificates in `ai_probe.py` | Answers of the model to a prompt injection: AEGIS-013. Ollama is not started; the `siem-ai` network is internal |

## Response actions
SOAR stays in `dry-run`, so the suite never executes an action.

| Behavior of `check_phase6` | Where it is tested |
|---|---|
| Action simulated, no effect | `test_soar` |
| Account, role and CSRF header required | `test_soar` |
| Approval and rollback refused, decision signed in the audit log | `test_soar`, step `audited` |
| Internal API of SOAR refuses a client without certificate, and plain HTTP | `test_soar` |
| Agent refuses a client without certificate | `test_lab`, from the lab network; Rust test `only_the_soar_certificate_reaches_the_api` in `lab-agent` |
| Pending action refused once back in `dry-run`, four eyes, expiry | Rust unit tests of `siem-soar`, not end to end |
| Blocking, disabling, isolating and rollback on the lab victim | Not tested end to end: they need a real action. Required before SOAR leaves `dry-run` |
