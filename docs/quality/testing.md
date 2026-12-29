# Testing and benchmark plan

Existing SIEM tests are the regression baseline. AEGIS adds isolation, rebuild and native ARM64 tests.

| Layer | Tests |
|---|---|
| Unit | Rules, correlation, risk, identity, transitions, permissions, AI verification |
| Detection | Matching and non-matching case for every rule |
| Integration | PostgreSQL, NATS, OpenSearch and Vector on Linux; duplicates, retries and restarts |
| API | OpenAPI consistency, authentication, conflicts, limits |
| End-to-end | [Sentinel scenarios](../modules/sentinel.md#acceptance-scenarios) |
| Security | Permission matrix, CSRF, sessions, hostile log content, secret scan |
| Resilience | Ollama offline, database outage, NATS rebuild, full restore |
| AI | Injection, false references, near-match entities, timeouts, caps |

## PostgreSQL tests
Without `SIEM_TEST_DATABASE_URL`, 14 `siem-api` tests return early and Cargo still reports them as passed. `scripts/ci/check_postgres_tests.sh` runs each one alone and requires the server log to show one database created and dropped. Add any new database test to `scripts/ci/postgres_tests.txt`; the script fails if the list and the source differ.

## Integration suite
`bash scripts/ci/integration.sh WORK_ROOT` starts the core profile in a disposable Compose project named `aegis-it-<time>-<random>`, tests it and removes it. `WORK_ROOT` must be outside the repository. It needs Docker, Python and about 4.5 GiB of free memory, and takes about seven minutes once the images are cached. The CI job `Integration (core, S-03, S-04)` runs it. The [mapping](../assessment/legacy-checks-mapping.md) lists what replaces each former Windows check.

Add `ai` as a second argument to also test `siem-ai`, without the language model. This part stays outside the required checks, because its image is about 1 GB.

- The overlay `tests/integration/compose.test.yml` publishes no port and makes every network internal, so the stack cannot reach the Internet.
- Credentials are random for each run and deleted at the end. Real keys in the calling shell are ignored.
- The Python tests run in a container next to the services. A second one, `insider`, also has the NATS client certificate and the log folders that Vector reads. A run with no test, or with a skipped test, fails.
- On failure, the last log lines are kept with the secrets removed. Cleanup only accepts a project named `aegis-it-*`, and the original SIEM containers are compared before and after.

| Module | Checks |
|---|---|
| `test_core.py` | Exact services, health, consumers, API authentication, no route to the outside |
| `test_bruteforce.py` | S-04, then S-03: exact alerts in OpenSearch and the API, one incident, three simulated responses |
| `test_init.py` | Accounts, demo passwords, permissions, templates, retention, snapshots, streams |
| `test_rerun.py` | Same definitions and no lost event after the scripts run again |
| `test_sources.py` | Exact events and alerts of Linux, auditd, Windows, CloudTrail, Microsoft 365, web, firewall and IDS samples |
| `test_ingestion.py` | Raw event, fingerprint, deduplication, dead letters |
| `test_engine_before.py`, `test_engine_after.py` | One brute force that crosses an engine restart and a rule reload |
| `test_api.py`, `test_incidents.py` | Roles, CSRF, concurrent changes, search limits, priority, assets, reports, incident life |
| `test_soar.py` | Responses stay simulated; decisions and direct access are refused |
| `test_notify.py`, `test_observability.py` | Grouped mail in Mailpit; Dashboards and Grafana |
| `test_hardening.py`, `test_backup.py`, `test_tampered.py` | Certificates, account rights, restored copies, detection of a changed audit record |
| `test_lab.py`, `test_lab_events.py` | From the lab network: internal services and the Internet are unreachable, agents refuse an unknown client; logs of the real victim arrive |
| `ai_probe.py`, `test_ai.py` | Optional: rights of `siem-ai`, one explained anomaly alert |

The script also checks that the certificates survive a second run, that a missing or wrong password stops the initialization, that every service stops without being killed, that database tables are append-only, and that a failed PostgreSQL dump leaves no file.

### Lab
Before any build or start, the integration check reads the rendered configuration with every profile enabled. It rejects published ports, networks with an external route, and unexpected network namespace sharing. Only `victim-web`, `suricata` and `lab-firewall` may share the network namespace of `victim-linux`. The probe must use only the lab network. The check rejects environment entries, Compose secrets and named volumes other than the read-only public CA for this probe. Run `python3 -I scripts/ci/tests/test_mounts.py` to exercise the mount and network policy without starting containers.

Only `victim-linux` and `victim-web` are started. The firewall, Suricata and the attacker are checked in the rendered configuration by `scripts/ci/check_compose.py lab-network`: internal network, no host port, no privileged mode, no Docker socket.

### Brute-force scenarios
Events are synthetic sshd lines sent to Vector over syslog, with documentation addresses. No attack tool is used: injected events give exact times and counts, and need neither the lab nor its attacker.

| Scenario | Events | Expected |
|---|---|---|
| S-04 | Four failures then a success; five failures 90 seconds apart then a success; five failures from five addresses then a success | 17 stored events; no alert, incident or action |
| S-03 | Five failures in 20 seconds then a success, one source address | 6 stored events, 5 alerts, 1 incident with severity high, 3 actions `simulated` |

The host and user of S-03 are not critical assets. A critical asset adds risk and can change the set of alerts.

## Cross-tenant matrix
Two tenants contain the same usernames, addresses and events in their event data. Login names are unique across the platform, so the test operator is one account with a membership in both tenants, not two accounts with the same name. Each row needs a test that fails if isolation is removed.

| Component | Negative test | Issue |
|---|---|---|
| PostgreSQL | Query without an application filter returns no foreign row | 006 |
| Vector and connectors | A forged tenant is overwritten | 007 |
| NATS | Publishing to a foreign subject is refused; identical events are both kept | 007 |
| OpenSearch | A foreign index or document ID is not reachable | 007, 009 |
| Correlation, risk, statistics | Activity split between tenants does not combine | 008 |
| Persisted engine state | Restore keeps tenants separate | 008 |
| API and reports | Foreign object, count and export disclose nothing | 009 |
| Audit | A foreign entry cannot be read; chains verify independently | 009, 023 |
| SOAR and notifications | No foreign action, recipient or content | 009 |
| `siemctl` | A scoped token cannot act on another tenant | 009 |
| UEBA | Baselines and signals do not mix | 009 |
| Sessions | Losing a membership removes access immediately | 010 |
| AI provider and usage | Evidence pack and budget contain one tenant only | 011 |
| AI queue and cache | Identical evidence does not produce a cross-tenant hit | 012 |
| Retention | Purging one tenant leaves the other unchanged | 023 |
| Backup restore | Isolation tests pass after restore | 016 |

## Test data
Tests use synthetic data, with one exception: the OTRF laboratory extracts listed in [PROVENANCE.md](../../PROVENANCE.md#public-laboratory-test-data). Use them for testing only. Never execute their command lines and never send them to an external LLM provider, including through development agents.

## Benchmarks
Record hardware, architecture, limits, versions, dataset, rate, duration and number of runs. Report p50, p95, failures and lost events. Repeat runs and show variation.

Label every figure as **measured** or **estimate**. Never present x86 results as ARM64 results, or emulated ARM64 as native.

| Metric | Existing x86 result | Cloud Lite |
|---|---|---|
| Ingestion without loss | 400 events/s, single run | To be measured |
| Detection latency, p95 | 0.173 s | To be measured |
| Peak OpenSearch memory | 2,793 MiB | To be measured |
| Memory and CPU under concurrent load | Not measured | To be measured on native ARM64 |
| RPO and RTO | Not measured | Targets: 24 h and 4 h |

Initial Cloud Lite goal, to be revised after measurement: 50 events/s sustained with concurrent search and backup, no loss, and p95 detection under 5 s.

The concurrent scenario is defined in [OCI deployment](../cloud/oci.md#native-arm64-validation). Dated results go in `benchmarks/results/`, with raw data and limitations.
