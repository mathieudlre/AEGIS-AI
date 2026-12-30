# Issue backlog

The owner approved this backlog on 2026-12-28 (D09). AEGIS-000 to AEGIS-002 are done. AEGIS-003 to AEGIS-006 are in progress; each one lists what remains open. All other issues are TODO and need individual approval before work starts. IDs are local planning IDs. This backlog replaces the starter kit's; **issue numbers were reassigned**. AEGIS-026 to AEGIS-028 come from the open findings of AEGIS-004.

Rules for every issue:

- Follow the [Definition of Done](../quality/definition-of-done.md).
- Keep existing SIEM tests green.
- From M2 onward, add negative cross-tenant tests for each component touched.
- Split any issue that is too large for a focused review.
- Import, push, provisioning, deployment and spending need separate approval.

| ID | Milestone | Task | Dependencies |
|---|---|---|---|
| AEGIS-000 | M0 | Approve design review | — |
| AEGIS-001 | M1 | Repository hygiene | AEGIS-000 |
| AEGIS-002 | M1 | Import the SIEM snapshot | AEGIS-001 |
| AEGIS-003 | M1 | Green CI and dependency baseline | AEGIS-002 |
| AEGIS-028 | M1 | Lab-facing endpoints and MISP TLS | — |
| AEGIS-004 | M1 | Linux integration suite and profiles | AEGIS-003, AEGIS-028 |
| AEGIS-005 | M1 | Stable event and alert identity | AEGIS-004 |
| AEGIS-006 | M2 | Tenant model and identities | AEGIS-005 |
| AEGIS-007 | M2 | Tenant-aware ingestion and storage | AEGIS-006 |
| AEGIS-008 | M2 | Tenant-aware engine | AEGIS-007 |
| AEGIS-009 | M2 | Tenant-aware API and services | AEGIS-008 |
| AEGIS-010 | M2 | Sessions and trusted proxy | AEGIS-009 |
| AEGIS-023 | M2 | Audit verification and data retention | AEGIS-009 |
| AEGIS-011 | M3 | AI providers, routing and budgets | AEGIS-009 |
| AEGIS-012 | M3 | AI queue, cache and degraded mode | AEGIS-011 |
| AEGIS-013 | M3 | AI evaluation | AEGIS-012 |
| AEGIS-014 | M4 | Multi-architecture images | AEGIS-009 |
| AEGIS-026 | M4 | Secret initialization and placeholder rejection | AEGIS-004 |
| AEGIS-027 | M4 | Graceful stop of the Rust services | AEGIS-004 |
| AEGIS-015 | M4 | Cloud Lite profile and native ARM64 benchmark | AEGIS-014, AEGIS-026 |
| AEGIS-022 | M4 | Certificate authority per environment | AEGIS-014 |
| AEGIS-016 | M4 | Encrypted backup and full rebuild | AEGIS-015, AEGIS-022, AEGIS-023 |
| AEGIS-017 | M4 | Private remote inference | AEGIS-012, AEGIS-022 |
| AEGIS-018 | M4 | Terraform design and plan | AEGIS-015 |
| AEGIS-019 | M4 | Deploy Cloud Lite | AEGIS-010, AEGIS-015, AEGIS-016, AEGIS-018, AEGIS-022, AEGIS-023 |
| AEGIS-020 | M4 | Static public demo | AEGIS-013, AEGIS-019 |
| AEGIS-021 | M5 | Publication review | AEGIS-020 |
| AEGIS-024 | M6 | Professional interface redesign | AEGIS-020 |
| AEGIS-025 | M6 | OIDC integration | AEGIS-021 |

AEGIS-019 is the first issue that may create cloud resources. Running the AEGIS-015 benchmark on OCI earlier would need its own approval.

## Security finding coverage

| Finding | S1 | S2 | S3 | S4 | S5 | S6 | S7 | S8 |
|---|---|---|---|---|---|---|---|---|
| Issue | 005 | 006–009 | 010 | 010 | 011 | 011 | 022 | 023 |

Findings are described in the [assessment](../assessment/siem-assessment.md#security-findings).

## AEGIS-000 — Approve design review
- Status: DONE; milestone: M0; dependencies: none
- Scope: Assessment, ADRs, threat model, backlog and owner decisions.
- Acceptance: The owner completes D09. Unresolved items are explicitly deferred.

## AEGIS-001 — Repository hygiene
- Status: DONE; milestone: M1; dependencies: AEGIS-000
- Scope: Move the starter kit to the repository root, extend Claude Code permission rules to PowerShell and nested secret paths, correct `.gitignore` and `.env.example`, align agent definitions with the Rust stack.
- Acceptance: The repository is confirmed private before any push. Secret scans of the tree and history are clean. Each permission rule is tested. The Haiku and Opus delegation setup is unchanged.

## AEGIS-002 — Import the SIEM snapshot
- Status: DONE; milestone: M1; dependencies: AEGIS-001
- Scope: Import commit `e0d9088` as described in ADR-009, with provenance and third-party notices.
- Acceptance: Imported files match the source tree, apart from listed exclusions. No secret. No real telemetry, except the approved OTRF laboratory extracts. Notices cover the committed content; remaining dependency licenses are tracked in AEGIS-003 and AEGIS-021.
- Approved exception to the Definition of Done: application tests were not run and are deferred to AEGIS-003. See the [report](../assessment/siem-import-report.md).

## AEGIS-003 — Green CI and dependency baseline
- Status: IN PROGRESS; milestone: M1; dependencies: AEGIS-002
- Scope: Run the imported CI in AEGIS. Lock Python dependencies with hashes, align the Vector version, resolve the Pillow advisory, apply the maintenance policy. Start from the archived workflow in `docs/legacy/siem/repository-config/`, without its `kubernetes` job. Decide on the MIT declaration in the Rust manifests. Inventory the licenses of direct and transitive Python packages. Submit the two inherited RUSTSEC exceptions to the owner.
- Acceptance: All jobs pass. Pillow is fixed by an upgrade, or by a dated exception **approved separately by the owner**. CI and Compose use the same Vector version.
- Acceptance, licensing: Ownership and license obligations are verified. The effect of removing the MIT declaration is evaluated, including `[licenses.private] ignore = true` in `deny.toml`, which relies on the existing `publish = false`. `cargo deny` is run before and after any change, and third-party license checks are not weakened. The declaration is removed only with explicit owner approval.
- Progress: local baseline recorded in the [report](../assessment/ci-baseline-report.md). All 12 CI jobs pass on `fa8135b` ([run](https://github.com/mathieudlre/AEGIS-AI/actions/runs/52650927586)), with the temporary exception below. The MIT declaration was removed with owner approval. The owner approved a [temporary exception](../engineering/maintenance-policy.md#security-exceptions) for CVE-2026-137940 on Pillow 13.0.0. It expires on 2027-01-05 UTC or stops applying when the audit lists a fix. Follow the [upgrade procedure](../engineering/maintenance-policy.md#upgrade-of-pillow). Open: Pillow 13.1.0; Dependabot in a separate pull request, whose draft predates the move of the Compose files to `deploy/`; other CI triggers.

## AEGIS-028 — Lab-facing endpoints and MISP TLS
- Status: TODO; milestone: M1; dependencies: none, the integration suite is merged; the lab part closes the open point of AEGIS-004
- Scope: Close the Vector API (8686) and the metrics of Vector (9598) and `siem-soar` (9103) to the lab network. Verify the TLS certificate of MISP by default.
- Acceptance: `tests/integration/test_lab.py` finds these three ports closed from the lab, while Prometheus still reads the metrics. An untrusted MISP certificate is refused unless the owner explicitly allows it.

## AEGIS-004 — Linux integration suite and profiles
- Status: IN PROGRESS; milestone: M1; dependencies: AEGIS-003 (the owner approved starting before its merge, on 2026-12-28), AEGIS-028 (to close)
- Scope: Replace the `check_*.ps1` scripts with a Linux suite. Define Compose profiles for core, AI, observability and lab. Move the Compose files and merge the starter folders as described in the [architecture](../architecture/system.md). Replace the OTRF downloads used by the old checks.
- Acceptance: A synthetic brute-force scenario runs end to end in CI. Each old check is mapped to a new test or a written reason. The lab profile is isolated and no longer starts by default.
- Progress: isolation from the original SIEM stack is implemented and checked on the rendered configuration. The Compose files are in `deploy/` and the starter folders are merged. Compose profiles exist and the lab no longer starts by default, checked on the rendered configuration. `scripts/ci/integration.sh` starts the core in a disposable project and tests it, including the initialization scripts and their second run (DEBT-03) and scenarios S-03 and S-04 with exact counts. The integration job passes all 40 steps on `fa8135b` and is required on `main`. The former Windows checks are replaced as listed in the [mapping](../assessment/legacy-checks-mapping.md); the former scripts are deleted. The isolation of the lab is tested from its own network. No script downloads OTRF data. Results, open points and rollback: [report](../assessment/integration-suite-report.md).
- Open: the lab network can still reach three ports without a password, so its isolation is incomplete. The owner did not accept this risk (2026-12-30). This issue closes only after the fix in AEGIS-028 is validated.

## AEGIS-005 — Stable event and alert identity
- Status: IN PROGRESS; milestone: M1; dependencies: AEGIS-004
- Scope: Implement ADR-012, using a fixed default tenant until AEGIS-006.
- Acceptance: After NATS is recreated, no alert is dropped and a replay creates no duplicate. Identical events, missing timestamps and lost correlation state are tested. Collisions are counted.
- Security findings: S1
- Progress: merged in pull request #5, see the [guide](../engineering/identity-005.md). Tests cover a recreated NATS stream, replays, identical events, missing or unreadable timestamps and counted collisions. They pass on `fa8135b`.
- Open: no test covers lost correlation state, and the expected behavior is not defined as [ADR-012](../adr/012.md) requires. If the checkpoint and its NATS copy are lost but the receipts remain, replayed events are skipped and a pending correlation can be missed. Before the final validation of AEGIS-006 lot B, define this behavior, test it, and show that a replay loses and duplicates no alert.

## AEGIS-006 — Tenant model and identities
- Status: IN PROGRESS (lot A merged in pull requests #6 and #7; lots B and C not started); milestone: M2; dependencies: AEGIS-005 (the owner approved starting lot B before it closes, on 2026-12-30, under the conditions in the [owner decisions](owner-decisions.md#m1-closure-and-start-of-aegis-006-lot-b))
- Scope: Add tenants, users, memberships, connectors and permissions. Move Argon2id accounts to PostgreSQL. Add composite keys and forced row-level security.
- Acceptance: Cross-tenant reads and writes fail in the database, even when the application filter is omitted. The application role cannot bypass row-level security. Existing password hashes still verify.
- Lots: A, accounts in PostgreSQL ([guide](../engineering/identity-006.md)); B, `tenant_id` and composite keys; C, backup role and forced row-level security. The cross-tenant acceptance criteria are met only after lot C.
- Security findings: S2

## AEGIS-007 — Tenant-aware ingestion and storage
- Status: TODO; milestone: M2; dependencies: AEGIS-006
- Scope: Derive the tenant from the connector. Scope NATS subjects, message IDs and OpenSearch indices. Reduce the index count. Replace the starter event contract with ECS.
- Acceptance: A forged tenant in an event is ignored. The same event in two tenants is kept twice. A connector cannot publish for another tenant. Shard count is measured.
- Security findings: S2

## AEGIS-008 — Tenant-aware engine
- Status: TODO; milestone: M2; dependencies: AEGIS-007
- Scope: Add the tenant to correlation, risk, statistics and persisted state.
- Acceptance: Three failures in tenant A and two in tenant B raise no brute-force alert (threshold: five). Load in one tenant does not evict another's state. All detection cases pass.
- Security findings: S2

## AEGIS-009 — Tenant-aware API and services
- Status: TODO; milestone: M2; dependencies: AEGIS-008
- Scope: Scope search, alerts, incidents, reports, audit, SOAR, notifications, `siemctl` and UEBA. Retry failed incident grouping.
- Acceptance: The two-tenant negative matrix passes for objects, lists, counts, exports, jobs and audit. SOAR remains in `dry-run`.
- Security findings: S2

## AEGIS-010 — Sessions and trusted proxy
- Status: TODO; milestone: M2; dependencies: AEGIS-009
- Scope: Store sessions in PostgreSQL, set `Secure` cookies, handle trusted proxies.
- Acceptance: One user's failures do not lock out others behind the same proxy. Forged forwarding headers are ignored. Sessions survive a restart and can be revoked.
- Security findings: S3, S4

## AEGIS-023 — Audit verification and data retention
- Status: TODO; milestone: M2; dependencies: AEGIS-009
- Scope: Verify audit in batches. Archive audit segments. Apply all D07 retention periods. Copy event evidence into the case when it is linked.
- Acceptance: A purged journal remains verifiable from its preserved signed segment summaries. Purge requires verified archival and explicit authorization. Memory stays bounded on a large journal. Evidence of an open incident survives event and alert expiry. Only a dedicated role can purge. Audit volume over 180 days is estimated from measurements.
- Security findings: S8

## AEGIS-011 — AI providers, routing and budgets
- Status: TODO; milestone: M3; dependencies: AEGIS-009
- Scope: Implement ADR-004: Mock, Ollama and OpenAI-compatible providers, routing table, usage records, hard caps, exact grounding, field allowlist.
- Acceptance: A network test proves no external call by default. A zero budget blocks paid providers. No automatic paid fallback. `10.0.0.1` is not accepted as `10.0.0.15`. IPv6 is covered. Remote HTTP URLs are refused.
- Security findings: S5, S6

## AEGIS-012 — AI queue, cache and degraded mode
- Status: TODO; milestone: M3; dependencies: AEGIS-011
- Scope: Add a durable queue, a tenant-isolated cache, expiry, retries and visible job states.
- Acceptance: With Ollama stopped, detection and triage work and queued jobs resume later. One tenant never receives another's cached result. Concurrent workers do not run a job twice.

## AEGIS-013 — AI evaluation
- Status: TODO; milestone: M3; dependencies: AEGIS-012
- Scope: Extend injection, grounding, abstention and quality tests with labeled synthetic cases. OTRF events are never used with an external provider.
- Acceptance: Results are recorded with model, prompt and dataset versions. Failures are reported. No invented reference reaches the analyst.

## AEGIS-014 — Multi-architecture images
- Status: TODO; milestone: M4; dependencies: AEGIS-009
- Scope: Build AMD64 and ARM64 images, scan both, add the ARM64 target to `cargo-deny`.
- Acceptance: Both variants start and pass smoke tests. SBOM and digests are recorded for each.

## AEGIS-026 — Secret initialization and placeholder rejection
- Status: TODO; milestone: M4; dependencies: AEGIS-004; must finish before AEGIS-015
- Scope: Refuse to start with a `CHANGE_ME` value. Provide a Linux equivalent of `scripts/init_env.ps1`, the only script that generates the secrets today.
- Acceptance: For every variable set to `CHANGE_ME` in `.env.example`, starting a profile that uses it with this value fails, names the variable and prints no secret. On Linux, the script generates random values, keeps existing ones and can run again.

## AEGIS-027 — Graceful stop of the Rust services
- Status: TODO; milestone: M4; dependencies: AEGIS-004; must finish before SOAR leaves `dry-run`
- Scope: Handle SIGTERM in `siem-api`, `siem-notify` and `siem-soar`, and finish or safely give back the current work. See the [assessment](../assessment/siem-assessment.md).
- Acceptance: A stop during a request, a pending notification and a simulated response action loses nothing and repeats nothing. Each service ends within the stop delay.

## AEGIS-015 — Cloud Lite profile and native ARM64 benchmark
- Status: TODO; milestone: M4; dependencies: AEGIS-014, AEGIS-026
- Scope: Replace `scripts/run_bench.ps1`, disabled since AEGIS-004. Apply CPU and memory limits. Run ingestion, search, interface queries, backup and audit verification at the same time.
- Acceptance: Tests run on **native** ARM64 limited to 2 CPUs and 12 GB. No out-of-memory kill and no lost accepted event at the documented rate. CPU throttling, latency, memory and disk are reported. Limits are adjusted from results.

## AEGIS-022 — Certificate authority per environment
- Status: TODO; milestone: M4; dependencies: AEGIS-014
- Scope: Issue certificates from a CA whose key stays off the VM. Document and test renewal and revocation by reissue.
- Acceptance: No CA private key on the deployed host. Renewal and replacement of a compromised certificate are tested. Expiry is monitored.
- Security findings: S7

## AEGIS-016 — Encrypted backup and full rebuild
- Status: TODO; milestone: M4; dependencies: AEGIS-015, AEGIS-022, AEGIS-023
- Scope: Back up PostgreSQL and OpenSearch, encrypted for a key whose private part is never on the VM or in Git. Script a rebuild on an empty host.
- Acceptance: A full restore on an empty host succeeds before any deployment. RPO and RTO are measured against 24 h and 4 h. Audit, tenant isolation and new alerts are verified after restore. A failed backup raises an alert.

## AEGIS-017 — Private remote inference
- Status: TODO; milestone: M4; dependencies: AEGIS-012, AEGIS-022
- Scope: Configure WireGuard and remote `siem-ai` as described in ADR-010, first between two local hosts.
- Acceptance: From the VM side, only the `siem-ai` port is reachable. Ollama and the home LAN are not. A tunnel failure leads to queued jobs, not errors in detection.

## AEGIS-018 — Terraform design and plan
- Status: TODO; milestone: M4; dependencies: AEGIS-015
- Scope: Write the OCI configuration. Produce a plan only.
- Acceptance: The plan contains only Always Free resources and exposes only documented ports. The owner reviews cost and plan. No apply.

## AEGIS-019 — Deploy Cloud Lite
- Status: TODO; milestone: M4; dependencies: AEGIS-010, AEGIS-015, AEGIS-016, AEGIS-018, AEGIS-022, AEGIS-023
- Scope: Provision and deploy exact image digests.
- Acceptance: **Separate owner approval before apply.** External port check matches the design. Health, backup and rollback are verified on the instance.

## AEGIS-020 — Static public demo
- Status: TODO; milestone: M4; dependencies: AEGIS-013, AEGIS-019
- Scope: Export synthetic incidents and precomputed investigations as described in ADR-011.
- Acceptance: The public site has no API, login, secret or real data. Content is labeled synthetic and precomputed. The [runtime attribution requirements](../../THIRD_PARTY_NOTICES.md#runtime-attribution-requirements) are met, including the MITRE designation and license. A domain name is chosen.

## AEGIS-021 — Publication review
- Status: TODO; milestone: M5; dependencies: AEGIS-020
- Scope: Choose the license. Review secrets, history, attribution, dependencies, naming and remaining French text. Complete the license inventory of container and base images, including PostgreSQL and lab packages, and verify the ET Open terms. Review Git history for personal data, including commit author and committer email addresses.
- Acceptance: The owner approves license and publication. Notices match shipped content, and the [runtime attribution requirements](../../THIRD_PARTY_NOTICES.md#runtime-attribution-requirements) are met. Code and documentation are in English. Personal e-mail addresses in commits were removed in AEGIS-003; review any other personal data in history. Any history rewrite needs separate approval.

## AEGIS-024 — Professional interface redesign
- Status: TODO; milestone: M6; dependencies: AEGIS-020
- Scope: Write an ADR on the interface stack, then redesign the analyst experience against the stable API.
- Acceptance: Feature parity with the MVP interface. Strict CSP, stored-XSS tests and accessibility checks pass. Every displayed metric comes from real data.

## AEGIS-025 — OIDC integration
- Status: TODO; milestone: M6; dependencies: AEGIS-021
- Scope: Select a provider, link external identities, define local recovery accounts.
- Acceptance: Issuer, audience, signature, expiry, state and nonce are validated. Claims never set tenant or role directly.
