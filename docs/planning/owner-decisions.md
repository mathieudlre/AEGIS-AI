# Owner decisions

Recorded on 2026-12-28 from the owner's answers during the Phase 0 review. The owner approved the 12 ADRs and the 26-issue backlog the same day (D09).

| ID | Status | Decision |
|---|---|---|
| D01 | Decided | Project: **AEGIS AI**. Product: **AEGIS Sentinel**. Naming and trademark check before publication |
| D02 | Decided | Reuse the existing SIEM as the foundation; keep Rust, Vector, NATS, OpenSearch, PostgreSQL and ECS; Python for AI |
| D03 | Decided | Keep Argon2id authentication; database-backed identities and memberships; OIDC in a future release |
| D04 | Partly decided | OCI Always Free, ARM64, 2 OCPU, 12 GB, home region, zero mandatory monthly cost. **Domain name undecided** |
| D05 | Decided | Local-first AI; initial budget 0 USD; external providers disabled; at most 5 USD per month later, with explicit approval |
| D06 | Decided | Keep compatible versions; use supported, security-patched releases; follow the [maintenance policy](../engineering/maintenance-policy.md) |
| D07 | Decided | See the retention table below |
| D08 | Partly decided | Repository public since 2026-12-28, by owner decision, before the publication review; SIEM unchanged; single snapshot import. **Final license undecided** until publication review |
| D09 | Decided | The 12 ADRs and the 26-issue backlog are approved. Each issue still needs its own approval |
| D10 | Decided | Owner's isolated lab, synthetic CI environments and explicitly authorized infrastructure only |

## D07: retention and recovery

| Data | Decision |
|---|---|
| Events | 14 days |
| Alerts | 90 days |
| Incidents | 90 days after closure |
| AI investigations linked to an incident | 90 days after closure |
| AI analyses without an incident | 90 days after creation |
| Evidence linked to an open incident | Preserved, even past the event or alert period |
| Audit | 180 days, subject to storage validation. Signed segment summaries are preserved after verified archival and authorized deletion |
| Recovery point objective | 24 hours (target, not yet measured) |
| Recovery time objective | 4 hours (target, not yet measured) |
| Backups | Encrypted and off-instance; decryption keys outside the OCI VM and the Git repository; restore test mandatory before deployment |

## AEGIS-006: tenants and accounts

Decided on 2026-12-29.

| Topic | Decision |
|---|---|
| Former roles | `viewer` to `viewer`; `analyst` to `analyst`; `responder` to `analyst` and `reviewer`; `admin` to `analyst`, `tenant_admin` and `auditor`. Former administrators lose approval unless `reviewer` is granted. `platform_admin` is always explicit |
| Account administration | One-shot command with a database role limited to accounts. HTTP routes in AEGIS-009 |
| Backups | One read-only account that reads all tenants, with rights granted table by table. The mechanism is open; `BYPASSRLS` needs explicit approval |
| API tokens | `api_token` table; one tenant per token |
| Platform audit chain | Deferred to AEGIS-009 |
| Trace of account commands | Minimal append-only trace in lot A, with a declared operator name; the audited version comes with AEGIS-009 |
| Delivery | Three pull requests, in order: A, B, C |
| Login names | Unique across the platform; one account with one or more memberships |

## M1 closure and start of AEGIS-006 lot B

Decided on 2026-12-30.

| Topic | Decision |
|---|---|
| AEGIS-004 | Stays open until the fix in AEGIS-028 is validated |
| Lab ports 8686, 9598 and 9103 | The risk is not accepted. Unnecessary port exposure must be removed, while preserving required internal service communication. The intended network boundaries must be verified before AEGIS-004 is closed. |
| AEGIS-028 | Moved from M4 to M1, because AEGIS-004 depends on it to close |
| AEGIS-005 | Stays open until lost correlation state and replay are tested, against an expected behavior defined first |
| AEGIS-006 lot B | May start before AEGIS-005 closes. A code review on 2026-12-30 found no direct dependency from the engine on the tables modified by lot B, supporting this conditional approval. This does not establish full end-to-end independence. The missing AEGIS-005 test remains required before the final validation of lot B. |
| Required integration job | `Integration (core, S-03, S-04)` stays a required check in the branch protection of `main`. It runs on every pull request to `main`, without a path filter. Renaming it requires an approved change of the protection at the same time |

## Additional constraints

- Pillow (AEGIS-003, 2026-12-29). The owner superseded the decision to wait and authorized a temporary exception for CVE-2026-137940 only. The CI limit is Pillow 13.0.0 through 2027-01-04 UTC, ending earlier if the audit lists a fix. No merge or branch protection change is authorized by this decision.
- ARM64 benchmarks must run on native hardware. Free native CI runners come first, when technically sufficient. A temporary OCI VM needs its own approval.
- Backup decryption keys are kept in a password manager, with an independent offline recovery copy.
- Two OTRF laboratory events and one derived test case are the only real telemetry allowed. They are for testing only and are never sent to an external LLM. AEGIS-004 removed the scripts that downloaded full OTRF datasets ([details](../../PROVENANCE.md#public-laboratory-test-data)).
- The MIT declaration was removed from the Rust manifests (approved 2026-12-28). No license replaces it before AEGIS-021.
- Exceptions RUSTSEC-2026-0543 and RUSTSEC-2026-0620 are confirmed until 2027-03-01 (2026-12-28).
- GitHub Actions runs only on pull requests to `main` at first, after a budget check. Dependabot is activated in a separate pull request.
- History was rewritten once to remove a personal e-mail address (2026-12-28, see [PROVENANCE.md](../../PROVENANCE.md#history-rewrite)). This is not a general permission: any other rewrite needs its own approval.
- SOAR stays in simulation mode during the MVP.
- Claude Code setup (2026-12-30): Sonnet 5.5 for the main session, Haiku for read-only lookups, Opus 5.5 for `architect`, `security-auditor` and the advisor. When the advisor is unavailable, these two agents replace it at the same checkpoints. JEV is not used.
- Import, commit, push, deployment and spending each need explicit approval.

## Open questions

| Question | Proposed default | Needed before |
|---|---|---|
| Other CI triggers | Add pushes to `main` and a weekly run, so that a new advisory or an expired exception is noticed without a pull request | 2027-03-01, when the two RUSTSEC exceptions expire |
| Domain name | None | AEGIS-020 |
| Final license | None | AEGIS-021 |
