# Existing SIEM: technical assessment

Subject: `https://github.com/mathieudlre/SIEM`, commit `e0d90888894b64a88ce69831a46bd4d83343e8eb104ff5232df8fa55982d7099` (SHA-256).
Assessment date: 2026-12-28. Status: input to the [ADRs](../adr/index.md), accepted on 2026-12-28.

## Conclusion

Keep the SIEM as the foundation of AEGIS Sentinel. It already covers most of the Sentinel scope, with good tests and low resource use. The main missing capability is tenant isolation, which does not exist at any layer.

## Method and limits

Evidence labels used in all Phase 0 documents:

| Label | Meaning |
|---|---|
| **Measured** | Recorded in the SIEM's committed benchmarks or documentation. x86, synthetic data. Not reproduced for this review |
| **Read** | Established by reading code or configuration |
| **Checked** | Verified on 2026-12-28 against a public source (CI run, registry, advisory database) |
| **Estimate** | Judgment or arithmetic, not observed |

No SIEM code or test was executed for this review. Infrastructure, migrations, ADRs and security-critical code paths were read; not every line was. Nothing has been measured on ARM64.

## Architecture

```mermaid
flowchart LR
  Src[Log sources and replay] --> V[Vector: ECS 8.17]
  V --> N[(NATS JetStream)]
  V --> O[(OpenSearch)]
  N --> E[siem-engine: Sigma, correlation, statistics, ATT&CK, TI, risk]
  E --> O
  E -->|alerts| N
  N --> A[siem-api] --> P[(PostgreSQL)]
  N --> S[siem-soar]
  N --> T[siem-notify]
  A --> O
  A --> I[siem-ai: UEBA and assistant] --> L[Ollama]
```

| Aspect | Finding | Label |
|---|---|---|
| Size | 13 Rust crates, about 23,400 lines; about 1,700 lines of Python; 22 Sigma rule files and 4 statistical rules | Read |
| Tests | About 205 Rust and 33 Python test functions, plus Vector and promtool tests. Each Sigma rule needs a matching and a non-matching case | Read |
| CI | 14 of 15 jobs pass on the latest `main` run (52300667346). `pip-audit` fails, see [Pillow](#pillow-advisory) | Checked |
| Code quality | `unsafe` forbidden, two `expect` calls outside tests, SOAR decisions are pure functions | Read |
| Throughput | 400 events/s with no loss; p95 detection latency 0.173 s; single run on a Ryzen 9 7940HS | Measured |
| Assistant | `qwen3:4b`: p50 65.6 s, p95 90.4 s on 8 x86 CPUs; 0 of 20 injection attempts followed | Measured |
| UEBA | Precision 94.7 %, recall 75 % on a synthetic set | Measured |

The benchmarks describe one machine and synthetic data. They are not predictions for Cloud Lite.

## Gaps and technical debt

| Gap | Severity | Detail | Issue |
|---|---|---|---|
| No multi-tenancy | Blocking | Absent from tables, NATS subjects, indices, correlation, risk, audit and search | AEGIS-006 to 009 |
| Alerts dropped after a rebuild | High | See S1 | AEGIS-005 |
| No off-host backup | High | Snapshots and dumps stay on the same disk, unencrypted | AEGIS-016 |
| Retention conflicts with append-only storage | High | Triggers forbid deletion on the audit log, incident timeline, evidence and AI analyses, so retention periods cannot be applied today | AEGIS-023 |
| Event evidence is only a reference | High | `evidence` rows of kind `event` store an OpenSearch location and a hash, not the content. The event disappears after 14 days, even for an open incident | AEGIS-023 |
| Too many OpenSearch shards | Medium | One index per module per day. Estimate: up to about 240 shards per tenant (14 days x about 10 modules, 90 alert indices, 7 health indices) | AEGIS-007 |
| Synchronous AI requests | Medium | The HTTP request is held for minutes; no durable queue or retry | AEGIS-012 |
| Python dependencies not locked | Medium | 7 direct packages pinned; transitive packages float and have no hashes | AEGIS-003 |
| Windows-only integration checks | Medium | PowerShell scripts, outside CI (DEBT-04). Replaced by a Linux suite, see the [report](integration-suite-report.md) | AEGIS-004 |
| French code and documentation | Medium | About 1,600 comment lines, 3,450 documentation lines, API messages, prompts | Per component, then AEGIS-021 |
| CI and runtime drift | Low | Vector 0.63 tested in CI, 0.64 deployed | AEGIS-003 |
| No graceful stop in `siem-api`, `siem-notify` and `siem-soar` | Medium | `siem-api` has no signal handler. The other two listen for SIGINT only, and lose it while they read a batch, because the listener is created again at each loop. A stop can cut a request, a pending notification or, outside `dry-run`, a response action. `siem-engine` is correct. Found by the first integration run | To be assigned, before any real response action |
| Incident grouping not retried | Low | If `auto_group` fails, the alert is never grouped | AEGIS-009 |

The SIEM's own `docs/TECHNICAL_DEBT.md` remains the detailed register. DEBT-06 (`chrono`) and DEBT-07 (`curve25519-dalek`) are dated advisory exceptions to re-examine by 2027-03-01.

## Security findings

Strengths to preserve: internal mTLS, one least-privilege account per service, hash-chained append-only audit, distinct approvers for sensitive actions, an AI assistant with no tools, digest-pinned images, `cargo-deny`, gitleaks, Trivy and SBOM in CI.

| ID | Finding (read in code) | Severity | Required correction | Issue |
|---|---|---|---|---|
| S1 | Alert ID is `uuid5(rule : NATS sequence)` (`siem-core/src/alert.rs`). NATS is not backed up. After a rebuild the sequence restarts, IDs can collide, and `ON CONFLICT DO NOTHING` (`siem-api/src/db.rs`) silently drops the alert from triage | High | Identity based on tenant and event identity ([ADR-012](../adr/012.md)) | AEGIS-005 |
| S2 | No tenant boundary anywhere | High | [ADR-008](../adr/008.md), before any second tenant's data | AEGIS-006 to 009 |
| S3 | Login lockout uses the TCP peer address (`siem-auth/src/gate.rs`). Behind a proxy, five failures by one person lock out everyone | Medium | Explicit trusted-proxy handling | AEGIS-010 |
| S4 | Session cookie lacks `Secure`; sessions live in memory | Medium | `Secure` cookies, database-backed sessions | AEGIS-010 |
| S5 | AI grounding is a substring test (`ai/siem_ai/guard.py`): `10.0.0.1` is accepted when only `10.0.0.15` exists. IPv6 is ignored | Medium | Exact comparison of typed entities | AEGIS-011 |
| S6 | Pseudonymization misses IPv6 and names in free text; a remote provider URL may use `http://` | Medium | Field allowlist, HTTPS required | AEGIS-011 |
| S7 | The CA private key is stored on the same host as the services | Medium | One CA per environment, key kept off the VM | AEGIS-022 |
| S8 | Audit verification loads the full journal into memory; the container limit is 64 MB | Low | Verify in batches | AEGIS-023 |

Event identity has two further edge cases, both assigned to AEGIS-005:

- Two distinct events with the same module, host, timestamp and raw content produce the same `event.hash` and are merged.
- A replayed event from an unknown source without a timestamp receives the current time (`vector.yaml`), so its hash changes on every replay.

## Pillow advisory

Checked on 2026-12-28 against OSV and PyPI.

- **Advisory:** CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9, moderate. An `ImageMath` integer division or modulo on a crafted image can crash the process.
- **Fix:** every release up to 13.0.0, the latest, is affected. A fix is referenced upstream (pull request 10641), but no fixed release is on PyPI.
- **Path:** `pyod` 3.6.10 requires `matplotlib`, which requires `pillow`. The SIEM does not import Pillow directly.
- **Exposure:** `siem-ai` imports only `ECOD` and `IsolationForest` and processes no images. Exposure appears very low. This is static reading, not a test.

| Option | Assessment |
|---|---|
| Upgrade when a fixed release exists | Preferred |
| Dated `pip-audit` exception for this identifier only | Owner approved on 2026-12-29. See the [time limit and removal conditions](../engineering/maintenance-policy.md#security-exceptions). |
| Remove PyOD, or reimplement ECOD | Fallback. UEBA results would need full revalidation |

Downgrading does not help, because older versions are affected too.

## Resource use and ARM64

| Component | Memory observed on x86 at up to 400 events/s | Label |
|---|---:|---|
| OpenSearch (1.5 GB heap) | 2,793 MiB peak | Measured |
| Vector | 155 MiB peak | Measured |
| NATS | 99 MiB peak | Measured |
| Engine | 9 MiB peak | Measured |
| PostgreSQL | about 42 MB | Measured |
| `siem-api` | about 7 MB | Measured |
| `siem-ai` | about 253 MB | Measured |
| Ollama with `qwen3:4b` | about 3.9 GiB | Measured |

- All 16 pinned external images publish a `linux/arm64` variant (checked in their registries).
- The SIEM's own images have never been built for ARM64, and `deny.toml` does not list `aarch64-unknown-linux-gnu`.
- Cloud Lite sizing is in [OCI deployment](../cloud/oci.md).

## Licenses and provenance

This is a technical inventory, not legal advice.

- All commits are by the owner or Dependabot. `Cargo.toml` declares MIT, but there is no `LICENSE` file.
- Rust dependencies are limited by `cargo-deny` to a permissive allowlist.
- Sigma rules name "SIEM lab" as author. Any upstream-derived rule must keep its Detection Rule License attribution.
- `enterprise-attack.json` is MITRE ATT&CK data and must keep the MITRE notice.
- Not to be redistributed in AEGIS images until reviewed: Suricata (GPL-2.0) with ET Open rules (terms not verified), nmap (NPSL), hydra (AGPL).
- Grafana is AGPL-3.0. It is optional, used unmodified, and must be reviewed before publication.

## Differences from the original starter kit

| Topic | Starter kit | Accepted decision |
|---|---|---|
| Backend | New FastAPI monolith | Existing Rust services |
| Storage | PostgreSQL only | PostgreSQL, OpenSearch and NATS |
| Event schema | AEGIS schema v1 | ECS 8.17 |
| Interface | New Next.js application | Existing interface, redesign after the MVP |
| Identity | OIDC first | Argon2id accounts in the database, OIDC later |
| Personal data | Redacted at ingress | Secrets removed at ingress; personal data pseudonymized before any external provider, because detection needs account names |

Rewriting the Rust API in Python would discard tested code with no measured benefit.
