# Threat model — STRIDE / AI-specific risks

Scope: single-instance lab/demo, authenticated analysts, connector, worker, optional external LLM, PostgreSQL, OIDC, backup storage. Future modules require a separate delta analysis.

## Trust boundaries and assets
Public browser → HTTPS proxy; connector → ingestion API; API/worker → private DB; worker → external provider; pipeline → OCI; administrator → deployment channel. Protect telemetry, investigation evidence, credentials, tenant membership, model inputs/outputs, audit history, availability and cloud budget.

| ID / threat | Example | Mitigation | Verification |
|---|---|---|---|
| T01 Spoofing | Replayed/stolen connector token | TLS, scoped revocable credential, digest storage, rate limits; stable source IDs | revoked token and replay tests |
| T02 Tampering | Altered incident or evidence | immutable evidence references, versioned updates, transaction constraints and actor journal | stale update/duplicate tests |
| T03 Repudiation | Deny approving response | append-only application journal and approved digest; restricted log access | compare decision and audit records |
| T04 Disclosure | BOLA or cross-tenant search | server-derived tenancy, tenant-aware FKs and repository queries, negative tests | cross-tenant event/alert/job/export matrix |
| T05 DoS | Oversized batches, repeated investigations | body/rate limits, bounded jobs, concurrency cap, storage alarms | load and quota tests |
| T06 Elevation | Analyst self-assigns reviewer/admin | server-side roles, OIDC claim validation, explicit membership | permission matrix and escalation tests |
| T07 Prompt injection | Log text tells agent to disclose or execute | untrusted delimiters, typed outputs/tools, no shell, deterministic policy | adversarial synthetic fixture |
| T08 Hallucination | Invented evidence or IOC | reference ID validation, uncertainty, independent review | unknown ID must fail |
| T09 Data exfiltration | Sensitive logs sent to LLM | redaction + allowlist fields, opt-in, approved provider and retention | inspect fake-provider request |
| T10 Confused deputy | Approve changed or expired action | bind digest, scope, actor and expiry; revalidate; simulation only | stale/modified approval tests |
| T11 Supply chain | Compromised dependency/image | lockfiles, scan, pin digest, least privilege CI | review build provenance and scan |
| T12 Cost abuse | Demo visitor triggers paid models | public read-only account, token caps, rate and budget limit | quota test; prove no external calls |
| T13 Host compromise | Public DB/worker ports | private network, restricted SSH, hardened container and secrets | port inventory and configuration review |
| T14 Backup leak/loss | Plaintext snapshot or restore failure | encrypted restricted backup, expiry and restore exercise | restore checklist and checksum |

Residual risks: single host failure, loss of ephemeral traffic, model error even with references, dependencies with unknown issues and operator misconfiguration. Do not claim tamper-proof storage: a privileged database administrator could alter records unless an external append-only store is added and verified. Do not claim production readiness without independent review.
