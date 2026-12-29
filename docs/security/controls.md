# Security policy and authorization

These are target controls. Current gaps are listed in the [assessment](../assessment/siem-assessment.md#security-findings).

## Roles
Roles belong to a tenant membership ([ADR-003](../adr/003.md)).

| Role | Scope | SIEM origin |
|---|---|---|
| `viewer` | Read alerts, incidents and actions | `viewer` |
| `analyst` | Triage, investigate, request AI analysis | `analyst` |
| `reviewer` | Decide on proposed actions, when enabled | `responder` |
| `tenant_admin` | Manage members and connectors; no approval right | Part of `admin` |
| `auditor` | Read and verify audit | Part of `admin` |
| `platform_admin` | Manage tenants and operations; no implicit access to tenant data | New |
| Connector | Ingest for one tenant only | New |

A user may hold several roles. Permissions are explicit and denied by default. Every tenant role can read. Accounts are administered with a one-shot command under a database role limited to accounts ([AEGIS-006](../engineering/identity-006.md)). Sensitive actions keep two distinct approvers. A person cannot approve an action they requested.

## Tenant isolation
Follow [ADR-008](../adr/008.md). A component without passing negative cross-tenant tests is not complete.

## Data handling
- Use synthetic data by default. Never put real logs in Git, CI, fixtures, prompts or demos.
- Remove credentials and tokens at ingestion.
- Keep accounts and addresses that detection needs. Restrict access and apply retention.
- External transfer needs authorization, an allowlist, pseudonymization and HTTPS. This covers LLMs, threat intelligence and notifications.
- Keep secrets out of logs, metric labels, errors and AI context.

## Backups and keys
- Encrypt backups before they leave the host.
- Use asymmetric encryption: the VM holds only the public key.
- Keep the private key in a password manager, with an independent offline recovery copy. Never store it on the OCI VM or in Git. Test recovery with both copies.
- The VM's storage credential can add backups but should not be able to delete or overwrite them, where OCI permits it.
- Keep each environment's CA private key off its hosts.

## AI safety
External providers are off by default. The model has no tools or authority. See [runtime AI](../ai/runtime-agents.md).

## Response safety
SOAR stays in `dry-run` during the MVP. `lab-agent` exists only in the isolated local lab.

## Authorized testing
Security tests are limited to the owner's isolated lab, synthetic CI environments and explicitly authorized infrastructure. Any other target is prohibited.

## Deployment
Private databases, minimal public ports, administration through the VPN, non-root containers where possible, resource limits, no Docker socket mount, pinned images and actions. Deployment and destructive operations need owner approval.

## Reporting
See the root `SECURITY.md`.
