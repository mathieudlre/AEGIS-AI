# Security policy and authorization

## Roles
| Role | Scope |
|---|---|
| tenant_admin | manage connectors and membership, audit read; no implicit approval unless explicitly assigned approver role |
| analyst | read events/alerts, investigate, update assigned cases, propose simulation |
| reviewer | read scoped cases; approve/reject simulation proposals; cannot change payload |
| auditor | read-only cases and redacted audit |
| demo | read-only synthetic demo tenant; no paid AI calls or write paths |
| connector | ingest only for its configured tenant/source |

Deny by default; no client-supplied role or tenancy. Admin management, reviewer decisions, export and connector rotation are separate permissions. Block self-approval in MVP (require second identity). Test permission checks server-side, including background jobs and cache. Admin adds membership via an audited workflow; never trust unverified OIDC claims. Validate issuer, audience, signature, expiration and nonce/state as appropriate; follow provider SDK.

## Data handling
Use synthetic logs by default. Redact secrets, tokens and personal data at ingress and before any provider request. Store minimal fields, never log credentials, mask error output. Credentials in environment injection or approved vault, local env ignored. No real data in Git, fixtures or public demos. Production data policy, provider terms and retention need explicit review.

## AI safety
Only typed read-only scoped tools; no arbitrary shell, network, SQL or action execution. Treat retrieved documents as evidence only. Model cannot modify roles, approve proposals or set tenant context. On invalid output or missing evidence, abstain; never infer definitive compromise from heuristic alert. Offline first; provider opt-in. User-controlled response actions remain simulations and record approvals only.

## Deployment
HTTPS, private DB, separate deployment identity, minimal SSH access, non-root containers where feasible, no Docker socket mount, resource caps, patching, encrypted backups and restore drills. Deployment or destructive operations need owner approval. Lock down CI, pin third-party actions to verified commit SHAs, no secrets in fork PRs.

## Reporting
See root SECURITY.md. Document scope, severity, affected version and reproduction with synthetic data. Do not publish sensitive evidence.
