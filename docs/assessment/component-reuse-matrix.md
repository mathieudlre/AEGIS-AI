# Component reuse matrix

Source: SIEM commit `e0d9088`. See the [assessment](siem-assessment.md) for evidence.

- **Preserve:** import unchanged, translate later.
- **Refactor:** keep behavior and tests, change structure.
- **Replace:** provide equivalent coverage another way.
- **Exclude:** do not import into the AEGIS runtime scope.

| Component | Decision | Work required | Issue |
|---|---|---|---|
| `siem-sigma`, `siem-attack`, `siem-intel` | Preserve | None beyond translation | 002 |
| Sigma and statistical rules, detection cases | Preserve | Tenant isolation cases added | 002, 008 |
| `siem-core`, `siem-engine` | Refactor | Stable identities; tenant in every state key | 005, 008 |
| `siem-correlate` | Refactor | Tenant in correlation, risk and statistics keys; snapshot format | 008 |
| `siem-api`, SQL migrations | Refactor | Tenant scope, row-level security, asynchronous AI jobs | 006, 009, 012 |
| `siem-audit` | Refactor | Per-tenant chain, batch verification, archived segments | 009, 023 |
| `siem-auth` | Refactor | Database identities and memberships, sessions, trusted proxy | 006, 010 |
| `siem-soar`, playbooks | Refactor, locked to `dry-run` | Tenant scope; no agent outside the lab | 009 |
| `siem-notify`, `siemctl` | Refactor | Tenant scope | 009 |
| Vector configuration (VRL) | Refactor | Tenant from connector identity | 007 |
| NATS JetStream | Preserve | Tenant-scoped subjects and permissions | 007 |
| OpenSearch templates and policies | Refactor | Fewer indices, tenant in index name | 007 |
| `siem-ai` | Refactor | Provider routing, budget, cache, queue; separate UEBA and assistant modes | 011, 012 |
| Web interface | Preserve for the MVP | Later redesign | 024 |
| Prometheus rules | Preserve | Cloud Lite profile | 015 |
| Dashboards, Grafana | Preserve, optional | Off in Cloud Lite | 004, 015 |
| `lab/`, `lab-agent`, Suricata | Preserve, local lab only | Never deployed to OCI | 004 |
| `check_*.ps1` scripts | Replace | Linux integration suite in CI, equivalent coverage recorded | 004 |
| Certificate and init scripts | Refactor | One CA per environment, tests | 004, 022 |
| Kubernetes manifests | Exclude | Remain available in the SIEM repository | None |
