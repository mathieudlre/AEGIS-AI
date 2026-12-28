# Oracle Cloud deployment — proposed

## Verify capacity before provisioning
Oracle's current Always Free documentation (checked 2026-12-28) describes an Ampere A1 allowance of 1,500 OCPU-hours and 9,000 GB-hours per month, roughly 2 OCPUs / 12 GB running continuously; actual account entitlements, region capacity, pricing and existing resources must be verified in the OCI Console. Do not assume older 4 OCPU / 24 GB figures apply. The plan supports either a small instance or a larger approved paid shape; if capacity is unavailable, keep demo local.

## Network
```mermaid
flowchart TB
  Internet -->|443| Proxy[Reverse proxy]
  Admin -->|Restricted admin channel| Host[OCI VM]
  subgraph VCN
    subgraph VM [Single VM MVP]
      Proxy --> Web[Web]
      Proxy --> API[API]
      API --> DB[(Private PostgreSQL)]
      Worker --> DB
    end
  end
  Worker -->|Optional approved TLS egress| Provider[LLM provider]
  Host -->|Encrypted scoped backup| Object[Backup storage]
```

VM MVP uses container-level isolation and host firewall + OCI NSG; **not** four physically separated subnets. No DB/worker/metrics public port. Limit SSH to approved admin IP/tunnel; no password auth. Only 443 (and 80 if required for TLS issuance) public. Use a single tenancy compartment and least-privilege deployment identity. Lab is local or separately isolated, never connected to demo data.

## Resource envelope for a 12 GB example
| Component | Approximate budget |
|---|---:|
| OS, proxy, headroom | 3 GB |
| PostgreSQL | 3 GB |
| API + worker | 2 GB |
| Web | 1 GB |
| Monitoring and backups | 1 GB |
| Unallocated | 2 GB |

Estimate, not benchmark. ARM64 images and all dependencies must be verified. No local LLM, OpenSearch, Wazuh manager cluster, MISP, Kubernetes or graph DB on initial host. Start with synthetic input and limited retention; measure CPU/RAM, disk I/O, queue lag, build architecture and image sizes before increasing load. On 24 GB shape use extra headroom only after approval. Keep separate dev/local and production/demo configs; staging may be ephemeral local until budget permits isolation.

## Deployment checklist
1. Owner confirms region, quotas, shape, cost ceiling, domain, account identity and permitted OCI resources.
2. Terraform plan: compartment (if authorized), VCN, subnet, NSG, VM, boot/block storage, approved backup destination. Review resource costs and deletion impact. No apply in initial kit.
3. Build multi-arch or ARM64 images; scan and resolve blockers; pin immutable digest.
4. Configure HTTPS, least-privilege service identities, injected secrets, backups and resource caps.
5. Deploy health-only first; verify firewall externally against own instance, readiness and admin access.
6. Restore/test backup on isolated disposable environment before adding incident data.
7. Deploy synthetic Sentinel demo; disable writes for visitors and set LLM fake/provider-off by default.
8. Verify monitoring, budgets, maintenance and rollback; capture measured results.

OCI usage costs and LLM API billing are independent from Claude Code subscription. Confirm account-specific plan and budget. No credentials in Terraform state or repo; restrict remote state access, encrypt it and exclude local state/plan files.
