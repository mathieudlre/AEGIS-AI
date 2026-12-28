# Oracle Cloud deployment — target

Decision: [ADR-005](../adr/005.md). Nothing has been provisioned.

## Offer
Oracle documentation, checked on 2026-12-28. Recheck in the OCI Console before provisioning.

| Resource | Always Free allowance | Planned use |
|---|---|---|
| Ampere A1 | 1,500 OCPU-hours and 9,000 GB-hours per month | 2 OCPU, 12 GB |
| Block storage | 200 GB in total, boot volume included; 5 volume backups | 50 GB boot, 100 GB data, 50 GB reserve |
| Object Storage | 20 GB for an Always Free account | Encrypted backups |

Use the tenancy home region. A1 capacity may be unavailable there; the project then stays local.

## Idle reclamation
Oracle may reclaim an A1 instance when, over seven days, CPU at the 95th percentile, network **and** memory are all below 20 %. OpenSearch alone is expected to use more than 20 % of memory, which lowers this risk but gives no guarantee. No artificial load is allowed. The answer is a tested rebuild.

## Resource limits
Observed values come from x86 benchmarks at up to 400 events/s. **Nothing has been measured on ARM64.** Limits are starting estimates.

| Service | Memory limit | Observed peak | CPU limit |
|---|---:|---:|---:|
| OpenSearch, 1.5 GB heap | 3,072 MB | 2,793 MiB | 1.0 |
| PostgreSQL | 512 MB | about 42 MB | 0.5 |
| NATS | 256 MB | 99 MiB | 0.25 |
| Vector | 256 MB | 155 MiB | 0.5 |
| `siem-engine` | 256 MB | 9 MiB | 0.5 |
| `siem-api` | 128 MB | about 7 MB | 0.5 |
| `siem-soar` | 64 MB | not recorded here | 0.1 |
| `siem-notify` | 64 MB | not recorded here | 0.1 |
| Caddy | 64 MB | not measured | 0.1 |
| Prometheus | 256 MB | not recorded here | 0.2 |
| Backup job | 128 MB | not measured | 0.2 |
| **Total limits** | **5,056 MB** | | **3.95** |

- **Memory:** adding an estimated 1.5 GB for the system leaves about 5.5 GB of 12 GB. Part of it serves as file cache for OpenSearch.
- **CPU:** the limits total about twice the available 2 OCPU. This is intentional for uneven load, but it makes **CPU contention the main unknown**.
- **Off by default:** Dashboards, Grafana and UEBA (512 MB limit if enabled).
- **Never on this host:** Ollama, Suricata and the lab.

## Native ARM64 validation
AEGIS-015 must pass on native ARM64 limited to 2 CPUs and 12 GB. Emulated results do not count. Run at the same time: Use a free native CI runner first, if its CPU and memory match. A temporary OCI VM needs separate approval.

1. Steady and burst ingestion.
2. Analyst searches and incident updates.
3. Backup and OpenSearch snapshot.
4. Audit verification.
5. A noisy tenant beside a quiet one.

Report CPU throttling, memory, latency, queue lag, disk growth and lost events. If OpenSearch does not fit, reopen [ADR-002](../adr/002.md).

## Network
```mermaid
flowchart LR
  Internet -->|443/tcp| Caddy[Static demo]
  PC[Owner's computer] -->|WireGuard UDP| VPN[VPN interface]
  VPN --> API[siem-api and administration]
  API -->|mTLS, one port| AI[siem-ai on owner's computer]
  Host[VM] -->|Encrypted| Object[Object Storage]
```
Only the static demo and the WireGuard port are public. Port 80 is opened only if certificate handling needs it. Block container access to the instance metadata service. Document console access for recovery.

## Backup and rebuild
- Back up PostgreSQL and OpenSearch at least daily, to meet the 24-hour RPO.
- Encrypt before upload. The private key is outside the VM and Git.
- Check that backup volume fits in 20 GB with the chosen rotation.
- Rebuild on an empty host from code, images, secrets and backup within the 4-hour RTO target.
- Pass this test **before** the first deployment, then repeat it on a schedule.

## Deployment checklist
1. Approved ADRs and no secret in the public repository.
2. Native ARM64 results reviewed.
3. Backup and rebuild test passed.
4. Free-tier entitlement and region capacity checked in the Console.
5. Terraform plan reviewed: no paid resource, expected ports only.
6. Budget alert configured. An alert does not stop spending; staying on Always Free resources does.
7. Owner approves the apply.
8. External port check, health check and first off-instance backup verified.

Keep Terraform state and plans out of Git, and restrict access to them.
