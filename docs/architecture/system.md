# System architecture — target

This describes the target. The SIEM is imported unchanged, and tenant isolation does not exist yet. Decisions are in the [ADRs](../adr/index.md).

## Context (C4 level 1)
```mermaid
flowchart LR
  Analyst -->|VPN and HTTPS| AEGIS[AEGIS Sentinel]
  Visitor[Demo visitor] -->|HTTPS| Demo[Static demo]
  Sources[Authorized log connectors] -->|Authenticated events| AEGIS
  AEGIS -->|mTLS over VPN| AI[Local AI on the owner's computer]
  AEGIS -->|Encrypted backup| Backup[Off-instance storage]
  AEGIS -.->|Disabled by default| Ext[External LLM or threat intelligence]
```

## Containers (C4 level 2)
```mermaid
flowchart TB
  subgraph OCI[OCI Cloud Lite]
    Caddy[Caddy: static demo and analyst proxy]
    V[Vector] --> N[(NATS JetStream)]
    V --> O[(OpenSearch)]
    N --> E[siem-engine]
    E --> O
    E --> N
    N --> API[siem-api] --> P[(PostgreSQL)]
    Caddy -->|VPN interface only| API
    API --> O
    N --> S[siem-soar: dry-run]
    N --> T[siem-notify]
  end
  subgraph PC[Owner's computer]
    AI[siem-ai assistant] --> L[Ollama]
    Lab[Isolated lab]
  end
  API -->|WireGuard and mTLS| AI
```

The lab has no connection to OCI. It uses a separate local stack.

## Components

| Component | Responsibility | Language |
|---|---|---|
| Vector | Collection, ECS mapping, event identity | VRL configuration |
| `siem-engine` | Sigma, correlation, statistics, ATT&CK, threat intelligence, risk | Rust |
| `siem-api` | Authentication, triage, incidents, evidence, search, audit, AI job queue, web interface | Rust |
| `siem-soar` | Playbooks and simulated actions | Rust |
| `siem-notify` | Notifications | Rust |
| `siemctl` | Administration and replay | Rust |
| `siem-ai` | Assistant and UEBA | Python |

UEBA publishes signals as events. Only deterministic rules create alerts.

## Trust and data flow
1. A connector authenticates. The server assigns tenant and connector identity.
2. Vector maps the event to ECS and gives it a [stable identity](../adr/012.md).
3. The engine evaluates rules with tenant-scoped state and publishes alerts.
4. The API records alert state and groups alerts into incidents, in PostgreSQL.
5. An analyst requests an investigation. The API builds a bounded evidence pack and queues a job.
6. `siem-ai` returns a structured result. References and entities are verified before display.

## Public exposure in Cloud Lite

| Port | Purpose |
|---|---|
| 443/tcp | Static demo |
| 80/tcp | Only if certificate issuance or redirection needs it |
| One UDP port | WireGuard |

Everything else, including SSH, uses the VPN. An OCI console recovery path must be documented in case the VPN fails.

## Deployment profiles

| Component | Local | Cloud Lite |
|---|---|---|
| Vector, NATS, engine, API, PostgreSQL, OpenSearch | Yes | Yes |
| SOAR (`dry-run`), notifications | Yes | Yes |
| Prometheus | Yes | Yes, short retention |
| Dashboards, Grafana | Optional | Off |
| UEBA | Optional | Off by default |
| AI assistant | Yes | Remote, on the owner's computer |
| Suricata, lab targets, attacker, `lab-agent`, Mailpit | Lab profile | Never |

The Production profile is future work.

## Repository layout after import
```text
engine/        Rust workspace
ai/            Python AI service
collectors/    Vector and optional sensors
rules/         Sigma, statistical, ATT&CK, intelligence
playbooks/     SOAR playbooks
config/        Service configuration and initialization
dashboards/    OpenSearch templates and policies
deploy/        Compose profiles and Terraform
lab/           Isolated local lab
tests/         Detection, integration and tenant isolation
benchmarks/    Methods and dated results
contracts/     API and event contracts
docs/          Design, decisions and operations
```
AEGIS-002 imported the SIEM with its original paths, except its documentation, now in `docs/legacy/siem/`. Compose files move to `deploy/` in AEGIS-004. The starter folders `infrastructure/` and `labs/` merge into `deploy/` and `lab/` at that time.

## Failure behavior

| Failure | Required behavior |
|---|---|
| AI or VPN offline | Detection and triage continue; investigations stay queued and visible |
| OpenSearch unavailable | Vector buffers within its limit; alerts are not acknowledged until stored |
| PostgreSQL unavailable | Triage returns 503; alerts remain in NATS within its retention |
| NATS rebuilt | New alerts are never mistaken for old ones |
| Disk nearly full | Alert, then refuse ingestion visibly; never delete open-incident evidence |
| VM lost | Rebuild from code and off-instance backup |
| Tenant context missing | Deny the operation and record a sanitized security event |

Delivery is at least once. Stable identities make reprocessing safe; exactly-once delivery is not claimed.
