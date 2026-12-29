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

Compose profiles in `deploy/docker-compose.yml`. The exact service list of each one is checked by `scripts/ci/check_compose.py`:

| Profile | Adds | Setting to change in `.env` |
|---|---|---|
| None (core) | Collection, detection, API, PostgreSQL, OpenSearch, SOAR (`dry-run`), notifications, Prometheus | None |
| `observability` | OpenSearch Dashboards and its import, Grafana | None |
| `ai` | `siem-ai`, Ollama | `AI_URL` |
| `lab` | Victims with `lab-agent`, firewall, Suricata, attacker, Mailpit | `SMTP_URL`, to receive e-mails in Mailpit |

Known effects of an absent profile:
- Without `observability`, links to Dashboards and Grafana do not open.
- Without `lab`, the "silent network sensor" alert stays quiet, because Vector exposes no counter before the first Suricata event. If the lab stops while Vector keeps running, the alert fires after about 30 minutes until Vector restarts.
- The lab network is internal. Only `vector` and `siem-soar` join both it and the core network. From the lab, `vector` also exposes its API (8686) and metrics (9598), and `siem-soar` its metrics (9103), without authentication.
- `SOAR_AGENTS` stays set in core. Playbooks need the agent name to load; `dry-run` never calls it.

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
AEGIS-002 imported the SIEM with its original paths, except its documentation, now in `docs/legacy/siem/`. AEGIS-004 moved the Compose files to `deploy/` and merged the starter folders `infrastructure/` and `labs/` into `deploy/` and `lab/`.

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
