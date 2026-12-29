# Data model and event contract

This is the target model. It extends the SIEM's existing PostgreSQL tables with tenant scope.

## Logical relationships
```mermaid
erDiagram
  TENANT ||--o{ MEMBERSHIP : owns
  USER ||--o{ MEMBERSHIP : has
  USER ||--o{ SESSION : opens
  MEMBERSHIP ||--o{ API_TOKEN : holds
  TENANT ||--o{ CONNECTOR : owns
  TENANT ||--o{ ALERT_STATE : owns
  TENANT ||--o{ INCIDENT : owns
  INCIDENT ||--o{ INCIDENT_ALERT : groups
  ALERT_STATE ||--o{ INCIDENT_ALERT : belongs
  INCIDENT ||--o{ INCIDENT_EVENT : timeline
  INCIDENT ||--o{ INCIDENT_TASK : has
  INCIDENT ||--o{ EVIDENCE : preserves
  TENANT ||--o{ AI_JOB : queues
  AI_JOB ||--o| AI_ANALYSIS : produces
  TENANT ||--o{ AUDIT_LOG : records
```

## PostgreSQL tables

| Table | Origin | Key points |
|---|---|---|
| `tenant`, `membership` | New (006 lot A) | One or more roles per membership; tenant ID and slug are immutable |
| `app_user` | New (006 lot A) | One account and login name per person across the platform; Argon2id hash; optional external issuer and subject for later OIDC; disabled, never deleted |
| `api_token` | New (006 lot A) | SHA-256 digest only; one tenant and one member per token; revoked, never deleted |
| `account_event` | New (006 lot A) | Append-only trace of account changes: date, command, account, new roles, declared operator; no secret |
| `connector` | New | Connector credential stored as a digest |
| `session` | New | Session token digest |
| `alert_state` | Existing | Status, verdict, assignee, optimistic version |
| `incident`, `incident_alert`, `incident_event`, `incident_task` | Existing | Eight existing states preserved |
| `evidence` | Existing, changed | Content copied when an event is linked, with SHA-256 |
| `ai_job`, `ai_cache`, `ai_usage` | New | Queue state, tenant-scoped cache, reserved and actual usage |
| `ai_analysis` | Existing | Provider, model, prompt version, evidence IDs, verified result |
| `audit_log`, `audit_segment` | Existing, new | Hash chain per tenant; signed summary of each archived segment |

Every tenant-owned table has `tenant_id` in its primary, unique and foreign keys, with row-level security enabled and forced ([ADR-008](../adr/008.md)).

SOAR action records stay in OpenSearch for the MVP, with tenant scope.

## Events
Events follow [ECS 8.17](../adr/006.md). The server sets tenant, connector, ingestion time and [event identity](../adr/012.md). Submitted values for these fields are overwritten.

`contracts/event.schema.json` and `lab/fixtures/events.json` describe the superseded starter schema. They are not the target contract and are replaced in AEGIS-007.

Remove credentials and tokens at ingestion. Keep account names and addresses, because correlation needs them. Pseudonymize them before any external provider.

## Incident states
Preserve the SIEM lifecycle: `open`, `triage`, `investigating`, `containment`, `eradication`, `recovery`, `post_incident`, `closed`. Closing requires a resolution. A verdict (`true_positive`, `false_positive`, `benign`) belongs to the alert.

## Retention

| Data | Period | Start |
|---|---|---|
| Events | 14 days | Ingestion |
| Alerts | 90 days | Detection |
| Incidents and their evidence | 90 days | Closure |
| AI investigations linked to an incident | 90 days | Closure of the incident |
| AI analyses without an incident | 90 days | Creation |
| Audit | 180 days | Record creation; purge only after verified archival and authorization |

- **Open incidents:** linked alerts and evidence are never purged. Event content is copied to PostgreSQL, because OpenSearch retention deletes whole indices.
- **Reopened incidents:** the 90-day period restarts at the next closure.
- **Append-only tables:** application roles still cannot update or delete. A separate retention role purges expired rows, and each run is audited.
- **Audit chain:** each segment is archived and verified, then deleted under explicit authorization at the end of its period. Its signed summary is preserved: first and last sequence, record count and final hash. The next segment links to that hash, so the remaining journal stays verifiable.
- **Backups:** they expire on their own schedule, so deleted data can remain in backups until then.

These periods are owner decisions, not a legal compliance claim.
