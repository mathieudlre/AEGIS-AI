# AEGIS Sentinel — Autonomous SOC MVP

## Mission
Provide the smallest complete SOC workflow: ingest synthetic or authorized telemetry, normalize, apply deterministic detection, create alert and incident, investigate with evidence, propose simulated remediation, and report findings.

## In scope
- HTTPS authenticated ingestion connector for a small JSON event schema; limits size/rate/batch.
- Initial Linux authentication synthetic fixture and a generic application authentication fixture. Later Wazuh/Sysmon/Suricata adapters with explicit mappings.
- PostgreSQL event search with tenant/time/type filters and pagination.
- Rule registry with version, severity, predicate, time window, key and enabled status.
- Start with one lab rule: multiple failed sign-ins followed by a successful sign-in on the same account/asset within a configured window. Alert is suspicion, not proof.
- Deterministic deduplication per rule version, source/tenant and window; preserve evidence; record late-arrival limitation.
- Incident creation and status lifecycle; evidence timeline; investigator notes.
- Optional bounded AI workflow: triage and evidence review, no execution.
- Simulation-only response proposal with approvals and immutable audit history; preview action impact.
- Export incident report with evidence references, uncertainty and model/rule versions.

## Workflow
```mermaid
sequenceDiagram
    participant F as Synthetic fixture
    participant A as Ingestion API
    participant DB as PostgreSQL
    participant D as Rule worker
    participant I as Incident service
    participant AI as AI workflow
    participant U as Analyst
    F->>A: Authenticated batch
    A->>DB: Validated events and outbox
    DB-->>D: Durable job
    D->>DB: Evaluate and store alert and evidence
    D->>I: Create or correlate incident
    I->>AI: Bounded incident snapshot
    AI->>I: Validated triage or abstention
    U->>I: Review evidence and proposal
    I->>DB: Record decision and audit
```

## Acceptance scenarios

| ID | Given | When | Then |
|---|---|---|---|
| S-01 | Valid connector and fixture | Batch sent twice | Exactly one persisted event per source event key |
| S-02 | Invalid payload / oversized batch | Submitted | Rejected predictably without silent partial success |
| S-03 | Normal fixture and suspicious fixture | Detection runs | Expected positive only; linked immutable event IDs; matched rule version |
| S-04 | Existing incident | Analyst transitions state | Actor, previous/new state, timestamp retained |
| S-05 | Tenant A and B fixtures | A requests B alert, event, incident or job | Denied with no data or counts leakage |
| S-06 | Model returns invented IDs or unparseable text | Triage runs | Mark failed or abstained; never create fake evidence |
| S-07 | Model provider unavailable | Investigation requested | Deterministic SOC remains available; retry bounded |
| S-08 | Malicious text in log fixture | AI processes it | Does not follow instruction, expose secrets or invoke arbitrary actions |
| S-09 | Proposal pending | Unauthorized or stale approval attempted | No transition/execution; denial audited |
| S-10 | Demo user | Opens UI | Read-only synthetic incident experience; no real actions |

## Incident states
`open → investigating → resolved → closed`; analyst may reopen a resolved/closed incident with reason. A false-positive classification is a separate disposition, not deletion. All transitions are authorized and recorded.

## Beyond MVP
Add richer correlation and Sigma compatibility only after mapping and validating fields; UEBA with labeled datasets, XDR/NDR connectors, threat hunting, CTI, evidence graph and more response simulations. External response integrations require a new threat model, explicit asset authorization, simulation, rollback and scoped credentials.
