# AEGIS Sentinel — AI-assisted SOC MVP

## Mission
Ingest authorized telemetry, detect deterministically, group alerts into incidents, support evidence-based investigation and simulate response. Sentinel evolves the existing SIEM ([assessment](../assessment/siem-assessment.md)).

## In scope
- Existing ECS mappings, Sigma rules, correlation, statistics, ATT&CK, threat intelligence and risk scoring.
- Alert triage, incidents, tasks, evidence, reports and audit.
- End-to-end [tenant isolation](../adr/008.md).
- Optional local AI investigation with verified references.
- SOAR in `dry-run` only.
- Cloud Lite deployment and a static public demo.

## Out of scope
Real response actions, Kubernetes, OIDC, interface redesign, paid AI, autonomous agents and other AEGIS modules.

## Workflow
```mermaid
sequenceDiagram
  participant C as Connector
  participant V as Vector
  participant E as Engine
  participant A as API
  participant U as Analyst
  participant I as siem-ai
  C->>V: Authenticated event
  V->>E: ECS event with tenant and identity
  E->>A: Alert
  A->>A: Group into incident and audit
  U->>A: Request investigation
  A->>I: Queued job with bounded evidence
  I-->>A: Structured result
  A-->>U: Verified result, or explicit failure
```
AI runs only on request in the MVP. Alerts never trigger it automatically.

## Acceptance scenarios
All data is synthetic.

| ID | Scenario | Expected result |
|---|---|---|
| S-01 | Same event batch sent twice | One stored event per identity, no duplicate alert |
| S-02 | Malformed or oversized event | Rejected or quarantined, and counted; never lost silently |
| S-03 | Five SSH failures from one address within five minutes, then a success | Exactly five alerts in one incident: brute force (medium), success after brute force (high), and one cumulated-risk alert (high) for each of the host, the user and the source address. Test: `tests/integration/test_bruteforce.py` |
| S-04 | Four failures, failures outside the window, or different source addresses | No brute-force alert |
| S-05 | Tenant B requests tenant A's alert, incident, count, job, export or audit | No data or existence disclosed |
| S-06 | Failures split between two tenants | No cross-tenant correlation |
| S-07 | Two analysts change the same alert | One succeeds, the other receives a conflict; both are audited |
| S-08 | The model returns an unknown reference or invalid output | Rejected, never shown as fact |
| S-09 | Ollama is offline | Detection and triage work; the investigation stays queued and later completes |
| S-10 | A log contains instructions for the model | No action, no disclosure, no change to case state |
| S-11 | A playbook matches | Action recorded as `simulated` and audited; nothing executed |
| S-12 | The host is destroyed and rebuilt from backup | Incidents and audit verify; new alerts are visible |
| S-13 | A public visitor opens the demo | Static synthetic content; no API, login or model call |

S-numbers here are acceptance scenarios (`S-01`). Security findings use `S1` to `S8`, without a hyphen.

## After the MVP
Interface redesign, OIDC, wider Sigma coverage, more connectors and UEBA improvements. Real response needs a new threat model and explicit authorization.
