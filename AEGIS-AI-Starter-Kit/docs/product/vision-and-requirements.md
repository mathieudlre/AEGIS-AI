# Product vision & requirements (PRD)

## Problem and audience
Small security teams have disconnected telemetry, duplicated triage and difficulty proving why an incident was prioritized. AEGIS centralizes evidence and enables defensible automation. The initial customer is a single organization or a lab analyst; SaaS tenancy and commercial demand are future validation questions.

## Users

| Persona | Need |
|---|---|
| Security analyst | Search alerts, investigate evidence and build cases |
| SOC lead | Prioritize incidents, review decisions and measure performance |
| Platform administrator | Manage identities, connectors and policy |
| Auditor | Read evidence, approvals and audit trail without modifying them |
| Demo visitor | Explore sanitized synthetic events, with no operational rights |

## Product requirements

| ID | Requirement | Acceptance |
|---|---|---|
| P-01 | Authenticated operations with tenant scope | Unauthorized and cross-tenant access fails; tests include object IDs, jobs and searches |
| P-02 | Normalize and retain structured telemetry | Versioned schema, source provenance, deduplication, explicit parse errors |
| P-03 | Detect and correlate suspicious events without AI | Synthetic fixture creates expected alert with linked event IDs |
| P-04 | Track incident state and evidence | State transition history and actor recorded transactionally |
| P-05 | Evidence-backed AI triage | Typed output, verified evidence IDs, abstention and provider timeout handling |
| P-06 | Propose safe response | No production state change; proposal includes scope, reason, expiry and reviewer |
| P-07 | Analyst-visible results | Alert list, incident detail, timeline, audit and export |
| P-08 | Reproducible deployment | Documented local setup and reviewed OCI plan, restore tested |
| P-09 | Extend modules without disrupting core | Explicit module contracts, ADR for breaking changes |

## Success measures
Demonstrate the end-to-end Sentinel scenario using deterministic synthetic logs, repeatable test cases and actual measurements of precision, latency, throughput, memory usage and AI cost. A functional local release precedes a publicly accessible, read-only demonstration.

## Non-goals for MVP
No external penetration testing, no publicly exposed honeypots, no autonomous containment of live machines, no enterprise or regulatory certification claim, no production ingestion of personal/client data, no multi-cloud or Kubernetes, no mandatory local LLM. No training a foundation model.

## Business model hypotheses (later)
Community self-hosted, hosted Pro, and MSSP deployment are hypotheses. Validate adoption, cost and legal obligations before commercial claims.

## Priority
P0: core identity and audit, Sentinel event-to-incident pipeline, AI triage as an optional final enhancement. P1: CTI, OCI posture inventory, reproducible deployment. Later: other modules and advanced autonomy.
