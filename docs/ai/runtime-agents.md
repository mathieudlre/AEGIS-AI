# Runtime AI investigation

Development agents under .claude are not the runtime agents. Start with one bounded workflow; multi-agent specialization is an experiment, not a requirement for MVP.

## Workflow states
queued → collecting → triaging → verifying → completed | abstained | failed.
Worker reserves budget and obtains immutable incident/evidence snapshot. Redact fields, call configured provider with timeout, decode typed JSON against contracts/triage.schema.json, validate every evidence ID against scoped snapshot, persist versioned result. Non-benign conclusions without evidence IDs must abstain. No model confidence as calibrated probability. Deterministic validation is always required even with a reviewer model.

| Role | Input | Output | Permissions / stage |
|---|---|---|---|
| Triage | sanitized event/alert pack | disposition, severity, rationale, evidence IDs | read-only, MVP |
| Evidence reviewer | triage and same evidence | verified IDs, unsupported claims | deterministic MVP; optional LLM reviewer later |
| Investigation | approved case references | hypotheses and bounded follow-up requests | read-only tools, later |
| Threat intel | tenant-bound IOC references | sourced reputation and freshness | approved connector, later |
| Response | verified case summary | simulation proposal | no execute, later refinements |
| Report | approved case facts | evidence-linked report | read-only, initial template first |

## Prompt boundary
System instructions specify task and permitted tools. Untrusted log text and knowledge snippets are explicitly data. Structured output validated independently. Model cannot grant permissions or call OCI. No secrets passed; avoid raw logs. Every tool request must enforce actor, tenant, incident and field allowlist at runtime. Reject unknown tool names and excessive arguments.

## Budget proposal (adjust in owner decisions)
One triage call per unique incident revision; concurrency 1; input max 8k tokens, output max 1k tokens, hard timeout 30s, at most one retry for transient failures; configured daily token and monetary cap with pre-reservation. If no provider budget configured, fake provider only. Record usage/cost estimate and model version, never expose API keys. Public demo uses precomputed results. Cost limits must be enforced by app, and provider account limits where available.

## Retrieval
Only owner-approved docs and licensed sources. Chunk metadata includes source ID, timestamp/version, permission scope and digest. Filter at query and retrieval; do not allow tenant leakage via embeddings. Cite source IDs and passage positions; distinguish reference knowledge from case facts. PostgreSQL full-text initially, pgvector only if justified.

## Evaluation
Use synthetic labeled cases: benign, ambiguous, suspicious, incomplete evidence, injected instructions, invalid IDs, timeout. Compare rule-only baseline, single model and optional multi-step workflow on same test dataset and same rubric. Track supported claim ratio, abstention correctness, false positives/negatives, p50/p95 latency, token usage, run failure and cost. No live containment based solely on model output.
