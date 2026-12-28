# AEGIS AI Core

Shared runtime capability, not a second application and not Claude Code itself.

## Interfaces
- `ModelProvider.generate(request) -> StructuredResult`: translates to configured vendor API, enforces timeout/token ceiling, records model identifier and request ID.
- `EvidenceReader.read(tenant_context, incident_id, allowed_ids)`: typed, read-only, scoped; no arbitrary database or shell.
- `KnowledgeSearch.search(tenant_context, query, max_results)`: returns approved snippets with source IDs/version.
- `Policy.check(action, actor, scope, state)`: deterministic server-side authorization; no model-based approval.
- `Workflow.run(incident_id, limits)`: queue-backed state machine, bounded retries, explicit failures, audit record.

## Release sequence
1. Fake provider fixture and schema validation.
2. Read-only evidence pack and deterministic baseline.
3. One triage agent with cited conclusions.
4. Independent evidence-checking step (validate IDs deterministically; optional reviewer model).
5. Approved retrieval collection with provenance; no unreviewed web scraping.
6. Compare multi-agent workflow against single agent; keep extra agents only when measured benefit exceeds latency/cost.

See [runtime agent specification](../ai/runtime-agents.md) and [threat model](../security/threat-model.md).
