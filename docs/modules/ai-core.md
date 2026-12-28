# AEGIS AI Core

AI Core evolves the existing `siem-ai` Python service. It is an optional capability, separate from Claude Code. The decision is in [ADR-004](../adr/004.md).

## Reused from the SIEM
- Provider callable, with Ollama and OpenAI-compatible implementations.
- Fixed prompts with escaped, delimited data.
- Evidence packs built by `siem-api`; the model has no tools.
- Schema, citation and entity checks.
- Reversible pseudonymization and analysis records.
- UEBA with PyOD ECOD, publishing signals that rules evaluate.

## Interfaces to add

| Interface | Responsibility |
|---|---|
| Provider adapter | Model call, timeout, usage and health |
| Router | Task to provider and model, from configuration |
| Budget | Reservation before the call, reconciliation after |
| Cache | Tenant-scoped reuse of verified results |
| Queue | Durable jobs, retries, expiry |
| Transfer policy | Authorization and field allowlist for external providers |

## Sequence
1. AEGIS-011: providers, routing, budget and privacy.
2. AEGIS-012: queue, cache and degraded mode.
3. AEGIS-013: evaluation.
4. AEGIS-017: remote private inference.

Multi-agent workflows are considered only if they beat the single workflow on the same evaluation. See the [runtime specification](../ai/runtime-agents.md).
