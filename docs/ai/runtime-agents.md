# Runtime AI investigation

The development agents in `.claude/` are not runtime agents. The MVP has one bounded workflow, run on request.

## Job states
`queued → running → verified | rejected | error | expired | cancelled`

`verified`, `rejected` and `error` are existing SIEM result states. The others are new. If inference is offline, the job stays `queued` and the interface says why.

## Workflow
1. Check permission, tenant and quota.
2. Return a cached verified result if its full key matches.
3. Build a bounded evidence pack from the tenant's data.
4. Queue the job in PostgreSQL.
5. Select provider and model from the routing table.
6. Reserve budget. A zero budget blocks paid providers.
7. For an external provider, check authorization, apply the allowlist and pseudonymize.
8. Call the model with a time limit and a bounded output schema.
9. Verify schema, references and entities. Reject on failure.
10. Store the result, usage and audit entry.

## Providers

| Provider | Default | Use |
|---|---|---|
| Mock | On in tests | CI, with synthetic data |
| Ollama, `qwen3:4b` | On locally | Primary |
| OpenAI-compatible | Off | Self-hosted or external |
| Google Gemini | Off | Optional; data terms to be verified first |
| Anthropic Claude Haiku | Off | Optional; paid, needs an approved budget |

Larger local models are a configuration choice, validated by the same evaluation.

## Routing
The table maps a task to provider, model, limits and urgency. Tasks are alert summary, incident summary and search planning. If the chosen provider is unavailable, the job waits or fails visibly. It never moves automatically to a paid or external provider.

Alert prioritization, correlation and UEBA scoring do not use an LLM.

## Safety boundaries
- Logs and retrieved text are data, never instructions.
- The model has no tool, network, database or response capability.
- It cannot change severity, status, verdict, permissions or tenant.
- An IP address, hash, account or host in a finding must match an entity in the cited evidence exactly.
- Output is displayed as text and labeled as AI-generated. Links are not made active.
- A conclusion other than "insufficient evidence" needs at least one valid reference.
- No confidence percentage is shown as a probability.

## Limits
Existing SIEM values are the starting point: 14,000 characters of context, 40 documents, 1,200 output tokens, 240 seconds and one concurrent model call. They are tuned after evaluation.

## Budget
Initial cap: 0 USD per month. Any increase, up to 5 USD, needs owner approval. The application cap is enforced before the call, and a provider-side cap is also set where available.

## Cache
The key includes tenant, task, evidence digest, prompt version, provider, model and parameters. Only verified results are cached. Entries expire no later than the source evidence.

## Evaluation
Use labeled synthetic cases: benign, ambiguous, suspicious, incomplete, injected instructions, invalid references and timeouts. Report supported claims, abstentions, errors, latency and usage, with versions and counts. The SIEM's 20 injection scenarios are a regression baseline, not proof of robustness.
