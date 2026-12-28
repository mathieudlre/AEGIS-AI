# Testing and benchmark plan

| Layer | Tests |
|---|---|
| Unit | normalizer schema, deterministic rule, fingerprint, routing, state transitions, policy checks, structured output validation |
| Integration | real test PostgreSQL; migrations, outbox atomicity, duplicate/retry, concurrent worker, cross-tenant object/query/job/export |
| API contract | schemas, auth failures, cursor limits, idempotency conflict, input cap/error shape |
| End-to-end | synthetic fixture → alert → incident → fake triage → approval record → report; visitor read-only |
| Security | access matrix, CSRF, token revocation, injection-like log, invalid evidence ID, secret redaction, dependency checks |
| Resilience | provider outage, DB unavailable, worker crash/lease recovery, storage guard, restore on isolated DB |
| AI evaluation | labeled benign/suspicious/ambiguous, unknown IDs, insufficient evidence, prompt injection, timeout, token cap |

## Benchmark method
Freeze dataset seed, version and timestamp window; use labeled positives/negatives and separate tuning from evaluation cases. Record hardware shape, container limits, software versions, rules, model and prompt versions, request concurrency and time window. Repeat trials and report p50/p95 and failures; no invented performance results.

| Metric | Measurement |
|---|---|
| Ingestion throughput | accepted unique events / elapsed seconds under fixed concurrency |
| Detection latency | persisted alert timestamp minus last required event received timestamp |
| Precision/recall | TP/(TP+FP), TP/(TP+FN); include counts and undefined denominators |
| AI supported claims | evidence-supported reviewed claims / all claims; include rubric |
| Abstention | appropriate abstentions on insufficient cases / insufficient cases |
| MTTD / MTTR | detection from known simulated start; resolution from opened incident; report definitions and exclusions |
| AI latency/cost | run duration, input/output tokens, estimated provider-specific price |
| Resource | peak resident memory, CPU, DB size, queue backlog |
| Restore | actual backup timestamp loss and restoration duration |

Initial experimental local goals: 10 events/second sustained with no lost accepted events, detector p95 under 5s on fixture, fake-provider workflow p95 under 3s, optional provider under configured timeout. Set meaningful targets after baseline. Do not claim 99.9% availability on a single VM or a specific detection coverage without tests.

Maintain benchmark report in `docs/quality/results/` after implementation; include raw sanitized measurements, failures and limitations.
