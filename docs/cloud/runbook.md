# Operations runbook — draft

## Health and indicators
Track HTTP errors/latency, readiness, DB connections, disk use, memory, worker queue age, failure and retry counts, ingestion rejects, provider budget consumption. Avoid tenant-sensitive content in metrics labels. Initial alert levels: disk 75% warning / 85% critical, sustained readiness failure, queue lag above five minutes, repeated dead-letter events, spend at 80% of cap; tune with data.

## Incident handling
Confirm symptom and affected scope, pause ingestion or optional AI if resource/budget risk, preserve evidence and logs, notify owner, investigate changes, recover via reviewed procedure and record incident. Never automatically delete evidence or change external systems.

## Backup & rollback
Use encrypted database backups, secured target, rotation, restore verification and documented recovery point/time measurements. Proposed lab goal RPO 24h / RTO 4h; not guaranteed. Before migration, validate compatibility and create backup. Deploy previous known-good image only if schema remains compatible; otherwise use approved restoration/fix-forward plan. Keep immutable image digest and migration revision per release. Do not run destructive commands or cloud changes without approval.

## Demo safeguards
Synthetic data only, read-only visitor role, no provider calls, no direct connector tokens visible, rate limited endpoints, reset demo fixtures through internal authorized job. Public exposure reviewed manually.
