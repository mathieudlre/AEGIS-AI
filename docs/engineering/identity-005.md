# AEGIS-005 — Identity and recovery

The engine uses the default tenant from siem-core and the NATS subscription
subject. A field supplied in a message cannot select the tenant. CloudTrail and
M365 connectors use a valid source UUID. Other events use the SHA-256 digest of
the content before truncation. The JetStream sequence number is used for
tracking. The first version received is authoritative. Variants of the same UUID
are discarded and counted once per digest in `siem_identity_collisions_total`.

Receipts and collisions contain digests. Correlation state and the batch of
alerts awaiting delivery may contain event data. They are included in PostgreSQL
backups, even after delivery succeeds. **The owner approved this content being
included in backups retained for 14 days.** No receipt purge or retention change
is planned. Monitor table growth and the cost of each snapshot.

## Replay and delivery errors

An identical replay through `siemctl replay` preserves the event identity. To
simulate new CloudTrail occurrences, the lab assigns a new UUID to each record.
Monitor `SiemCollisionIdentite` if a source reuses a UUID with different content.

OpenSearch can reject one document while accepting its neighbors. Recognized
per-document mapping or format errors are sent to `dlq.alerts`. An HTTP 413
causes the batch to be split until oversized documents are isolated. The engine
waits for a JetStream acknowledgement for every alert, including alerts sent to
the DLQ. Only indexed alerts are published to `alerts.>`. Authorization errors,
unknown statuses, inconsistent responses, and transport failures suspend
consumption and keep the batch pending.

`SiemAlerteRejetee` reports that a document was quarantined. The existing DLQ
stream retains the delivered document with its ID and HTTP status in a header,
under its existing limits (7 days and 256 MiB by default). Restrict access as for
raw events. Inspect the mapping and document before controlled reindexing with
the same ID and the detection-date index. Replaying the event will be
deduplicated. Notifications for documents in the DLQ are not retried
automatically. The engine compares the JSON payload and headers with the limit
advertised by NATS (1 MiB by default). When the limit is exceeded, `alerts.*`
and `dlq.alerts` receive a reduced version with the same ID, rule, level,
`nats_truncated` tag, `siem.truncated=true`, and the original JSON size in
`siem.original_bytes`. Source and destination IP addresses and ports remain
intact. Host name and rule title are each limited to 256 characters. Verify the
full host name before approving host isolation.

The reduced version keeps the account name if it is at most 256 characters,
without truncating it. A longer name is omitted to avoid targeting an account
with a truncated name. `user.id` and `user.target` are always omitted, so the
target account cannot be confused with the source account. The host OS, process,
enrichments, correlation details, risk factors, selections, and optional rule
metadata are also omitted. The original message and tags are replaced.
`siem.source_event` is `null`, while `siem.source_event_id` remains unchanged.

OpenSearch always receives the full document. If it rejects a reduced alert,
the DLQ therefore contains **no full copy** and the pending batch is cleared
after delivery. Reconstruction requires the source data to remain available. If
even the reduced version does not fit, or NATS is unavailable, delivery remains
pending and `siem_output_errors_total{output="nats"}` increases.

## Upgrade

1. Pause producers, drain pending messages, and back up the database, streams,
   and KV together. Previously acknowledged events have no receipt. A historical
   replay may create alerts with the new IDs.
2. Stop the previous engine. Set a separate `PG_ENGINE_PASSWORD` secret. On a
   new volume, initialization creates the role. On an existing volume, start
   PostgreSQL with the new mount and run the following command from the approved
   Compose project before applying migrations.

   ```sh
   docker compose exec -T postgres sh /docker-entrypoint-initdb.d/01-comptes.sh --engine-only
   ```

3. Verify the existing role's permissions and secret. The command does not
   change an existing password. Apply migrations through siem-api-migrate, then
   apply the index template and NATS permissions, including `dlq.alerts`. Start
   one engine and Vector. Verify receipts and delivery before resuming input.
4. If PostgreSQL is unavailable or the commit outcome is uncertain, the engine
   stops. On restart, it loads the latest committed snapshot and delivers
   pending alerts before reading messages. KV is used for the initial
   transition. After validation, PostgreSQL is authoritative.

## Rollback

Pause input and wait until `engine_checkpoint.pending IS NULL` and all
acknowledgements are complete. If an outage occurs, keep the batch and restore
outputs before rolling back. Stop writers. Restore compatible engine, Vector,
and API versions with the coordinated cutover backup, after agreeing on
possible data loss. Test on a copy first. Never clear receipts independently of
the windows. In-place restore rejects backups made before 005. Returning to
those versions requires their own restore procedure. Reconcile OpenSearch and
notifications as well.

## Integration limits to verify

- Syslog lines that are indistinguishable at the collector remain
  indistinguishable, particularly at second resolution in RFC 3164.
  `siem.syslog_timestamp_present` indicates whether Vector supplied a timestamp
  to the transform, including a synthesized timestamp. If it is missing, use
  the nginx log time if available, otherwise the receive time. Two receptions
  can then produce two IDs. Replaying the already-normalized NATS message keeps
  its digest. An older truncated line without a full digest goes to the DLQ.
- OpenSearch reuses the same index and ID during recovery. A NATS republish
  outside the deduplication window may be received twice downstream. Consumers
  must retain the alert ID.
- The recovery scenario is limited to the disposable CI stack. It disconnects
  OpenSearch, waits for the committed batch, stops the engine, recreates EVENTS,
  then verifies recovery with the same ID and receipts. It then disconnects
  PostgreSQL and checks that the message is handled after reconnection.
  Ingestion tests cover replay without a deduplication header and a repeated
  collision. Scenarios S-03 and S-04 verify correlation thresholds. Use
  synthetic data only.
