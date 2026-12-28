# Operations runbook — draft

Procedures are unverified until AEGIS-016 and AEGIS-019.

## Indicators

| Indicator | Initial alert |
|---|---|
| Disk use | 75 % warning, 85 % critical |
| Engine queue lag | Above 5 minutes |
| Alert write or grouping failures | Any sustained failure |
| Identity collisions | Any |
| Last successful off-instance backup | Older than 24 hours |
| Audit verification | Any failure |
| Certificate expiry | Less than 30 days |
| AI queue age | Informational; no detection impact |
| AI spending | Any amount above 0 while the cap is 0 |

Tune thresholds from measurements. Do not put tenant data in metric labels.

## Inference offline
Expected when the owner's computer is off. Confirm that detection continues and that jobs are queued. Do not switch to an external provider as a workaround.

## VM lost or reclaimed
1. Confirm the loss in the OCI Console.
2. Obtain owner approval to provision.
3. Rebuild from the approved Terraform configuration and image digests.
4. Retrieve the backup and decrypt it with the key kept off the VM.
5. Restore PostgreSQL, then OpenSearch. Start NATS empty.
6. Verify audit, tenant isolation, incident counts and a new synthetic alert.
7. Reissue certificates and rotate credentials if compromise is possible.
8. Record actual data loss and duration.

## Rollback
Deploy the previous image digest if the schema is compatible. Otherwise restore the backup made before the migration. Record image digests and migration version for each release.

## Security incident
Contain first: close the VPN route or pause ingestion. Preserve logs and evidence, notify the owner, rotate affected credentials, then recover. Never delete evidence to free space.

## Retention
A dedicated role runs the purge. Before removing audit records, confirm that the archived segment verifies, obtain authorization, and keep its signed summary. Evidence linked to an open incident is never purged.
