# AEGIS-006 — Accounts in PostgreSQL (lot A)

AEGIS-006 is delivered in three pull requests. Lot A moves accounts, roles and API
tokens from the users file to PostgreSQL. Lot B adds `tenant_id` to the existing
tables. Lot C adds the backup role and forced row-level security. **Lot A alone
does not isolate tenants.** It runs with the single default tenant, and no command
creates a second one.

## Behavior

- `siem-api` reads the account, membership and roles on every request. A disabled
  account, a revoked token, changed roles or a suspended tenant take effect on the
  next request. If PostgreSQL is unavailable, authentication returns 503.
- Browser sessions stay in the memory of `siem-api` for up to 8 hours. A password
  change does not close them. Restart `siem-api` to close every session. Stored
  sessions belong to AEGIS-010.
- Each route requires one permission. The role table is fixed in
  `siem-auth/src/access.rs`; see [roles](../security/controls.md#roles).
- `/api/whoami` returns `name`, `roles` and `permissions`. The former `role` field
  is removed.
- Login names are unique across the platform and are never reused. Accounts are
  disabled, not deleted, because audit records store the actor by name.

## Database roles

| Role | Rights on accounts |
|---|---|
| `siem_migrate` | Owns the tables; applies migrations and the one-time import |
| `siem_api` | Reads accounts, memberships and tokens; cannot change them |
| `siem_identity` | Creates accounts, memberships and tokens; changes passwords, roles and state. Adds to the account trace. Cannot read password hashes, token digests or the trace. No deletion, no `platform_admin`, no access to alerts, incidents or audit |

The `siem_identity` secret is mounted in the one-shot `siem-account` service, and
in `postgres` to create the role. No permanent application service receives it.

## Account commands

```sh
docker compose run --rm siem-account add alice analyst,reviewer --token --by bob
docker compose run --rm siem-account password alice --by bob
docker compose run --rm siem-account roles alice viewer --by bob
docker compose run --rm siem-account token alice --by bob
docker compose run --rm siem-account revoke-tokens alice --by bob
docker compose run --rm siem-account disable alice --by bob
docker compose run --rm siem-account enable alice --by bob
docker compose run --rm siem-account list
```

The password is asked without echo, or read from the first line of standard input
with `run -T`. It is never an argument. A new token is printed once on standard
output; only its SHA-256 digest is stored. `token` revokes the previous one.
These commands replace `siemctl user`.

## Trace of account changes

Every command except `list` needs `--by OPERATOR` as its last option. The change and
its row in `account_event` are one transaction: if the trace cannot be written, nothing
changes. A row holds the date set by the database, the command, the account, the new
roles for `import`, `add` and `roles`, and the operator. It never holds a password, hash,
token or digest. `add --token` writes two rows. The import writes one row per account,
without an operator. Refused commands leave no row. Changes made before migration
`20261229000003` are not in the trace.

To read it:

```sh
docker compose exec postgres psql -U postgres -d siem -c \
  "SELECT e.at, e.operator, e.command, u.name, e.roles
   FROM account_event e JOIN app_user u ON u.id = e.user_id ORDER BY e.id"
```

Limits until the platform audit of AEGIS-009:

- The operator name is declared by the person running the command. It is not verified.
- Triggers refuse updates, deletions and truncation. `siem_identity` can only add rows.
  The table owner and the PostgreSQL administrator can still remove the triggers.
- The trace has no hash chain. SQL run directly as `siem_identity` is not traced.

## Upgrade

1. Back up PostgreSQL. Set a separate `PG_IDENTITY_PASSWORD`
   (`scripts/init_env.ps1` generates it).
2. A new volume creates the role by itself. On an existing volume, recreate
   `postgres` with the new secret, then create the role before the migration:

   ```sh
   docker compose up -d --wait postgres
   docker compose exec -T postgres sh /docker-entrypoint-initdb.d/01-comptes.sh --identity-only
   ```

   The command can be repeated. It never changes the password of an existing role.
   Without the role, the migration stops and changes nothing.
3. Import the former `secrets/siem-users.yml` once. The migrations run first:

   ```sh
   docker compose run --rm siem-account-import
   ```

   Password hashes and token digests are copied unchanged, so passwords and tokens
   still work. The import is one transaction. If any login name already exists, it
   imports nothing. The log shows counts only.
4. Start the services, check `siem-account list` and one login. Once the
   upgrade is accepted, delete `secrets/siem-users.yml`: it still contains password
   hashes.

| Former role | New roles |
|---|---|
| `viewer` | `viewer` |
| `analyst` | `analyst` |
| `responder` | `analyst`, `reviewer` |
| `admin` | `analyst`, `tenant_admin`, `auditor` |

**Former administrators can no longer approve actions** unless `reviewer` is
granted. `platform_admin` is never granted by the import or by `siem-account`.

## Rollback

Export `account_event` first if you need it: the rollback deletes the trace. Keep the
users file until the upgrade is accepted. Changes made with
`siem-account` are not written back to it. Stop `siem-api`, then run as
`siem_migrate`, in one transaction:

```sql
DROP TABLE account_event, api_token, membership, app_user, tenant;
DROP FUNCTION tenant_immutable();
DROP FUNCTION account_event_append_only();
DELETE FROM _sqlx_migrations WHERE version IN (20261229000002, 20261229000003);
```

Then start the previous version, which reads the users file. No other table is
changed by lot A. The in-place restore script refuses backups made before
migration `20261229000003`, because tables would remain without their migration record.
