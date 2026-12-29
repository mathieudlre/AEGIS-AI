//! AEGIS-006 lot A: accounts, memberships and API tokens read from PostgreSQL.
//!
//! Identity is read on every request, so a disabled account, a removed membership,
//! a revoked token or a suspended tenant is refused at once. A database error is an
//! error for the caller (503), never an access.
//!
//! Until lots B and C there is one tenant: lookups are pinned to the default
//! tenant. This module never accepts a tenant from a request.

use anyhow::{Context, Result, bail};
use siem_auth::access::{MemberRole, ROLE_NAMES};
use siem_auth::users::{User, UsersFile};
use siem_core::identity::DEFAULT_TENANT_ID;
use sqlx::{PgPool, Row};

#[derive(Clone)]
pub struct Identity {
    pool: PgPool,
}

/// Active account with a membership in an active tenant. Unknown role names in the
/// row (impossible under the CHECK constraint) are dropped, which only removes rights.
fn user_from_row(r: &sqlx::postgres::PgRow) -> Result<User> {
    let roles: Vec<String> = r.try_get("roles")?;
    Ok(User {
        name: r.try_get("name")?,
        roles: roles
            .iter()
            .filter_map(|s| MemberRole::parse(s).ok())
            .collect(),
    })
}

impl Identity {
    pub fn new(pool: PgPool) -> Self {
        Identity { pool }
    }

    /// False when no account can be used yet: worth a warning at startup
    pub async fn has_accounts(&self) -> Result<bool> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM app_user WHERE disabled_at IS NULL)")
            .fetch_one(&self.pool)
            .await
            .context("account check")
    }

    /// Account by login name, with its current roles
    pub async fn find(&self, name: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT u.name, m.roles FROM app_user u \
             JOIN membership m ON m.user_id = u.id \
             JOIN tenant t ON t.id = m.tenant_id \
             WHERE u.name = $1 AND m.tenant_id = $2 \
               AND u.disabled_at IS NULL AND t.status = 'active'",
        )
        .bind(name)
        .bind(DEFAULT_TENANT_ID)
        .fetch_optional(&self.pool)
        .await
        .context("identity lookup")?;
        row.as_ref().map(user_from_row).transpose()
    }

    /// Owner of an API token, given the SHA-256 of the token (lowercase hexadecimal)
    pub async fn by_token(&self, token_sha256: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT u.name, m.roles FROM api_token k \
             JOIN membership m ON m.tenant_id = k.tenant_id AND m.user_id = k.user_id \
             JOIN app_user u ON u.id = k.user_id \
             JOIN tenant t ON t.id = k.tenant_id \
             WHERE k.token_sha256 = $1 AND k.tenant_id = $2 AND k.revoked_at IS NULL \
               AND u.disabled_at IS NULL AND t.status = 'active'",
        )
        .bind(token_sha256)
        .bind(DEFAULT_TENANT_ID)
        .fetch_optional(&self.pool)
        .await
        .context("token lookup")?;
        row.as_ref().map(user_from_row).transpose()
    }

    /// Password hash of an account that may log in; `None` for an unknown, disabled
    /// or password-less account or one without a membership
    pub async fn password_hash(&self, name: &str) -> Result<Option<String>> {
        let row = sqlx::query(
            "SELECT u.password_hash FROM app_user u \
             JOIN membership m ON m.user_id = u.id \
             JOIN tenant t ON t.id = m.tenant_id \
             WHERE u.name = $1 AND m.tenant_id = $2 \
               AND u.disabled_at IS NULL AND t.status = 'active'",
        )
        .bind(name)
        .bind(DEFAULT_TENANT_ID)
        .fetch_optional(&self.pool)
        .await
        .context("password lookup")?;
        Ok(row.and_then(|r| r.get::<Option<String>, _>("password_hash")))
    }
}

/// Comma-separated role names from the operator: known, not empty, not repeated
pub fn valid_roles(list: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for r in list.split(',') {
        let r = MemberRole::parse(r)
            .with_context(|| format!("roles: {}", ROLE_NAMES.join(", ")))?
            .as_str();
        if out.iter().any(|x| x == r) {
            bail!("role given twice: {r}");
        }
        out.push(r.to_owned());
    }
    Ok(out)
}

/// Counts only: never a name, hash or token digest
#[derive(Debug, PartialEq, Eq)]
pub struct Imported {
    pub accounts: usize,
    pub tokens: usize,
}

/// One-shot import of the legacy users file, in one transaction. Hashes and token
/// digests are copied unchanged. It refuses to overwrite: if any login name already
/// exists, nothing is imported. Run once by `siem_migrate`.
pub async fn import_users(pool: &PgPool, file: &UsersFile) -> Result<Imported> {
    file.validate()?;
    let mut tx = pool.begin().await?;
    let mut out = Imported {
        accounts: 0,
        tokens: 0,
    };
    for u in &file.users {
        let inserted = sqlx::query(
            "INSERT INTO app_user (name, password_hash, disabled_at) \
             VALUES ($1, $2, CASE WHEN $3 THEN now() END) \
             ON CONFLICT (name) DO NOTHING RETURNING id",
        )
        .bind(&u.name)
        .bind(&u.password_hash)
        .bind(u.disabled)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = inserted else {
            bail!("an account with the same login name already exists: nothing imported");
        };
        let id: uuid::Uuid = row.get("id");
        let roles: Vec<&str> = u.role.member_roles().iter().map(|r| r.as_str()).collect();
        sqlx::query("INSERT INTO membership (tenant_id, user_id, roles) VALUES ($1, $2, $3)")
            .bind(DEFAULT_TENANT_ID)
            .bind(id)
            .bind(&roles)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO account_event (command, tenant_id, user_id, roles) \
             VALUES ('import', $1, $2, $3)",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(id)
        .bind(&roles)
        .execute(&mut *tx)
        .await?;
        out.accounts += 1;
        if let Some(sha) = &u.api_token_sha256 {
            sqlx::query(
                "INSERT INTO api_token (token_sha256, tenant_id, user_id) VALUES ($1, $2, $3)",
            )
            .bind(sha.to_ascii_lowercase())
            .bind(DEFAULT_TENANT_ID)
            .bind(id)
            .execute(&mut *tx)
            .await
            .context("token already assigned: nothing imported")?;
            out.tokens += 1;
        }
    }
    tx.commit().await?;
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::db::tests::TestDb;
    use siem_auth::users::{hash_password, new_api_token};

    pub const PW: &str = "mot-de-passe-de-test";

    #[test]
    fn migration_tenant_uuid_is_the_engine_default() {
        let sql = include_str!("../migrations/20261229000002_identity.sql");
        assert!(
            sql.contains(&format!("'{DEFAULT_TENANT_ID}'")),
            "default tenant row must carry DEFAULT_TENANT_ID"
        );
    }

    /// Synthetic users file: (name, legacy role, password hash, token) per entry
    pub fn synthetic_file(
        entries: &[(&str, &str)],
    ) -> (UsersFile, std::collections::HashMap<String, String>) {
        let hash = hash_password(PW).unwrap();
        let mut tokens = std::collections::HashMap::new();
        let mut yaml = String::from("users:\n");
        for (name, role) in entries {
            let (t, sha) = new_api_token().unwrap();
            tokens.insert((*name).to_owned(), t);
            yaml.push_str(&format!(
                "  - name: {name}\n    role: {role}\n    password_hash: \"{hash}\"\n    api_token_sha256: \"{sha}\"\n"
            ));
        }
        (UsersFile::parse(&yaml).unwrap(), tokens)
    }

    #[tokio::test]
    async fn import_maps_roles_and_login_reads_postgres() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let (file, tokens) = synthetic_file(&[
            ("victor", "viewer"),
            ("ana", "analyst"),
            ("rita", "responder"),
            ("ada", "admin"),
        ]);
        assert_eq!(
            import_users(&db.pool, &file).await.unwrap(),
            Imported {
                accounts: 4,
                tokens: 4
            }
        );
        let id = Identity::new(db.pool.clone());
        let names = |u: User| u.role_names();
        assert_eq!(names(id.find("victor").await.unwrap().unwrap()), ["viewer"]);
        assert_eq!(
            names(id.find("rita").await.unwrap().unwrap()),
            ["analyst", "reviewer"]
        );
        assert_eq!(
            names(id.find("ada").await.unwrap().unwrap()),
            ["analyst", "auditor", "tenant_admin"]
        );
        // the starting roles are traced, without an operator
        let traced: Vec<String> = sqlx::query_scalar(
            "SELECT e.roles FROM account_event e JOIN app_user u ON u.id = e.user_id \
             WHERE u.name = 'rita' AND e.command = 'import' AND e.operator IS NULL",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(traced, ["analyst", "reviewer"]);
        // the imported hash verifies: it was copied unchanged
        let h = id.password_hash("ana").await.unwrap();
        assert!(siem_auth::users::verify_password(h.as_deref(), PW));
        assert!(!siem_auth::users::verify_password(
            h.as_deref(),
            "faux-faux-faux"
        ));
        // token digest resolves to its owner, a wrong one to nobody
        let sha = siem_auth::users::token_sha256(&tokens["rita"]);
        assert_eq!(id.by_token(&sha).await.unwrap().unwrap().name, "rita");
        assert!(
            id.by_token(&siem_auth::users::token_sha256("siem_faux"))
                .await
                .unwrap()
                .is_none()
        );
        // no clear secret anywhere in the tables
        let leaked: i64 =
            sqlx::query_scalar("SELECT count(*) FROM api_token WHERE token_sha256 LIKE 'siem_%'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(leaked, 0);
        db.drop().await;
    }

    #[tokio::test]
    async fn disabled_removed_revoked_and_suspended_are_refused() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let (file, tokens) =
            synthetic_file(&[("ana", "analyst"), ("bob", "viewer"), ("cleo", "viewer")]);
        import_users(&db.pool, &file).await.unwrap();
        let id = Identity::new(db.pool.clone());
        let sha = |n: &str| siem_auth::users::token_sha256(&tokens[n]);
        assert!(id.find("ana").await.unwrap().is_some());

        sqlx::query("UPDATE app_user SET disabled_at = now() WHERE name = 'ana'")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(id.find("ana").await.unwrap().is_none(), "disabled account");
        assert!(id.by_token(&sha("ana")).await.unwrap().is_none());
        assert!(id.password_hash("ana").await.unwrap().is_none());

        sqlx::query("UPDATE api_token SET revoked_at = now() WHERE token_sha256 = $1")
            .bind(sha("bob"))
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(id.by_token(&sha("bob")).await.unwrap().is_none(), "revoked");
        assert!(id.find("bob").await.unwrap().is_some(), "login still works");

        // the token goes first (foreign key), then the membership
        sqlx::query("DELETE FROM api_token WHERE token_sha256 = $1")
            .bind(sha("cleo"))
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query(
            "DELETE FROM membership WHERE user_id = (SELECT id FROM app_user WHERE name = 'cleo')",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        assert!(id.find("cleo").await.unwrap().is_none(), "no membership");
        assert!(id.password_hash("cleo").await.unwrap().is_none());

        sqlx::query("UPDATE tenant SET status = 'suspended'")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(id.find("bob").await.unwrap().is_none(), "suspended tenant");
        assert!(id.by_token(&sha("bob")).await.unwrap().is_none());
        db.drop().await;
    }

    #[tokio::test]
    async fn import_refuses_to_overwrite_and_is_atomic() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let (first, _) = synthetic_file(&[("ana", "analyst")]);
        import_users(&db.pool, &first).await.unwrap();
        // second file: a new account, then an existing one -> nothing at all
        let (second, _) = synthetic_file(&[("zoe", "viewer"), ("ana", "admin")]);
        let err = import_users(&db.pool, &second).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("already exists"), "{msg}");
        assert!(!msg.contains("argon2") && !msg.contains("siem_"), "{msg}");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM app_user")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(count, 1, "rolled back: zoe not created");
        let id = Identity::new(db.pool.clone());
        assert_eq!(
            id.find("ana").await.unwrap().unwrap().role_names(),
            ["analyst"],
            "existing account untouched"
        );
        // invalid file: refused before any write
        let bad = UsersFile::parse("users:\n  - name: A\n    role: viewer\n").unwrap();
        assert!(import_users(&db.pool, &bad).await.is_err());
        db.drop().await;
    }

    #[tokio::test]
    async fn schema_constraints_hold() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let q = |sql: &'static str| sqlx::query(sql).execute(&db.pool);
        // login names are unique platform-wide and lowercase only
        q("INSERT INTO app_user (name) VALUES ('dup')")
            .await
            .unwrap();
        assert!(
            q("INSERT INTO app_user (name) VALUES ('dup')")
                .await
                .is_err()
        );
        assert!(
            q("INSERT INTO app_user (name) VALUES ('Upper')")
                .await
                .is_err()
        );
        // only Argon2id hashes
        assert!(
            q("INSERT INTO app_user (name, password_hash) VALUES ('md', 'md5abc')")
                .await
                .is_err()
        );
        // roles: non-empty and from the fixed list
        let user: uuid::Uuid = sqlx::query_scalar("SELECT id FROM app_user WHERE name = 'dup'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        for bad in [vec![], vec!["admin"], vec!["viewer", "root"]] {
            let r = sqlx::query(
                "INSERT INTO membership (tenant_id, user_id, roles) VALUES ($1, $2, $3)",
            )
            .bind(DEFAULT_TENANT_ID)
            .bind(user)
            .bind(bad)
            .execute(&db.pool)
            .await;
            assert!(r.is_err());
        }
        // a token needs an existing membership
        let r = sqlx::query(
            "INSERT INTO api_token (token_sha256, tenant_id, user_id) VALUES ($1, $2, $3)",
        )
        .bind("a".repeat(64))
        .bind(DEFAULT_TENANT_ID)
        .bind(user)
        .execute(&db.pool)
        .await;
        assert!(r.is_err(), "no membership, no token");
        // tenant id and slug are immutable
        assert!(q("UPDATE tenant SET slug = 'other'").await.is_err());
        assert!(q("UPDATE tenant SET id = gen_random_uuid()").await.is_err());
        q("UPDATE tenant SET name = 'Renamed'").await.unwrap();
        db.drop().await;
    }
}
