//! AEGIS-006 lot A: `siem-api account ...`, day-to-day account administration.
//!
//! One-shot command run as `siem_identity`: no DDL, no table ownership, no access
//! to alerts, incidents or the audit log. Accounts are disabled, never deleted.
//! All commands act on the default tenant until lots B and C.
//!
//! Passwords come from the terminal without echo, or from standard input for
//! scripts. They are never an argument. A token is printed once, on standard output.
//!
//! Every change is recorded in `account_event`, in the same transaction. The operator
//! name (`--by`) is declared, not verified, until the platform audit of AEGIS-009.

use crate::identity::valid_roles;
use anyhow::{Context, Result, bail};
use siem_auth::users::{hash_password, new_api_token, valid_name};
use siem_core::identity::DEFAULT_TENANT_ID;
use sqlx::{PgConnection, PgPool, Row};
use std::io::IsTerminal;

pub const USAGE: &str = "usage: account COMMAND [--by OPERATOR]
  add NAME ROLE[,ROLE...] [--token]   create an account (password asked)
  password NAME                       set a new password
  roles NAME ROLE[,ROLE...]           replace the roles
  disable NAME                        refuse the account at once and revoke its tokens
  enable NAME                         accept it again (tokens stay revoked)
  token NAME                          revoke the current token and print a new one
  revoke-tokens NAME                  revoke every token
  list                                accounts, roles and state
every command except list needs --by OPERATOR, last: your name, kept in the trace
roles: viewer, analyst, reviewer, tenant_admin, auditor";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Add {
        name: String,
        roles: Vec<String>,
        token: bool,
    },
    Password(String),
    Roles(String, Vec<String>),
    Disable(String),
    Enable(String),
    Token(String),
    RevokeTokens(String),
    List,
}

/// A command and the operator who declares running it (`None` for `list` only)
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub command: Command,
    operator: Option<String>,
}

impl Request {
    pub fn parse(args: &[String]) -> Result<Self> {
        let (args, operator) = match args {
            [rest @ .., flag, by] if flag == "--by" => (rest, Some(by.clone())),
            _ => (args, None),
        };
        let command = Command::parse(args)?;
        match &operator {
            Some(by) if !valid_name(by) => {
                bail!("invalid operator name: lowercase letters, digits, . _ - (64 at most)")
            }
            Some(_) if command == Command::List => bail!("list takes no operator"),
            None if command != Command::List => {
                bail!("add --by OPERATOR at the end: who is making this change")
            }
            _ => {}
        }
        Ok(Request { command, operator })
    }
}

impl Command {
    fn parse(args: &[String]) -> Result<Self> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let name = |n: &str| -> Result<String> {
            if !valid_name(n) {
                bail!("invalid name: lowercase letters, digits, . _ - (64 characters at most)");
            }
            Ok(n.to_owned())
        };
        Ok(match args.as_slice() {
            ["add", n, r] => Command::Add {
                name: name(n)?,
                roles: valid_roles(r)?,
                token: false,
            },
            ["add", n, r, "--token"] => Command::Add {
                name: name(n)?,
                roles: valid_roles(r)?,
                token: true,
            },
            ["password", n] => Command::Password(name(n)?),
            ["roles", n, r] => Command::Roles(name(n)?, valid_roles(r)?),
            ["disable", n] => Command::Disable(name(n)?),
            ["enable", n] => Command::Enable(name(n)?),
            ["token", n] => Command::Token(name(n)?),
            ["revoke-tokens", n] => Command::RevokeTokens(name(n)?),
            ["list"] => Command::List,
            _ => bail!("{USAGE}"),
        })
    }

    pub fn needs_password(&self) -> bool {
        matches!(self, Command::Add { .. } | Command::Password(_))
    }
}

/// Terminal without echo, asked twice; otherwise the first line of standard input
pub fn read_password() -> Result<String> {
    if !std::io::stdin().is_terminal() {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    let p = rpassword::prompt_password("Password (12 characters minimum): ")?;
    if p != rpassword::prompt_password("Confirm: ")? {
        bail!("the two entries differ");
    }
    Ok(p)
}

/// What the caller prints. `Debug` is not derived: a token must not reach a log.
pub struct Output {
    /// For the operator, on standard error; never contains a secret
    pub message: String,
    /// New token, to print once on standard output
    pub token: Option<String>,
}

async fn user_id(c: &mut PgConnection, name: &str) -> Result<uuid::Uuid> {
    // The row lock serializes two commands on the same account
    sqlx::query_scalar(
        "SELECT u.id FROM app_user u JOIN membership m ON m.user_id = u.id \
         WHERE u.name = $1 AND m.tenant_id = $2 FOR UPDATE OF u",
    )
    .bind(name)
    .bind(DEFAULT_TENANT_ID)
    .fetch_optional(c)
    .await?
    .context("unknown account")
}

async fn revoke_tokens(c: &mut PgConnection, user: uuid::Uuid) -> Result<u64> {
    Ok(sqlx::query(
        "UPDATE api_token SET revoked_at = now() \
         WHERE user_id = $1 AND tenant_id = $2 AND revoked_at IS NULL",
    )
    .bind(user)
    .bind(DEFAULT_TENANT_ID)
    .execute(c)
    .await?
    .rows_affected())
}

async fn create_token(c: &mut PgConnection, user: uuid::Uuid) -> Result<String> {
    let (token, sha) = new_api_token()?;
    sqlx::query("INSERT INTO api_token (token_sha256, tenant_id, user_id) VALUES ($1, $2, $3)")
        .bind(sha)
        .bind(DEFAULT_TENANT_ID)
        .bind(user)
        .execute(c)
        .await?;
    Ok(token)
}

/// Trace of one change, in the caller's transaction: no trace, no change
async fn record(
    c: &mut PgConnection,
    operator: Option<&str>,
    command: &str,
    user: uuid::Uuid,
    roles: Option<&[String]>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO account_event (command, operator, tenant_id, user_id, roles) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(command)
    .bind(operator)
    .bind(DEFAULT_TENANT_ID)
    .bind(user)
    .bind(roles)
    .execute(c)
    .await
    .context("recording the change")?;
    Ok(())
}

/// Runs one command in one transaction. `password` is required by `needs_password`.
pub async fn run(pool: &PgPool, request: Request, password: Option<&str>) -> Result<Output> {
    let Request { command, operator } = request;
    let by = operator.as_deref();
    // Hashed before the transaction: Argon2id is slow and also checks the length
    let hash = match (command.needs_password(), password) {
        (true, Some(p)) => Some(hash_password(p)?),
        (true, None) => bail!("password required"),
        (false, _) => None,
    };
    let mut tx = pool.begin().await?;
    let mut token = None;
    let message = match command {
        Command::Add {
            name,
            roles,
            token: with_token,
        } => {
            let id: uuid::Uuid = sqlx::query_scalar(
                "INSERT INTO app_user (name, password_hash) VALUES ($1, $2) \
                 ON CONFLICT (name) DO NOTHING RETURNING id",
            )
            .bind(&name)
            .bind(hash)
            .fetch_optional(&mut *tx)
            .await?
            .context("this login name already exists: nothing changed")?;
            sqlx::query("INSERT INTO membership (tenant_id, user_id, roles) VALUES ($1, $2, $3)")
                .bind(DEFAULT_TENANT_ID)
                .bind(id)
                .bind(&roles)
                .execute(&mut *tx)
                .await?;
            record(&mut tx, by, "add", id, Some(&roles)).await?;
            if with_token {
                token = Some(create_token(&mut tx, id).await?);
                record(&mut tx, by, "token", id, None).await?;
            }
            format!("account {name} created ({})", roles.join(", "))
        }
        Command::Password(name) => {
            let id = user_id(&mut tx, &name).await?;
            sqlx::query("UPDATE app_user SET password_hash = $2 WHERE id = $1")
                .bind(id)
                .bind(hash)
                .execute(&mut *tx)
                .await?;
            record(&mut tx, by, "password", id, None).await?;
            format!("password of {name} changed; open sessions stay valid until they expire")
        }
        Command::Roles(name, roles) => {
            let id = user_id(&mut tx, &name).await?;
            sqlx::query("UPDATE membership SET roles = $3 WHERE user_id = $1 AND tenant_id = $2")
                .bind(id)
                .bind(DEFAULT_TENANT_ID)
                .bind(&roles)
                .execute(&mut *tx)
                .await?;
            record(&mut tx, by, "roles", id, Some(&roles)).await?;
            format!("roles of {name}: {}", roles.join(", "))
        }
        Command::Disable(name) => {
            let id = user_id(&mut tx, &name).await?;
            sqlx::query(
                "UPDATE app_user SET disabled_at = coalesce(disabled_at, now()) WHERE id = $1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            let n = revoke_tokens(&mut tx, id).await?;
            record(&mut tx, by, "disable", id, None).await?;
            format!("account {name} disabled, {n} token(s) revoked")
        }
        Command::Enable(name) => {
            let id = user_id(&mut tx, &name).await?;
            sqlx::query("UPDATE app_user SET disabled_at = NULL WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            record(&mut tx, by, "enable", id, None).await?;
            format!("account {name} enabled; revoked tokens stay revoked")
        }
        Command::Token(name) => {
            let id = user_id(&mut tx, &name).await?;
            let n = revoke_tokens(&mut tx, id).await?;
            token = Some(create_token(&mut tx, id).await?);
            record(&mut tx, by, "token", id, None).await?;
            format!("new token for {name}, shown once; {n} token(s) revoked")
        }
        Command::RevokeTokens(name) => {
            let id = user_id(&mut tx, &name).await?;
            let n = revoke_tokens(&mut tx, id).await?;
            record(&mut tx, by, "revoke-tokens", id, None).await?;
            format!("{n} token(s) of {name} revoked")
        }
        Command::List => {
            let rows = sqlx::query(
                "SELECT u.name, m.roles, u.has_password AS password, \
                        u.disabled_at IS NOT NULL AS disabled, \
                        EXISTS (SELECT 1 FROM api_token k WHERE k.user_id = u.id \
                                AND k.tenant_id = m.tenant_id AND k.revoked_at IS NULL) AS token \
                 FROM app_user u JOIN membership m ON m.user_id = u.id \
                 WHERE m.tenant_id = $1 ORDER BY u.name",
            )
            .bind(DEFAULT_TENANT_ID)
            .fetch_all(&mut *tx)
            .await?;
            let mark = |r: &sqlx::postgres::PgRow, c: &str| -> Result<&'static str> {
                Ok(if r.try_get(c)? { "yes" } else { "no" })
            };
            let mut out = format!("{} account(s)", rows.len());
            for r in &rows {
                out.push_str(&format!(
                    "\n{:<24} {:<32} password: {:<3} token: {:<3} disabled: {}",
                    r.try_get::<String, _>("name")?,
                    r.try_get::<Vec<String>, _>("roles")?.join(","),
                    mark(r, "password")?,
                    mark(r, "token")?,
                    mark(r, "disabled")?,
                ));
            }
            out
        }
    };
    tx.commit().await?;
    Ok(Output { message, token })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::{TestDb, service_roles};
    use crate::identity::Identity;
    use siem_auth::users::{token_sha256, verify_password};

    const PW: &str = crate::identity::tests::PW;

    fn parse(line: &str) -> Result<Request> {
        let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        Request::parse(&args)
    }

    /// Same, with the operator every change needs
    fn cmd(line: &str) -> Result<Request> {
        match line {
            "list" => parse(line),
            _ => parse(&format!("{line} --by mathilde")),
        }
    }

    #[test]
    fn command_line_is_strict() {
        assert_eq!(
            cmd("add ana analyst,reviewer --token").unwrap(),
            Request {
                command: Command::Add {
                    name: "ana".into(),
                    roles: vec!["analyst".into(), "reviewer".into()],
                    token: true
                },
                operator: Some("mathilde".into()),
            }
        );
        assert_eq!(cmd("list").unwrap().command, Command::List);
        for bad in [
            "disable ana",
            "disable ana --by",
            "disable ana --by Mathilde",
            "--by mathilde disable ana",
            "disable ana --by a --by b",
            "list --by mathilde",
            "--by mathilde",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        for bad in [
            "",
            "add ana",
            "add Ana analyst",
            "add ana admin",
            "add ana analyst,",
            "add ana analyst,analyst",
            "add ana platform_admin",
            "add ana analyst --tokens",
            "delete ana",
            "password ana secret-on-the-command-line",
            "disable",
        ] {
            assert!(cmd(bad).is_err(), "{bad}");
        }
    }

    /// Whole life of an account, with only the rights of `siem_identity`
    #[tokio::test]
    async fn account_lifecycle_as_siem_identity() {
        if !service_roles().await {
            return;
        }
        let Some(db) = TestDb::new().await else {
            return;
        };
        let admin = db.pool_as("siem_identity").await;
        let go = |line: &'static str, pw: Option<&'static str>| {
            let admin = admin.clone();
            async move { run(&admin, cmd(line).unwrap(), pw).await }
        };
        let id = Identity::new(db.pool.clone());

        let first = go("add ana analyst --token", Some(PW)).await.unwrap();
        let t1 = first.token.unwrap();
        assert!(!first.message.contains(&t1), "no secret in the message");
        assert_eq!(
            id.by_token(&token_sha256(&t1)).await.unwrap().unwrap().name,
            "ana"
        );
        let e = go("add ana auditor", Some(PW)).await.err().unwrap();
        assert!(e.to_string().contains("already exists"));
        assert!(go("add bob viewer", Some("short")).await.is_err());
        assert!(go("add bob viewer", None).await.is_err());
        assert!(id.find("bob").await.unwrap().is_none(), "nothing created");

        go("roles ana viewer,reviewer", None).await.unwrap();
        assert_eq!(
            id.find("ana").await.unwrap().unwrap().role_names(),
            ["reviewer", "viewer"]
        );
        go("password ana", Some("un-autre-mot-de-passe"))
            .await
            .unwrap();
        let h = id.password_hash("ana").await.unwrap();
        assert!(!verify_password(h.as_deref(), PW));
        assert!(verify_password(h.as_deref(), "un-autre-mot-de-passe"));

        // rotation: the old token stops at once
        let t2 = go("token ana", None).await.unwrap().token.unwrap();
        assert!(id.by_token(&token_sha256(&t1)).await.unwrap().is_none());
        assert!(id.by_token(&token_sha256(&t2)).await.unwrap().is_some());

        // disabling also revokes: enabling again does not bring a token back
        go("disable ana", None).await.unwrap();
        assert!(id.find("ana").await.unwrap().is_none());
        go("enable ana", None).await.unwrap();
        assert!(id.find("ana").await.unwrap().is_some());
        assert!(id.by_token(&token_sha256(&t2)).await.unwrap().is_none());

        let t3 = go("token ana", None).await.unwrap().token.unwrap();
        go("revoke-tokens ana", None).await.unwrap();
        assert!(id.by_token(&token_sha256(&t3)).await.unwrap().is_none());

        let list = go("list", None).await.unwrap();
        assert!(list.message.starts_with("1 account(s)") && list.message.contains("ana"));
        assert!(!list.message.contains("argon2"));
        for unknown in ["disable zoe", "roles zoe viewer", "token zoe"] {
            assert!(go(unknown, None).await.is_err(), "{unknown}");
        }

        // every change is traced in order; refused commands and list are not
        let trace: Vec<(String, Option<String>, Option<Vec<String>>)> = sqlx::query_as(
            "SELECT e.command, e.operator, e.roles FROM account_event e \
             JOIN app_user u ON u.id = e.user_id WHERE u.name = 'ana' ORDER BY e.id",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap();
        let commands: Vec<&str> = trace.iter().map(|t| t.0.as_str()).collect();
        assert_eq!(
            commands,
            [
                "add",
                "token",
                "roles",
                "password",
                "token",
                "disable",
                "enable",
                "token",
                "revoke-tokens"
            ]
        );
        assert!(trace.iter().all(|t| t.1.as_deref() == Some("mathilde")));
        assert_eq!(trace[0].2.as_deref().unwrap(), ["analyst"]);
        assert_eq!(trace[2].2.as_deref().unwrap(), ["viewer", "reviewer"]);
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM account_event")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(total, 9);

        // no trace, no change
        sqlx::query("REVOKE INSERT (command) ON account_event FROM siem_identity")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(go("disable ana", None).await.is_err());
        assert!(id.find("ana").await.unwrap().is_some(), "rolled back");
        admin.close().await;
        db.drop().await;
    }

    /// Even the owner of the table cannot rewrite the trace without removing the triggers
    #[tokio::test]
    async fn account_trace_is_append_only() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        run(&db.pool, cmd("add ana analyst").unwrap(), Some(PW))
            .await
            .unwrap();
        for sql in [
            "UPDATE account_event SET operator = 'other'",
            "DELETE FROM account_event",
            "TRUNCATE account_event",
        ] {
            let e = sqlx::query(sql).execute(&db.pool).await.expect_err(sql);
            assert!(e.to_string().contains("append-only"), "{sql}: {e}");
        }
        db.drop().await;
    }

    /// The database refuses what each service role must not do, whatever the code does
    #[tokio::test]
    async fn service_roles_cannot_exceed_their_rights() {
        if !service_roles().await {
            return;
        }
        let Some(db) = TestDb::new().await else {
            return;
        };
        let (api, admin) = (
            db.pool_as("siem_api").await,
            db.pool_as("siem_identity").await,
        );
        for sql in [
            "SELECT count(*) FROM tenant",
            "SELECT count(*) FROM app_user",
            "SELECT count(*) FROM membership",
            "SELECT count(*) FROM api_token",
        ] {
            sqlx::query(sql).execute(&api).await.unwrap();
        }
        let denied = async |pool: &PgPool, who: &str, sql: &'static str| {
            let e = sqlx::query(sql).execute(pool).await.expect_err(sql);
            let code = e.as_database_error().and_then(|d| d.code()).unwrap();
            assert_eq!(code, "42501", "{who}: {sql}: {e}");
        };
        for sql in [
            "INSERT INTO app_user (name) VALUES ('evil')",
            "UPDATE app_user SET password_hash = NULL",
            "UPDATE app_user SET disabled_at = NULL",
            "UPDATE app_user SET platform_admin = true",
            "UPDATE membership SET roles = '{tenant_admin}'",
            "INSERT INTO membership (tenant_id, user_id, roles) SELECT tenant_id, user_id, roles FROM membership",
            "UPDATE api_token SET revoked_at = NULL",
            "DELETE FROM api_token",
            "UPDATE tenant SET status = 'active'",
            "SELECT count(*) FROM account_event",
            "INSERT INTO account_event (command) VALUES ('add')",
        ] {
            denied(&api, "siem_api", sql).await;
        }
        for sql in [
            "SELECT password_hash FROM app_user",
            "SELECT * FROM app_user",
            "UPDATE app_user SET password_hash = NULL RETURNING password_hash",
            "SELECT token_sha256 FROM api_token",
            "SELECT * FROM api_token",
            "DELETE FROM app_user",
            "DELETE FROM membership",
            "DELETE FROM api_token",
            "UPDATE app_user SET name = 'other'",
            "UPDATE app_user SET platform_admin = true",
            "INSERT INTO app_user (name, platform_admin) VALUES ('root', true)",
            "UPDATE membership SET user_id = gen_random_uuid()",
            "UPDATE api_token SET user_id = gen_random_uuid()",
            "INSERT INTO tenant (id, slug, name) VALUES (gen_random_uuid(), 'second', 'x')",
            "UPDATE tenant SET status = 'suspended'",
            "SELECT operator FROM account_event",
            "INSERT INTO account_event (at) VALUES ('2020-01-01')",
            "UPDATE account_event SET operator = 'other'",
            "DELETE FROM account_event",
            "TRUNCATE account_event",
            "SELECT count(*) FROM audit_log",
            "SELECT count(*) FROM alert_state",
            "SELECT count(*) FROM incident",
            "ALTER TABLE app_user ADD COLUMN x int",
        ] {
            denied(&admin, "siem_identity", sql).await;
        }
        api.close().await;
        admin.close().await;
        db.drop().await;
    }
}
