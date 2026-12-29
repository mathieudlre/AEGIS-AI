//! Single-writer admission and recovery for the default tenant (ADR-012).
//! The session lock must never be returned to a pool. Losing this connection
//! stops the writer: a commit with an unknown outcome requires a fresh restore.
use crate::state::{EngineSnapshot, SCHEMA_VERSION};
use anyhow::{Result, ensure};
use siem_core::{Alert, DEFAULT_TENANT_ID as TENANT, EventIdentity};
use sqlx::{Connection, PgConnection, Postgres, Transaction, postgres::PgConnectOptions};

pub struct Ledger(PgConnection);

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    New,
    Replay,
    Collision,
    KnownCollision,
}

impl Ledger {
    pub async fn open() -> Result<Self> {
        let password = crate::config::secret("PG_ENGINE_PASSWORD")?;
        ensure!(!password.is_empty(), "empty engine password");
        let opts = PgConnectOptions::new()
            .host(&std::env::var("PG_HOST").unwrap_or_else(|_| "postgres".into()))
            .options([("statement_timeout", "15s"), ("lock_timeout", "5s")])
            .username("siem_engine")
            .database("siem")
            .password(&password);
        Self::connect(&opts).await
    }

    async fn connect(opts: &PgConnectOptions) -> Result<Self> {
        let mut conn = PgConnection::connect_with(opts).await?;
        let locked: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1::uuid::text, 5))")
                .bind(TENANT)
                .fetch_one(&mut conn)
                .await?;
        ensure!(locked, "another engine owns the tenant checkpoint");
        Ok(Self(conn))
    }

    pub async fn restore(&mut self) -> Result<Option<EngineSnapshot>> {
        let bytes: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT snapshot FROM engine_checkpoint WHERE tenant_id=$1")
                .bind(TENANT)
                .fetch_optional(&mut self.0)
                .await?;
        bytes
            .map(|b| {
                let snap: EngineSnapshot = serde_json::from_slice(&b)?;
                ensure!(
                    snap.schema_version == SCHEMA_VERSION,
                    "unsupported engine checkpoint"
                );
                Ok(snap)
            })
            .transpose()
    }

    pub async fn pending(&mut self) -> Result<Option<Vec<Alert>>> {
        let bytes: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT pending FROM engine_checkpoint WHERE tenant_id=$1 AND pending IS NOT NULL",
        )
        .bind(TENANT)
        .fetch_optional(&mut self.0)
        .await?;
        Ok(bytes.map(|b| serde_json::from_slice(&b)).transpose()?)
    }

    pub async fn delivered(&mut self) -> Result<()> {
        let result = sqlx::query(
            "UPDATE engine_checkpoint SET pending=NULL WHERE tenant_id=$1 AND pending IS NOT NULL",
        )
        .bind(TENANT)
        .execute(&mut self.0)
        .await?;
        ensure!(result.rows_affected() == 1, "pending batch missing");
        Ok(())
    }

    pub async fn begin(&mut self) -> Result<Batch<'_>> {
        Ok(Batch(self.0.begin().await?))
    }
}

pub struct Batch<'a>(Transaction<'a, Postgres>);

impl Batch<'_> {
    pub async fn admit(&mut self, id: &EventIdentity) -> Result<Admission> {
        let inserted = sqlx::query(
            "INSERT INTO engine_receipt (tenant_id,event_key,fingerprint)
            VALUES ($1,decode($2,'hex'),decode($3,'hex')) ON CONFLICT DO NOTHING",
        )
        .bind(TENANT)
        .bind(&id.key)
        .bind(&id.fingerprint)
        .execute(&mut *self.0)
        .await?;
        if inserted.rows_affected() == 1 {
            return Ok(Admission::New);
        }
        let same: bool = sqlx::query_scalar(
            "SELECT fingerprint=decode($3,'hex') FROM engine_receipt
            WHERE tenant_id=$1 AND event_key=decode($2,'hex')",
        )
        .bind(TENANT)
        .bind(&id.key)
        .bind(&id.fingerprint)
        .fetch_one(&mut *self.0)
        .await?;
        if same {
            return Ok(Admission::Replay);
        }
        let conflict = sqlx::query(
            "INSERT INTO engine_collision (tenant_id,event_key,fingerprint)
            VALUES ($1,decode($2,'hex'),decode($3,'hex')) ON CONFLICT DO NOTHING",
        )
        .bind(TENANT)
        .bind(&id.key)
        .bind(&id.fingerprint)
        .execute(&mut *self.0)
        .await?;
        Ok(if conflict.rows_affected() == 1 {
            Admission::Collision
        } else {
            Admission::KnownCollision
        })
    }

    pub async fn commit(mut self, snap: &EngineSnapshot, alerts: &[Alert]) -> Result<()> {
        let pending = (!alerts.is_empty())
            .then(|| serde_json::to_vec(alerts))
            .transpose()?;
        let written = sqlx::query("INSERT INTO engine_checkpoint (tenant_id,snapshot,pending) VALUES ($1,$2,$3)
            ON CONFLICT (tenant_id) DO UPDATE SET snapshot=excluded.snapshot,pending=excluded.pending
            WHERE engine_checkpoint.pending IS NULL")
            .bind(TENANT).bind(serde_json::to_vec(snap)?).bind(pending).execute(&mut *self.0).await?;
        ensure!(
            written.rows_affected() == 1,
            "pending delivery cannot be overwritten"
        );
        self.0.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use siem_core::{EcsEvent, Level, RuleMatch};

    #[tokio::test]
    #[ignore = "requires a disposable migrated PostgreSQL test database"]
    async fn receipt_recovery() -> Result<()> {
        let options: PgConnectOptions = std::env::var("AEGIS_TEST_DATABASE_URL")?.parse()?;
        ensure!(
            options
                .get_database()
                .is_some_and(|db| db.starts_with("siem_test_")),
            "expected isolated test database"
        );
        let mut ledger = Ledger::connect(&options).await?;
        assert!(Ledger::connect(&options).await.is_err());
        assert!(ledger.restore().await?.is_none());
        let mut raw = json!({"event":{"id":"55b92432-1197-40f4-9a31-382c1e39d499","dataset":"aws.cloudtrail","original":"synthetic"}});
        let id = EventIdentity::derive(TENANT, "events.aws", &raw);
        let rule = RuleMatch {
            rule_id: "r1".into(),
            title: "test".into(),
            description: None,
            level: Level::Low,
            tags: vec![],
            author: None,
            references: vec![],
            matched_selections: vec![],
        };
        let alert = Alert::from_match(
            &rule,
            &EcsEvent::from_value(&raw)?,
            &raw,
            &id.key,
            chrono::Utc::now(),
        );
        raw["event"]["original"] = json!("different");
        let conflict = EventIdentity::derive(TENANT, "events.aws", &raw);
        let snap = EngineSnapshot {
            schema_version: SCHEMA_VERSION,
            last_seq: 900,
            ..Default::default()
        };
        {
            let mut tx = ledger.begin().await?;
            assert_eq!(tx.admit(&id).await?, Admission::New);
        }
        let mut tx = ledger.begin().await?;
        assert_eq!(tx.admit(&id).await?, Admission::New);
        assert_eq!(tx.admit(&id).await?, Admission::Replay);
        assert_eq!(tx.admit(&conflict).await?, Admission::Collision);
        tx.commit(&snap, std::slice::from_ref(&alert)).await?;
        ledger.0.close().await?;
        let mut ledger = Ledger::connect(&options).await?;
        assert_eq!(ledger.restore().await?, Some(snap.clone()));
        let mut tx = ledger.begin().await?;
        let second = EventIdentity::derive(TENANT, "events.other", &raw);
        assert_eq!(tx.admit(&second).await?, Admission::New);
        assert!(tx.commit(&snap, &[]).await.is_err());
        let pending = ledger.pending().await?.unwrap();
        assert_eq!(
            serde_json::to_value(&pending[0])?,
            serde_json::to_value(&alert)?
        );
        ledger.delivered().await?;
        assert!(ledger.pending().await?.is_none());
        let mut tx = ledger.begin().await?;
        assert_eq!(tx.admit(&id).await?, Admission::Replay);
        assert_eq!(tx.admit(&conflict).await?, Admission::KnownCollision);
        assert_eq!(tx.admit(&second).await?, Admission::New);
        tx.commit(&snap, &[]).await?;

        // Exercise the same frozen JSON and size checks after a disconnect.
        // JetStream acknowledgements are simulated here and tested in CI.
        use crate::opensearch::Disposition;
        let mut big = alert.clone();
        big.event.id = "synthetic-large".into();
        big.siem.source_event = json!({"message": "x".repeat(1 << 20)});
        for result in [Disposition::Indexed, Disposition::Rejected(400)] {
            let tx = ledger.begin().await?;
            tx.commit(&snap, &[big.clone(), alert.clone()]).await?;
            ledger.0.close().await?;
            ledger = Ledger::connect(&options).await?;
            let saved = ledger.pending().await?.unwrap();
            assert_eq!(saved.len(), 2);
            let first = crate::delivery::prepare(&saved[0], &result, 1 << 20)?;
            let next = crate::delivery::prepare(&saved[1], &Disposition::Indexed, 1 << 20)?;
            let compact: Alert = serde_json::from_slice(&first.payload)?;
            assert_eq!(compact.event.id, big.event.id);
            assert!(compact.siem.source_event.is_null());
            assert_eq!(serde_json::from_slice::<Alert>(&next.payload)?, alert);
            ledger.delivered().await?;
            assert!(ledger.pending().await?.is_none());
        }
        Ok(())
    }
}
