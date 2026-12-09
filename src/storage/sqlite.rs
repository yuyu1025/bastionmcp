use std::fs;
use std::path::Path;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use crate::error::{BastionError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketStatus {
    Pending,
    Approved,
    Rejected,
    Running,
    Completed,
    Failed,
    Expired,
}

impl TicketStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Expired => "expired",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "rejected" => Self::Rejected,
            "running" => Self::Running,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "expired" => Self::Expired,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalTicket {
    pub id: String,
    pub host_id: String,
    pub cwd: String,
    pub command: String,
    pub reason: String,
    pub risk_tier: u8,
    pub trust_key: Option<String>,
    pub status: TicketStatus,
    pub exit_code: Option<i32>,
    pub output_redacted: Option<String>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct NewApprovalTicket {
    pub id: String,
    pub host_id: String,
    pub cwd: String,
    pub command: String,
    pub reason: String,
    pub risk_tier: u8,
    pub trust_key: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushSubscription {
    pub id: i64,
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewPushSubscription {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub ticket_id: Option<String>,
    pub host_id: String,
    pub command: String,
    pub risk_tier: u8,
    pub decision: String,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
    pub output_preview: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub ticket_id: Option<String>,
    pub host_id: String,
    pub command: String,
    pub risk_tier: u8,
    pub decision: String,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
    pub output_preview: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub host_id: Option<String>,
    pub decision: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    pub async fn connect(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                BastionError::Config(format!(
                    "failed to create sqlite parent dir '{}': {e}",
                    parent.display()
                ))
            })?;
        }

        let url = format!("sqlite://{}", path.display());
        let opts = SqliteConnectOptions::from_str(&url)
            .map_err(|e| BastionError::Config(format!("invalid sqlite path: {e}")))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(5))
            .foreign_keys(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await?;

        Self::init_with_pool(pool).await
    }

    pub async fn connect_in_memory() -> Result<Self> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .map_err(|e| BastionError::Internal(e.to_string()))?
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        Self::init_with_pool(pool).await
    }

    async fn init_with_pool(pool: SqlitePool) -> Result<Self> {
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| BastionError::Internal(format!("sqlite migration failed: {e}")))?;
        Ok(Self { pool })
    }

    pub async fn create_ticket(&self, t: &NewApprovalTicket) -> Result<ApprovalTicket> {
        sqlx::query(
            r#"
            INSERT INTO approval_tickets
                (id, host_id, cwd, command, reason, risk_tier, trust_key, status, created_at, expires_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9)
            "#,
        )
        .bind(&t.id)
        .bind(&t.host_id)
        .bind(&t.cwd)
        .bind(&t.command)
        .bind(&t.reason)
        .bind(i64::from(t.risk_tier))
        .bind(&t.trust_key)
        .bind(t.created_at.to_rfc3339())
        .bind(t.expires_at.to_rfc3339())
        .execute(&self.pool)
        .await?;

        Ok(ApprovalTicket {
            id: t.id.clone(),
            host_id: t.host_id.clone(),
            cwd: t.cwd.clone(),
            command: t.command.clone(),
            reason: t.reason.clone(),
            risk_tier: t.risk_tier,
            trust_key: t.trust_key.clone(),
            status: TicketStatus::Pending,
            exit_code: None,
            output_redacted: None,
            error_message: None,
            created_at: t.created_at,
            expires_at: t.expires_at,
            resolved_at: None,
        })
    }

    pub async fn get_ticket(&self, id: &str) -> Result<Option<ApprovalTicket>> {
        let row = sqlx::query(
            r#"
            SELECT id, host_id, cwd, command, reason, risk_tier, trust_key, status,
                   exit_code, output_redacted, error_message, created_at, expires_at, resolved_at
            FROM approval_tickets
            WHERE id = ?1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(row_to_ticket).transpose()
    }

    pub async fn list_tickets(
        &self,
        status_filter: Option<TicketStatus>,
        limit: i64,
    ) -> Result<Vec<ApprovalTicket>> {
        let limit = limit.clamp(1, 200);
        let rows = if let Some(status) = status_filter {
            sqlx::query(
                r#"
                SELECT id, host_id, cwd, command, reason, risk_tier, trust_key, status,
                       exit_code, output_redacted, error_message, created_at, expires_at, resolved_at
                FROM approval_tickets
                WHERE status = ?1
                ORDER BY created_at DESC
                LIMIT ?2
                "#,
            )
            .bind(status.as_str())
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                r#"
                SELECT id, host_id, cwd, command, reason, risk_tier, trust_key, status,
                       exit_code, output_redacted, error_message, created_at, expires_at, resolved_at
                FROM approval_tickets
                ORDER BY
                    CASE WHEN status = 'pending' THEN 0 ELSE 1 END,
                    created_at DESC
                LIMIT ?1
                "#,
            )
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        };

        rows.into_iter().map(row_to_ticket).collect()
    }

    /// Atomically transitions a pending, non-expired ticket to `approved`.
    /// Returns `Ok(Some(ticket))` only for the single winning caller.
    pub async fn try_approve_ticket(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovalTicket>> {
        let now_str = now.to_rfc3339();
        let res = sqlx::query(
            r#"
            UPDATE approval_tickets
            SET status = 'approved', resolved_at = ?1
            WHERE id = ?2 AND status = 'pending' AND expires_at > ?1
            "#,
        )
        .bind(&now_str)
        .bind(id)
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_ticket(id).await
    }

    /// Atomically transitions a pending, non-expired ticket to `rejected`.
    pub async fn try_reject_ticket(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovalTicket>> {
        let now_str = now.to_rfc3339();
        let res = sqlx::query(
            r#"
            UPDATE approval_tickets
            SET status = 'rejected', resolved_at = ?1
            WHERE id = ?2 AND status = 'pending' AND expires_at > ?1
            "#,
        )
        .bind(&now_str)
        .bind(id)
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_ticket(id).await
    }

    pub async fn mark_ticket_running(&self, id: &str) -> Result<()> {
        sqlx::query("UPDATE approval_tickets SET status = 'running' WHERE id = ?1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn mark_ticket_finished(
        &self,
        id: &str,
        status: TicketStatus,
        exit_code: Option<i32>,
        output_redacted: Option<&str>,
        error_message: Option<&str>,
        finished_at: DateTime<Utc>,
    ) -> Result<Option<ApprovalTicket>> {
        sqlx::query(
            r#"
            UPDATE approval_tickets
            SET status = ?1,
                exit_code = ?2,
                output_redacted = ?3,
                error_message = ?4,
                resolved_at = ?5
            WHERE id = ?6
            "#,
        )
        .bind(status.as_str())
        .bind(exit_code.map(i64::from))
        .bind(output_redacted)
        .bind(error_message)
        .bind(finished_at.to_rfc3339())
        .bind(id)
        .execute(&self.pool)
        .await?;

        self.get_ticket(id).await
    }

    pub async fn expire_overdue_tickets(&self, now: DateTime<Utc>) -> Result<Vec<String>> {
        let now_str = now.to_rfc3339();
        let rows = sqlx::query(
            r#"
            SELECT id FROM approval_tickets
            WHERE status = 'pending' AND expires_at <= ?1
            "#,
        )
        .bind(&now_str)
        .fetch_all(&self.pool)
        .await?;

        if rows.is_empty() {
            return Ok(Vec::new());
        }

        let mut expired_ids = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.get("id");
            let updated = sqlx::query(
                r#"
                UPDATE approval_tickets
                SET status = 'expired', resolved_at = ?1
                WHERE id = ?2 AND status = 'pending' AND expires_at <= ?1
                "#,
            )
            .bind(&now_str)
            .bind(&id)
            .execute(&self.pool)
            .await?;
            if updated.rows_affected() == 1 {
                expired_ids.push(id);
            }
        }
        Ok(expired_ids)
    }

    /// Marks orphaned in-flight tickets left by an unclean shutdown as `failed`.
    pub async fn recover_inflight_on_startup(&self, now: DateTime<Utc>) -> Result<u64> {
        let res = sqlx::query(
            r#"
            UPDATE approval_tickets
            SET status = 'failed',
                error_message = 'Interrupted by bastion service restart',
                resolved_at = ?1
            WHERE status IN ('approved', 'running')
            "#,
        )
        .bind(now.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn upsert_push_subscription(&self, sub: &NewPushSubscription) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO push_subscriptions (endpoint, p256dh, auth, user_agent, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(endpoint) DO UPDATE SET
                p256dh = excluded.p256dh,
                auth = excluded.auth,
                user_agent = excluded.user_agent
            "#,
        )
        .bind(&sub.endpoint)
        .bind(&sub.p256dh)
        .bind(&sub.auth)
        .bind(&sub.user_agent)
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_push_subscription(&self, endpoint: &str) -> Result<u64> {
        let res = sqlx::query("DELETE FROM push_subscriptions WHERE endpoint = ?1")
            .bind(endpoint)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn list_push_subscriptions(&self) -> Result<Vec<PushSubscription>> {
        let rows = sqlx::query(
            r#"
            SELECT id, endpoint, p256dh, auth, user_agent, created_at
            FROM push_subscriptions
            ORDER BY id ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                let created_raw: String = r.get("created_at");
                Ok(PushSubscription {
                    id: r.get("id"),
                    endpoint: r.get("endpoint"),
                    p256dh: r.get("p256dh"),
                    auth: r.get("auth"),
                    user_agent: r.get("user_agent"),
                    created_at: parse_dt(&created_raw)?,
                })
            })
            .collect()
    }

    pub async fn insert_audit_log(&self, log: &NewAuditLog) -> Result<i64> {
        let res = sqlx::query(
            r#"
            INSERT INTO audit_logs
                (ticket_id, host_id, command, risk_tier, decision, exit_code, duration_ms, output_preview, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
        )
        .bind(&log.ticket_id)
        .bind(&log.host_id)
        .bind(&log.command)
        .bind(i64::from(log.risk_tier))
        .bind(&log.decision)
        .bind(log.exit_code.map(i64::from))
        .bind(log.duration_ms)
        .bind(&log.output_preview)
        .bind(log.created_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(res.last_insert_rowid())
    }

    pub async fn list_audit_logs(&self, q: &AuditQuery) -> Result<Vec<AuditLogEntry>> {
        let limit = if q.limit <= 0 { 50 } else { q.limit.min(200) };
        let offset = q.offset.max(0);

        let rows = match (&q.host_id, &q.decision) {
            (Some(host), Some(dec)) => {
                sqlx::query(
                    r#"
                    SELECT id, ticket_id, host_id, command, risk_tier, decision, exit_code,
                           duration_ms, output_preview, created_at
                    FROM audit_logs
                    WHERE host_id = ?1 AND decision = ?2
                    ORDER BY id DESC
                    LIMIT ?3 OFFSET ?4
                    "#,
                )
                .bind(host)
                .bind(dec)
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.pool)
                .await?
            }
            (Some(host), None) => {
                sqlx::query(
                    r#"
                    SELECT id, ticket_id, host_id, command, risk_tier, decision, exit_code,
                           duration_ms, output_preview, created_at
                    FROM audit_logs
                    WHERE host_id = ?1
                    ORDER BY id DESC
                    LIMIT ?2 OFFSET ?3
                    "#,
                )
                .bind(host)
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.pool)
                .await?
            }
            (None, Some(dec)) => {
                sqlx::query(
                    r#"
                    SELECT id, ticket_id, host_id, command, risk_tier, decision, exit_code,
                           duration_ms, output_preview, created_at
                    FROM audit_logs
                    WHERE decision = ?1
                    ORDER BY id DESC
                    LIMIT ?2 OFFSET ?3
                    "#,
                )
                .bind(dec)
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.pool)
                .await?
            }
            (None, None) => {
                sqlx::query(
                    r#"
                    SELECT id, ticket_id, host_id, command, risk_tier, decision, exit_code,
                           duration_ms, output_preview, created_at
                    FROM audit_logs
                    ORDER BY id DESC
                    LIMIT ?1 OFFSET ?2
                    "#,
                )
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.pool)
                .await?
            }
        };

        rows.into_iter()
            .map(|r| {
                let created_raw: String = r.get("created_at");
                let tier: i64 = r.get("risk_tier");
                let exit_code: Option<i64> = r.get("exit_code");
                Ok(AuditLogEntry {
                    id: r.get("id"),
                    ticket_id: r.get("ticket_id"),
                    host_id: r.get("host_id"),
                    command: r.get("command"),
                    risk_tier: tier as u8,
                    decision: r.get("decision"),
                    exit_code: exit_code.map(|v| v as i32),
                    duration_ms: r.get("duration_ms"),
                    output_preview: r.get("output_preview"),
                    created_at: parse_dt(&created_raw)?,
                })
            })
            .collect()
    }
}

fn parse_dt(s: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| BastionError::Internal(format!("invalid datetime '{s}' in sqlite: {e}")))
}

fn row_to_ticket(r: sqlx::sqlite::SqliteRow) -> Result<ApprovalTicket> {
    let tier: i64 = r.get("risk_tier");
    let status_raw: String = r.get("status");
    let exit_code: Option<i64> = r.get("exit_code");
    let created_raw: String = r.get("created_at");
    let expires_raw: String = r.get("expires_at");
    let resolved_raw: Option<String> = r.get("resolved_at");

    Ok(ApprovalTicket {
        id: r.get("id"),
        host_id: r.get("host_id"),
        cwd: r.get("cwd"),
        command: r.get("command"),
        reason: r.get("reason"),
        risk_tier: tier as u8,
        trust_key: r.get("trust_key"),
        status: TicketStatus::from_db(&status_raw),
        exit_code: exit_code.map(|v| v as i32),
        output_redacted: r.get("output_redacted"),
        error_message: r.get("error_message"),
        created_at: parse_dt(&created_raw)?,
        expires_at: parse_dt(&expires_raw)?,
        resolved_at: resolved_raw.as_deref().map(parse_dt).transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[tokio::test]
    async fn atomic_approve_prevents_double_approval_and_expired_approval() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        let now = Utc::now();
        let ticket = NewApprovalTicket {
            id: "apr_test_1".into(),
            host_id: "hk-gateway".into(),
            cwd: "/srv".into(),
            command: "systemctl restart caddy".into(),
            reason: "reload config".into(),
            risk_tier: 2,
            trust_key: Some("systemctl:restart".into()),
            created_at: now,
            expires_at: now + Duration::seconds(60),
        };
        store.create_ticket(&ticket).await.unwrap();

        let (r1, r2) = tokio::join!(
            store.try_approve_ticket("apr_test_1", now + Duration::seconds(1)),
            store.try_approve_ticket("apr_test_1", now + Duration::seconds(1)),
        );
        let wins = usize::from(r1.unwrap().is_some()) + usize::from(r2.unwrap().is_some());
        assert_eq!(wins, 1, "exactly one concurrent approval should succeed");

        // Expired ticket cannot be approved
        let expired = NewApprovalTicket {
            id: "apr_test_expired".into(),
            host_id: "hk-gateway".into(),
            cwd: "/srv".into(),
            command: "touch a".into(),
            reason: "test".into(),
            risk_tier: 1,
            trust_key: None,
            created_at: now - Duration::seconds(120),
            expires_at: now - Duration::seconds(1),
        };
        store.create_ticket(&expired).await.unwrap();
        assert!(
            store
                .try_approve_ticket("apr_test_expired", now)
                .await
                .unwrap()
                .is_none()
        );

        let expired_ids = store.expire_overdue_tickets(now).await.unwrap();
        assert_eq!(expired_ids, vec!["apr_test_expired".to_string()]);
    }

    #[tokio::test]
    async fn startup_recovery_marks_inflight_as_failed() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        let now = Utc::now();
        store
            .create_ticket(&NewApprovalTicket {
                id: "apr_inflight".into(),
                host_id: "home-nas".into(),
                cwd: "/".into(),
                command: "sleep 10".into(),
                reason: "test".into(),
                risk_tier: 2,
                trust_key: None,
                created_at: now,
                expires_at: now + Duration::seconds(60),
            })
            .await
            .unwrap();
        store.try_approve_ticket("apr_inflight", now).await.unwrap();
        store.mark_ticket_running("apr_inflight").await.unwrap();

        let recovered = store.recover_inflight_on_startup(now).await.unwrap();
        assert_eq!(recovered, 1);
        let t = store.get_ticket("apr_inflight").await.unwrap().unwrap();
        assert_eq!(t.status, TicketStatus::Failed);
    }
}
