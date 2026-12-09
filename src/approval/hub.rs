use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use tokio::sync::{RwLock, broadcast};
use tracing::{info, warn};
use uuid::Uuid;

use crate::approval::webpush::{PushPayload, WebPushService};
use crate::config::{AppConfig, ApprovalMode, HostEnv};
use crate::error::{BastionError, Result};
use crate::policy::{
    CommandTrustKey, PolicyDecision, PolicyEvaluator, Redactor, truncate_utf8_head_tail,
};
use crate::session::{FileChunkOutput, HostRuntimeStatus, RemoteExecutor};
use crate::storage::{
    ApprovalTicket, AuditLogEntry, AuditQuery, NewApprovalTicket, NewAuditLog, SqliteStore,
    TicketStatus,
};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubEvent {
    TicketCreated {
        ticket: ApprovalTicket,
    },
    TicketUpdated {
        ticket: ApprovalTicket,
    },
    TicketExpired {
        ticket_id: String,
    },
    HostModeChanged {
        host_id: String,
        approval_mode: ApprovalMode,
    },
    AuditRecorded {
        entry: AuditLogEntry,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CommandSubmission {
    Executed {
        host_id: String,
        cwd: String,
        exit_code: i32,
        risk_tier: u8,
        duration_ms: i64,
        output: String,
        via_grace_window: bool,
    },
    PendingApproval {
        approval_id: String,
        host_id: String,
        cwd: String,
        risk_tier: u8,
        expires_in_secs: u64,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct HostSummary {
    pub id: String,
    pub name: String,
    pub env: HostEnv,
    pub tags: Vec<String>,
    pub description: String,
    pub approval_mode: ApprovalMode,
    pub default_approval_mode: ApprovalMode,
    pub tmux_session: String,
    pub runtime: HostRuntimeStatus,
}

pub struct ApprovalHub {
    config: Arc<AppConfig>,
    store: SqliteStore,
    executor: Arc<dyn RemoteExecutor>,
    evaluator: PolicyEvaluator,
    redactor: Redactor,
    web_push: WebPushService,
    host_modes: RwLock<HashMap<String, ApprovalMode>>,
    grace_cache: RwLock<HashMap<(String, String), DateTime<Utc>>>,
    events_tx: broadcast::Sender<HubEvent>,
}

impl ApprovalHub {
    pub fn new(
        config: Arc<AppConfig>,
        store: SqliteStore,
        executor: Arc<dyn RemoteExecutor>,
        evaluator: PolicyEvaluator,
        redactor: Redactor,
        web_push: WebPushService,
    ) -> Arc<Self> {
        let mut modes = HashMap::with_capacity(config.hosts.len());
        for h in &config.hosts {
            modes.insert(h.id.clone(), h.approval_mode);
        }
        let (events_tx, _) = broadcast::channel(256);

        Arc::new(Self {
            config,
            store,
            executor,
            evaluator,
            redactor,
            web_push,
            host_modes: RwLock::new(modes),
            grace_cache: RwLock::new(HashMap::new()),
            events_tx,
        })
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    pub fn store(&self) -> &SqliteStore {
        &self.store
    }

    pub fn web_push(&self) -> &WebPushService {
        &self.web_push
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<HubEvent> {
        self.events_tx.subscribe()
    }

    fn emit(&self, event: HubEvent) {
        let _ = self.events_tx.send(event);
    }

    pub async fn effective_mode(&self, host_id: &str) -> Result<ApprovalMode> {
        self.host_modes
            .read()
            .await
            .get(host_id)
            .copied()
            .ok_or_else(|| BastionError::NotFound(format!("unknown host_id '{host_id}'")))
    }

    pub async fn set_host_mode(&self, host_id: &str, mode: ApprovalMode) -> Result<ApprovalMode> {
        let _ = self
            .config
            .host_by_id(host_id)
            .ok_or_else(|| BastionError::NotFound(format!("unknown host_id '{host_id}'")))?;
        {
            let mut modes = self.host_modes.write().await;
            modes.insert(host_id.to_string(), mode);
        }
        self.emit(HubEvent::HostModeChanged {
            host_id: host_id.to_string(),
            approval_mode: mode,
        });
        info!(host_id = %host_id, mode = %mode.as_str(), "updated host approval mode");
        Ok(mode)
    }

    pub async fn list_hosts(&self, tag_filter: Option<&str>) -> Vec<HostSummary> {
        let modes = self.host_modes.read().await.clone();
        let mut results = Vec::new();
        for host in &self.config.hosts {
            if let Some(tag) = tag_filter
                && !tag.is_empty()
                && !host.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
            {
                continue;
            }
            let runtime = self.executor.host_status(&host.id).await;
            let effective = modes.get(&host.id).copied().unwrap_or(host.approval_mode);
            results.push(HostSummary {
                id: host.id.clone(),
                name: host.name.clone(),
                env: host.env,
                tags: host.tags.clone(),
                description: host.description.clone(),
                approval_mode: effective,
                default_approval_mode: host.approval_mode,
                tmux_session: host.ssh.tmux_session.clone(),
                runtime,
            });
        }
        results
    }

    pub async fn submit_command(
        self: &Arc<Self>,
        host_id: &str,
        command: &str,
        reason: &str,
    ) -> Result<CommandSubmission> {
        let host = self
            .config
            .host_by_id(host_id)
            .ok_or_else(|| BastionError::NotFound(format!("unknown host_id '{host_id}'")))?
            .clone();

        if reason.trim().is_empty() {
            return Err(BastionError::BadRequest(
                "reason is required for exec_command".into(),
            ));
        }

        let cwd = self.executor.cached_cwd(host_id).await;
        let effective_mode = self.effective_mode(host_id).await?;
        let now = Utc::now();

        let grace_snapshot = self.grace_cache.read().await.clone();
        let decision = self.evaluator.evaluate(
            &host,
            effective_mode,
            &cwd,
            command,
            |hid: &str, key: &CommandTrustKey| {
                grace_snapshot
                    .get(&(hid.to_string(), key.to_key_string()))
                    .is_some_and(|exp| *exp > now)
            },
        );

        match decision {
            PolicyDecision::Deny {
                risk_tier,
                reason: deny_reason,
            } => {
                self.record_audit(NewAuditLog {
                    ticket_id: None,
                    host_id: host_id.to_string(),
                    command: command.to_string(),
                    risk_tier: risk_tier.as_u8(),
                    decision: "denied".into(),
                    exit_code: None,
                    duration_ms: 0,
                    output_preview: Some(deny_reason.clone()),
                    created_at: now,
                })
                .await;
                Err(BastionError::PolicyDenied(deny_reason))
            }

            PolicyDecision::AutoApprove {
                risk_tier,
                via_grace_window,
                ..
            } => {
                let timeout =
                    StdDuration::from_secs(self.config.bastion.execution.default_timeout_secs);
                let exec = self
                    .executor
                    .exec_in_session(host_id, command, timeout)
                    .await?;
                let redacted = self.format_output(&exec.stdout_combined);
                let decision_label = if via_grace_window {
                    "grace_approved"
                } else {
                    "auto_approved"
                };

                self.record_audit(NewAuditLog {
                    ticket_id: None,
                    host_id: host_id.to_string(),
                    command: command.to_string(),
                    risk_tier: risk_tier.as_u8(),
                    decision: decision_label.into(),
                    exit_code: Some(exec.exit_code),
                    duration_ms: exec.duration_ms,
                    output_preview: Some(truncate_utf8_head_tail(&redacted, 2048)),
                    created_at: Utc::now(),
                })
                .await;

                Ok(CommandSubmission::Executed {
                    host_id: host_id.to_string(),
                    cwd: exec.cwd,
                    exit_code: exec.exit_code,
                    risk_tier: risk_tier.as_u8(),
                    duration_ms: exec.duration_ms,
                    output: redacted,
                    via_grace_window,
                })
            }

            PolicyDecision::RequireApproval {
                risk_tier,
                trust_key,
                summary,
            } => {
                let ttl_secs = self.config.bastion.execution.approval_ttl_secs;
                let approval_id = format!("apr_{}", Uuid::now_v7().simple());
                let expires_at = now + Duration::seconds(ttl_secs as i64);

                let ticket = self
                    .store
                    .create_ticket(&NewApprovalTicket {
                        id: approval_id.clone(),
                        host_id: host_id.to_string(),
                        cwd: cwd.clone(),
                        command: command.to_string(),
                        reason: reason.to_string(),
                        risk_tier: risk_tier.as_u8(),
                        trust_key: trust_key.as_ref().map(CommandTrustKey::to_key_string),
                        created_at: now,
                        expires_at,
                    })
                    .await?;

                self.emit(HubEvent::TicketCreated {
                    ticket: ticket.clone(),
                });

                // Fire Web Push asynchronously so MCP returns immediately (<500ms)
                let push_svc = self.web_push.clone();
                let store = self.store.clone();
                let external_url = self.config.bastion.server.external_url.trim_end_matches('/').to_string();
                let payload = PushPayload {
                    title: format!("[BastionMCP] {} 请求执行 Tier-{} 命令", host_id, risk_tier.as_u8()),
                    body: format!("{} — {}", reason, truncate_utf8_head_tail(command, 140)),
                    ticket_id: approval_id.clone(),
                    host_id: host_id.to_string(),
                    risk_tier: risk_tier.as_u8(),
                    url: format!("{external_url}/?ticket={approval_id}"),
                };
                tokio::spawn(async move {
                    push_svc.notify_all(&store, &payload).await;
                });

                Ok(CommandSubmission::PendingApproval {
                    approval_id,
                    host_id: host_id.to_string(),
                    cwd,
                    risk_tier: risk_tier.as_u8(),
                    expires_in_secs: ttl_secs,
                    message: format!(
                        "该命令触发人工审批（{}），已推送至管理员 Web 审批台。请勿重复调用 exec_command，等待管理员确认后调用 check_approval 查询结果。",
                        summary
                    ),
                })
            }
        }
    }

    pub async fn approve_ticket(
        self: &Arc<Self>,
        ticket_id: &str,
        trust_15m: bool,
    ) -> Result<ApprovalTicket> {
        let now = Utc::now();
        let Some(ticket) = self.store.try_approve_ticket(ticket_id, now).await? else {
            // Distinguish not found vs already resolved/expired
            if let Some(existing) = self.store.get_ticket(ticket_id).await? {
                return Err(BastionError::Conflict(format!(
                    "ticket '{}' is already in '{}' state or expired",
                    ticket_id,
                    existing.status.as_str()
                )));
            }
            return Err(BastionError::NotFound(format!(
                "ticket '{}' not found",
                ticket_id
            )));
        };

        if trust_15m
            && let Some(ref key) = ticket.trust_key
        {
            let mins = self.config.bastion.execution.grace_window_mins as i64;
            let expires_at = now + Duration::minutes(mins);
            self.grace_cache
                .write()
                .await
                .insert((ticket.host_id.clone(), key.clone()), expires_at);
            info!(
                host_id = %ticket.host_id,
                trust_key = %key,
                mins = mins,
                "added temporary grace window trust"
            );
        }

        self.emit(HubEvent::TicketUpdated {
            ticket: ticket.clone(),
        });

        // Execute asynchronously in background task
        let hub = Arc::clone(self);
        let ticket_for_run = ticket.clone();
        tokio::spawn(async move {
            hub.execute_approved_ticket(ticket_for_run).await;
        });

        Ok(ticket)
    }

    async fn execute_approved_ticket(self: Arc<Self>, ticket: ApprovalTicket) {
        if let Err(e) = self.store.mark_ticket_running(&ticket.id).await {
            warn!(ticket_id = %ticket.id, error = %e, "failed to mark ticket running");
        } else if let Ok(Some(running_ticket)) = self.store.get_ticket(&ticket.id).await {
            self.emit(HubEvent::TicketUpdated {
                ticket: running_ticket,
            });
        }

        let timeout = StdDuration::from_secs(self.config.bastion.execution.default_timeout_secs);
        let start = Instant::now();
        let exec_res = self
            .executor
            .exec_in_session(&ticket.host_id, &ticket.command, timeout)
            .await;
        let elapsed_ms = start.elapsed().as_millis() as i64;

        match exec_res {
            Ok(exec) => {
                let redacted = self.format_output(&exec.stdout_combined);
                let updated = self
                    .store
                    .mark_ticket_finished(
                        &ticket.id,
                        TicketStatus::Completed,
                        Some(exec.exit_code),
                        Some(&redacted),
                        None,
                        Utc::now(),
                    )
                    .await;

                if let Ok(Some(t)) = updated {
                    self.emit(HubEvent::TicketUpdated { ticket: t });
                }

                self.record_audit(NewAuditLog {
                    ticket_id: Some(ticket.id.clone()),
                    host_id: ticket.host_id.clone(),
                    command: ticket.command.clone(),
                    risk_tier: ticket.risk_tier,
                    decision: "human_approved".into(),
                    exit_code: Some(exec.exit_code),
                    duration_ms: exec.duration_ms,
                    output_preview: Some(truncate_utf8_head_tail(&redacted, 2048)),
                    created_at: Utc::now(),
                })
                .await;
            }
            Err(err) => {
                let err_msg = err.to_string();
                let updated = self
                    .store
                    .mark_ticket_finished(
                        &ticket.id,
                        TicketStatus::Failed,
                        None,
                        None,
                        Some(&err_msg),
                        Utc::now(),
                    )
                    .await;

                if let Ok(Some(t)) = updated {
                    self.emit(HubEvent::TicketUpdated { ticket: t });
                }

                self.record_audit(NewAuditLog {
                    ticket_id: Some(ticket.id.clone()),
                    host_id: ticket.host_id.clone(),
                    command: ticket.command.clone(),
                    risk_tier: ticket.risk_tier,
                    decision: "human_approved_failed".into(),
                    exit_code: None,
                    duration_ms: elapsed_ms,
                    output_preview: Some(err_msg),
                    created_at: Utc::now(),
                })
                .await;
            }
        }
    }

    pub async fn reject_ticket(&self, ticket_id: &str) -> Result<ApprovalTicket> {
        let now = Utc::now();
        let Some(ticket) = self.store.try_reject_ticket(ticket_id, now).await? else {
            if let Some(existing) = self.store.get_ticket(ticket_id).await? {
                return Err(BastionError::Conflict(format!(
                    "ticket '{}' is already in '{}' state or expired",
                    ticket_id,
                    existing.status.as_str()
                )));
            }
            return Err(BastionError::NotFound(format!(
                "ticket '{}' not found",
                ticket_id
            )));
        };

        self.emit(HubEvent::TicketUpdated {
            ticket: ticket.clone(),
        });

        self.record_audit(NewAuditLog {
            ticket_id: Some(ticket.id.clone()),
            host_id: ticket.host_id.clone(),
            command: ticket.command.clone(),
            risk_tier: ticket.risk_tier,
            decision: "human_rejected".into(),
            exit_code: None,
            duration_ms: 0,
            output_preview: Some("Rejected by administrator".into()),
            created_at: now,
        })
        .await;

        Ok(ticket)
    }

    pub async fn check_approval(&self, approval_id: &str) -> Result<ApprovalTicket> {
        // Trigger opportunistic expiration check for freshness
        let _ = self.reap_expired_once().await;
        self.store
            .get_ticket(approval_id)
            .await?
            .ok_or_else(|| BastionError::NotFound(format!("approval_id '{approval_id}' not found")))
    }

    pub async fn read_file_chunk(
        &self,
        host_id: &str,
        path: &str,
        start_line: i64,
        lines: usize,
    ) -> Result<FileChunkOutput> {
        let mut chunk = self
            .executor
            .read_file_chunk(host_id, path, start_line, lines)
            .await?;
        chunk.content = self.format_output(&chunk.content);
        Ok(chunk)
    }

    pub async fn reset_session(&self, host_id: &str) -> Result<String> {
        self.executor.reset_session(host_id).await
    }

    pub async fn list_audit(&self, query: &AuditQuery) -> Result<Vec<AuditLogEntry>> {
        self.store.list_audit_logs(query).await
    }

    pub async fn reap_expired_once(&self) -> Result<usize> {
        let now = Utc::now();
        let expired = self.store.expire_overdue_tickets(now).await?;
        for id in &expired {
            self.emit(HubEvent::TicketExpired {
                ticket_id: id.clone(),
            });
        }
        // Also prune expired grace cache entries
        {
            let mut cache = self.grace_cache.write().await;
            cache.retain(|_, exp| *exp > now);
        }
        Ok(expired.len())
    }

    pub fn spawn_background_reaper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(StdDuration::from_secs(2));
            loop {
                interval.tick().await;
                if let Err(e) = hub.reap_expired_once().await {
                    warn!(error = %e, "background ticket expiration reaper failed");
                }
            }
        })
    }

    fn format_output(&self, raw: &str) -> String {
        let redacted = self.redactor.redact(raw);
        truncate_utf8_head_tail(&redacted, self.config.bastion.execution.max_output_bytes)
    }

    async fn record_audit(&self, log: NewAuditLog) {
        match self.store.insert_audit_log(&log).await {
            Ok(id) => {
                self.emit(HubEvent::AuditRecorded {
                    entry: AuditLogEntry {
                        id,
                        ticket_id: log.ticket_id,
                        host_id: log.host_id,
                        command: log.command,
                        risk_tier: log.risk_tier,
                        decision: log.decision,
                        exit_code: log.exit_code,
                        duration_ms: log.duration_ms,
                        output_preview: log.output_preview,
                        created_at: log.created_at,
                    },
                });
            }
            Err(e) => {
                warn!(error = %e, "failed to persist audit log");
            }
        }
    }
}
