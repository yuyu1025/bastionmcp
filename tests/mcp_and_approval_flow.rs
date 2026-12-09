use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt;

use bastion_mcp::config::{
    AppConfig, ApprovalMode, BastionConfig, ExecutionConfig, HostConfig, HostEnv,
    HostSecurityConfig, HostSshConfig, PolicyConfig, ServerConfig, StorageConfig, WebPushConfig,
};
use bastion_mcp::error::Result;
use bastion_mcp::session::{
    BoxFuture, ExecOutput, FileChunkOutput, HostRuntimeStatus, RemoteExecutor,
};
use bastion_mcp::storage::SqliteStore;
use bastion_mcp::web::auth::hash_password;
use bastion_mcp::{build_hub, build_router};

struct MockExecutor {
    cwd_by_host: Mutex<HashMap<String, String>>,
    executed: Mutex<Vec<(String, String)>>,
}

impl MockExecutor {
    fn new() -> Self {
        let mut m = HashMap::new();
        m.insert("hk-gateway".into(), "/srv/caddy".into());
        Self {
            cwd_by_host: Mutex::new(m),
            executed: Mutex::new(Vec::new()),
        }
    }
}

impl RemoteExecutor for MockExecutor {
    fn exec_in_session<'a>(
        &'a self,
        host_id: &'a str,
        command: &'a str,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<ExecOutput>> {
        Box::pin(async move {
            self.executed
                .lock()
                .await
                .push((host_id.to_string(), command.to_string()));
            let cwd = self.cached_cwd(host_id).await;
            let output = format!(
                "ok: {command}\napi_key=\"sk-supersecret12345678\"\n"
            );
            Ok(ExecOutput {
                stdout_combined: output,
                exit_code: 0,
                cwd,
                duration_ms: 12,
            })
        })
    }

    fn read_file_chunk<'a>(
        &'a self,
        _host_id: &'a str,
        path: &'a str,
        start_line: i64,
        _lines: usize,
    ) -> BoxFuture<'a, Result<FileChunkOutput>> {
        Box::pin(async move {
            Ok(FileChunkOutput {
                resolved_path: path.to_string(),
                start_line,
                lines_returned: 2,
                total_lines: 2,
                content: "Authorization: Bearer supersecret_token_999\nline2\n".into(),
            })
        })
    }

    fn reset_session<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move {
            self.cwd_by_host
                .lock()
                .await
                .insert(host_id.to_string(), "/home/ops".into());
            Ok("/home/ops".into())
        })
    }

    fn cached_cwd<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, String> {
        Box::pin(async move {
            self.cwd_by_host
                .lock()
                .await
                .get(host_id)
                .cloned()
                .unwrap_or_else(|| "/".into())
        })
    }

    fn host_status<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, HostRuntimeStatus> {
        Box::pin(async move {
            let cwd = self.cached_cwd(host_id).await;
            HostRuntimeStatus {
                online: true,
                rtt_ms: Some(4),
                cwd,
                last_error: None,
            }
        })
    }
}

fn test_config(admin_hash: String) -> AppConfig {
    let policy_raw = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config/policies.example.toml"),
    )
    .unwrap();
    let policies: PolicyConfig = toml::from_str(&policy_raw).unwrap();

    AppConfig {
        bastion: BastionConfig {
            server: ServerConfig {
                listen: "127.0.0.1:0".into(),
                external_url: "http://127.0.0.1:8787".into(),
                mcp_bearer_token: "bmcp_test_secret_token_12345".into(),
                web_admin_password_hash: admin_hash,
                allowed_origins: vec![],
            },
            storage: StorageConfig {
                sqlite_path: PathBuf::from(":memory:"),
            },
            execution: ExecutionConfig::default(),
            web_push: WebPushConfig::default(),
        },
        hosts: vec![HostConfig {
            id: "hk-gateway".into(),
            name: "HK Gateway".into(),
            env: HostEnv::Prod,
            tags: vec!["edge".into()],
            description: "Prod edge".into(),
            approval_mode: ApprovalMode::Suggest,
            ssh: HostSshConfig {
                address: "127.0.0.1:22".into(),
                username: "ops".into(),
                private_key_path: PathBuf::from("/tmp/fake"),
                tmux_session: "bastion_agent".into(),
                host_key_fingerprint: None,
                known_hosts_path: None,
                insecure_ignore_host_key: true,
            },
            security: HostSecurityConfig {
                denied_paths: vec!["/etc/shadow".into()],
            },
        }],
        policies,
    }
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn full_mcp_and_web_approval_lifecycle() {
    let admin_hash = hash_password("admin-pass-1234").unwrap();
    let cfg = Arc::new(test_config(admin_hash));
    let store = SqliteStore::connect_in_memory().await.unwrap();
    let exec = Arc::new(MockExecutor::new());
    let hub = build_hub(cfg, store, exec.clone()).unwrap();
    let app = build_router(hub);
    let bearer = "Bearer bmcp_test_secret_token_12345";

    // 1. Unauthorized MCP request is rejected
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. MCP initialize returns Mcp-Session-Id
    let init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": { "protocolVersion": "2025-03-26" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(!session_id.is_empty());

    // 3. JSON-RPC notification returns 202 Accepted
    let notif = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::AUTHORIZATION, bearer)
                .header("mcp-session-id", &session_id)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(notif.status(), StatusCode::ACCEPTED);

    // 4. Readonly exec_command auto-approves & redacts secrets
    let ro_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "exec_command",
                            "arguments": {
                                "host_id": "hk-gateway",
                                "command": "systemctl status caddy",
                                "reason": "check caddy health"
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let ro_json = read_json(ro_resp).await;
    let ro_payload: Value =
        serde_json::from_str(ro_json["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ro_payload["status"], "executed");
    let ro_out = ro_payload["output"].as_str().unwrap();
    assert!(ro_out.contains("api_key=\"[REDACTED]\""));
    assert!(!ro_out.contains("sk-supersecret12345678"));

    // 5. Tier 3 command is hard-denied
    let deny_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "exec_command",
                            "arguments": {
                                "host_id": "hk-gateway",
                                "command": "cat /etc/shadow",
                                "reason": "bad attempt"
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let deny_json = read_json(deny_resp).await;
    assert_eq!(deny_json["result"]["isError"], Value::Bool(true));

    // 6. Tier 2 command on suggest host returns pending_approval immediately
    let pending_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "exec_command",
                            "arguments": {
                                "host_id": "hk-gateway",
                                "command": "systemctl restart caddy",
                                "reason": "apply TLS update"
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let pending_json = read_json(pending_resp).await;
    let pending_payload: Value =
        serde_json::from_str(pending_json["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(pending_payload["status"], "pending_approval");
    let approval_id = pending_payload["approval_id"].as_str().unwrap().to_string();

    // 7. Web Admin login + approve with 15m grace trust
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"admin-pass-1234"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let approve_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/approvals/{approval_id}/approve"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"trust_15m":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);

    // Wait briefly for background execution
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 8. MCP check_approval returns completed + redacted output
    let check_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "check_approval",
                            "arguments": { "approval_id": approval_id }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let check_json = read_json(check_resp).await;
    let ticket_val: Value =
        serde_json::from_str(check_json["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ticket_val["status"], "completed");
    assert_eq!(ticket_val["exit_code"], 0);
    assert!(
        ticket_val["output_redacted"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );

    // 9. Second `systemctl restart nginx` hits 15m grace window (`systemctl:restart`) -> auto executes!
    let grace_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "exec_command",
                            "arguments": {
                                "host_id": "hk-gateway",
                                "command": "systemctl restart nginx",
                                "reason": "reload nginx too"
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let grace_json = read_json(grace_resp).await;
    let grace_payload: Value =
        serde_json::from_str(grace_json["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(grace_payload["status"], "executed");
    assert_eq!(grace_payload["via_grace_window"], Value::Bool(true));

    // 10. Different subcommand `systemctl stop sshd` does NOT match `systemctl:restart` -> still pending!
    let stop_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "exec_command",
                            "arguments": {
                                "host_id": "hk-gateway",
                                "command": "systemctl stop sshd",
                                "reason": "should still require approval"
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let stop_json = read_json(stop_resp).await;
    let stop_payload: Value =
        serde_json::from_str(stop_json["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(stop_payload["status"], "pending_approval");

    // 11. Embedded PWA assets served cleanly
    let sw_resp = app
        .clone()
        .oneshot(Request::builder().uri("/sw.js").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(sw_resp.status(), StatusCode::OK);
    assert_eq!(
        sw_resp.headers().get("service-worker-allowed").unwrap(),
        "/"
    );
}
