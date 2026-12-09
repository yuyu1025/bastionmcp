use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::sync::{Mutex, RwLock};
use tracing::warn;

use crate::config::HostConfig;
use crate::error::{BastionError, Result};
use crate::policy::{normalize_path, path_matches_prefix};
use crate::session::pool::SshPool;
use crate::session::{BoxFuture, ExecOutput, FileChunkOutput, HostRuntimeStatus, RemoteExecutor};

const REMOTE_MAX_TRANSFER_BYTES: usize = 262_144; // 256 KiB cap across SSH wire

struct HostSessionMeta {
    cwd: String,
    online: bool,
    rtt_ms: Option<u64>,
    last_error: Option<String>,
}

pub struct SshSessionManager {
    pool: Arc<SshPool>,
    hosts: HashMap<String, HostConfig>,
    tmux_locks: HashMap<String, Arc<Mutex<()>>>,
    meta: HashMap<String, Arc<RwLock<HostSessionMeta>>>,
}

impl SshSessionManager {
    pub fn new(hosts: &[HostConfig]) -> Self {
        let pool = Arc::new(SshPool::new(hosts));
        let mut host_map = HashMap::with_capacity(hosts.len());
        let mut locks = HashMap::with_capacity(hosts.len());
        let mut meta = HashMap::with_capacity(hosts.len());

        for h in hosts {
            let default_cwd = if h.ssh.username == "root" {
                "/root".to_string()
            } else {
                format!("/home/{}", h.ssh.username)
            };
            host_map.insert(h.id.clone(), h.clone());
            locks.insert(h.id.clone(), Arc::new(Mutex::new(())));
            meta.insert(
                h.id.clone(),
                Arc::new(RwLock::new(HostSessionMeta {
                    cwd: default_cwd,
                    online: false,
                    rtt_ms: None,
                    last_error: None,
                })),
            );
        }

        Self {
            pool,
            hosts: host_map,
            tmux_locks: locks,
            meta,
        }
    }

    fn host_cfg(&self, host_id: &str) -> Result<&HostConfig> {
        self.hosts
            .get(host_id)
            .ok_or_else(|| BastionError::NotFound(format!("unknown host_id '{host_id}'")))
    }

    async fn exec_in_session_impl(
        &self,
        host_id: &str,
        command: &str,
        timeout: Duration,
    ) -> Result<ExecOutput> {
        let host = self.host_cfg(host_id)?.clone();
        let lock = self
            .tmux_locks
            .get(host_id)
            .ok_or_else(|| BastionError::NotFound(format!("unknown host_id '{host_id}'")))?
            .clone();

        // Serialize command dispatch per host tmux pane
        let _pane_guard = lock.lock().await;
        let start = Instant::now();

        let session_name = &host.ssh.tmux_session;
        let coordinator = build_tmux_coordinator_script(session_name, REMOTE_MAX_TRANSFER_BYTES);

        let run_future = self
            .pool
            .exec_raw(host_id, &coordinator, Some(command.as_bytes()));

        let raw = match tokio::time::timeout(timeout, run_future).await {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => {
                self.record_error(host_id, e.to_string()).await;
                return Err(e);
            }
            Err(_) => {
                // Send Ctrl-C to interrupt runaway foreground process in tmux pane
                let cancel_cmd = format!("tmux send-keys -t '{session_name}' C-c 2>/dev/null || true");
                if let Err(e) = tokio::time::timeout(
                    Duration::from_secs(3),
                    self.pool.exec_raw(host_id, &cancel_cmd, None),
                )
                .await
                {
                    warn!(host_id = %host_id, error = ?e, "failed to deliver Ctrl-C after timeout");
                }
                return Err(BastionError::Timeout(timeout.as_secs()));
            }
        };

        let duration_ms = start.elapsed().as_millis() as i64;
        let stdout_str = String::from_utf8_lossy(&raw.stdout).into_owned();
        let stderr_str = String::from_utf8_lossy(&raw.stderr).into_owned();

        if stderr_str.contains("__BMCP_NO_TMUX__") {
            let err = BastionError::Ssh(format!(
                "remote host '{host_id}' does not have `tmux` installed"
            ));
            self.record_error(host_id, err.to_string()).await;
            return Err(err);
        }

        if stdout_str.starts_with("__BMCP_PANE_DEAD__") {
            return Err(BastionError::Ssh(format!(
                "tmux session '{}' on '{host_id}' exited unexpectedly (e.g. command called `exit`); run another command or reset_session to recreate it",
                session_name
            )));
        }

        let (exit_code, cwd, body) = parse_coordinator_output(&stdout_str).ok_or_else(|| {
            BastionError::Ssh(format!(
                "malformed tmux coordinator response on '{host_id}' (rc={}): stderr='{}'",
                raw.exit_code,
                stderr_str.trim()
            ))
        })?;

        self.record_success(host_id, &cwd, duration_ms as u64).await;

        Ok(ExecOutput {
            stdout_combined: body,
            exit_code,
            cwd,
            duration_ms,
        })
    }

    async fn read_file_chunk_impl(
        &self,
        host_id: &str,
        path: &str,
        start_line: i64,
        lines: usize,
    ) -> Result<FileChunkOutput> {
        let host = self.host_cfg(host_id)?.clone();
        let lines = lines.clamp(1, 300);

        if path.trim().is_empty() {
            return Err(BastionError::BadRequest("path cannot be empty".into()));
        }

        // Pre-flight lexical check against denied_paths
        let cwd = self.cached_cwd(host_id).await;
        let lexical = normalize_path(path, &cwd, Some(&host.ssh.username));
        check_denied_paths(&lexical, &host.security.denied_paths)?;

        // Resolve realpath on remote host FIRST before reading any file content (blocks symlink bypass)
        let path_b64 = BASE64.encode(path.as_bytes());
        let resolve_script = format!(
            "TARGET=$(printf '%s' '{path_b64}' | base64 -d); \
             if command -v realpath >/dev/null 2>&1; then realpath -m -- \"$TARGET\"; \
             elif command -v readlink >/dev/null 2>&1; then readlink -f -- \"$TARGET\" || printf '%s\\n' \"$TARGET\"; \
             else printf '%s\\n' \"$TARGET\"; fi"
        );
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            self.pool.exec_raw(host_id, &resolve_script, None),
        )
        .await
        .map_err(|_| BastionError::Timeout(10))??;

        let resolved_raw = String::from_utf8_lossy(&res.stdout).trim().to_string();
        let resolved_path = if resolved_raw.is_empty() {
            lexical
        } else {
            normalize_path(&resolved_raw, "/", Some(&host.ssh.username))
        };
        check_denied_paths(&resolved_path, &host.security.denied_paths)?;

        let resolved_b64 = BASE64.encode(resolved_path.as_bytes());
        let read_script = if start_line < 0 {
            let tail_n = start_line.unsigned_abs();
            format!(
                "FILE=$(printf '%s' '{resolved_b64}' | base64 -d); \
                 [ -f \"$FILE\" ] || {{ echo '__BMCP_FILE_MISSING__' >&2; exit 2; }}; \
                 [ -r \"$FILE\" ] || {{ echo '__BMCP_FILE_UNREADABLE__' >&2; exit 13; }}; \
                 TOTAL=$(wc -l < \"$FILE\" | tr -d ' '); \
                 printf '__BMCP_LINES__:%s\\n' \"$TOTAL\"; \
                 tail -n {tail_n} -- \"$FILE\" | head -n {lines}"
            )
        } else {
            let start = start_line.max(1) as u64;
            let end = start.saturating_add(lines as u64).saturating_sub(1);
            format!(
                "FILE=$(printf '%s' '{resolved_b64}' | base64 -d); \
                 [ -f \"$FILE\" ] || {{ echo '__BMCP_FILE_MISSING__' >&2; exit 2; }}; \
                 [ -r \"$FILE\" ] || {{ echo '__BMCP_FILE_UNREADABLE__' >&2; exit 13; }}; \
                 TOTAL=$(wc -l < \"$FILE\" | tr -d ' '); \
                 printf '__BMCP_LINES__:%s\\n' \"$TOTAL\"; \
                 sed -n '{start},{end}p' -- \"$FILE\""
            )
        };

        let read_res = tokio::time::timeout(
            Duration::from_secs(15),
            self.pool.exec_raw(host_id, &read_script, None),
        )
        .await
        .map_err(|_| BastionError::Timeout(15))??;

        let stderr_str = String::from_utf8_lossy(&read_res.stderr);
        if stderr_str.contains("__BMCP_FILE_MISSING__") {
            return Err(BastionError::NotFound(format!(
                "file '{resolved_path}' does not exist on '{host_id}'"
            )));
        }
        if stderr_str.contains("__BMCP_FILE_UNREADABLE__") {
            return Err(BastionError::Forbidden(format!(
                "file '{resolved_path}' is not readable on '{host_id}'"
            )));
        }
        if read_res.exit_code != 0 {
            return Err(BastionError::Ssh(format!(
                "failed to read '{resolved_path}' on '{host_id}': {}",
                stderr_str.trim()
            )));
        }

        let stdout_str = String::from_utf8_lossy(&read_res.stdout);
        let (total_lines, content) = parse_file_chunk_output(&stdout_str);
        let lines_returned = if content.is_empty() {
            0
        } else {
            content.lines().count()
        };

        Ok(FileChunkOutput {
            resolved_path,
            start_line,
            lines_returned,
            total_lines,
            content,
        })
    }

    async fn reset_session_impl(&self, host_id: &str) -> Result<String> {
        let host = self.host_cfg(host_id)?.clone();
        let lock = self
            .tmux_locks
            .get(host_id)
            .ok_or_else(|| BastionError::NotFound(format!("unknown host_id '{host_id}'")))?
            .clone();

        let _pane_guard = lock.lock().await;
        let session_name = &host.ssh.tmux_session;
        let script = format!(
            "command -v tmux >/dev/null 2>&1 || {{ echo '__BMCP_NO_TMUX__' >&2; exit 127; }}; \
             tmux kill-session -t '{session_name}' 2>/dev/null || true; \
             tmux new-session -d -s '{session_name}' 'TERM=dumb PS1=\"\" bash --noprofile --norc'; \
             tmux set-option -t '{session_name}' status off >/dev/null 2>&1 || true; \
             tmux set-option -t '{session_name}' mouse off >/dev/null 2>&1 || true; \
             pwd"
        );

        let start = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            self.pool.exec_raw(host_id, &script, None),
        )
        .await
        .map_err(|_| BastionError::Timeout(10))??;

        let stderr_str = String::from_utf8_lossy(&res.stderr);
        if stderr_str.contains("__BMCP_NO_TMUX__") {
            return Err(BastionError::Ssh(format!(
                "remote host '{host_id}' does not have `tmux` installed"
            )));
        }

        let new_cwd = String::from_utf8_lossy(&res.stdout).trim().to_string();
        let cwd = if new_cwd.is_empty() {
            "/".to_string()
        } else {
            new_cwd
        };
        self.record_success(host_id, &cwd, start.elapsed().as_millis() as u64)
            .await;
        Ok(cwd)
    }

    async fn record_success(&self, host_id: &str, cwd: &str, rtt_ms: u64) {
        if let Some(m) = self.meta.get(host_id) {
            let mut w = m.write().await;
            w.cwd = cwd.to_string();
            w.online = true;
            w.rtt_ms = Some(rtt_ms);
            w.last_error = None;
        }
    }

    async fn record_error(&self, host_id: &str, err: String) {
        if let Some(m) = self.meta.get(host_id) {
            let mut w = m.write().await;
            w.online = false;
            w.last_error = Some(err);
        }
    }
}

impl RemoteExecutor for SshSessionManager {
    fn exec_in_session<'a>(
        &'a self,
        host_id: &'a str,
        command: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<ExecOutput>> {
        Box::pin(self.exec_in_session_impl(host_id, command, timeout))
    }

    fn read_file_chunk<'a>(
        &'a self,
        host_id: &'a str,
        path: &'a str,
        start_line: i64,
        lines: usize,
    ) -> BoxFuture<'a, Result<FileChunkOutput>> {
        Box::pin(self.read_file_chunk_impl(host_id, path, start_line, lines))
    }

    fn reset_session<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, Result<String>> {
        Box::pin(self.reset_session_impl(host_id))
    }

    fn cached_cwd<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, String> {
        Box::pin(async move {
            if let Some(m) = self.meta.get(host_id) {
                return m.read().await.cwd.clone();
            }
            "/".to_string()
        })
    }

    fn host_status<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, HostRuntimeStatus> {
        Box::pin(async move {
            match self.pool.probe(host_id).await {
                Ok(rtt) => {
                    if let Some(m) = self.meta.get(host_id) {
                        let mut w = m.write().await;
                        w.online = true;
                        w.rtt_ms = Some(rtt);
                        w.last_error = None;
                        return HostRuntimeStatus {
                            online: true,
                            rtt_ms: Some(rtt),
                            cwd: w.cwd.clone(),
                            last_error: None,
                        };
                    }
                    HostRuntimeStatus {
                        online: true,
                        rtt_ms: Some(rtt),
                        cwd: "/".into(),
                        last_error: None,
                    }
                }
                Err(e) => {
                    self.record_error(host_id, e.to_string()).await;
                    let cwd = self.cached_cwd(host_id).await;
                    HostRuntimeStatus {
                        online: false,
                        rtt_ms: None,
                        cwd,
                        last_error: Some(e.to_string()),
                    }
                }
            }
        })
    }
}

fn check_denied_paths(norm_path: &str, denied_paths: &[String]) -> Result<()> {
    for denied in denied_paths {
        let norm_denied = normalize_path(denied, "/", None);
        if path_matches_prefix(norm_path, &norm_denied) {
            return Err(BastionError::PolicyDenied(format!(
                "Path '{norm_path}' is restricted by host denied_paths policy"
            )));
        }
    }
    Ok(())
}

fn build_tmux_coordinator_script(session_name: &str, max_transfer_bytes: usize) -> String {
    format!(
        r#"set -eu
command -v tmux >/dev/null 2>&1 || {{ echo '__BMCP_NO_TMUX__' >&2; exit 127; }}
SESSION='{session_name}'
MAX_READ={max_transfer_bytes}
TMPDIR=$(mktemp -d '/tmp/.bmcp.XXXXXX')
chmod 700 "$TMPDIR"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM HUP
cat > "$TMPDIR/cmd.sh"
if ! tmux has-session -t "$SESSION" 2>/dev/null; then
  tmux new-session -d -s "$SESSION" 'TERM=dumb PS1="" bash --noprofile --norc'
  tmux set-option -t "$SESSION" status off >/dev/null 2>&1 || true
  tmux set-option -t "$SESSION" mouse off >/dev/null 2>&1 || true
  sleep 0.1 2>/dev/null || sleep 1
fi
LINE="__rc=0; source '$TMPDIR/cmd.sh' </dev/null >'$TMPDIR/out' 2>&1 || __rc=\$?; printf '%d\n%s\n' \"\$__rc\" \"\$PWD\" >'$TMPDIR/done.tmp' && mv '$TMPDIR/done.tmp' '$TMPDIR/done'"
tmux send-keys -t "$SESSION" -l -- "$LINE"
tmux send-keys -t "$SESSION" Enter
while [ ! -f "$TMPDIR/done" ]; do
  if ! tmux has-session -t "$SESSION" 2>/dev/null; then
    printf '__BMCP_PANE_DEAD__\n'
    exit 0
  fi
  sleep 0.03 2>/dev/null || sleep 1
done
RC=$(sed -n '1p' "$TMPDIR/done")
CWD=$(sed -n '2p' "$TMPDIR/done")
printf '__BMCP_META__:%s:%s\n' "$RC" "$CWD"
SZ=$(wc -c < "$TMPDIR/out" | tr -d ' ')
if [ "$SZ" -le "$MAX_READ" ]; then
  cat "$TMPDIR/out"
else
  HALF=$((MAX_READ / 2))
  head -c "$HALF" "$TMPDIR/out"
  printf '\n... [remote truncated %s bytes] ...\n' "$((SZ - MAX_READ))"
  tail -c "$HALF" "$TMPDIR/out"
fi"#
    )
}

fn parse_coordinator_output(raw: &str) -> Option<(i32, String, String)> {
    let (header, rest) = match raw.split_once('\n') {
        Some((h, r)) => (h, r),
        None => (raw, ""),
    };
    let payload = header.strip_prefix("__BMCP_META__:")?;
    let (rc_str, cwd) = payload.split_once(':')?;
    let exit_code = rc_str.trim().parse::<i32>().ok()?;
    Some((exit_code, cwd.trim().to_string(), rest.to_string()))
}

fn parse_file_chunk_output(raw: &str) -> (u64, String) {
    if let Some((header, rest)) = raw.split_once('\n')
        && let Some(num) = header.strip_prefix("__BMCP_LINES__:")
        && let Ok(total) = num.trim().parse::<u64>()
    {
        return (total, rest.to_string());
    }
    (0, raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coordinator_meta_and_body() {
        let raw = "__BMCP_META__:42:/var/log/caddy\nline 1\nline 2\n";
        let (rc, cwd, body) = parse_coordinator_output(raw).unwrap();
        assert_eq!(rc, 42);
        assert_eq!(cwd, "/var/log/caddy");
        assert_eq!(body, "line 1\nline 2\n");
    }

    #[test]
    fn parses_file_chunk_header() {
        let raw = "__BMCP_LINES__:128\nhello\nworld\n";
        let (total, body) = parse_file_chunk_output(raw);
        assert_eq!(total, 128);
        assert_eq!(body, "hello\nworld\n");
    }
}
