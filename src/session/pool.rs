use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::ChannelMsg;
use russh::client;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, check_known_hosts_path, load_secret_key};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::config::{HostConfig, HostSshConfig};
use crate::error::{BastionError, Result};

#[derive(Debug, Clone)]
pub struct RawExecResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

struct BastionSshHandler {
    host_id: String,
    ssh_cfg: HostSshConfig,
}

impl client::Handler for BastionSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        if self.ssh_cfg.insecure_ignore_host_key {
            warn!(
                host_id = %self.host_id,
                "accepting SSH host key without verification (insecure_ignore_host_key = true)"
            );
            return Ok(true);
        }

        let pubkey_owned;
        let pubkey: &russh::keys::PublicKey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(cert) => {
                pubkey_owned = russh::keys::PublicKey::from(cert.public_key().clone());
                &pubkey_owned
            }
        };

        if let Some(ref expected_fp) = self.ssh_cfg.host_key_fingerprint {
            let actual_fp = pubkey.fingerprint(HashAlg::Sha256).to_string();
            let matched = actual_fp == expected_fp.trim();
            if !matched {
                warn!(
                    host_id = %self.host_id,
                    expected = %expected_fp,
                    actual = %actual_fp,
                    "SSH host key fingerprint mismatch"
                );
            }
            return Ok(matched);
        }

        if let Some(ref kh_path) = self.ssh_cfg.known_hosts_path {
            let (host, port) = split_host_port(&self.ssh_cfg.address);
            match check_known_hosts_path(host, port, pubkey, kh_path) {
                Ok(true) => return Ok(true),
                Ok(false) => {
                    warn!(
                        host_id = %self.host_id,
                        known_hosts = %kh_path.display(),
                        "SSH host key not found in known_hosts"
                    );
                    return Ok(false);
                }
                Err(e) => {
                    warn!(
                        host_id = %self.host_id,
                        error = %e,
                        "SSH known_hosts verification failed"
                    );
                    return Ok(false);
                }
            }
        }

        warn!(
            host_id = %self.host_id,
            "rejecting SSH host key because no verification method is configured"
        );
        Ok(false)
    }
}

struct PooledConn {
    handle: Option<Arc<client::Handle<BastionSshHandler>>>,
}

pub struct SshPool {
    hosts: HashMap<String, HostConfig>,
    conns: HashMap<String, Arc<Mutex<PooledConn>>>,
}

impl SshPool {
    pub fn new(hosts: &[HostConfig]) -> Self {
        let mut host_map = HashMap::with_capacity(hosts.len());
        let mut conn_map = HashMap::with_capacity(hosts.len());
        for h in hosts {
            host_map.insert(h.id.clone(), h.clone());
            conn_map.insert(h.id.clone(), Arc::new(Mutex::new(PooledConn { handle: None })));
        }
        Self {
            hosts: host_map,
            conns: conn_map,
        }
    }

    pub fn host_config(&self, host_id: &str) -> Result<&HostConfig> {
        self.hosts
            .get(host_id)
            .ok_or_else(|| BastionError::NotFound(format!("unknown host_id '{host_id}'")))
    }

    async fn get_or_connect(&self, host_id: &str) -> Result<Arc<client::Handle<BastionSshHandler>>> {
        let host = self.host_config(host_id)?.clone();
        let slot = self
            .conns
            .get(host_id)
            .ok_or_else(|| BastionError::NotFound(format!("unknown host_id '{host_id}'")))?
            .clone();

        let mut guard = slot.lock().await;
        if let Some(ref handle) = guard.handle
            && !handle.is_closed()
        {
            return Ok(handle.clone());
        }

        let handle = connect_host(&host).await?;
        let arc = Arc::new(handle);
        guard.handle = Some(arc.clone());
        Ok(arc)
    }

    pub async fn invalidate(&self, host_id: &str) {
        if let Some(slot) = self.conns.get(host_id) {
            let mut guard = slot.lock().await;
            guard.handle = None;
        }
    }

    /// Executes a command over a fresh SSH2 exec channel on the pooled connection,
    /// optionally writing `stdin_data` to the remote process before closing stdin.
    /// Automatically retries once if the pooled connection went stale.
    pub async fn exec_raw(
        &self,
        host_id: &str,
        command: &str,
        stdin_data: Option<&[u8]>,
    ) -> Result<RawExecResult> {
        match self.exec_raw_once(host_id, command, stdin_data).await {
            Ok(res) => Ok(res),
            Err(first_err) => {
                debug!(host_id = %host_id, error = %first_err, "SSH exec failed, reconnecting once");
                self.invalidate(host_id).await;
                self.exec_raw_once(host_id, command, stdin_data).await
            }
        }
    }

    async fn exec_raw_once(
        &self,
        host_id: &str,
        command: &str,
        stdin_data: Option<&[u8]>,
    ) -> Result<RawExecResult> {
        let handle = self.get_or_connect(host_id).await?;
        let mut channel = handle
            .channel_open_session()
            .await
            .map_err(|e| BastionError::Ssh(format!("open channel on '{host_id}': {e}")))?;

        channel
            .exec(true, command)
            .await
            .map_err(|e| BastionError::Ssh(format!("exec on '{host_id}': {e}")))?;

        if let Some(data) = stdin_data {
            if !data.is_empty() {
                channel
                    .data(data)
                    .await
                    .map_err(|e| BastionError::Ssh(format!("write stdin on '{host_id}': {e}")))?;
            }
            channel
                .eof()
                .await
                .map_err(|e| BastionError::Ssh(format!("send eof on '{host_id}': {e}")))?;
        }

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    stdout.extend_from_slice(&data);
                }
                ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 {
                        stderr.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = Some(exit_status as i32);
                }
                _ => {}
            }
        }

        Ok(RawExecResult {
            stdout,
            stderr,
            exit_code: exit_code.unwrap_or(0),
        })
    }

    pub async fn probe(&self, host_id: &str) -> Result<u64> {
        let start = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            self.exec_raw(host_id, "true", None),
        )
        .await
        .map_err(|_| BastionError::Timeout(5))??;
        if res.exit_code != 0 {
            return Err(BastionError::Ssh(format!(
                "probe exited with code {}",
                res.exit_code
            )));
        }
        Ok(start.elapsed().as_millis() as u64)
    }
}

async fn connect_host(host: &HostConfig) -> Result<client::Handle<BastionSshHandler>> {
    let key_pair = load_secret_key(&host.ssh.private_key_path, None).map_err(|e| {
        BastionError::Ssh(format!(
            "failed to load SSH private key '{}' for '{}': {e}",
            host.ssh.private_key_path.display(),
            host.id
        ))
    })?;

    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        ..Default::default()
    });

    let handler = BastionSshHandler {
        host_id: host.id.clone(),
        ssh_cfg: host.ssh.clone(),
    };

    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        client::connect(config, &host.ssh.address, handler),
    )
    .await
    .map_err(|_| {
        BastionError::Ssh(format!(
            "TCP/SSH connect timeout to '{}' ({})",
            host.id, host.ssh.address
        ))
    })?
    .map_err(|e| {
        BastionError::Ssh(format!(
            "SSH connect failed to '{}' ({}): {e}",
            host.id, host.ssh.address
        ))
    })?;

    let hash_alg = session
        .best_supported_rsa_hash()
        .await
        .map_err(|e| BastionError::Ssh(format!("negotiate rsa hash on '{}': {e}", host.id)))?
        .flatten();

    let auth_res = session
        .authenticate_publickey(
            &host.ssh.username,
            PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg),
        )
        .await
        .map_err(|e| {
            BastionError::Ssh(format!(
                "SSH publickey auth error on '{}' as '{}': {e}",
                host.id, host.ssh.username
            ))
        })?;

    if !auth_res.success() {
        return Err(BastionError::Ssh(format!(
            "SSH publickey authentication rejected on '{}' for user '{}'",
            host.id, host.ssh.username
        )));
    }

    debug!(host_id = %host.id, address = %host.ssh.address, "SSH connection established");
    Ok(session)
}

fn split_host_port(addr: &str) -> (&str, u16) {
    if let Some((h, p)) = addr.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.trim_matches(['[', ']']), port);
    }
    (addr, 22)
}
