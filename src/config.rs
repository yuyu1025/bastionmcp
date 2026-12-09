use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{BastionError, Result};

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bastion: BastionConfig,
    pub hosts: Vec<HostConfig>,
    pub policies: PolicyConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BastionConfig {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub execution: ExecutionConfig,
    #[serde(default)]
    pub web_push: WebPushConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub listen: String,
    pub external_url: String,
    pub mcp_bearer_token: String,
    pub web_admin_password_hash: String,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

impl ServerConfig {
    pub fn is_https_external(&self) -> bool {
        self.external_url.starts_with("https://")
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageConfig {
    pub sqlite_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExecutionConfig {
    #[serde(default = "default_timeout_secs")]
    pub default_timeout_secs: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    #[serde(default = "default_approval_ttl_secs")]
    pub approval_ttl_secs: u64,
    #[serde(default = "default_grace_window_mins")]
    pub grace_window_mins: u64,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            default_timeout_secs: default_timeout_secs(),
            max_output_bytes: default_max_output_bytes(),
            approval_ttl_secs: default_approval_ttl_secs(),
            grace_window_mins: default_grace_window_mins(),
        }
    }
}

fn default_timeout_secs() -> u64 {
    30
}

fn default_max_output_bytes() -> usize {
    8192
}

fn default_approval_ttl_secs() -> u64 {
    300
}

fn default_grace_window_mins() -> u64 {
    15
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WebPushConfig {
    #[serde(default)]
    pub vapid_private_key: String,
    #[serde(default)]
    pub vapid_public_key: String,
    #[serde(default)]
    pub contact_email: String,
}

impl WebPushConfig {
    pub fn is_configured(&self) -> bool {
        !self.vapid_private_key.trim().is_empty()
            && !self.vapid_public_key.trim().is_empty()
            && !self.contact_email.trim().is_empty()
    }
}

#[derive(Debug, Clone, Deserialize)]
struct HostsFile {
    #[serde(default)]
    hosts: Vec<HostConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostEnv {
    Prod,
    Staging,
    Dev,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalMode {
    Suggest,
    AutoEdit,
    FullAuto,
}

impl ApprovalMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Suggest => "suggest",
            Self::AutoEdit => "auto-edit",
            Self::FullAuto => "full-auto",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostConfig {
    pub id: String,
    pub name: String,
    pub env: HostEnv,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub description: String,
    pub approval_mode: ApprovalMode,
    pub ssh: HostSshConfig,
    #[serde(default)]
    pub security: HostSecurityConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostSshConfig {
    pub address: String,
    pub username: String,
    pub private_key_path: PathBuf,
    #[serde(default = "default_tmux_session")]
    pub tmux_session: String,
    #[serde(default)]
    pub host_key_fingerprint: Option<String>,
    #[serde(default)]
    pub known_hosts_path: Option<PathBuf>,
    #[serde(default)]
    pub insecure_ignore_host_key: bool,
}

fn default_tmux_session() -> String {
    "bastion_agent".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct HostSecurityConfig {
    #[serde(default)]
    pub denied_paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    pub rules: PolicyRulesConfig,
    #[serde(default)]
    pub redaction: RedactionConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyRulesConfig {
    #[serde(default)]
    pub tier0_readonly_commands: Vec<String>,
    #[serde(default = "default_tier1_workspace_commands")]
    pub tier1_workspace_commands: Vec<String>,
    #[serde(default = "default_protected_system_paths")]
    pub protected_system_paths: Vec<String>,
    #[serde(default)]
    pub subcommand_readonly: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub tier3_hard_deny: Tier3HardDenyConfig,
}

fn default_tier1_workspace_commands() -> Vec<String> {
    [
        "mkdir", "touch", "cp", "mv", "tee", "ln", "chmod", "tar", "unzip", "gzip", "gunzip",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_protected_system_paths() -> Vec<String> {
    [
        "/etc", "/usr", "/boot", "/sys", "/proc", "/dev", "/sbin", "/bin", "/lib", "/lib64",
        "/root",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Tier3HardDenyConfig {
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub dangerous_patterns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedactionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub patterns: Vec<String>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            patterns: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

impl AppConfig {
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let bastion_path = dir.join("bastion.toml");
        let hosts_path = dir.join("hosts.toml");
        let policies_path = dir.join("policies.toml");

        let bastion: BastionConfig = read_toml(&bastion_path)?;
        let hosts_file: HostsFile = read_toml(&hosts_path)?;
        let policies: PolicyConfig = read_toml(&policies_path)?;

        let cfg = Self {
            bastion,
            hosts: hosts_file.hosts,
            policies,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        self.bastion
            .server
            .listen
            .parse::<SocketAddr>()
            .map_err(|e| {
                BastionError::Config(format!(
                    "invalid server.listen '{}': {e}",
                    self.bastion.server.listen
                ))
            })?;

        if !self.bastion.server.external_url.starts_with("http://")
            && !self.bastion.server.external_url.starts_with("https://")
        {
            return Err(BastionError::Config(
                "server.external_url must start with http:// or https://".into(),
            ));
        }

        if self.bastion.server.mcp_bearer_token.trim().len() < 12 {
            return Err(BastionError::Config(
                "server.mcp_bearer_token must be at least 12 characters".into(),
            ));
        }

        if self.bastion.server.web_admin_password_hash.trim().is_empty() {
            return Err(BastionError::Config(
                "server.web_admin_password_hash cannot be empty".into(),
            ));
        }

        if self.bastion.execution.default_timeout_secs == 0 {
            return Err(BastionError::Config(
                "execution.default_timeout_secs must be > 0".into(),
            ));
        }
        if self.bastion.execution.max_output_bytes < 256 {
            return Err(BastionError::Config(
                "execution.max_output_bytes must be >= 256".into(),
            ));
        }
        if self.bastion.execution.approval_ttl_secs < 10 {
            return Err(BastionError::Config(
                "execution.approval_ttl_secs must be >= 10".into(),
            ));
        }

        let mut seen_ids = HashSet::new();
        for host in &self.hosts {
            if host.id.trim().is_empty() {
                return Err(BastionError::Config("host.id cannot be empty".into()));
            }
            if !seen_ids.insert(host.id.clone()) {
                return Err(BastionError::Config(format!(
                    "duplicate host.id '{}'",
                    host.id
                )));
            }
            if host.ssh.address.trim().is_empty() || host.ssh.username.trim().is_empty() {
                return Err(BastionError::Config(format!(
                    "host '{}' ssh.address and ssh.username are required",
                    host.id
                )));
            }
            if host.ssh.tmux_session.trim().is_empty()
                || !host
                    .ssh
                    .tmux_session
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(BastionError::Config(format!(
                    "host '{}' ssh.tmux_session must match [A-Za-z0-9_-]+",
                    host.id
                )));
            }
            if !host.ssh.insecure_ignore_host_key
                && host.ssh.host_key_fingerprint.is_none()
                && host.ssh.known_hosts_path.is_none()
            {
                return Err(BastionError::Config(format!(
                    "host '{}' must configure ssh.host_key_fingerprint or ssh.known_hosts_path (or explicitly set insecure_ignore_host_key = true)",
                    host.id
                )));
            }
        }

        for pat in &self.policies.rules.tier3_hard_deny.dangerous_patterns {
            Regex::new(pat).map_err(|e| {
                BastionError::Config(format!("invalid tier3 dangerous_pattern '{pat}': {e}"))
            })?;
        }

        if self.policies.redaction.enabled {
            for pat in &self.policies.redaction.patterns {
                Regex::new(pat).map_err(|e| {
                    BastionError::Config(format!("invalid redaction pattern '{pat}': {e}"))
                })?;
            }
        }

        Ok(())
    }

    pub fn host_by_id(&self, host_id: &str) -> Option<&HostConfig> {
        self.hosts.iter().find(|h| h.id == host_id)
    }
}

fn read_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let raw = fs::read_to_string(path).map_err(|e| {
        BastionError::Config(format!("failed to read '{}': {e}", path.display()))
    })?;
    toml::from_str(&raw).map_err(|e| {
        BastionError::Config(format!("failed to parse '{}': {e}", path.display()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_configs_parse_and_validate() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("config");
        let bastion: BastionConfig = read_toml(&root.join("bastion.example.toml")).unwrap();
        let hosts: HostsFile = read_toml(&root.join("hosts.example.toml")).unwrap();
        let policies: PolicyConfig = read_toml(&root.join("policies.example.toml")).unwrap();

        let mut cfg = AppConfig {
            bastion,
            hosts: hosts.hosts,
            policies,
        };
        // Example home-nas has insecure_ignore_host_key = false without fingerprint; set one for validation test
        cfg.hosts[1].ssh.insecure_ignore_host_key = true;
        cfg.validate().unwrap();
        assert_eq!(cfg.hosts.len(), 2);
        assert_eq!(cfg.hosts[0].id, "hk-gateway");
        assert_eq!(cfg.hosts[0].approval_mode, ApprovalMode::Suggest);
    }
}
