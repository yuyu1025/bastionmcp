use crate::config::{ApprovalMode, HostConfig};
use crate::policy::ast_analyzer::{AnalysisResult, AstAnalyzer, CommandTrustKey, RiskTier};

#[derive(Debug, Clone)]
pub enum PolicyDecision {
    AutoApprove {
        risk_tier: RiskTier,
        via_grace_window: bool,
        summary: String,
    },
    RequireApproval {
        risk_tier: RiskTier,
        trust_key: Option<CommandTrustKey>,
        summary: String,
    },
    Deny {
        risk_tier: RiskTier,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct PolicyEvaluator {
    analyzer: AstAnalyzer,
}

impl PolicyEvaluator {
    pub fn new(analyzer: AstAnalyzer) -> Self {
        Self { analyzer }
    }

    pub fn evaluate<F>(
        &self,
        host: &HostConfig,
        effective_mode: ApprovalMode,
        cwd: &str,
        command: &str,
        is_trusted_in_grace: F,
    ) -> PolicyDecision
    where
        F: FnOnce(&str, &CommandTrustKey) -> bool,
    {
        let analysis: AnalysisResult = self.analyzer.analyze(
            command,
            cwd,
            Some(&host.ssh.username),
            &host.security.denied_paths,
        );

        if analysis.risk_tier == RiskTier::Tier3HardDeny {
            return PolicyDecision::Deny {
                risk_tier: RiskTier::Tier3HardDeny,
                reason: analysis
                    .deny_reason
                    .unwrap_or_else(|| "Command blocked by Tier-3 hard-deny policy".into()),
            };
        }

        let auto_by_mode = match (effective_mode, analysis.risk_tier) {
            (_, RiskTier::Tier0ReadOnly) => true,
            (ApprovalMode::Suggest, _) => false,
            (ApprovalMode::AutoEdit, RiskTier::Tier1WorkspaceWrite) => true,
            (ApprovalMode::AutoEdit, _) => false,
            (ApprovalMode::FullAuto, RiskTier::Tier1WorkspaceWrite | RiskTier::Tier2PrivilegedChange) => true,
            (_, RiskTier::Tier3HardDeny) => false,
        };

        if auto_by_mode {
            return PolicyDecision::AutoApprove {
                risk_tier: analysis.risk_tier,
                via_grace_window: false,
                summary: analysis.summary,
            };
        }

        if let Some(ref key) = analysis.trust_key
            && is_trusted_in_grace(&host.id, key)
        {
            return PolicyDecision::AutoApprove {
                risk_tier: analysis.risk_tier,
                via_grace_window: true,
                summary: format!("{} (trusted in grace window)", analysis.summary),
            };
        }

        PolicyDecision::RequireApproval {
            risk_tier: analysis.risk_tier,
            trust_key: analysis.trust_key,
            summary: analysis.summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HostEnv, HostSecurityConfig, HostSshConfig, PolicyConfig};
    use std::path::{Path, PathBuf};

    fn make_host(mode: ApprovalMode) -> HostConfig {
        HostConfig {
            id: "hk-gateway".into(),
            name: "HK".into(),
            env: HostEnv::Prod,
            tags: vec![],
            description: String::new(),
            approval_mode: mode,
            ssh: HostSshConfig {
                address: "127.0.0.1:22".into(),
                username: "ops".into(),
                private_key_path: PathBuf::from("/tmp/key"),
                tmux_session: "bastion_agent".into(),
                host_key_fingerprint: None,
                known_hosts_path: None,
                insecure_ignore_host_key: true,
            },
            security: HostSecurityConfig {
                denied_paths: vec!["/etc/shadow".into()],
            },
        }
    }

    fn make_evaluator() -> PolicyEvaluator {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("config/policies.example.toml");
        let raw = std::fs::read_to_string(p).unwrap();
        let cfg: PolicyConfig = toml::from_str(&raw).unwrap();
        PolicyEvaluator::new(AstAnalyzer::from_config(&cfg.rules).unwrap())
    }

    #[test]
    fn tri_state_permission_matrix_and_grace_window() {
        let ev = make_evaluator();
        let host = make_host(ApprovalMode::Suggest);

        // Tier 1 in suggest -> RequireApproval
        assert!(matches!(
            ev.evaluate(&host, ApprovalMode::Suggest, "/srv", "touch foo", |_, _| false),
            PolicyDecision::RequireApproval { risk_tier: RiskTier::Tier1WorkspaceWrite, .. }
        ));
        // Tier 1 in auto-edit -> AutoApprove
        assert!(matches!(
            ev.evaluate(&host, ApprovalMode::AutoEdit, "/srv", "touch foo", |_, _| false),
            PolicyDecision::AutoApprove { risk_tier: RiskTier::Tier1WorkspaceWrite, .. }
        ));
        // Tier 2 in auto-edit -> RequireApproval
        assert!(matches!(
            ev.evaluate(&host, ApprovalMode::AutoEdit, "/srv", "systemctl restart caddy", |_, _| false),
            PolicyDecision::RequireApproval { risk_tier: RiskTier::Tier2PrivilegedChange, .. }
        ));
        // Tier 2 in full-auto -> AutoApprove
        assert!(matches!(
            ev.evaluate(&host, ApprovalMode::FullAuto, "/srv", "systemctl restart caddy", |_, _| false),
            PolicyDecision::AutoApprove { risk_tier: RiskTier::Tier2PrivilegedChange, .. }
        ));
        // Tier 3 in full-auto -> STILL Deny
        assert!(matches!(
            ev.evaluate(&host, ApprovalMode::FullAuto, "/srv", "reboot", |_, _| true),
            PolicyDecision::Deny { .. }
        ));
        // Grace window approves Tier 2 without bypassing Tier 3
        assert!(matches!(
            ev.evaluate(&host, ApprovalMode::Suggest, "/srv", "systemctl restart caddy", |_, k| {
                k.to_key_string() == "systemctl:restart"
            }),
            PolicyDecision::AutoApprove { via_grace_window: true, .. }
        ));
    }
}
