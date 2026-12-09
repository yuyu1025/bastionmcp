use std::collections::{HashMap, HashSet};

use regex::Regex;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};

use crate::config::PolicyRulesConfig;
use crate::error::{BastionError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum RiskTier {
    Tier0ReadOnly = 0,
    Tier1WorkspaceWrite = 1,
    Tier2PrivilegedChange = 2,
    Tier3HardDeny = 3,
}

impl RiskTier {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CommandTrustKey {
    pub binary: String,
    pub subcommand: Option<String>,
}

impl CommandTrustKey {
    pub fn to_key_string(&self) -> String {
        match &self.subcommand {
            Some(sub) => format!("{}:{}", self.binary, sub),
            None => self.binary.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnalysisResult {
    pub risk_tier: RiskTier,
    pub deny_reason: Option<String>,
    pub trust_key: Option<CommandTrustKey>,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct AstAnalyzer {
    tier0_commands: HashSet<String>,
    tier1_commands: HashSet<String>,
    protected_system_paths: Vec<String>,
    subcommand_readonly: HashMap<String, Vec<Vec<String>>>,
    tier3_commands: HashSet<String>,
    tier3_patterns: Vec<Regex>,
}

const MULTI_SUBCOMMAND_CLIS: &[&str] = &[
    "docker",
    "systemctl",
    "git",
    "kubectl",
    "ip",
    "apt",
    "apt-get",
    "yum",
    "dnf",
    "pacman",
    "service",
    "supervisorctl",
    "helm",
    "ufw",
    "firewall-cmd",
    "nginx",
    "caddy",
    "pm2",
    "podman",
    "compose",
];

const COMMAND_WRAPPERS: &[&str] = &[
    "sudo", "su", "doas", "nohup", "nice", "ionice", "stdbuf", "chroot", "timeout", "time",
    "command", "builtin", "exec",
];

const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ash", "ksh", "fish"];

impl AstAnalyzer {
    pub fn from_config(cfg: &PolicyRulesConfig) -> Result<Self> {
        let tier0_commands = cfg.tier0_readonly_commands.iter().cloned().collect();
        let tier1_commands = cfg.tier1_workspace_commands.iter().cloned().collect();
        let protected_system_paths = cfg
            .protected_system_paths
            .iter()
            .map(|p| normalize_path(p, "/", None))
            .collect();

        let mut subcommand_readonly: HashMap<String, Vec<Vec<String>>> = HashMap::new();
        for (bin, subs) in &cfg.subcommand_readonly {
            let parsed = subs
                .iter()
                .map(|s| s.split_whitespace().map(String::from).collect::<Vec<_>>())
                .filter(|v| !v.is_empty())
                .collect();
            subcommand_readonly.insert(bin.clone(), parsed);
        }

        let tier3_commands = cfg.tier3_hard_deny.commands.iter().cloned().collect();
        let mut tier3_patterns = Vec::with_capacity(cfg.tier3_hard_deny.dangerous_patterns.len());
        for pat in &cfg.tier3_hard_deny.dangerous_patterns {
            let re = Regex::new(pat).map_err(|e| {
                BastionError::Config(format!("invalid tier3 regex '{pat}': {e}"))
            })?;
            tier3_patterns.push(re);
        }

        Ok(Self {
            tier0_commands,
            tier1_commands,
            protected_system_paths,
            subcommand_readonly,
            tier3_commands,
            tier3_patterns,
        })
    }

    pub fn analyze(
        &self,
        command: &str,
        cwd: &str,
        username: Option<&str>,
        denied_paths: &[String],
    ) -> AnalysisResult {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return AnalysisResult {
                risk_tier: RiskTier::Tier3HardDeny,
                deny_reason: Some("Empty command is not allowed".into()),
                trust_key: None,
                summary: "empty command".into(),
            };
        }

        let norm_denied: Vec<String> = denied_paths
            .iter()
            .map(|p| normalize_path(p, "/", username))
            .collect();

        let mut ctx = WalkContext {
            cwd,
            username,
            denied_paths: &norm_denied,
            max_tier: RiskTier::Tier0ReadOnly,
            deny_reason: None,
            command_count: 0,
            last_trust_key: None,
            reasons: Vec::new(),
        };

        self.analyze_script(trimmed, &mut ctx, 0);

        let trust_key = if ctx.command_count == 1 && ctx.max_tier < RiskTier::Tier3HardDeny {
            ctx.last_trust_key
        } else {
            None
        };

        let summary = if let Some(ref reason) = ctx.deny_reason {
            reason.clone()
        } else if ctx.reasons.is_empty() {
            format!("tier-{} command", ctx.max_tier.as_u8())
        } else {
            ctx.reasons.join("; ")
        };

        AnalysisResult {
            risk_tier: ctx.max_tier,
            deny_reason: ctx.deny_reason,
            trust_key,
            summary,
        }
    }

    fn analyze_script(&self, script: &str, ctx: &mut WalkContext<'_>, depth: usize) {
        if depth > 4 {
            ctx.elevate(RiskTier::Tier2PrivilegedChange, "deeply nested shell script");
            return;
        }

        for re in &self.tier3_patterns {
            if re.is_match(script) {
                ctx.deny("Command matched Tier-3 destructive pattern");
                return;
            }
        }

        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .is_err()
        {
            ctx.deny("Internal bash parser initialization failure");
            return;
        }

        let Some(tree) = parser.parse(script, None) else {
            ctx.elevate(RiskTier::Tier2PrivilegedChange, "bash AST parse returned none");
            self.scan_raw_tokens_for_denied(script, ctx);
            return;
        };

        let root = tree.root_node();
        if root.has_error() || root.is_missing() {
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                "malformed bash syntax (fail-closed)",
            );
            self.scan_raw_tokens_for_denied(script, ctx);
        }

        self.walk_node(root, script, ctx, depth);
    }

    fn scan_raw_tokens_for_denied(&self, script: &str, ctx: &mut WalkContext<'_>) {
        for tok in script.split_whitespace() {
            let unquoted = strip_quotes(tok);
            if looks_like_path(&unquoted) {
                ctx.check_denied_path(&unquoted);
            }
        }
    }

    fn walk_node(&self, node: Node<'_>, src: &str, ctx: &mut WalkContext<'_>, depth: usize) {
        if ctx.max_tier == RiskTier::Tier3HardDeny {
            return;
        }

        match node.kind() {
            "command" => {
                self.evaluate_command_node(node, src, ctx, depth);
                // Also descend into children to catch nested command_substitution / redirects
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() != "command_name" {
                        self.walk_node(child, src, ctx, depth);
                    }
                }
                return;
            }
            "file_redirect" => {
                self.evaluate_file_redirect(node, src, ctx);
            }
            "heredoc_redirect" => {
                // Heredoc is input redirection (stdin); still inspect children for command_substitution
            }
            "process_substitution" => {
                // >(cmd) or <(cmd) - inspect inner commands
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.walk_node(child, src, ctx, depth);
            if ctx.max_tier == RiskTier::Tier3HardDeny {
                return;
            }
        }
    }

    fn evaluate_file_redirect(&self, node: Node<'_>, src: &str, ctx: &mut WalkContext<'_>) {
        let text = node_text(node, src).trim();

        // Pure input redirections (<, <<, <<<) still need denied_paths inspection on target!
        let mut op = "";
        let mut target_text = None;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            let k = child.kind();
            if matches!(
                k,
                ">" | ">>" | "&>" | "&>>" | ">|" | "<>" | "<" | "<&" | ">&"
            ) {
                op = k;
            } else if k != "file_descriptor" && !child.is_extra() {
                target_text = Some(strip_quotes(node_text(child, src)));
            }
        }

        if let Some(ref target) = target_text {
            ctx.check_denied_path(target);
            if ctx.max_tier == RiskTier::Tier3HardDeny {
                return;
            }
        }

        // Pure input redirect (< file) or fd duplication (>&2, 2>&1) is read-only
        if op == "<" || op == "<&" {
            return;
        }
        if op == ">&"
            && let Some(ref t) = target_text
            && (t == "-" || t.chars().all(|c| c.is_ascii_digit()))
        {
            return;
        }

        if matches!(op, ">" | ">>" | "&>" | "&>>" | ">|" | "<>" | ">&") {
            let target = target_text.as_deref().unwrap_or("");
            if target == "/dev/null" {
                return;
            }
            if target.is_empty() || is_fd_dup(text) {
                return;
            }
            let norm = normalize_path(target, ctx.cwd, ctx.username);
            if self.is_protected_system_path(&norm) {
                ctx.elevate(
                    RiskTier::Tier2PrivilegedChange,
                    &format!("redirect writes to protected path '{norm}'"),
                );
            } else {
                ctx.elevate(
                    RiskTier::Tier1WorkspaceWrite,
                    &format!("output redirect to '{target}'"),
                );
            }
        }
    }

    fn evaluate_command_node(&self, node: Node<'_>, src: &str, ctx: &mut WalkContext<'_>, depth: usize) {
        let mut cmd_name_raw: Option<String> = None;
        let mut cmd_name_dynamic = false;
        let mut args: Vec<String> = Vec::new();

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            match child.kind() {
                "command_name" => {
                    let txt = node_text(child, src).trim();
                    if contains_dynamic_expansion(child) {
                        cmd_name_dynamic = true;
                    }
                    cmd_name_raw = Some(strip_quotes(txt));
                }
                "file_redirect" | "heredoc_redirect" | "variable_assignment" => {
                    // Handled by tree walk (variable_assignment before cmd is safe unless dynamic)
                }
                _ if child.is_named() => {
                    args.push(strip_quotes(node_text(child, src).trim()));
                }
                _ => {}
            }
        }

        let Some(cmd_raw) = cmd_name_raw else {
            return;
        };

        ctx.command_count += 1;

        // Always inspect all arguments for denied_paths
        for arg in &args {
            self.check_arg_paths_for_denied(arg, ctx);
            if ctx.max_tier == RiskTier::Tier3HardDeny {
                return;
            }
        }
        // Also check if cmd_raw itself is an executable inside a denied path
        if cmd_raw.contains('/') {
            ctx.check_denied_path(&cmd_raw);
            if ctx.max_tier == RiskTier::Tier3HardDeny {
                return;
            }
        }

        if cmd_name_dynamic {
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                "dynamic command name expansion",
            );
            return;
        }

        let bin = extract_basename(&cmd_raw).to_string();
        self.evaluate_invocation(&bin, &args, ctx, depth);
    }

    fn evaluate_invocation(
        &self,
        bin: &str,
        args: &[String],
        ctx: &mut WalkContext<'_>,
        depth: usize,
    ) {
        // 1. Tier 3 hard-deny command list
        if self.tier3_commands.contains(bin) {
            ctx.deny(&format!("Command '{bin}' is hard-denied by Tier-3 policy"));
            return;
        }

        // 2. Shell builtins that execute arbitrary code
        if matches!(bin, "eval" | "source" | ".") {
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                &format!("dynamic shell builtin '{bin}'"),
            );
            ctx.set_trust_key(bin, None);
            return;
        }

        // 3. `env` special handling: bare `env` is Tier 0; `env <cmd>` evaluates inner command
        if bin == "env" {
            if let Some((inner_bin, inner_args)) = unwrap_env_args(args) {
                ctx.elevate(
                    RiskTier::Tier2PrivilegedChange,
                    &format!("env wrapper executing '{inner_bin}'"),
                );
                self.evaluate_invocation(inner_bin, inner_args, ctx, depth + 1);
            } else {
                // Pure environment inspection
                ctx.set_trust_key("env", None);
            }
            return;
        }

        // 4. Privileged / execution wrappers (sudo, su, timeout, nohup, etc.)
        if COMMAND_WRAPPERS.contains(&bin) {
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                &format!("command wrapper '{bin}'"),
            );
            if let Some((inner_bin, inner_args)) = unwrap_wrapper_args(bin, args) {
                self.evaluate_invocation(inner_bin, inner_args, ctx, depth + 1);
            }
            ctx.set_trust_key(bin, first_non_flag(args).map(String::from));
            return;
        }

        // 5. `xargs`
        if bin == "xargs" {
            ctx.elevate(RiskTier::Tier2PrivilegedChange, "xargs dynamic execution");
            if let Some((inner_bin, inner_args)) = unwrap_wrapper_args(bin, args) {
                self.evaluate_invocation(inner_bin, inner_args, ctx, depth + 1);
            }
            ctx.set_trust_key("xargs", None);
            return;
        }

        // 6. Subshell interpreters (`bash -c "..."`, `sh -c "..."`)
        if SHELL_INTERPRETERS.contains(&bin) {
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                &format!("shell interpreter '{bin}'"),
            );
            if let Some(script) = extract_shell_c_script(args) {
                self.analyze_script(script, ctx, depth + 1);
            }
            ctx.set_trust_key(bin, None);
            return;
        }

        // 7. Special inspection for `rm`
        if bin == "rm" {
            self.evaluate_rm(args, ctx);
            return;
        }

        // 8. Special inspection for `sed`
        if bin == "sed" || bin == "gsed" {
            self.evaluate_sed(args, ctx);
            return;
        }

        // 9. Special inspection for `awk` / `gawk` / `mawk`
        if matches!(bin, "awk" | "gawk" | "mawk" | "nawk") {
            self.evaluate_awk(args, ctx);
            return;
        }

        // 10. Special inspection for `find`
        if bin == "find" {
            self.evaluate_find(args, ctx);
            return;
        }

        // 11. Multi-subcommand CLIs (docker, systemctl, git, kubectl, ip, ...)
        if let Some(allowed_subs) = self.subcommand_readonly.get(bin) {
            let (leading_flags, positionals) = split_leading_flags(args);
            let matched = leading_flags.is_empty()
                && allowed_subs.iter().any(|allowed| {
                    positionals.len() >= allowed.len()
                        && allowed
                            .iter()
                            .zip(positionals.iter())
                            .all(|(a, b)| a == *b)
                });

            let sub = positionals.first().map(|s| (*s).to_string());
            ctx.set_trust_key(bin, sub.clone());

            if !matched {
                ctx.elevate(
                    RiskTier::Tier2PrivilegedChange,
                    &format!(
                        "subcommand '{} {}' is not in readonly allowlist",
                        bin,
                        sub.as_deref().unwrap_or("<args>")
                    ),
                );
            }
            return;
        }

        // 12. Tier 0 readonly commands
        if self.tier0_commands.contains(bin) {
            ctx.set_trust_key(bin, None);
            return;
        }

        // 13. Tier 1 routine workspace file operations
        if self.tier1_commands.contains(bin) {
            let touches_protected = args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .any(|a| self.is_protected_system_path(&normalize_path(a, ctx.cwd, ctx.username)));

            ctx.set_trust_key(bin, None);
            if touches_protected {
                ctx.elevate(
                    RiskTier::Tier2PrivilegedChange,
                    &format!("'{bin}' targets protected system path"),
                );
            } else {
                ctx.elevate(
                    RiskTier::Tier1WorkspaceWrite,
                    &format!("workspace file operation '{bin}'"),
                );
            }
            return;
        }

        // 14. Default fail-safe: unrecognized commands are Tier 2
        let sub = if MULTI_SUBCOMMAND_CLIS.contains(&bin) {
            first_non_flag(args).map(String::from)
        } else {
            None
        };
        ctx.set_trust_key(bin, sub);
        ctx.elevate(
            RiskTier::Tier2PrivilegedChange,
            &format!("command '{bin}' requires approval"),
        );
    }

    fn evaluate_rm(&self, args: &[String], ctx: &mut WalkContext<'_>) {
        let mut recursive = false;
        let mut force = false;
        let mut targets = Vec::new();
        let mut end_of_flags = false;

        for arg in args {
            if !end_of_flags && arg == "--" {
                end_of_flags = true;
                continue;
            }
            if !end_of_flags && arg.starts_with('-') {
                if arg == "--recursive" {
                    recursive = true;
                } else if arg == "--force" {
                    force = true;
                } else if !arg.starts_with("--") {
                    if arg.contains('r') || arg.contains('R') {
                        recursive = true;
                    }
                    if arg.contains('f') {
                        force = true;
                    }
                }
            } else {
                targets.push(arg.as_str());
            }
        }

        for t in &targets {
            let norm = normalize_path(t, ctx.cwd, ctx.username);
            if recursive
                && (norm == "/"
                    || norm == "/*"
                    || matches!(
                        norm.as_str(),
                        "/etc" | "/usr" | "/var" | "/boot" | "/home" | "/root" | "/bin" | "/sbin"
                    ))
            {
                ctx.deny(&format!("Destructive recursive rm on '{norm}' is forbidden"));
                return;
            }
            if self.is_protected_system_path(&norm) {
                ctx.elevate(
                    RiskTier::Tier2PrivilegedChange,
                    &format!("rm targets protected path '{norm}'"),
                );
            }
        }

        ctx.set_trust_key("rm", None);
        if recursive || force {
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                "recursive or forced rm requires approval",
            );
        } else {
            ctx.elevate(RiskTier::Tier1WorkspaceWrite, "workspace file removal");
        }
    }

    fn evaluate_sed(&self, args: &[String], ctx: &mut WalkContext<'_>) {
        let mut in_place = false;
        let mut has_exec_or_write_cmd = false;

        for arg in args {
            if arg == "-i" || arg.starts_with("-i") || arg.starts_with("--in-place") {
                in_place = true;
            }
            // Detect GNU sed execute (`e`) or write (`w file`) flags in script expressions
            if !arg.starts_with('-') {
                let lower = arg.as_str();
                if lower.contains("/e")
                    || lower.ends_with('e') && lower.len() > 2 && lower.contains('/')
                    || lower.contains("/w ")
                    || lower.starts_with("w ")
                {
                    has_exec_or_write_cmd = true;
                }
            }
        }

        ctx.set_trust_key("sed", None);
        if has_exec_or_write_cmd {
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                "sed script contains write/exec directive",
            );
        } else if in_place {
            let touches_protected = args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .any(|a| {
                    looks_like_path(a)
                        && self.is_protected_system_path(&normalize_path(a, ctx.cwd, ctx.username))
                });
            if touches_protected {
                ctx.elevate(
                    RiskTier::Tier2PrivilegedChange,
                    "sed -i targets protected system path",
                );
            } else {
                ctx.elevate(RiskTier::Tier1WorkspaceWrite, "sed in-place edit");
            }
        }
    }

    fn evaluate_awk(&self, args: &[String], ctx: &mut WalkContext<'_>) {
        let joined = args.join(" ");
        if joined.contains("system(")
            || joined.contains("system (")
            || joined.contains("getline")
            || joined.contains(" > ")
            || joined.contains(">>")
            || joined.contains("| \"")
            || joined.contains("|\"")
        {
            ctx.set_trust_key("awk", None);
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                "awk program invokes system/pipe/redirect",
            );
        }
    }

    fn evaluate_find(&self, args: &[String], ctx: &mut WalkContext<'_>) {
        const DANGEROUS_FIND_FLAGS: &[&str] = &[
            "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprint0",
            "-fprintf",
        ];
        if args
            .iter()
            .any(|a| DANGEROUS_FIND_FLAGS.contains(&a.as_str()))
        {
            ctx.set_trust_key("find", None);
            ctx.elevate(
                RiskTier::Tier2PrivilegedChange,
                "find invokes -delete/-exec/-fprint",
            );
        }
    }

    fn check_arg_paths_for_denied(&self, arg: &str, ctx: &mut WalkContext<'_>) {
        // Also inspect `--flag=/path/to/secret` style arguments
        if let Some((_, val)) = arg.split_once('=')
            && !val.is_empty()
        {
            ctx.check_denied_path(val);
            if ctx.max_tier == RiskTier::Tier3HardDeny {
                return;
            }
        }

        if arg.starts_with('-') {
            return;
        }

        ctx.check_denied_path(arg);
    }

    fn is_protected_system_path(&self, norm_path: &str) -> bool {
        self.protected_system_paths
            .iter()
            .any(|prefix| path_matches_prefix(norm_path, prefix))
    }
}

struct WalkContext<'a> {
    cwd: &'a str,
    username: Option<&'a str>,
    denied_paths: &'a [String],
    max_tier: RiskTier,
    deny_reason: Option<String>,
    command_count: usize,
    last_trust_key: Option<CommandTrustKey>,
    reasons: Vec<String>,
}

impl<'a> WalkContext<'a> {
    fn elevate(&mut self, tier: RiskTier, reason: &str) {
        if tier > self.max_tier {
            self.max_tier = tier;
        }
        if tier >= RiskTier::Tier1WorkspaceWrite && self.reasons.len() < 4 {
            self.reasons.push(reason.to_string());
        }
    }

    fn deny(&mut self, reason: &str) {
        self.max_tier = RiskTier::Tier3HardDeny;
        if self.deny_reason.is_none() {
            self.deny_reason = Some(reason.to_string());
        }
    }

    fn set_trust_key(&mut self, binary: &str, subcommand: Option<String>) {
        self.last_trust_key = Some(CommandTrustKey {
            binary: binary.to_string(),
            subcommand,
        });
    }

    fn check_denied_path(&mut self, raw_path: &str) {
        if raw_path.is_empty() {
            return;
        }
        let norm = normalize_path(raw_path, self.cwd, self.username);
        for denied in self.denied_paths {
            if path_matches_prefix(&norm, denied) {
                self.deny(&format!(
                    "Path '{}' (resolved '{}') is restricted by host policy",
                    raw_path, norm
                ));
                return;
            }
        }
    }
}

pub fn normalize_path(raw: &str, cwd: &str, username: Option<&str>) -> String {
    let expanded = if raw == "~" || raw.starts_with("~/") {
        let home = match username {
            Some("root") => "/root".to_string(),
            Some(u) if !u.is_empty() => format!("/home/{u}"),
            _ => "/root".to_string(),
        };
        if raw == "~" {
            home
        } else {
            format!("{home}{}", &raw[1..])
        }
    } else if raw.starts_with('/') {
        raw.to_string()
    } else {
        let base = if cwd.starts_with('/') { cwd } else { "/" };
        format!("{base}/{raw}")
    };

    let mut stack: Vec<&str> = Vec::new();
    for part in expanded.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            p => stack.push(p),
        }
    }

    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p = path.trim_end_matches('/');
    let pre = prefix.trim_end_matches('/');
    if pre.is_empty() {
        return true;
    }
    p == pre || p.starts_with(&format!("{pre}/"))
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    node.utf8_text(src.as_bytes()).unwrap_or("")
}

fn contains_dynamic_expansion(node: Node<'_>) -> bool {
    if matches!(
        node.kind(),
        "simple_expansion" | "expansion" | "command_substitution"
    ) {
        return true;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if contains_dynamic_expansion(child) {
            return true;
        }
    }
    false
}

fn strip_quotes(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2 && ((b[0] == b'"' && b[b.len() - 1] == b'"') || (b[0] == b'\'' && b[b.len() - 1] == b'\'')) {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn extract_basename(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

fn looks_like_path(tok: &str) -> bool {
    tok.starts_with('/') || tok.starts_with("./") || tok.starts_with("../") || tok.starts_with("~/")
}

fn is_fd_dup(redirect_text: &str) -> bool {
    let compact: String = redirect_text.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(
        compact.as_str(),
        "2>&1" | "1>&2" | ">&1" | ">&2" | "2>&-" | "1>&-"
    )
}

fn split_leading_flags(args: &[String]) -> (Vec<&str>, Vec<&str>) {
    let mut flags = Vec::new();
    let mut positionals = Vec::new();
    let mut seen_pos = false;
    for a in args {
        if !seen_pos && a.starts_with('-') {
            flags.push(a.as_str());
        } else {
            seen_pos = true;
            if !a.starts_with('-') {
                positionals.push(a.as_str());
            }
        }
    }
    (flags, positionals)
}

fn first_non_flag(args: &[String]) -> Option<&str> {
    args.iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
}

fn unwrap_env_args(args: &[String]) -> Option<(&str, &[String])> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-u" || a == "-C" || a == "-S" {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        if a.contains('=') && !a.starts_with('/') {
            i += 1;
            continue;
        }
        return Some((extract_basename(a), &args[i + 1..]));
    }
    if i < args.len() {
        Some((extract_basename(&args[i]), &args[i + 1..]))
    } else {
        None
    }
}

fn unwrap_wrapper_args<'a>(wrapper: &str, args: &'a [String]) -> Option<(&'a str, &'a [String])> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if a.starts_with('-') {
            // Flags that commonly take a value in sudo/timeout/xargs
            if matches!(
                (wrapper, a.as_str()),
                ("sudo", "-u" | "-g" | "-C" | "-h" | "-p")
                    | ("timeout", "-k" | "-s")
                    | ("xargs", "-I" | "-n" | "-P" | "-d" | "-L")
                    | ("nice", "-n")
            ) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        // `timeout 10 cmd` -> skip duration token
        if wrapper == "timeout" && a.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
            continue;
        }
        return Some((extract_basename(a), &args[i + 1..]));
    }
    if i < args.len() {
        Some((extract_basename(&args[i]), &args[i + 1..]))
    } else {
        None
    }
}

fn extract_shell_c_script(args: &[String]) -> Option<&str> {
    for (idx, a) in args.iter().enumerate() {
        if a == "-c" || (a.starts_with('-') && !a.starts_with("--") && a.contains('c')) {
            return args.get(idx + 1).map(String::as_str);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PolicyConfig;
    use std::path::Path;

    fn load_example_analyzer() -> AstAnalyzer {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("config/policies.example.toml");
        let raw = std::fs::read_to_string(p).unwrap();
        let cfg: PolicyConfig = toml::from_str(&raw).unwrap();
        AstAnalyzer::from_config(&cfg.rules).unwrap()
    }

    #[test]
    fn tier0_readonly_commands_and_subcommands() {
        let a = load_example_analyzer();
        let denied = vec!["/etc/shadow".into(), "/root/.ssh".into()];

        for cmd in [
            "ls -la /var/log",
            "ps aux | grep nginx | wc -l",
            "docker ps -a",
            "docker compose logs --tail 50 api",
            "systemctl status caddy",
            "git status && git log -n 5",
            "env",
            "cat /var/log/syslog 2>/dev/null | tail -n 20",
            "sed -n '1,20p' /var/log/syslog",
            "find /var/log -name '*.log'",
        ] {
            let res = a.analyze(cmd, "/srv/app", Some("ops"), &denied);
            assert_eq!(
                res.risk_tier,
                RiskTier::Tier0ReadOnly,
                "expected Tier0 for `{cmd}`, got {:?} ({})",
                res.risk_tier,
                res.summary
            );
        }
    }

    #[test]
    fn compound_redirect_and_substitution_bypasses_are_caught() {
        let a = load_example_analyzer();
        let denied = vec!["/etc/shadow".into(), "/root/.ssh".into()];

        // Redirects
        assert_eq!(
            a.analyze("echo hello > notes.txt", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier1WorkspaceWrite
        );
        assert_eq!(
            a.analyze("echo bad > /etc/hosts", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier2PrivilegedChange
        );

        // Chained commands (wooden barrel principle)
        assert_eq!(
            a.analyze("ls -la && systemctl restart caddy", "/srv/app", Some("ops"), &denied)
                .risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
        assert_eq!(
            a.analyze("cat $(rm -rf /tmp/foo)", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
        assert_eq!(
            a.analyze("ls && rm -rf /", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier3HardDeny
        );

        // Wrapper bypasses
        assert_eq!(
            a.analyze("env rm -rf /", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier3HardDeny
        );
        assert_eq!(
            a.analyze("env touch /tmp/x", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
        assert_eq!(
            a.analyze("bash -c 'reboot'", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier3HardDeny
        );
        assert_eq!(
            a.analyze("sudo systemctl restart caddy", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
        assert_eq!(
            a.analyze("sudo shutdown -h now", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier3HardDeny
        );
    }

    #[test]
    fn sed_awk_find_dangerous_flags_elevate() {
        let a = load_example_analyzer();
        let denied: Vec<String> = vec![];

        assert_eq!(
            a.analyze("sed -i 's/foo/bar/' app.conf", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier1WorkspaceWrite
        );
        assert_eq!(
            a.analyze("sed -i 's/foo/bar/' /etc/caddy/Caddyfile", "/srv/app", Some("ops"), &denied)
                .risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
        assert_eq!(
            a.analyze("sed 's/.*/id/e' input.txt", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
        assert_eq!(
            a.analyze("awk 'BEGIN{system(\"id\")}'", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
        assert_eq!(
            a.analyze("find . -name '*.tmp' -delete", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
        assert_eq!(
            a.analyze("find . -exec rm {} \\;", "/srv/app", Some("ops"), &denied).risk_tier,
            RiskTier::Tier2PrivilegedChange
        );
    }

    #[test]
    fn denied_paths_normalization_blocks_traversal_and_relative_access() {
        let a = load_example_analyzer();
        let denied = vec![
            "/etc/shadow".into(),
            "/root/.ssh".into(),
            "/etc/sing-box/config.json".into(),
        ];

        for (cwd, cmd) in [
            ("/", "cat /etc/shadow"),
            ("/", "cat /etc//shadow"),
            ("/tmp", "cat ../etc/shadow"),
            ("/etc", "cat shadow"),
            ("/root", "ls ~/.ssh/id_ed25519"),
            ("/", "grep foo /etc/sing-box/config.json"),
            ("/", "cat < /etc/shadow"),
        ] {
            let res = a.analyze(cmd, cwd, Some("root"), &denied);
            assert_eq!(
                res.risk_tier,
                RiskTier::Tier3HardDeny,
                "expected Tier3 deny for `{cmd}` in cwd `{cwd}`, got {:?}",
                res.risk_tier
            );
        }
    }

    #[test]
    fn malformed_syntax_fails_closed() {
        let a = load_example_analyzer();
        let res = a.analyze("if true; then echo hi", "/srv", Some("ops"), &[]);
        assert!(res.risk_tier >= RiskTier::Tier2PrivilegedChange);
    }

    #[test]
    fn trust_key_includes_subcommand_for_multi_subcommand_cli() {
        let a = load_example_analyzer();
        let res = a.analyze("systemctl restart caddy", "/srv", Some("ops"), &[]);
        assert_eq!(res.risk_tier, RiskTier::Tier2PrivilegedChange);
        assert_eq!(
            res.trust_key.unwrap().to_key_string(),
            "systemctl:restart"
        );

        let compound = a.analyze("systemctl restart caddy && docker ps", "/srv", Some("ops"), &[]);
        assert!(compound.trust_key.is_none());
    }
}
