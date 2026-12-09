use std::borrow::Cow;

use regex::{Captures, Regex};

use crate::config::RedactionConfig;
use crate::error::{BastionError, Result};

#[derive(Debug, Clone)]
pub struct Redactor {
    enabled: bool,
    patterns: Vec<Regex>,
}

impl Redactor {
    pub fn from_config(cfg: &RedactionConfig) -> Result<Self> {
        let mut patterns = Vec::with_capacity(cfg.patterns.len());
        if cfg.enabled {
            for pat in &cfg.patterns {
                let re = Regex::new(pat).map_err(|e| {
                    BastionError::Config(format!("invalid redaction regex '{pat}': {e}"))
                })?;
                patterns.push(re);
            }
        }
        Ok(Self {
            enabled: cfg.enabled,
            patterns,
        })
    }

    pub fn redact(&self, input: &str) -> String {
        if !self.enabled || self.patterns.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let mut current = Cow::Borrowed(input);
        for re in &self.patterns {
            let group_count = re.captures_len();
            let replaced = re.replace_all(&current, |caps: &Captures<'_>| {
                if group_count >= 4 {
                    let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    let suffix = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    format!("{prefix}[REDACTED]{suffix}")
                } else if group_count == 3 {
                    let g1 = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    let g2 = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                    if g2.starts_with("-----END") {
                        format!("{g1}\n[REDACTED]\n{g2}")
                    } else {
                        format!("{g1}[REDACTED]")
                    }
                } else {
                    "[REDACTED]".to_string()
                }
            });
            if let Cow::Owned(owned) = replaced {
                current = Cow::Owned(owned);
            }
        }
        current.into_owned()
    }
}

/// Truncates UTF-8 text to at most `max_bytes`, keeping both head and tail context
/// without ever slicing across a multi-byte UTF-8 character boundary.
pub fn truncate_utf8_head_tail(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    if max_bytes < 64 {
        let end = floor_char_boundary(input, max_bytes);
        return input[..end].to_string();
    }

    let marker_estimate = 48;
    let budget = max_bytes.saturating_sub(marker_estimate);
    let head_budget = budget / 2;
    let tail_budget = budget - head_budget;

    let head_end = floor_char_boundary(input, head_budget);
    let tail_start = ceil_char_boundary(input, input.len().saturating_sub(tail_budget));
    let omitted = tail_start.saturating_sub(head_end);

    if omitted == 0 {
        return input.to_string();
    }

    let marker = format!("\n... [truncated {omitted} bytes] ...\n");
    let mut out = String::with_capacity(head_end + marker.len() + (input.len() - tail_start));
    out.push_str(&input[..head_end]);
    out.push_str(&marker);
    out.push_str(&input[tail_start..]);
    out
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_tokens_and_private_keys() {
        let cfg = RedactionConfig {
            enabled: true,
            patterns: vec![
                r#"(?i)((?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?)([A-Za-z0-9_\-\.\/\+]{8,})(["']?)"#.into(),
                r#"(?i)(Authorization:\s*Bearer\s+)([A-Za-z0-9\-\._~\+\/]+=*)"#.into(),
                r#"(-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----)[\s\S]*?(-----END [A-Z0-9 ]+ PRIVATE KEY-----)"#.into(),
            ],
        };
        let redactor = Redactor::from_config(&cfg).unwrap();

        let sample = "api_key=\"sk-1234567890abcdef\"\nAuthorization: Bearer eyJhbGciOi.payload.sig\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc123\ndef456\n-----END OPENSSH PRIVATE KEY-----\n";
        let out = redactor.redact(sample);
        assert!(out.contains("api_key=\"[REDACTED]\""));
        assert!(out.contains("Authorization: Bearer [REDACTED]"));
        assert!(out.contains("-----BEGIN OPENSSH PRIVATE KEY-----\n[REDACTED]\n-----END OPENSSH PRIVATE KEY-----"));
        assert!(!out.contains("sk-1234567890abcdef"));
        assert!(!out.contains("eyJhbGciOi"));
        assert!(!out.contains("abc123"));
    }

    #[test]
    fn truncate_handles_multibyte_utf8_cleanly() {
        let text = "中文日志输出测试".repeat(200);
        let truncated = truncate_utf8_head_tail(&text, 256);
        assert!(truncated.contains("[truncated "));
        assert!(truncated.len() <= 270);
    }
}
