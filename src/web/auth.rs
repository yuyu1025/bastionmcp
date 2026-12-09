use std::collections::HashMap;
use std::time::{Duration as StdDuration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng};
use argon2::Argon2;
use axum::http::{HeaderMap, HeaderValue, header};
use base64ct::{Base64UrlUnpadded, Encoding as _};
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use tokio::sync::RwLock;

use crate::error::{BastionError, Result};

pub const SESSION_COOKIE_NAME: &str = "bastion_session";
const SESSION_TTL_HOURS: i64 = 24;
const MAX_LOGIN_FAILURES: u32 = 10;
const FAILURE_WINDOW_SECS: u64 = 300;

pub fn hash_password(plain: &str) -> Result<String> {
    if plain.len() < 8 {
        return Err(BastionError::BadRequest(
            "password must be at least 8 characters".into(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| BastionError::Internal(format!("argon2 hash failed: {e}")))?;
    Ok(hash.to_string())
}

pub fn verify_password(plain: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok()
}

pub struct WebAuthStore {
    sessions: RwLock<HashMap<String, DateTime<Utc>>>,
    failures: RwLock<HashMap<String, (u32, Instant)>>,
}

impl Default for WebAuthStore {
    fn default() -> Self {
        Self::new()
    }
}

impl WebAuthStore {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            failures: RwLock::new(HashMap::new()),
        }
    }

    pub async fn check_rate_limit(&self, client_key: &str) -> Result<()> {
        let now = Instant::now();
        let mut map = self.failures.write().await;
        if let Some((count, first_fail)) = map.get(client_key).copied() {
            if now.duration_since(first_fail) > StdDuration::from_secs(FAILURE_WINDOW_SECS) {
                map.remove(client_key);
            } else if count >= MAX_LOGIN_FAILURES {
                return Err(BastionError::TooManyRequests(
                    "too many failed login attempts; please wait 5 minutes".into(),
                ));
            }
        }
        Ok(())
    }

    pub async fn record_failure(&self, client_key: &str) {
        let now = Instant::now();
        let mut map = self.failures.write().await;
        let entry = map.entry(client_key.to_string()).or_insert((0, now));
        if now.duration_since(entry.1) > StdDuration::from_secs(FAILURE_WINDOW_SECS) {
            *entry = (1, now);
        } else {
            entry.0 += 1;
        }
    }

    pub async fn clear_failures(&self, client_key: &str) {
        self.failures.write().await.remove(client_key);
    }

    pub async fn create_session(&self) -> String {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let token = Base64UrlUnpadded::encode_string(&bytes);
        let expires = Utc::now() + Duration::hours(SESSION_TTL_HOURS);
        let mut map = self.sessions.write().await;
        let now = Utc::now();
        map.retain(|_, exp| *exp > now);
        map.insert(token.clone(), expires);
        token
    }

    pub async fn remove_session(&self, token: &str) {
        self.sessions.write().await.remove(token);
    }

    pub async fn is_authenticated(&self, headers: &HeaderMap) -> bool {
        let Some(token) = extract_session_cookie(headers) else {
            return false;
        };
        let now = Utc::now();
        self.sessions
            .read()
            .await
            .get(&token)
            .is_some_and(|exp| *exp > now)
    }

    pub async fn require_auth(&self, headers: &HeaderMap) -> Result<()> {
        if self.is_authenticated(headers).await {
            Ok(())
        } else {
            Err(BastionError::Unauthorized(
                "administrator login required".into(),
            ))
        }
    }
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
            && !val.is_empty()
        {
            return Some(val.to_string());
        }
    }
    None
}

pub fn build_session_cookie(token: &str, secure: bool) -> HeaderValue {
    let max_age = SESSION_TTL_HOURS * 3600;
    let secure_attr = if secure { "; Secure" } else { "" };
    let val = format!(
        "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure_attr}"
    );
    HeaderValue::from_str(&val).expect("session cookie contains ASCII only")
}

pub fn build_clear_session_cookie(secure: bool) -> HeaderValue {
    let secure_attr = if secure { "; Secure" } else { "" };
    let val = format!(
        "{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure_attr}"
    );
    HeaderValue::from_str(&val).expect("clear cookie contains ASCII only")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_hash_and_verify_roundtrip() {
        let hash = hash_password("correct-horse-battery").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct-horse-battery", &hash));
        assert!(!verify_password("wrong-password", &hash));
    }
}
