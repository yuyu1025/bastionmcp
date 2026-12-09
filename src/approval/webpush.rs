use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use serde::Serialize;
use tracing::{debug, warn};
use web_push_native::jwt_simple::algorithms::{ECDSAP256PublicKeyLike, ES256KeyPair};
use web_push_native::{Auth, WebPushBuilder, p256::PublicKey};

use crate::config::WebPushConfig;
use crate::error::{BastionError, Result};
use crate::storage::{PushSubscription, SqliteStore};

#[derive(Debug, Clone, Serialize)]
pub struct PushPayload {
    pub title: String,
    pub body: String,
    pub ticket_id: String,
    pub host_id: String,
    pub risk_tier: u8,
    pub url: String,
}

#[derive(Clone)]
pub struct WebPushService {
    client: reqwest::Client,
    key_pair: Option<Arc<ES256KeyPair>>,
    public_key_b64: Option<String>,
    contact_email: String,
}

impl WebPushService {
    pub fn from_config(cfg: &WebPushConfig) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| BastionError::Internal(format!("failed to build reqwest client: {e}")))?;

        if !cfg.is_configured() {
            return Ok(Self {
                client,
                key_pair: None,
                public_key_b64: None,
                contact_email: cfg.contact_email.clone(),
            });
        }

        let priv_bytes = Base64UrlUnpadded::decode_vec(cfg.vapid_private_key.trim())
            .map_err(|e| BastionError::Config(format!("invalid web_push.vapid_private_key: {e}")))?;
        let key_pair = ES256KeyPair::from_bytes(&priv_bytes)
            .map_err(|e| BastionError::Config(format!("invalid P-256 VAPID private key: {e}")))?;

        let derived_pub = Base64UrlUnpadded::encode_string(
            &key_pair.public_key().public_key().to_bytes_uncompressed(),
        );
        if !cfg.vapid_public_key.trim().is_empty() && cfg.vapid_public_key.trim() != derived_pub {
            warn!("configured web_push.vapid_public_key differs from derived key; using derived public key");
        }

        Ok(Self {
            client,
            key_pair: Some(Arc::new(key_pair)),
            public_key_b64: Some(derived_pub),
            contact_email: cfg.contact_email.trim().to_string(),
        })
    }

    pub fn public_key(&self) -> Option<&str> {
        self.public_key_b64.as_deref()
    }

    pub fn is_enabled(&self) -> bool {
        self.key_pair.is_some()
    }

    pub async fn notify_all(&self, store: &SqliteStore, payload: &PushPayload) {
        let Some(ref key_pair) = self.key_pair else {
            debug!("Web Push disabled (VAPID keys not configured); skipping push notification");
            return;
        };

        let subs = match store.list_push_subscriptions().await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "failed to load push subscriptions");
                return;
            }
        };

        if subs.is_empty() {
            return;
        }

        let body_json = match serde_json::to_vec(payload) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, "failed to serialize push payload");
                return;
            }
        };

        for sub in subs {
            if let Err(stale) = self.send_one(key_pair, &sub, &body_json).await
                && stale
            {
                debug!(endpoint = %sub.endpoint, "removing expired/gone push subscription");
                let _ = store.delete_push_subscription(&sub.endpoint).await;
            }
        }
    }

    /// Returns `Err(true)` if the subscription is permanently gone (404/410) and should be deleted.
    async fn send_one(
        &self,
        key_pair: &ES256KeyPair,
        sub: &PushSubscription,
        body: &[u8],
    ) -> std::result::Result<(), bool> {
        let endpoint_uri: http::Uri = sub.endpoint.parse().map_err(|e| {
            warn!(endpoint = %sub.endpoint, error = %e, "invalid push endpoint URI");
            true
        })?;

        let p256dh_bytes = Base64UrlUnpadded::decode_vec(&sub.p256dh).map_err(|e| {
            warn!(endpoint = %sub.endpoint, error = %e, "invalid p256dh base64url");
            true
        })?;
        let ua_public = PublicKey::from_sec1_bytes(&p256dh_bytes).map_err(|e| {
            warn!(endpoint = %sub.endpoint, error = %e, "invalid p256dh SEC1 key");
            true
        })?;

        let auth_bytes = Base64UrlUnpadded::decode_vec(&sub.auth).map_err(|e| {
            warn!(endpoint = %sub.endpoint, error = %e, "invalid auth base64url");
            true
        })?;
        let ua_auth = Auth::try_from(auth_bytes.as_slice()).map_err(|_| {
            warn!(endpoint = %sub.endpoint, "push auth secret must be 16 bytes");
            true
        })?;

        let http_req = WebPushBuilder::new(endpoint_uri, ua_public, ua_auth)
            .with_valid_duration(Duration::from_secs(300))
            .with_vapid(key_pair, &self.contact_email)
            .build(body.to_vec())
            .map_err(|e| {
                warn!(endpoint = %sub.endpoint, error = %e, "failed to encrypt web push request");
                false
            })?;

        let mut req_builder = self.client.post(&sub.endpoint);
        for (name, value) in http_req.headers() {
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }

        let resp = req_builder
            .body(http_req.into_body())
            .send()
            .await
            .map_err(|e| {
                warn!(endpoint = %sub.endpoint, error = %e, "failed to send web push HTTP request");
                false
            })?;

        let status = resp.status();
        if status.is_success() {
            debug!(endpoint = %sub.endpoint, status = %status, "web push delivered");
            Ok(())
        } else if status.as_u16() == 404 || status.as_u16() == 410 {
            Err(true)
        } else {
            let text = resp.text().await.unwrap_or_default();
            warn!(
                endpoint = %sub.endpoint,
                status = %status,
                body = %text,
                "web push service returned error"
            );
            Err(false)
        }
    }
}

/// Generates a fresh P-256 VAPID keypair as `(private_key_base64url, public_key_base64url)`.
pub fn generate_vapid_keypair() -> (String, String) {
    let kp = ES256KeyPair::generate();
    let priv_b64 = Base64UrlUnpadded::encode_string(&kp.to_bytes());
    let pub_b64 =
        Base64UrlUnpadded::encode_string(&kp.public_key().public_key().to_bytes_uncompressed());
    (priv_b64, pub_b64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_reloads_vapid_keypair() {
        let (priv_b64, pub_b64) = generate_vapid_keypair();
        assert!(!priv_b64.is_empty());
        assert!(!pub_b64.is_empty());

        let cfg = WebPushConfig {
            vapid_private_key: priv_b64,
            vapid_public_key: pub_b64.clone(),
            contact_email: "mailto:ops@example.com".into(),
        };
        let svc = WebPushService::from_config(&cfg).unwrap();
        assert!(svc.is_enabled());
        assert_eq!(svc.public_key(), Some(pub_b64.as_str()));
    }
}
