//! Authentication: scrypt passwords, HMAC session cookies, login rate limiting,
//! OIDC Bearer JWT (JWKS), API keys, and Traefik forward-auth.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use http::HeaderMap;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use rand::Rng;
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::sync::RwLock as AsyncRwLock;

use crate::api_keys::ApiKeyStore;
use crate::metadata::build_http_client;
use crate::util::{ct_eq, ct_eq_str, now_secs, sha256_hex};

pub const COOKIE_NAME: &str = "relayarr_admin_session";
pub const SESSION_TTL: i64 = 12 * 3600;

type HmacSha256 = Hmac<Sha256>;

// ---------------- passwords & sessions ----------------

pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let params = scrypt::Params::new(14, 8, 1).expect("valid scrypt params");
    let mut dk = [0u8; 32];
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut dk).expect("scrypt hash");
    format!("scrypt.16384.8.1.{}.{}", hex::encode(salt), hex::encode(dk))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split(['$', '.']).collect();
    if parts.len() != 6 || parts[0] != "scrypt" {
        return false;
    }
    let Ok(n) = parts[1].parse::<u32>() else {
        return false;
    };
    let Ok(r) = parts[2].parse::<u32>() else {
        return false;
    };
    let Ok(p) = parts[3].parse::<u32>() else {
        return false;
    };
    if !n.is_power_of_two() || n == 0 {
        return false;
    }
    let log_n = n.trailing_zeros() as u8;
    if log_n > 20 {
        return false;
    }
    let Ok(salt) = hex::decode(parts[4]) else {
        return false;
    };
    let Ok(expected_dk) = hex::decode(parts[5]) else {
        return false;
    };
    if expected_dk.len() != 32 {
        return false;
    }
    let Ok(params) = scrypt::Params::new(log_n, r, p) else {
        return false;
    };
    let mut dk = [0u8; 32];
    if scrypt::scrypt(password.as_bytes(), &salt, &params, &mut dk).is_err() {
        return false;
    }
    ct_eq(&dk, &expected_dk)
}

fn hmac_sha256(secret: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn make_session_token(secret: &[u8], principal: &str, ttl: i64) -> String {
    let now = now_secs() as i64;
    let payload = json!({
        "sub": principal,
        "exp": now + ttl,
        "iat": now,
    });
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap_or_default());
    let sig = hmac_sha256(secret, body.as_bytes());
    format!("{body}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn revoked_sessions() -> &'static Mutex<HashMap<String, f64>> {
    static REVOKED: OnceLock<Mutex<HashMap<String, f64>>> = OnceLock::new();
    REVOKED.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn revoke_session_token(token: &str) {
    if token.is_empty() {
        return;
    }
    let now = now_secs();
    let hash = sha256_hex(token);
    let mut map = revoked_sessions().lock().unwrap();
    map.retain(|_, exp| *exp >= now);
    map.insert(hash, now + SESSION_TTL as f64);
}

pub fn is_session_token_revoked(token: &str) -> bool {
    let now = now_secs();
    let hash = sha256_hex(token);
    let mut map = revoked_sessions().lock().unwrap();
    if let Some(&exp) = map.get(&hash) {
        if exp >= now {
            return true;
        }
        map.remove(&hash);
    }
    false
}

pub fn trust_proxy_headers() -> bool {
    matches!(
        std::env::var("RELAYARR_TRUST_PROXY")
            .unwrap_or_default()
            .trim()
            .to_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

pub fn verify_session_token(secret: &[u8], token: &str) -> Option<String> {
    if is_session_token_revoked(token) {
        return None;
    }
    let (body, sig) = token.split_once('.')?;
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig).ok()?;
    let expected = hmac_sha256(secret, body.as_bytes());
    if !ct_eq(&sig_bytes, &expected) {
        return None;
    }
    let body_bytes = URL_SAFE_NO_PAD.decode(body).ok()?;
    let payload: Value = serde_json::from_slice(&body_bytes).ok()?;
    let exp = payload.get("exp").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if exp < now_secs() {
        return None;
    }
    payload
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

pub fn derive_session_secret(base: &[u8], epoch: i64) -> Vec<u8> {
    if epoch <= 0 {
        return base.to_vec();
    }
    let label = format!("relayarr-session:{epoch}");
    hmac_sha256(base, label.as_bytes())
}

// ---------------- login rate limiting ----------------

pub const LOGIN_WINDOW_SECS: f64 = 600.0;
pub const LOGIN_MAX_FAILURES: usize = 8;

#[derive(Default)]
pub struct LoginRateLimiter {
    buckets: Mutex<HashMap<String, Vec<f64>>>,
}

impl LoginRateLimiter {
    pub fn client_key(peer: Option<SocketAddr>, headers: &HeaderMap) -> String {
        let peer_str = peer
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let peer_short: String = peer_str.chars().take(80).collect();
        if trust_proxy_headers() {
            if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                if let Some(last) = xff.split(',').map(str::trim).rfind(|s| !s.is_empty()) {
                    return last.chars().take(80).collect();
                }
            }
        }
        peer_short
    }

    fn prune_locked(map: &mut HashMap<String, Vec<f64>>, key: &str, now: f64) -> Vec<f64> {
        if map.len() > 256 {
            map.retain(|_, hits| {
                hits.retain(|&t| now - t < LOGIN_WINDOW_SECS);
                !hits.is_empty()
            });
        }
        let hits: Vec<f64> = map
            .get(key)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|&t| now - t < LOGIN_WINDOW_SECS)
                    .collect()
            })
            .unwrap_or_default();
        if hits.is_empty() {
            map.remove(key);
        } else {
            map.insert(key.to_string(), hits.clone());
        }
        hits
    }

    pub fn is_limited(&self, peer: Option<SocketAddr>, headers: &HeaderMap) -> bool {
        let key = Self::client_key(peer, headers);
        let mut map = self.buckets.lock().unwrap();
        Self::prune_locked(&mut map, &key, now_secs()).len() >= LOGIN_MAX_FAILURES
    }

    pub fn record_failure(&self, peer: Option<SocketAddr>, headers: &HeaderMap) {
        let key = Self::client_key(peer, headers);
        let now = now_secs();
        let mut map = self.buckets.lock().unwrap();
        let mut hits = Self::prune_locked(&mut map, &key, now);
        hits.push(now);
        map.insert(key, hits);
    }
}

// ---------------- OIDC & AdminConfig ----------------

struct JwksCache {
    jwks_uri: String,
    discovery_at: f64,
    jwks: Option<JwkSet>,
    jwks_at: f64,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self {
            jwks_uri: String::new(),
            discovery_at: 0.0,
            jwks: None,
            jwks_at: 0.0,
        }
    }
}

pub struct AdminConfig {
    pub admin_key: String,
    pub password_hash: String,
    pub setup_required: bool,
    pub session_secret: Vec<u8>,
    pub session_secret_base: Vec<u8>,
    pub session_epoch: i64,
    pub oidc_issuer: String,
    pub oidc_audience: String,
    pub oidc_client_id: String,
    pub oidc_provider: String,
    pub oidc_allowed_users: Vec<String>,
    pub oidc_allowed_groups: Vec<String>,
    pub forwardauth_secret: String,
    pub api_key_store: Option<Arc<ApiKeyStore>>,
    jwks_cache: AsyncRwLock<JwksCache>,
}

impl AdminConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        admin_key: String,
        password_hash: String,
        setup_required: bool,
        session_secret: Vec<u8>,
        session_secret_base: Vec<u8>,
        session_epoch: i64,
        oidc_issuer: String,
        oidc_audience: String,
        oidc_client_id: String,
        oidc_provider: String,
        oidc_allowed_users: Vec<String>,
        oidc_allowed_groups: Vec<String>,
        forwardauth_secret: String,
        api_key_store: Option<Arc<ApiKeyStore>>,
    ) -> Self {
        Self {
            admin_key,
            password_hash,
            setup_required,
            session_secret,
            session_secret_base,
            session_epoch,
            oidc_issuer,
            oidc_audience,
            oidc_client_id,
            oidc_provider,
            oidc_allowed_users,
            oidc_allowed_groups,
            forwardauth_secret,
            api_key_store,
            jwks_cache: AsyncRwLock::new(JwksCache::default()),
        }
    }

    pub fn password_enabled(&self) -> bool {
        !self.password_hash.is_empty()
    }

    pub fn oidc_enabled(&self) -> bool {
        !self.oidc_issuer.is_empty()
            && !self.oidc_audience.is_empty()
            && !self.oidc_client_id.is_empty()
    }

    pub fn oidc_party_matches(&self, claims: &Value) -> bool {
        if self.oidc_client_id.is_empty() {
            return true;
        }
        let Some(obj) = claims.as_object() else {
            return false;
        };
        if let Some(azp) = obj.get("azp").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            return azp == self.oidc_client_id;
        }
        if let Some(cid) = obj
            .get("client_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return cid == self.oidc_client_id;
        }
        // Standard OIDC ID tokens with a single audience equal to client_id may omit azp.
        match obj.get("aud") {
            Some(Value::String(s)) => s == &self.oidc_client_id,
            Some(Value::Array(arr)) if arr.len() == 1 => {
                arr[0].as_str() == Some(self.oidc_client_id.as_str())
            }
            _ => false,
        }
    }

    pub fn oidc_principal_allowed(&self, claims: &Value) -> bool {
        let allowed_users: HashSet<String> = self
            .oidc_allowed_users
            .iter()
            .map(|u| u.trim().to_lowercase())
            .filter(|u| !u.is_empty())
            .collect();
        let allowed_groups: HashSet<String> = self
            .oidc_allowed_groups
            .iter()
            .map(|g| g.trim().to_lowercase())
            .filter(|g| !g.is_empty())
            .collect();
        if allowed_users.is_empty() && allowed_groups.is_empty() {
            return true;
        }
        let Some(obj) = claims.as_object() else {
            return false;
        };
        if !allowed_users.is_empty() {
            let mut candidates = Vec::new();
            for key in ["sub", "preferred_username"] {
                if let Some(s) = obj.get(key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                    candidates.push(s.to_lowercase());
                }
            }
            if let Some(email) = obj.get("email").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                if obj.get("email_verified").and_then(|v| v.as_bool()) != Some(false) {
                    candidates.push(email.to_lowercase());
                }
            }
            if candidates.iter().any(|c| allowed_users.contains(c)) {
                return true;
            }
        }
        if !allowed_groups.is_empty() {
            let mut raw_groups = Vec::new();
            for key in ["groups", "roles"] {
                match obj.get(key) {
                    Some(Value::String(s)) if !s.trim().is_empty() => {
                        raw_groups.push(s.trim().to_lowercase());
                    }
                    Some(Value::Array(arr)) => {
                        for x in arr {
                            if let Some(s) = x.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                raw_groups.push(s.to_lowercase());
                            }
                        }
                    }
                    _ => {}
                }
            }
            if raw_groups.iter().any(|g| allowed_groups.contains(g)) {
                return true;
            }
        }
        false
    }

    async fn fetch_jwks(&self, force: bool) -> Result<JwkSet, String> {
        let now = now_secs();
        {
            let guard = self.jwks_cache.read().await;
            if !force
                && guard.jwks.is_some()
                && (now - guard.discovery_at) < 3600.0
                && (now - guard.jwks_at) < 300.0
            {
                return Ok(guard.jwks.clone().unwrap());
            }
        }
        let client = build_http_client(10.0);
        let mut guard = self.jwks_cache.write().await;
        if force || guard.jwks_uri.is_empty() || (now - guard.discovery_at) >= 3600.0 {
            let disc_url = format!(
                "{}/.well-known/openid-configuration",
                self.oidc_issuer.trim_end_matches('/')
            );
            let r = client.get(&disc_url).send().await.map_err(|e| e.to_string())?;
            if !r.status().is_success() {
                return Err(format!("OIDC discovery HTTP {}", r.status()));
            }
            let body: Value = r.json().await.map_err(|e| e.to_string())?;
            let uri = body
                .get("jwks_uri")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing jwks_uri".to_string())?;
            guard.jwks_uri = uri.to_string();
            guard.discovery_at = now;
        }
        let r = client
            .get(&guard.jwks_uri)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !r.status().is_success() {
            return Err(format!("JWKS fetch HTTP {}", r.status()));
        }
        let set: JwkSet = r.json().await.map_err(|e| e.to_string())?;
        guard.jwks = Some(set.clone());
        guard.jwks_at = now;
        Ok(set)
    }

    fn decode_with_jwks(&self, token: &str, jwks: &JwkSet) -> Result<Option<String>, jsonwebtoken::errors::ErrorKind> {
        let header = decode_header(token).map_err(|e| e.into_kind())?;
        let allowed_algs = [
            Algorithm::RS256,
            Algorithm::PS256,
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::EdDSA,
        ];
        if !allowed_algs.contains(&header.alg) {
            return Err(jsonwebtoken::errors::ErrorKind::InvalidAlgorithm);
        }
        let jwk = match header.kid {
            Some(ref kid) => jwks.find(kid),
            None => jwks.keys.first(),
        }
        .ok_or(jsonwebtoken::errors::ErrorKind::InvalidKeyFormat)?;
        let key = DecodingKey::from_jwk(jwk).map_err(|e| e.into_kind())?;
        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[&self.oidc_audience]);
        validation.set_issuer(&[&self.oidc_issuer]);
        validation.set_required_spec_claims(&["exp", "sub"]);
        let data = decode::<Value>(token, &key, &validation).map_err(|e| e.into_kind())?;
        let claims = data.claims;
        if !self.oidc_party_matches(&claims) || !self.oidc_principal_allowed(&claims) {
            return Ok(None);
        }
        let principal = claims
            .get("preferred_username")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                claims
                    .get("email")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| claims.get("sub").and_then(|v| v.as_str()))
            .map(str::to_string);
        Ok(principal)
    }

    pub async fn verify_jwt(&self, token: &str) -> Option<String> {
        if !self.oidc_enabled() || token.matches('.').count() != 2 {
            return None;
        }
        let jwks = self.fetch_jwks(false).await.ok()?;
        match self.decode_with_jwks(token, &jwks) {
            Ok(p) => p,
            Err(
                jsonwebtoken::errors::ErrorKind::InvalidSignature
                | jsonwebtoken::errors::ErrorKind::InvalidKeyFormat,
            ) => {
                // Retry once after forced discovery/JWKS refresh for key rotation.
                let fresh = self.fetch_jwks(true).await.ok()?;
                self.decode_with_jwks(token, &fresh).ok().flatten()
            }
            Err(_) => None,
        }
    }
}

/// Parse a named cookie value from HTTP `Cookie` header(s).
pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(http::header::COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == name {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

/// Resolve authenticated admin principal.
/// Order: session cookie -> OIDC Bearer JWT -> x-relayarr-admin-key / Bearer (admin_key or ApiKeyStore) -> forward-auth.
pub async fn resolve_principal(headers: &HeaderMap, cfg: &AdminConfig) -> Option<String> {
    if let Some(token) = get_cookie(headers, COOKIE_NAME) {
        if let Some(principal) = verify_session_token(&cfg.session_secret, &token) {
            return Some(principal);
        }
    }
    let mut bearer_token = String::new();
    if let Some(auth) = headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            bearer_token = auth[7..].trim().to_string();
            if let Some(principal) = cfg.verify_jwt(&bearer_token).await {
                return Some(principal);
            }
        }
    }
    let mut candidates = Vec::new();
    if let Some(presented) = headers.get("x-relayarr-admin-key").and_then(|v| v.to_str().ok()) {
        if !presented.is_empty() {
            candidates.push(presented.to_string());
        }
    }
    if !bearer_token.is_empty() && !candidates.contains(&bearer_token) {
        candidates.push(bearer_token);
    }
    for candidate in &candidates {
        if !cfg.admin_key.is_empty() && ct_eq_str(candidate, &cfg.admin_key) {
            return Some("admin-key".to_string());
        }
        if let Some(ref store) = cfg.api_key_store {
            if let Some(rec) = store.find_by_hash(&sha256_hex(candidate)) {
                store.touch(&rec.id, 300.0);
                return Some(if rec.access == "read" {
                    format!("apikey-read:{}", rec.name)
                } else {
                    format!("apikey:{}", rec.name)
                });
            }
        }
    }
    if !cfg.forwardauth_secret.is_empty() {
        let shared = headers
            .get("x-relayarr-forwardauth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let user = headers
            .get("remote-user")
            .or_else(|| headers.get("x-forwarded-user"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !user.is_empty() && !shared.is_empty() && ct_eq_str(shared, &cfg.forwardauth_secret) {
            return Some(user.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn oidc_party_matches_fails_closed_without_azp_or_client_id() {
        let mut cfg = AdminConfig::new(
            String::new(),
            String::new(),
            false,
            Vec::new(),
            Vec::new(),
            0,
            "https://idp.example.com".to_string(),
            "relayarr-api".to_string(),
            "relayarr".to_string(),
            String::new(),
            Vec::new(),
            Vec::new(),
            String::new(),
            None,
        );

        assert!(!cfg.oidc_party_matches(&json!({"sub": "u1", "aud": "api"})));
        assert!(!cfg.oidc_party_matches(&json!("not-an-object")));
        assert!(!cfg.oidc_party_matches(&json!({"azp": "other-client"})));
        assert!(!cfg.oidc_party_matches(&json!({"client_id": "other-client"})));
        assert!(cfg.oidc_party_matches(&json!({"azp": "relayarr"})));
        assert!(cfg.oidc_party_matches(&json!({"client_id": "relayarr"})));
        assert!(cfg.oidc_party_matches(&json!({"sub": "u1", "aud": "relayarr"})));
        assert!(cfg.oidc_party_matches(&json!({"sub": "u1", "aud": ["relayarr"]})));
        assert!(!cfg.oidc_party_matches(&json!({"sub": "u1", "aud": ["relayarr", "other"]})));
        assert!(cfg.oidc_enabled());

        cfg.oidc_client_id.clear();
        assert!(!cfg.oidc_enabled());
        assert!(cfg.oidc_party_matches(&json!({"sub": "u1"})));
    }

    #[test]
    fn session_token_revocation_rejects_logged_out_token() {
        let secret = b"test-secret-bytes-for-session-hmac";
        let tok = make_session_token(secret, "admin", 3600);
        assert_eq!(verify_session_token(secret, &tok).as_deref(), Some("admin"));
        revoke_session_token(&tok);
        assert!(verify_session_token(secret, &tok).is_none());
    }

    #[test]
    fn loopback_peer_does_not_trust_xff_without_env() {
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
        if !trust_proxy_headers() {
            assert_eq!(LoginRateLimiter::client_key(Some(peer), &headers), "127.0.0.1");
        }
    }
}
