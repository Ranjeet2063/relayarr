//! Admin API, 4-stage audit enrichment, Seerr auto-configure, SPA UI hosting,
//! AuditMiddleware, and top-level Axum gateway router.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Map, Value};
use url::Url;
use uuid::Uuid;

use crate::actions::{catalog_for, public_view_in, should_notify_denied_in};
use crate::api_keys::ApiKeyRecord;
use crate::audit::{AuditMeta, AuditQuery, MAX_AUDIT_OFFSET};
use crate::auth::{
    derive_session_secret, hash_password, make_session_token, resolve_principal,
    revoke_session_token, trust_proxy_headers, verify_password, AdminConfig, COOKIE_NAME,
    LOGIN_WINDOW_SECS, SESSION_TTL,
};
use crate::mcp::{handle_rpc, McpClient};
use crate::metadata::{build_http_client, MetadataClassifier};
use crate::policy::load_policy;
use crate::rules::{evaluate, radarr_context, sonarr_context, validate_rule, validate_rules};
use crate::runtime::{ActiveGateway, GatewayRuntime, GatewayState};
use crate::seerr_admin::{match_seerr_request, SeerrAdminClient};
use crate::util::{
    as_pos_i64, as_strict_i64, build_service_http_client, fingerprint, now_secs, sha256_hex,
    validate_app_url, validate_service_url,
};
use crate::version::{get_revision, VERSION};

// ---------------- helpers ----------------

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn request_scheme(headers: &HeaderMap, uri: &Uri) -> &'static str {
    if trust_proxy_headers() {
        if let Some(xfp) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
        {
            if xfp.eq_ignore_ascii_case("https") {
                return "https";
            }
            if xfp.eq_ignore_ascii_case("http") {
                return "http";
            }
        }
    }
    if uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        "https"
    } else {
        "http"
    }
}

fn is_secure_request(headers: &HeaderMap, uri: &Uri) -> bool {
    request_scheme(headers, uri) == "https"
}

fn set_session_cookie(token: &str, secure: bool) -> HeaderValue {
    let mut s = format!(
        "{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL}"
    );
    if secure {
        s.push_str("; Secure");
    }
    HeaderValue::from_str(&s).unwrap()
}

fn clear_session_cookie() -> HeaderValue {
    HeaderValue::from_static("relayarr_admin_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

fn re_digits() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+$").unwrap())
}

fn re_movie_path() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|/)movie/([1-9][0-9]{0,9})(?:/|$)").unwrap())
}

fn re_series_path() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|/)series/([1-9][0-9]{0,9})(?:/|$)").unwrap())
}

fn re_movie_hash() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bmovie #([1-9][0-9]{0,9})\b").unwrap())
}

fn re_series_hash() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bseries #([1-9][0-9]{0,9})\b").unwrap())
}

pub fn route_template(path: &str) -> String {
    let mut parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    if let Some(&first) = parts.first() {
        if matches!(first, "radarr" | "sonarr" | "tautulli") {
            parts.remove(0);
        }
    }
    let mapped: Vec<&str> = parts
        .into_iter()
        .map(|p| if re_digits().is_match(p) { "{id}" } else { p })
        .collect();
    format!("/{}", mapped.join("/"))
}

pub fn extract_arr_target(path: &str, reason: &str) -> (Option<&'static str>, Option<&'static str>, Option<i64>) {
    for text in [path, reason] {
        if let Some(c) = re_movie_path().captures(text).or_else(|| re_movie_hash().captures(text)) {
            if let Ok(id) = c[1].parse::<i64>() {
                return (Some("radarr"), Some("movie"), Some(id));
            }
        }
        if let Some(c) = re_series_path().captures(text).or_else(|| re_series_hash().captures(text)) {
            if let Ok(id) = c[1].parse::<i64>() {
                return (Some("sonarr"), Some("series"), Some(id));
            }
        }
    }
    (None, None, None)
}

async fn require_auth_allow_read_post(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
) -> Result<(String, Arc<tokio::sync::RwLock<AdminConfig>>), Response> {
    let Some(ref admin_lock) = rt.admin else {
        return Err(json_err(StatusCode::NOT_FOUND, "Not Found"));
    };
    let principal = {
        let cfg = admin_lock.read().await;
        resolve_principal(headers, &cfg).await
    };
    let Some(p) = principal else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    Ok((p, Arc::clone(admin_lock)))
}

async fn require_auth(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    method: &Method,
) -> Result<(String, Arc<tokio::sync::RwLock<AdminConfig>>), Response> {
    let (p, admin_lock) = require_auth_allow_read_post(rt, headers).await?;
    if p.starts_with("apikey-read:") && !matches!(*method, Method::GET | Method::HEAD) {
        return Err(json_err(StatusCode::FORBIDDEN, "read-only API key"));
    }
    Ok((p, admin_lock))
}

fn presented_key_record(headers: &HeaderMap, cfg: &AdminConfig) -> Option<ApiKeyRecord> {
    let store = cfg.api_key_store.as_ref()?;
    let mut candidates = Vec::new();
    if let Some(p) = headers.get("x-relayarr-admin-key").and_then(|v| v.to_str().ok()) {
        if !p.is_empty() {
            candidates.push(p.to_string());
        }
    }
    if let Some(auth) = headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            candidates.push(auth[7..].trim().to_string());
        }
    }
    for c in candidates {
        if let Some(rec) = store.find_by_hash(&sha256_hex(&c)) {
            return Some(rec);
        }
    }
    None
}

// ---------------- AuditMiddleware ----------------

async fn audit_middleware(
    State(state): State<Arc<GatewayState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let presented = req
        .headers()
        .get("x-api-key")
        .or_else(|| req.headers().get("x-relayarr-admin-key"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(k, _)| k == "apikey")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        });

    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    if status != 401 && status != 403 {
        return resp;
    }

    let active = state.current();
    let rt = &active.runtime;
    let Some(ref audit) = rt.audit else {
        return resp;
    };

    let fp = fingerprint(&presented);
    let mut label = rt
        .caller_fps
        .get(&fp)
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    if label == "unknown" && status == 403 {
        let first_seg = path.trim_matches('/').split('/').next().unwrap_or("");
        if matches!(first_seg, "radarr" | "sonarr" | "tautulli") {
            label = first_seg.to_string();
        }
    }

    if path.starts_with("/admin/api") {
        let caller = if label != "unknown" { label } else { "admin".to_string() };
        audit.record(
            "admin-denied",
            &route_template(&path),
            &method,
            &caller,
            &presented,
            &format!("status {status}"),
            status,
            AuditMeta::default(),
        );
        return resp;
    }

    let kind = if status == 401 { "auth-failed" } else { "denied" };
    let (_, target_kind, target_id) = extract_arr_target(&path, "");
    let reason = if kind == "auth-failed" {
        if let (Some(tk), Some(tid)) = (target_kind, target_id) {
            format!("auth failed on {tk} #{tid} (status 401)")
        } else {
            format!("status {status}")
        }
    } else if let (Some(tk), Some(tid)) = (target_kind, target_id) {
        format!("{method} blocked on {tk} #{tid} (status {status})")
    } else if method == "DELETE" {
        format!("{method} blocked (status {status})")
    } else {
        format!("status {status}")
    };

    let tmpl = route_template(&path);
    audit.record(
        kind,
        &tmpl,
        &method,
        &label,
        &presented,
        &reason,
        status,
        AuditMeta::default(),
    );

    let should_notify = if kind == "denied" {
        let q_cmd = url::form_urlencoded::parse(query.as_bytes())
            .find(|(k, _)| k == "cmd")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        should_notify_denied_in(&rt.settings_store.actions_snapshot(), &path, &method, &q_cmd)
    } else {
        true
    };

    if should_notify {
        if let Some(ref notifier) = rt.notifier {
            if notifier.event_enabled("blocked") {
                let subject = format!("Relayarr {kind}: {method} {tmpl} ({status})");
                let body = format!(
                    "Denied API call recorded.\nkind: {kind}\nroute: {tmpl}\nmethod: {method}\n\
                     status: {status}\ncaller: {label}\nkey-fingerprint: {fp}\n"
                );
                notifier.notify(kind, &subject, &body, false);
            }
        }
    }

    resp
}

// ---------------- Service mount handlers ----------------

async fn handle_root(State(state): State<Arc<GatewayState>>) -> Response {
    if state.current().runtime.admin.is_some() {
        (StatusCode::FOUND, [(http::header::LOCATION, "/admin/ui/")]).into_response()
    } else {
        json_err(StatusCode::NOT_FOUND, "Not Found")
    }
}

async fn handle_radarr(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let active = state.current();
    match &active.radarr {
        Some(adapter) => adapter.handle(method, uri, headers, body).await,
        None => json_err(StatusCode::SERVICE_UNAVAILABLE, "Radarr is not configured"),
    }
}

async fn handle_sonarr(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let active = state.current();
    match &active.sonarr {
        Some(adapter) => adapter.handle(method, uri, headers, body).await,
        None => json_err(StatusCode::SERVICE_UNAVAILABLE, "Sonarr is not configured"),
    }
}

async fn handle_tautulli(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let active = state.current();
    match &active.tautulli {
        Some(adapter) => adapter.handle(method, uri, headers, body).await,
        None => json_err(StatusCode::SERVICE_UNAVAILABLE, "Tautulli is not configured"),
    }
}

// ---------------- Auth endpoints ----------------

async fn ep_session(State(state): State<Arc<GatewayState>>, headers: HeaderMap) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let Some(ref admin_lock) = rt.admin else {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    };
    let cfg = admin_lock.read().await;
    let principal = resolve_principal(&headers, &cfg).await;
    let oidc = if cfg.oidc_enabled() {
        json!({
            "issuer": cfg.oidc_issuer,
            "client_id": cfg.oidc_client_id,
            "audience": cfg.oidc_audience,
            "provider": cfg.oidc_provider,
        })
    } else {
        Value::Null
    };
    Json(json!({
        "authenticated": principal.is_some(),
        "setup_required": cfg.setup_required && !cfg.password_enabled() && !cfg.oidc_enabled(),
        "principal": principal,
        "methods": {
            "password": cfg.password_enabled(),
            "oidc": oidc,
            "forwardauth": !cfg.forwardauth_secret.is_empty(),
            "admin_key": true,
        },
        "notifications_configured": rt.notifier.as_ref().is_some_and(|n| n.enabled()),
    }))
    .into_response()
}

async fn ep_auth_setup(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let Some(ref admin_lock) = rt.admin else {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    };
    let mut cfg = admin_lock.write().await;
    if !cfg.setup_required || cfg.password_enabled() || cfg.oidc_enabled() {
        return json_err(StatusCode::FORBIDDEN, "initial setup already completed");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let Some(pw) = val.get("password").and_then(|v| v.as_str()) else {
        return json_err(StatusCode::BAD_REQUEST, "password must be 8–256 characters");
    };
    if pw.len() < 8 || pw.len() > 256 {
        return json_err(StatusCode::BAD_REQUEST, "password must be 8–256 characters");
    }
    let pw_hash = hash_password(pw);
    if let Err(e) = rt
        .settings_store
        .update(&json!({ "admin": { "password_hash": &pw_hash } }))
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    cfg.password_hash = pw_hash;
    cfg.setup_required = false;
    let token = make_session_token(&cfg.session_secret, "admin", SESSION_TTL);
    drop(cfg);
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            "/admin/api/auth/setup",
            "POST",
            "admin",
            "",
            "initial admin password created",
            200,
            AuditMeta::default(),
        );
    }
    let mut resp = Json(json!({ "ok": true, "principal": "admin" })).into_response();
    resp.headers_mut()
        .insert(http::header::SET_COOKIE, set_session_cookie(&token, is_secure_request(&headers, &uri)));
    resp
}

async fn ep_login(
    State(state): State<Arc<GatewayState>>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let Some(ref admin_lock) = rt.admin else {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    };
    let cfg = admin_lock.read().await;
    if !cfg.password_enabled() {
        return json_err(StatusCode::NOT_FOUND, "password login not configured");
    }
    let password = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("password").and_then(|p| p.as_str()).map(str::to_string))
        .unwrap_or_default();

    let peer_addr = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if state.login_limiter.is_limited(peer_addr, &headers) {
        if let Some(ref audit) = rt.audit {
            audit.record(
                "auth-failed",
                "/admin/api/auth/login",
                "POST",
                "",
                "",
                "password login rate limited",
                429,
                AuditMeta::default(),
            );
        }
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Too many sign-in attempts. Try again later." })),
        )
            .into_response();
        resp.headers_mut().insert(
            http::header::RETRY_AFTER,
            HeaderValue::from_str(&(LOGIN_WINDOW_SECS as i64).to_string()).unwrap(),
        );
        return resp;
    }

    if password.is_empty() || !verify_password(&password, &cfg.password_hash) {
        state.login_limiter.record_failure(peer_addr, &headers);
        return json_err(StatusCode::UNAUTHORIZED, "invalid credentials");
    }
    let token = make_session_token(&cfg.session_secret, "admin", SESSION_TTL);
    drop(cfg);
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-login",
            "/admin/api/auth/login",
            "POST",
            "admin",
            "",
            "password login",
            200,
            AuditMeta::default(),
        );
    }
    let mut resp = Json(json!({ "ok": true, "principal": "admin" })).into_response();
    resp.headers_mut()
        .insert(http::header::SET_COOKIE, set_session_cookie(&token, is_secure_request(&headers, &uri)));
    resp
}

async fn ep_logout(headers: HeaderMap) -> Response {
    if let Some(tok) = crate::auth::get_cookie(&headers, COOKIE_NAME) {
        revoke_session_token(&tok);
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut()
        .insert(http::header::SET_COOKIE, clear_session_cookie());
    resp
}

// ---------------- API Keys endpoints ----------------

async fn ep_api_keys_list(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let (_, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    Json(json!({ "keys": store.masked() })).into_response()
}

async fn ep_api_key_create(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let (principal, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let name = val.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
    let access = val.get("access").and_then(|v| v.as_str()).unwrap_or("full");
    if name.is_empty() || !matches!(access, "full" | "read") {
        return json_err(
            StatusCode::BAD_REQUEST,
            "name (non-empty string) and access (full|read) required",
        );
    }
    let Ok((rec, plaintext)) = store.create(name, access) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to save api key");
    };
    let fp: String = rec.key_hash.chars().take(16).collect();
    if let Some(ref audit) = active.runtime.audit {
        audit.record(
            "admin-settings",
            "/admin/api/api-keys",
            "POST",
            &principal,
            "",
            &format!("api key created ({fp})"),
            201,
            AuditMeta::default(),
        );
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "id": rec.id,
            "name": rec.name,
            "fingerprint": fp,
            "access": rec.access,
            "key": plaintext,
        })),
    )
        .into_response()
}

async fn ep_api_key_revoke(
    State(state): State<Arc<GatewayState>>,
    AxumPath(key_id): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let (principal, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    match store.revoke(&key_id) {
        Ok(true) => {
            if let Some(ref audit) = active.runtime.audit {
                audit.record(
                    "admin-settings",
                    "/admin/api/api-keys",
                    "DELETE",
                    &principal,
                    "",
                    "api key revoked",
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => json_err(StatusCode::NOT_FOUND, "api key not found"),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to revoke api key"),
    }
}

async fn ep_api_key_rotate(
    State(state): State<Arc<GatewayState>>,
    AxumPath(key_id): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let (principal, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    match store.rotate(&key_id) {
        Ok(Some((rec, plaintext))) => {
            let fp: String = rec.key_hash.chars().take(16).collect();
            if let Some(ref audit) = active.runtime.audit {
                audit.record(
                    "admin-settings",
                    "/admin/api/api-keys",
                    "POST",
                    &principal,
                    "",
                    &format!("api key rotated ({fp})"),
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({
                "id": rec.id,
                "name": rec.name,
                "fingerprint": fp,
                "access": rec.access,
                "key": plaintext,
            }))
            .into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "api key not found"),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to rotate api key"),
    }
}

async fn ep_api_key_current(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let (_, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    if cfg.api_key_store.is_none() {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    }
    let Some(rec) = presented_key_record(&headers, &cfg) else {
        return json_err(StatusCode::FORBIDDEN, "current credential is not an API key");
    };
    let fp: String = rec.key_hash.chars().take(16).collect();
    Json(json!({
        "id": rec.id,
        "name": rec.name,
        "fingerprint": fp,
        "access": rec.access,
        "created_at": rec.created_at,
        "last_used_at": rec.last_used_at,
        "revoked": rec.revoked,
    }))
    .into_response()
}

async fn ep_api_key_rotate_current(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let (principal, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let named = val.get("key").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let presented_rec = presented_key_record(&headers, &cfg);
    let mut target: Option<ApiKeyRecord> = None;
    if let Some(nk) = named {
        let named_rec = store.find_by_hash(&sha256_hex(nk));
        if let (Some(nr), Some(pr)) = (&named_rec, &presented_rec) {
            if nr.id == pr.id {
                target = Some(nr.clone());
            } else if principal.starts_with("apikey") {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "an API key caller may only roll its own key",
                );
            } else {
                target = Some(nr.clone());
            }
        } else if principal.starts_with("apikey") {
            return json_err(
                StatusCode::FORBIDDEN,
                "an API key caller may only roll its own key",
            );
        } else {
            target = named_rec;
        }
    }
    if target.is_none() {
        target = presented_rec;
    }
    let Some(t) = target else {
        return json_err(StatusCode::FORBIDDEN, "current credential is not an API key");
    };
    match store.rotate(&t.id) {
        Ok(Some((rec, plaintext))) => {
            let fp: String = rec.key_hash.chars().take(16).collect();
            if let Some(ref audit) = active.runtime.audit {
                audit.record(
                    "admin-settings",
                    "/admin/api/api-keys",
                    "POST",
                    &principal,
                    "",
                    &format!("api key rolled ({fp})"),
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({
                "id": rec.id,
                "name": rec.name,
                "fingerprint": fp,
                "access": rec.access,
                "key": plaintext,
            }))
            .into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "api key not found"),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to rotate api key"),
    }
}

async fn ep_apikey_verify(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let (_, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let Some(presented) = val.get("key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
        return Json(json!({ "valid": false })).into_response();
    };
    let Some(rec) = store.find_by_hash(&sha256_hex(presented)) else {
        return Json(json!({ "valid": false })).into_response();
    };
    store.touch(&rec.id, 300.0);
    let label = if rec.access == "read" {
        format!("apikey-read:{}", rec.name)
    } else {
        format!("apikey:{}", rec.name)
    };
    Json(json!({
        "valid": true,
        "principal": label,
        "access": rec.access,
        "id": rec.id,
        "name": rec.name,
    }))
    .into_response()
}

// ---------------- Status & Setup Check ----------------

fn db_counts(rt: &GatewayRuntime) -> Value {
    let mut sonarr_ops = Map::new();
    let mut sonarr_open_ops: Option<i64> = None;
    if let Some(ref scfg) = rt.sonarr {
        if let Ok(con) = Connection::open_with_flags(&scfg.state_path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            if let Ok(mut stmt) = con.prepare("SELECT state, count(*) FROM operations GROUP BY state") {
                if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
                    for (st, cnt) in rows.flatten() {
                        if st == "started" {
                            sonarr_open_ops = Some(cnt);
                        }
                        sonarr_ops.insert(st, json!(cnt));
                    }
                    if sonarr_open_ops.is_none() {
                        sonarr_open_ops = Some(0);
                    }
                }
            }
        }
    }
    let mut radarr_ops = Map::new();
    let mut radarr_open_ops: Option<i64> = None;
    if let Some(ref rcfg) = rt.radarr {
        if let Ok(con) = Connection::open_with_flags(&rcfg.state_path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            if let Ok(mut stmt) = con.prepare("SELECT state, count(*) FROM operations GROUP BY state") {
                if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
                    for (st, cnt) in rows.flatten() {
                        if st == "started" {
                            radarr_open_ops = Some(cnt);
                        }
                        radarr_ops.insert(st, json!(cnt));
                    }
                    if radarr_open_ops.is_none() {
                        radarr_open_ops = Some(0);
                    }
                }
            }
        }
    }
    let mut out = json!({
        "sonarr_ops": Value::Object(sonarr_ops),
        "radarr_ops": Value::Object(radarr_ops),
    });
    if let Some(open) = sonarr_open_ops {
        out["sonarr_open_ops"] = json!(open);
    }
    if let Some(open) = radarr_open_ops {
        out["radarr_open_ops"] = json!(open);
    }
    out
}

async fn ep_journal_list(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let now = now_secs();
    let collect = |path: &std::path::Path| -> Vec<Value> {
        let Ok(j) = crate::journal::Journal::open(path) else {
            return Vec::new();
        };
        j.list_started()
            .unwrap_or_default()
            .into_iter()
            .map(|op| {
                json!({
                    "key": op.key,
                    "subject": op.subject,
                    "created": op.created,
                    "age_seconds": (now - op.created).max(0.0).round(),
                })
            })
            .collect()
    };
    let radarr = rt.radarr.as_ref().map(|c| collect(&c.state_path)).unwrap_or_default();
    let sonarr = rt.sonarr.as_ref().map(|c| collect(&c.state_path)).unwrap_or_default();
    Json(json!({ "radarr": radarr, "sonarr": sonarr })).into_response()
}

async fn ep_journal_clear(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((service, key)): AxumPath<(String, String)>,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let state_path = match service.as_str() {
        "radarr" => rt.radarr.as_ref().map(|c| &c.state_path),
        "sonarr" => rt.sonarr.as_ref().map(|c| &c.state_path),
        _ => return json_err(StatusCode::BAD_REQUEST, "service must be radarr or sonarr"),
    };
    let Some(path) = state_path else {
        return json_err(StatusCode::NOT_FOUND, "service not configured");
    };
    if key.is_empty() || key.len() > 128 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
        return json_err(StatusCode::BAD_REQUEST, "invalid journal key");
    }
    let Ok(j) = crate::journal::Journal::open(path) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to open journal");
    };
    match j.clear_started(&key) {
        Ok(Some(subject)) => {
            if let Some(ref audit) = rt.audit {
                audit.record(
                    "admin-journal",
                    "/admin/api/journal",
                    "DELETE",
                    &principal,
                    "",
                    &format!("cleared stuck {service} journal row {subject} ({key})"),
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({ "ok": true, "cleared": true, "subject": subject })).into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "started journal row not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn ep_status(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let rules_count = rt.rules_store.all().map(|r| r.len()).unwrap_or(0);
    let activity_7d = rt
        .audit
        .as_ref()
        .map(|a| a.summary(7))
        .unwrap_or_else(|| json!({"days": 7, "total": 0, "upgraded": 0, "kept": 0, "blocked": 0}));
    let counts = db_counts(rt);
    Json(json!({
        "principal": principal,
        "version": VERSION,
        "revision": get_revision(),
        "configured_services": {
            "radarr": active.radarr.is_some(),
            "sonarr": active.sonarr.is_some(),
            "tautulli": rt.tautulli.is_some(),
        },
        "counts": counts,
        "rules_count": rules_count,
        "rules_load_error": rt.rules_store.load_error(),
        "settings_load_error": rt.settings_store.load_error,
        "notifications_configured": rt.notifier.as_ref().is_some_and(|n| n.enabled()),
        "activity_7d": activity_7d,
    }))
    .into_response()
}

fn count_started_ops(path: &std::path::Path) -> i64 {
    let Ok(con) = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return 0;
    };
    con.query_row(
        "SELECT count(*) FROM operations WHERE state='started'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
}

fn readiness_issues(rt: &GatewayRuntime) -> Vec<String> {
    let mut issues = Vec::new();
    if let Err(e) = rt.rules_store.all() {
        issues.push(format!("rules: {e}"));
    } else if rt.rules_store.load_error() {
        issues.push("rules: primary rules.json unreadable or corrupt (serving backup)".to_string());
    }
    if rt.settings_store.load_error {
        issues.push("settings: settings.json unreadable or corrupt (running on backup/defaults)".to_string());
    }
    for (svc, path) in [
        ("radarr", rt.radarr.as_ref().map(|c| &c.state_path)),
        ("sonarr", rt.sonarr.as_ref().map(|c| &c.state_path)),
    ] {
        if let Some(p) = path {
            let stuck = count_started_ops(p);
            if stuck > 0 {
                issues.push(format!("{svc} journal has {stuck} stuck started operation(s)"));
            }
        }
    }
    issues
}

async fn ep_ready(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let issues = readiness_issues(rt);
    let ready = issues.is_empty();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(json!({ "ready": ready, "issues": issues }))).into_response()
}

fn seerr_cfg(rt: &GatewayRuntime) -> (String, String, bool) {
    let snap = rt.settings_store.snapshot();
    let url = snap["seerr"]
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let key = snap["seerr"]
        .get("api_key")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let configured = !url.is_empty() && !key.is_empty();
    (url, key, configured)
}

#[allow(clippy::too_many_arguments)]
async fn probe_service(
    prefix: &str,
    status_url: &str,
    key: &str,
    group: &str,
    section: &str,
    query: &[(&str, &str)],
    query_key_name: Option<&str>,
    tautulli_mode: bool,
) -> Vec<Value> {
    let client = match build_service_http_client(status_url, 8.0) {
        Ok(client) => client,
        Err(e) => {
            return vec![json!({
                "name": format!("{prefix} backend online"),
                "ok": false,
                "detail": e,
                "group": group,
                "section": section,
            })];
        }
    };
    let mut out = Vec::new();
    let st_online = client
        .get(status_url)
        .query(query)
        .send()
        .await
        .ok()
        .map(|r| r.status().as_u16());
    out.push(json!({
        "name": format!("{prefix} backend online"),
        "ok": st_online.is_some(),
        "detail": st_online.map(|s| format!("status {s}")).unwrap_or_else(|| "No response".to_string()),
        "group": group,
        "section": section,
    }));

    let mut auth_q: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let mut req = client.get(status_url);
    if let Some(qkn) = query_key_name {
        auth_q.push((qkn.to_string(), key.to_string()));
    } else if !key.is_empty() {
        req = req.header("X-Api-Key", key);
    }
    if !auth_q.is_empty() {
        req = req.query(&auth_q);
    }
    let mut st_auth: Option<u16> = None;
    let mut ok = false;
    let mut version: Option<String> = None;
    if let Ok(r) = req.send().await {
        let code = r.status().as_u16();
        st_auth = Some(code);
        if code == 200 {
            if let Ok(j) = r.json::<Value>().await {
                if tautulli_mode {
                    ok = j
                        .get("response")
                        .and_then(|x| x.get("result"))
                        .and_then(|v| v.as_str())
                        == Some("success");
                    if ok {
                        version = j
                            .get("response")
                            .and_then(|x| x.get("data"))
                            .and_then(|x| x.get("tautulli_version"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                    }
                } else {
                    ok = true;
                    if matches!(prefix, "radarr" | "sonarr") {
                        version = j
                            .get("version")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                    }
                }
            }
        }
    }
    let mut entry = json!({
        "name": format!("{prefix} api key"),
        "ok": ok,
        "detail": st_auth.map(|s| format!("status {s}")).unwrap_or_else(|| "status None".to_string()),
        "group": group,
        "section": section,
    });
    if let Some(v) = version {
        entry["version"] = Value::String(v);
    }
    out.push(entry);
    out
}

async fn ep_setup_check(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }

    let mut checks: Vec<Value> = Vec::new();
    if let Some(ref r) = rt.radarr {
        checks.extend(
            probe_service(
                "radarr",
                &format!("{}/system/status", r.upstream_url),
                &r.backend_key,
                "radarr",
                "radarr",
                &[],
                None,
                false,
            )
            .await,
        );
    } else {
        checks.push(json!({
            "name": "radarr configured",
            "ok": false,
            "detail": "Not configured — add URL & API key in Settings",
            "group": "radarr",
            "section": "radarr",
        }));
    }

    if let Some(ref s) = rt.sonarr {
        checks.extend(
            probe_service(
                "sonarr",
                &format!("{}/system/status", s.upstream_url),
                &s.backend_key,
                "sonarr",
                "sonarr",
                &[],
                None,
                false,
            )
            .await,
        );
    } else {
        checks.push(json!({
            "name": "sonarr configured",
            "ok": false,
            "detail": "Not configured — add URL & API key in Settings",
            "group": "sonarr",
            "section": "sonarr",
        }));
    }

    if let Some(ref t) = rt.tautulli {
        checks.extend(
            probe_service(
                "tautulli",
                &t.upstream_url,
                &t.backend_key,
                "tautulli",
                "tautulli",
                &[("cmd", "get_tautulli_info")],
                Some("apikey"),
                true,
            )
            .await,
        );
    } else {
        checks.push(json!({
            "name": "tautulli optional",
            "ok": true,
            "optional": true,
            "configured": false,
            "detail": "Not configured (optional)",
            "group": "tautulli",
            "section": "tautulli",
        }));
    }

    let (s_url, s_key, s_conf) = seerr_cfg(rt);
    let eligible: Vec<&str> = ["radarr", "sonarr", "tautulli"]
        .into_iter()
        .filter(|svc| match *svc {
            "radarr" => rt.radarr.is_some(),
            "sonarr" => rt.sonarr.is_some(),
            "tautulli" => rt.tautulli.is_some(),
            _ => false,
        })
        .collect();
    if s_conf {
        let client = build_http_client(8.0);
        let r_status = client.get(format!("{s_url}/api/v1/status")).send().await.ok();
        let st_online = r_status.as_ref().map(|r| r.status().as_u16());
        let seerr_ver = if let Some(r) = r_status {
            if r.status().as_u16() == 200 {
                r.json::<Value>()
                    .await
                    .ok()
                    .and_then(|j| j.get("version").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
            } else {
                None
            }
        } else {
            None
        };
        let st_auth = client
            .get(format!("{s_url}/api/v1/settings/radarr"))
            .header("x-api-key", &s_key)
            .send()
            .await
            .ok()
            .map(|r| r.status().as_u16());
        let mut online_entry = json!({
            "name": "seerr backend online",
            "ok": st_online.is_some(),
            "detail": st_online.map(|s| format!("status {s}")).unwrap_or_else(|| "No response".to_string()),
            "group": "seerr",
            "section": "seerr",
        });
        if let Some(v) = seerr_ver {
            online_entry["version"] = Value::String(v);
        }
        checks.push(online_entry);
        checks.push(json!({
            "name": "seerr api key",
            "ok": st_auth == Some(200),
            "detail": st_auth.map(|s| format!("status {s}")).unwrap_or_else(|| "status None".to_string()),
            "group": "seerr",
            "section": "seerr",
        }));
        checks.extend(seerr_enrollment_checks(rt, &headers, &uri, &s_url, &s_key, st_auth == Some(200), &eligible).await);
    } else {
        checks.push(json!({
            "name": "seerr backend online",
            "ok": false,
            "detail": "Not set up",
            "group": "seerr",
            "section": "seerr",
        }));
        checks.push(json!({
            "name": "seerr api key",
            "ok": false,
            "detail": "Not set up",
            "group": "seerr",
            "section": "seerr",
        }));
        for svc in &eligible {
            checks.push(seerr_enrollment_row(svc, false, "Set the Seerr URL and API key first"));
        }
    }

    match (rt.rules_store.get("radarr"), rt.rules_store.get("sonarr")) {
        (Ok(rr), Ok(sr)) => {
            let v1 = validate_rules(&Value::Array(rr), "radarr", None);
            let v2 = validate_rules(&Value::Array(sr), "sonarr", None);
            match (v1, v2) {
                (Ok(_), Ok(_)) => {
                    let count = rt.rules_store.all().map(|a| a.len()).unwrap_or(0);
                    let rules_err = rt.rules_store.load_error();
                    checks.push(json!({
                        "name": "rules file valid",
                        "ok": !rules_err,
                        "detail": if rules_err {
                            format!("Primary rules.json failed to load; serving backup ({count} rules)")
                        } else {
                            format!("{count} rules")
                        },
                        "group": "gateway",
                        "section": Value::Null,
                    }));
                }
                (Err(e), _) | (_, Err(e)) => {
                    checks.push(json!({
                        "name": "rules file valid",
                        "ok": false,
                        "detail": e.chars().take(120).collect::<String>(),
                        "group": "gateway",
                        "section": Value::Null,
                    }));
                }
            }
        }
        (Err(e), _) | (_, Err(e)) => {
            checks.push(json!({
                "name": "rules file valid",
                "ok": false,
                "detail": e.chars().take(120).collect::<String>(),
                "group": "gateway",
                "section": Value::Null,
            }));
        }
    }

    let recovered = rt.settings_store.load_error;
    checks.push(json!({
        "name": "settings file valid",
        "ok": !recovered,
        "detail": if recovered { "Recovered from backup" } else { "Loaded" },
        "group": "gateway",
        "section": Value::Null,
        "version": VERSION,
    }));

    let mut stuck_total = 0i64;
    for path in [
        rt.radarr.as_ref().map(|c| &c.state_path),
        rt.sonarr.as_ref().map(|c| &c.state_path),
    ]
    .into_iter()
    .flatten()
    {
        stuck_total += count_started_ops(path);
    }
    checks.push(json!({
        "name": "journal clean",
        "ok": stuck_total == 0,
        "detail": if stuck_total == 0 {
            "No stuck started operations".to_string()
        } else {
            format!("{stuck_total} stuck started operation(s) blocking retries")
        },
        "group": "gateway",
        "section": Value::Null,
    }));

    if let Some(ref audit) = rt.audit {
        let total: i64 = audit.counts().values().filter_map(|v| v.as_i64()).sum();
        checks.push(json!({
            "name": "audit log readable",
            "ok": true,
            "detail": format!("{total} events recorded"),
            "group": "gateway",
            "section": Value::Null,
        }));
    }

    Json(json!({ "checks": checks, "checked_at": now_secs() })).into_response()
}

// ---------------- Audit & 4-stage enrichment ----------------

async fn fetch_arr_item(active: &ActiveGateway, service: &str, item_id: i64) -> Option<Value> {
    let key = (service.to_string(), item_id);
    {
        let guard = active.caches.arr_items.lock().unwrap();
        if let Some((at, info)) = guard.get(&key) {
            if now_secs() - at < 600.0 {
                return Some(info.clone());
            }
        }
    }
    let (base_url, api_key, ep) = match service {
        "radarr" => {
            let r = active.runtime.radarr.as_ref()?;
            (r.upstream_url.as_str(), r.backend_key.as_str(), "movie")
        }
        "sonarr" => {
            let s = active.runtime.sonarr.as_ref()?;
            (s.upstream_url.as_str(), s.backend_key.as_str(), "series")
        }
        _ => return None,
    };
    let client = match build_service_http_client(base_url, 5.0) {
        Ok(client) => client,
        Err(_) => return None,
    };
    let r = client
        .get(format!("{base_url}/{ep}/{item_id}"))
        .header("X-Api-Key", api_key)
        .send()
        .await
        .ok()?;
    if r.status().as_u16() != 200 {
        return None;
    }
    let data: Value = r.json().await.ok()?;
    let obj = data.as_object()?;
    let poster = obj
        .get("images")
        .and_then(|v| v.as_array())
        .and_then(|imgs| {
            imgs.iter().find_map(|img| {
                if img.get("coverType").and_then(|v| v.as_str()) == Some("poster") {
                    let u = img.get("remoteUrl").and_then(|v| v.as_str())?;
                    if u.starts_with("http://") || u.starts_with("https://") {
                        return Some(u.to_string());
                    }
                }
                None
            })
        });
    let info = json!({
        "title": obj.get("title").and_then(|v| v.as_str()).unwrap_or(""),
        "year": as_strict_i64(obj.get("year")),
        "tmdb_id": as_strict_i64(obj.get("tmdbId")),
        "tvdb_id": as_strict_i64(obj.get("tvdbId")),
        "poster_url": poster,
        "arr_id": item_id,
    });
    let mut guard = active.caches.arr_items.lock().unwrap();
    if guard.len() >= 500 {
        if let Some(first) = guard.keys().next().cloned() {
            guard.remove(&first);
        }
    }
    guard.insert(key, (now_secs(), info.clone()));
    Some(info)
}

fn poster_from_arr(obj: &Value) -> Option<String> {
    if let Some(u) = obj.get("remotePoster").and_then(|v| v.as_str()) {
        if u.starts_with("http://") || u.starts_with("https://") {
            return Some(u.to_string());
        }
    }
    obj.get("images")
        .and_then(|v| v.as_array())
        .and_then(|imgs| {
            imgs.iter().find_map(|img| {
                if img.get("coverType").and_then(|v| v.as_str()) != Some("poster") {
                    return None;
                }
                let u = img.get("remoteUrl").and_then(|v| v.as_str())?;
                if u.starts_with("http://") || u.starts_with("https://") {
                    Some(u.to_string())
                } else {
                    None
                }
            })
        })
}

/// Title and poster for an audit row, from Radarr or Sonarr lookup.
async fn fetch_lookup_details(
    active: &ActiveGateway,
    media_type: &str,
    tmdb_id: i64,
) -> (Option<String>, Option<String>) {
    let key = (media_type.to_string(), tmdb_id);
    {
        let guard = active.caches.tmdb_details.lock().unwrap();
        if let Some(res) = guard.get(&key) {
            return res.clone();
        }
    }
    if tmdb_id <= 0 {
        return (None, None);
    }
    let (base, api_key, host) = if media_type == "tv" {
        match active.runtime.sonarr.as_ref() {
            Some(s) => (s.upstream_url.clone(), s.backend_key.clone(), None),
            None => return (None, None),
        }
    } else {
        match active.runtime.radarr.as_ref() {
            Some(r) => (
                r.upstream_url.clone(),
                r.backend_key.clone(),
                r.upstream_host.clone(),
            ),
            None => return (None, None),
        }
    };
    let route = if media_type == "tv" {
        "series/lookup"
    } else {
        "movie/lookup"
    };
    let Ok(client) = build_service_http_client(&base, 5.0) else {
        return (None, None);
    };
    let mut req = client
        .get(format!("{}/{route}", base.trim_end_matches('/')))
        .header("X-Api-Key", &api_key)
        .query(&[("term", format!("tmdb:{tmdb_id}"))]);
    if let Some(ref h) = host {
        req = req.header("Host", h);
    }
    let mut result = (None, None);
    let mut cacheable = false;
    if let Ok(r) = req.send().await {
        let code = r.status().as_u16();
        if code == 200 {
            if let Ok(Value::Array(rows)) = r.json::<Value>().await {
                if let Some(row) = rows
                    .iter()
                    .find(|row| as_strict_i64(row.get("tmdbId")) == Some(tmdb_id))
                {
                    let title = row
                        .get("title")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    result = (title, poster_from_arr(row));
                }
                cacheable = true;
            }
        } else if code == 404 {
            cacheable = true;
        }
    }
    if cacheable {
        let mut guard = active.caches.tmdb_details.lock().unwrap();
        if guard.len() >= 1000 {
            if let Some(first) = guard.keys().next().cloned() {
                guard.remove(&first);
            }
        }
        guard.insert(key, result.clone());
    }
    result
}

async fn fetch_profile_names(active: &ActiveGateway, service: &str) -> HashMap<i64, String> {
    let now = now_secs();
    {
        let guard = active.caches.profile_names.lock().unwrap();
        if let Some((at, map)) = guard.get(service) {
            if now - at < 300.0 {
                return map.clone();
            }
        }
    }
    let (base_url, api_key) = match service {
        "radarr" => match active.runtime.radarr.as_ref() {
            Some(r) => (r.upstream_url.as_str(), r.backend_key.as_str()),
            None => return HashMap::new(),
        },
        "sonarr" => match active.runtime.sonarr.as_ref() {
            Some(s) => (s.upstream_url.as_str(), s.backend_key.as_str()),
            None => return HashMap::new(),
        },
        _ => return HashMap::new(),
    };
    let client = match build_service_http_client(base_url, 5.0) {
        Ok(client) => client,
        Err(_) => return HashMap::new(),
    };
    if let Ok(r) = client
        .get(format!("{base_url}/qualityProfile"))
        .header("X-Api-Key", api_key)
        .send()
        .await
    {
        if r.status().as_u16() == 200 {
            if let Ok(Value::Array(arr)) = r.json::<Value>().await {
                let pmap: HashMap<i64, String> = arr
                    .iter()
                    .filter_map(|p| {
                        let id = as_strict_i64(p.get("id"))?;
                        let name = p
                            .get("name")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())?;
                        Some((id, name.to_string()))
                    })
                    .collect();
                let mut guard = active.caches.profile_names.lock().unwrap();
                guard.insert(service.to_string(), (now, pmap.clone()));
                return pmap;
            }
        }
    }
    HashMap::new()
}

async fn fetch_arr_ext_profile_id(active: &ActiveGateway, service: &str, ext_id: i64) -> Option<i64> {
    let key = (service.to_string(), ext_id);
    let now = now_secs();
    {
        let guard = active.caches.arr_ext_profiles.lock().unwrap();
        if let Some((at, pid)) = guard.get(&key) {
            if now - at < 300.0 {
                return *pid;
            }
        }
    }
    let (base_url, api_key, ep, qk) = match service {
        "radarr" => {
            let r = active.runtime.radarr.as_ref()?;
            (r.upstream_url.as_str(), r.backend_key.as_str(), "movie", "tmdbId")
        }
        "sonarr" => {
            let s = active.runtime.sonarr.as_ref()?;
            (s.upstream_url.as_str(), s.backend_key.as_str(), "series", "tvdbId")
        }
        _ => return None,
    };
    let client = match build_service_http_client(base_url, 5.0) {
        Ok(client) => client,
        Err(_) => return None,
    };
    let mut pid = None;
    if let Ok(r) = client
        .get(format!("{base_url}/{ep}"))
        .query(&[(qk, ext_id.to_string())])
        .header("X-Api-Key", api_key)
        .send()
        .await
    {
        if r.status().as_u16() == 200 {
            if let Ok(Value::Array(rows)) = r.json::<Value>().await {
                if let Some(first) = rows.first() {
                    pid = as_pos_i64(first.get("qualityProfileId"));
                }
            }
        }
    }
    let mut guard = active.caches.arr_ext_profiles.lock().unwrap();
    if guard.len() >= 500 {
        if let Some(first) = guard.keys().next().cloned() {
            guard.remove(&first);
        }
    }
    guard.insert(key, (now, pid));
    pid
}

async fn enrich_audit_events(active: &ActiveGateway, events: &mut [Value]) {
    let relevant = events.iter().any(|e| {
        let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        matches!(caller, "radarr" | "sonarr") || extract_arr_target(route, reason).2.is_some()
    });
    if !relevant {
        return;
    }

    // Stage 1: Arr internal item IDs
    let mut arr_targets: Vec<(usize, String, i64)> = Vec::new();
    for (idx, e) in events.iter().enumerate() {
        if e.get("tmdb_id").and_then(|v| v.as_i64()).is_some()
            && e.get("title").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty())
        {
            continue;
        }
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        let (svc_hint, _, item_id) = extract_arr_target(route, reason);
        if let Some(iid) = item_id {
            let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
            let svc = if matches!(caller, "radarr" | "sonarr") {
                Some(caller)
            } else {
                svc_hint
            };
            if let Some(s) = svc {
                arr_targets.push((idx, s.to_string(), iid));
            }
        }
    }
    if !arr_targets.is_empty() {
        let unique: HashSet<(String, i64)> = arr_targets.iter().map(|(_, s, i)| (s.clone(), *i)).collect();
        let mut fetched = HashMap::new();
        for (s, i) in unique {
            if let Some(info) = fetch_arr_item(active, &s, i).await {
                fetched.insert((s, i), info);
            }
        }
        for (idx, s, i) in arr_targets {
            if let Some(info) = fetched.get(&(s, i)) {
                if let Some(obj) = events[idx].as_object_mut() {
                    if let Some(t) = info.get("title").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        if obj.get("title").and_then(|v| v.as_str()).is_none_or(|s| s.is_empty()) {
                            obj.insert("title".into(), Value::String(t.to_string()));
                        }
                    }
                    if let Some(y) = info.get("year").filter(|v| !v.is_null()) {
                        if !obj.contains_key("year") {
                            obj.insert("year".into(), y.clone());
                        }
                    }
                    if let Some(tid) = info.get("tmdb_id").filter(|v| !v.is_null()) {
                        if obj.get("tmdb_id").is_none_or(|v| v.is_null()) {
                            obj.insert("tmdb_id".into(), tid.clone());
                        }
                    }
                    if let Some(tvid) = info.get("tvdb_id").filter(|v| !v.is_null()) {
                        if obj.get("tvdb_id").is_none_or(|v| v.is_null()) {
                            obj.insert("tvdb_id".into(), tvid.clone());
                        }
                    }
                    if let Some(p) = info.get("poster_url").filter(|v| !v.is_null()) {
                        if !obj.contains_key("poster_url") {
                            obj.insert("poster_url".into(), p.clone());
                        }
                    }
                    obj.insert("arr_id".into(), json!(i));
                }
            }
        }
    }

    // Stage 2: Seerr requests (60s cache)
    let mut seerr_profile_ids: HashMap<usize, i64> = HashMap::new();
    let (s_url, s_key, s_conf) = seerr_cfg(&active.runtime);
    if s_conf {
        let now = now_secs();
        let cached_rows = {
            let guard = active.caches.seerr_requests.lock().unwrap();
            if guard.1 == s_url && now - guard.0 <= 60.0 {
                Some(guard.2.clone())
            } else {
                None
            }
        };
        let rows = match cached_rows {
            Some(r) => r,
            None => {
                let client = SeerrAdminClient::new(&s_url, &s_key, 10.0);
                let fresh = client.list_requests(100).await.unwrap_or_default();
                let mut guard = active.caches.seerr_requests.lock().unwrap();
                *guard = (now, s_url.clone(), fresh.clone());
                fresh
            }
        };
        if !rows.is_empty() {
            for (idx, e) in events.iter_mut().enumerate() {
                if let Some(req) = match_seerr_request(e, &rows) {
                    if let Some(obj) = e.as_object_mut() {
                        let by = req.get("requestedBy").and_then(|v| v.as_object());
                        let disp = by
                            .and_then(|b| b.get("displayName"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        obj.insert("requested_by".into(), Value::String(disp.to_string()));
                        if let Some(rid) = req.get("id") {
                            obj.insert("seerr_request_id".into(), rid.clone());
                        }
                        obj.insert("seerr_url".into(), Value::String(format!("{s_url}/requests")));
                        if let Some(uid) = by.and_then(|b| as_strict_i64(b.get("id"))) {
                            obj.insert(
                                "seerr_user_url".into(),
                                Value::String(format!("{s_url}/users/{uid}")),
                            );
                        }
                        if let Some(pid) = as_pos_i64(req.get("profileId")) {
                            seerr_profile_ids.insert(idx, pid);
                        }
                        if let Some(media) = req.get("media").and_then(|v| v.as_object()) {
                            if obj.get("tmdb_id").is_none_or(|v| v.is_null()) {
                                if let Some(tid) = as_strict_i64(media.get("tmdbId")) {
                                    obj.insert("tmdb_id".into(), json!(tid));
                                }
                            }
                            if obj.get("tvdb_id").is_none_or(|v| v.is_null()) {
                                if let Some(tvid) = as_strict_i64(media.get("tvdbId")) {
                                    obj.insert("tvdb_id".into(), json!(tvid));
                                }
                            }
                        }
                        let empty_seasons = obj
                            .get("seasons")
                            .and_then(|v| v.as_array())
                            .is_none_or(|a| a.is_empty());
                        if empty_seasons {
                            if let Some(Value::Array(req_seasons)) = req.get("seasons") {
                                let mut nums: Vec<i64> = req_seasons
                                    .iter()
                                    .filter_map(|s| as_strict_i64(s.get("seasonNumber")))
                                    .collect();
                                nums.sort_unstable();
                                nums.dedup();
                                obj.insert("seasons".into(), json!(nums));
                            }
                        }
                    }
                }
            }
        }
    }

    // Stage 3: TMDB title/poster backfill
    let mut needed: HashSet<(String, i64)> = HashSet::new();
    for e in events.iter() {
        let Some(tid) = e.get("tmdb_id").and_then(|v| v.as_i64()) else {
            continue;
        };
        let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        let svc = if matches!(caller, "radarr" | "sonarr") {
            Some(caller)
        } else {
            extract_arr_target(route, reason).0
        };
        if let Some(s) = svc {
            needed.insert(((if s == "sonarr" { "tv" } else { "movie" }).to_string(), tid));
        }
    }
    if !needed.is_empty() {
        let mut details = HashMap::new();
        for (mt, tid) in needed {
            let res = fetch_lookup_details(active, &mt, tid).await;
            details.insert((mt, tid), res);
        }
        for e in events.iter_mut() {
            let Some(tid) = e.get("tmdb_id").and_then(|v| v.as_i64()) else {
                continue;
            };
            let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let svc = if matches!(caller.as_str(), "radarr" | "sonarr") {
                Some(caller.as_str())
            } else {
                extract_arr_target(&route, &reason).0
            };
            if let Some(s) = svc {
                let mt = if s == "sonarr" { "tv" } else { "movie" };
                if let Some((title, poster)) = details.get(&(mt.to_string(), tid)) {
                    if let Some(obj) = e.as_object_mut() {
                        if let Some(t) = title {
                            if obj.get("title").and_then(|v| v.as_str()).is_none_or(|s| s.is_empty()) {
                                obj.insert("title".into(), Value::String(t.clone()));
                            }
                        }
                        if let Some(p) = poster {
                            obj.insert("poster_url".into(), Value::String(p.clone()));
                        }
                    }
                }
            }
        }
    }

    // Stage 4: Profile name resolution for legacy/non-upgraded rows
    let mut profile_svcs: HashSet<String> = HashSet::new();
    let mut ext_lookups: HashMap<usize, (String, i64)> = HashMap::new();
    for (idx, e) in events.iter().enumerate() {
        if e.get("kind").and_then(|v| v.as_str()) != Some("success") {
            continue;
        }
        let svc = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(svc, "radarr" | "sonarr") {
            continue;
        }
        let pa = e.get("profile_applied").and_then(|v| v.as_str()).unwrap_or("");
        if !pa.is_empty() && !pa.starts_with('#') {
            continue;
        }
        profile_svcs.insert(svc.to_string());
        if pa.is_empty() && !seerr_profile_ids.contains_key(&idx) {
            let ext_id = if svc == "radarr" {
                as_pos_i64(e.get("tmdb_id"))
            } else {
                as_pos_i64(e.get("tvdb_id"))
            };
            if let Some(eid) = ext_id {
                ext_lookups.insert(idx, (svc.to_string(), eid));
            }
        }
    }
    if !profile_svcs.is_empty() {
        let mut pmaps: HashMap<String, HashMap<i64, String>> = HashMap::new();
        for s in profile_svcs {
            pmaps.insert(s.clone(), fetch_profile_names(active, &s).await);
        }
        let mut ext_map: HashMap<(String, i64), Option<i64>> = HashMap::new();
        let unique_ext: HashSet<(String, i64)> = ext_lookups.values().cloned().collect();
        for (s, eid) in unique_ext {
            let pid = fetch_arr_ext_profile_id(active, &s, eid).await;
            ext_map.insert((s, eid), pid);
        }
        for (idx, e) in events.iter_mut().enumerate() {
            if e.get("kind").and_then(|v| v.as_str()) != Some("success") {
                continue;
            }
            let svc = e.get("caller").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let Some(pmap) = pmaps.get(&svc) else {
                continue;
            };
            let pa = e
                .get("profile_applied")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pid = if let Some(rest) = pa.strip_prefix('#') {
                rest.parse::<i64>().ok()
            } else if pa.is_empty() {
                seerr_profile_ids
                    .get(&idx)
                    .copied()
                    .or_else(|| ext_lookups.get(&idx).and_then(|k| ext_map.get(k).copied().flatten()))
            } else {
                None
            };
            if let Some(id) = pid {
                if let Some(name) = pmap.get(&id) {
                    if let Some(obj) = e.as_object_mut() {
                        obj.insert("profile_applied".into(), Value::String(name.clone()));
                        let ps = obj.get("profile_submitted").and_then(|v| v.as_str()).unwrap_or("");
                        if ps.is_empty() || ps.starts_with('#') {
                            obj.insert("profile_submitted".into(), Value::String(name.clone()));
                        }
                    }
                }
            }
        }
    }
}

async fn ep_audit(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let Some(ref audit) = rt.audit else {
        return Json(json!({ "events": [] })).into_response();
    };
    let q = AuditQuery {
        kind: params.get("kind").filter(|s| !s.is_empty()).cloned(),
        limit: params
            .get("limit")
            .and_then(|s| s.parse().ok())
            .unwrap_or(100),
        method: params.get("method").filter(|s| !s.is_empty()).cloned(),
        caller: params.get("caller").filter(|s| !s.is_empty()).cloned(),
        q: params.get("q").filter(|s| !s.is_empty()).cloned(),
        since: params.get("since").and_then(|s| s.parse().ok()),
        until: params.get("until").and_then(|s| s.parse().ok()),
        offset: match params.get("offset") {
            None => 0,
            Some(raw) => match raw.parse::<u64>() {
                Ok(n) if n <= MAX_AUDIT_OFFSET as u64 => n as usize,
                _ => {
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        "offset must be an integer from 0 to 1000000",
                    );
                }
            },
        },
    };
    let mut events = audit.query(&q);
    enrich_audit_events(&active, &mut events).await;
    Json(json!({
        "events": events,
        "counts": Value::Object(audit.counts()),
    }))
    .into_response()
}

// ---------------- Notifications, Profiles, Root Folders ----------------

async fn ep_notify_test(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let Some(ref notifier) = rt.notifier else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "notifier not configured" })),
        )
            .into_response();
    };
    let channel = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("channel")
                .and_then(|c| c.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    let (ok, error) = notifier.send_test(channel.as_deref()).await;
    (
        if ok {
            StatusCode::OK
        } else {
            StatusCode::BAD_GATEWAY
        },
        Json(json!({ "ok": ok, "error": error })),
    )
        .into_response()
}

async fn allowed_profiles(rt: &GatewayRuntime, service: &str) -> Result<Option<HashSet<i64>>, String> {
    let (url, key) = if service == "sonarr" {
        let Some(s) = rt.sonarr.as_ref() else {
            return Ok(None);
        };
        (&s.upstream_url, &s.backend_key)
    } else {
        let Some(r) = rt.radarr.as_ref() else {
            return Ok(None);
        };
        (&r.upstream_url, &r.backend_key)
    };
    let client = build_service_http_client(url, 8.0)?;
    let r = client
        .get(format!("{url}/qualityProfile"))
        .header("X-Api-Key", key)
        .send()
        .await
        .map_err(|e| format!("failed to fetch {service} quality profiles: {e}"))?;
    if r.status().as_u16() != 200 {
        return Err(format!(
            "failed to fetch {service} quality profiles (HTTP {})",
            r.status().as_u16()
        ));
    }
    let Value::Array(arr) = r
        .json::<Value>()
        .await
        .map_err(|_| format!("invalid {service} quality profiles response"))?
    else {
        return Err(format!("invalid {service} quality profiles response"));
    };
    Ok(Some(
        arr.iter().filter_map(|p| as_strict_i64(p.get("id"))).collect(),
    ))
}

fn rule_needs_profile(r: &Value) -> bool {
    r.get("action")
        .and_then(|a| a.get("type"))
        .and_then(|t| t.as_str())
        .unwrap_or("apply_profile")
        != "keep_default"
}

async fn ep_profiles(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let service = params.get("service").map(String::as_str).unwrap_or("radarr");
    let pair = if service == "sonarr" {
        rt.sonarr.as_ref().map(|s| (&s.upstream_url, &s.backend_key))
    } else {
        rt.radarr.as_ref().map(|r| (&r.upstream_url, &r.backend_key))
    };
    let Some((url, key)) = pair else {
        return Json(json!({ "profiles": [], "partial": true })).into_response();
    };
    let client = match build_service_http_client(url, 8.0) {
        Ok(client) => client,
        Err(_) => return Json(json!({ "profiles": [], "partial": true })).into_response(),
    };
    if let Ok(r) = client
        .get(format!("{url}/qualityProfile"))
        .header("X-Api-Key", key)
        .send()
        .await
    {
        if r.status().as_u16() == 200 {
            if let Ok(Value::Array(arr)) = r.json::<Value>().await {
                let profiles: Vec<Value> = arr
                    .into_iter()
                    .map(|p| json!({ "id": p.get("id"), "name": p.get("name") }))
                    .collect();
                return Json(json!({ "profiles": profiles })).into_response();
            }
        }
    }
    Json(json!({ "profiles": [], "partial": true })).into_response()
}

async fn ep_root_folders(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let service = params.get("service").map(String::as_str).unwrap_or("");
    if !matches!(service, "radarr" | "sonarr") {
        return json_err(StatusCode::BAD_REQUEST, "service must be radarr or sonarr");
    }
    let pair = if service == "radarr" {
        rt.radarr.as_ref().map(|r| (&r.upstream_url, &r.backend_key))
    } else {
        rt.sonarr.as_ref().map(|s| (&s.upstream_url, &s.backend_key))
    };
    let Some((url, key)) = pair else {
        return Json(json!({ "folders": [], "partial": true })).into_response();
    };
    let client = match build_service_http_client(url, 8.0) {
        Ok(client) => client,
        Err(_) => return Json(json!({ "folders": [], "partial": true })).into_response(),
    };
    if let Ok(r) = client
        .get(format!("{url}/rootfolder"))
        .header("X-Api-Key", key)
        .send()
        .await
    {
        let st = r.status().as_u16();
        if st == 200 {
            if let Ok(Value::Array(arr)) = r.json::<Value>().await {
                let folders: Vec<Value> = arr
                    .iter()
                    .filter_map(|p| {
                        let path = p.get("path")?.as_str()?;
                        let accessible = p.get("accessible").and_then(|v| v.as_bool()) != Some(false);
                        let free = as_strict_i64(p.get("freeSpace"));
                        Some(json!({
                            "path": path,
                            "accessible": accessible,
                            "freeSpace": free,
                        }))
                    })
                    .collect();
                return Json(json!({ "folders": folders })).into_response();
            }
        }
        return Json(json!({ "folders": [], "partial": true, "status": st })).into_response();
    }
    Json(json!({ "folders": [], "partial": true })).into_response()
}

// ---------------- Rules CRUD + Preview ----------------

async fn ep_rules_list(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let (mut rules, load_error_detail) = match rt.rules_store.all() {
        Ok(r) => (r, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    if let Some(svc) = params.get("service").filter(|s| !s.is_empty()) {
        rules.retain(|r| r.get("service").and_then(|v| v.as_str()) == Some(svc.as_str()));
    }
    let stats = rt
        .audit
        .as_ref()
        .map(|a| a.rule_stats())
        .unwrap_or_else(|| json!({}));
    Json(json!({
        "rules": rules,
        "stats": stats,
        "load_error": rt.rules_store.load_error(),
        "load_error_detail": load_error_detail,
    }))
    .into_response()
}

async fn ep_rules_put(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let service = params.get("service").map(String::as_str).unwrap_or("");
    if !matches!(service, "radarr" | "sonarr") {
        return json_err(StatusCode::BAD_REQUEST, "service must be radarr or sonarr");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let raw_rules = val.get("rules").unwrap_or(&Value::Null);
    let needs_profile = raw_rules
        .as_array()
        .is_some_and(|arr| arr.iter().any(rule_needs_profile));
    let allowed = match allowed_profiles(rt, service).await {
        Ok(a) => a,
        Err(e) if needs_profile => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
        Err(_) => None,
    };
    let mut rules = match validate_rules(raw_rules, service, allowed.as_ref()) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.chars().take(300).collect::<String>()),
    };
    for r in &mut rules {
        if r.get("id").and_then(|v| v.as_str()).is_none_or(|s| s.is_empty()) {
            let id: String = Uuid::new_v4().simple().to_string().chars().take(12).collect();
            r["id"] = Value::String(id);
        }
    }
    let all = match rt.rules_store.all() {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let mut others: Vec<Value> = all
        .into_iter()
        .filter(|r| r.get("service").and_then(|v| v.as_str()) != Some(service))
        .collect();
    let count = rules.len();
    others.extend(rules);
    if let Err(e) = rt.rules_store.save(&others) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-rules",
            "/admin/api/rules",
            "PUT",
            &principal,
            "",
            &format!("{service} rules saved ({count})"),
            200,
            AuditMeta::default(),
        );
    }
    let updated = rt.rules_store.get(service).unwrap_or_default();
    Json(json!({ "ok": true, "rules": updated })).into_response()
}

async fn ep_rules_create(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let service = val.get("service").and_then(|v| v.as_str()).unwrap_or("");
    let allowed = match allowed_profiles(rt, service).await {
        Ok(a) => a,
        Err(e) if rule_needs_profile(&val) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
        Err(_) => None,
    };
    let mut rule = match validate_rule(&val, service, allowed.as_ref()) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.chars().take(300).collect::<String>()),
    };
    let id: String = Uuid::new_v4().simple().to_string().chars().take(12).collect();
    rule["id"] = Value::String(id);
    let mut svc_rules = match rt.rules_store.get(service) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    svc_rules.push(rule.clone());
    let validated = match validate_rules(&Value::Array(svc_rules), service, allowed.as_ref()) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.chars().take(300).collect::<String>()),
    };
    let all = match rt.rules_store.all() {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let mut others: Vec<Value> = all
        .into_iter()
        .filter(|r| r.get("service").and_then(|v| v.as_str()) != Some(service))
        .collect();
    let count = validated.len();
    others.extend(validated);
    if let Err(e) = rt.rules_store.save(&others) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-rules",
            "/admin/api/rules",
            "PUT",
            &principal,
            "",
            &format!("{service} rules saved ({count})"),
            200,
            AuditMeta::default(),
        );
    }
    (StatusCode::CREATED, Json(json!({ "ok": true, "rule": rule }))).into_response()
}

async fn ep_rules_update(
    State(state): State<Arc<GatewayState>>,
    AxumPath(rule_id): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let all = match rt.rules_store.all() {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let Some(existing) = all.iter().find(|r| r.get("id").and_then(|v| v.as_str()) == Some(&rule_id)) else {
        return json_err(StatusCode::NOT_FOUND, "rule not found");
    };
    let service = existing.get("service").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let Ok(mut val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    if let Some(obj) = val.as_object_mut() {
        obj.entry("service").or_insert_with(|| Value::String(service.clone()));
    }
    if val.get("service").and_then(|v| v.as_str()) != Some(service.as_str()) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "service cannot be changed; delete and recreate the rule",
        );
    }
    let allowed = match allowed_profiles(rt, &service).await {
        Ok(a) => a,
        Err(e) if rule_needs_profile(&val) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
        Err(_) => None,
    };
    let mut updated = match validate_rule(&val, &service, allowed.as_ref()) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.chars().take(300).collect::<String>()),
    };
    updated["id"] = Value::String(rule_id.clone());
    let next_svc: Vec<Value> = all
        .iter()
        .filter(|r| r.get("service").and_then(|v| v.as_str()) == Some(service.as_str()))
        .map(|r| {
            if r.get("id").and_then(|v| v.as_str()) == Some(&rule_id) {
                updated.clone()
            } else {
                r.clone()
            }
        })
        .collect();
    if let Err(e) = validate_rules(&Value::Array(next_svc), &service, None) {
        return json_err(StatusCode::BAD_REQUEST, &e.chars().take(300).collect::<String>());
    }
    let next_all: Vec<Value> = all
        .into_iter()
        .map(|r| {
            if r.get("id").and_then(|v| v.as_str()) == Some(&rule_id) {
                updated.clone()
            } else {
                r
            }
        })
        .collect();
    if let Err(e) = rt.rules_store.save(&next_all) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-rules",
            "/admin/api/rules",
            "PUT",
            &principal,
            "",
            &format!("rule {rule_id} updated"),
            200,
            AuditMeta::default(),
        );
    }
    Json(json!({ "ok": true, "rule": updated })).into_response()
}

async fn ep_rules_delete(
    State(state): State<Arc<GatewayState>>,
    AxumPath(rule_id): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let all = match rt.rules_store.all() {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let before = all.len();
    let kept: Vec<Value> = all
        .into_iter()
        .filter(|r| r.get("id").and_then(|v| v.as_str()) != Some(&rule_id))
        .collect();
    if kept.len() == before {
        return json_err(StatusCode::NOT_FOUND, "rule not found");
    }
    if let Err(e) = rt.rules_store.save(&kept) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-rules",
            "/admin/api/rules",
            "DELETE",
            &principal,
            "",
            &format!("rule {rule_id} deleted"),
            200,
            AuditMeta::default(),
        );
    }
    Json(json!({ "ok": true })).into_response()
}

async fn ep_rules_preview(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    _method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth_allow_read_post(rt, &headers).await {
        return r;
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "json body required");
    };
    let service = val.get("service").and_then(|v| v.as_str()).unwrap_or("radarr");
    let rules: Vec<Value> = if let Some(draft) = val.get("draft_rule").filter(|v| !v.is_null()) {
        let mut d = draft.clone();
        if let Some(obj) = d.as_object_mut() {
            obj.insert("enabled".into(), Value::Bool(true));
        }
        let allowed = allowed_profiles(rt, service).await.ok().flatten();
        match validate_rule(&d, service, allowed.as_ref()) {
            Ok(vr) => vec![vr],
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.chars().take(300).collect::<String>()),
        }
    } else {
        rt.rules_store.get(service).unwrap_or_default()
    };

    let final_for = |hit: &Option<Value>| -> Value {
        let Some(h) = hit else {
            return json!({
                "profile_id": Value::Null,
                "note": "No rule matched — the profile Seerr submitted (or the title's existing profile) will be kept",
            });
        };
        let act = &h["action"];
        if act.get("type").and_then(|v| v.as_str()) == Some("keep_default") {
            let name = h.get("name").and_then(|v| v.as_str()).unwrap_or("");
            return json!({
                "type": "keep_default",
                "profile_id": Value::Null,
                "root_folder": act.get("root_folder").cloned().unwrap_or(Value::Null),
                "note": format!("Matched exclusion rule “{name}” — submitted/existing profile kept (lower rules skipped)"),
            });
        }
        act.clone()
    };

    if service == "radarr" {
        let Some(tmdb_id) = as_pos_i64(val.get("tmdb_id")) else {
            return json_err(StatusCode::BAD_REQUEST, "tmdb_id (positive int) required");
        };
        let Some(ref rcfg) = rt.radarr else {
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "Radarr must be configured first");
        };
        let classifier = MetadataClassifier {
            policy_path: rt.policy_path.clone(),
            upstream_url: rcfg.upstream_url.clone(),
            backend_key: rcfg.backend_key.clone(),
            upstream_host: rcfg.upstream_host.clone(),
            timeout_secs: 8.0,
            rules_store: None,
        };
        let metadata = match classifier.fetch_metadata(tmdb_id).await {
            Ok(m) => m,
            Err(_) => return json_err(StatusCode::BAD_GATEWAY, "metadata fetch failed: HTTPError"),
        };
        let Ok(policy) = load_policy(&rt.policy_path) else {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "policy load failed");
        };
        let ctx = radarr_context(&metadata, &policy);
        let (hit, trace) = evaluate(&ctx, &rules, "radarr");
        let mut ctx_subset = Map::new();
        for k in [
            "year",
            "imdb_id",
            "rating",
            "votes",
            "imdb_rating",
            "imdb_votes",
            "trakt_rating",
            "trakt_votes",
            "metacritic",
            "rotten_tomatoes",
            "runtime",
            "genre",
            "in_approved_snapshot",
            "release_age_days",
            "is_current_year",
        ] {
            ctx_subset.insert(k.to_string(), ctx.get(k).cloned().unwrap_or(Value::Null));
        }
        return Json(json!({
            "service": service,
            "tmdb_id": tmdb_id,
            "title": metadata.get("title"),
            "context": Value::Object(ctx_subset),
            "rules_trace": trace,
            "final_profile": final_for(&hit),
            "rule_applied": hit.as_ref().and_then(|h| h.get("name")),
        }))
        .into_response();
    }

    if service == "sonarr" {
        let Some(tvdb_id) = as_pos_i64(val.get("tvdb_id")) else {
            return json_err(StatusCode::BAD_REQUEST, "tvdb_id (positive int) required");
        };
        let Some(ref scfg) = rt.sonarr else {
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "Sonarr must be configured first");
        };
        let client = match build_service_http_client(&scfg.upstream_url, 10.0) {
            Ok(client) => client,
            Err(_) => return json_err(StatusCode::BAD_GATEWAY, "lookup failed: HTTPError"),
        };
        let resp = match client
            .get(format!("{}/series/lookup", scfg.upstream_url))
            .header("X-Api-Key", &scfg.backend_key)
            .query(&[("term", format!("tvdb:{tvdb_id}"))])
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return json_err(StatusCode::BAD_GATEWAY, "lookup failed: HTTPError"),
        };
        let st = resp.status().as_u16();
        if st != 200 {
            return json_err(StatusCode::BAD_GATEWAY, &format!("lookup status {st}"));
        }
        let Ok(Value::Array(rows)) = resp.json::<Value>().await else {
            return json_err(StatusCode::BAD_GATEWAY, "lookup failed: ValueError");
        };
        let Some(lookup) = rows
            .into_iter()
            .find(|x| as_strict_i64(x.get("tvdbId")) == Some(tvdb_id))
        else {
            return json_err(StatusCode::NOT_FOUND, "series not found in lookup");
        };
        let req_pid = as_strict_i64(val.get("requested_profile_id"));
        let ctx = sonarr_context(&lookup, &[], req_pid);
        let (hit, trace) = evaluate(&ctx, &rules, "sonarr");
        let mut ctx_subset = Map::new();
        for k in [
            "year",
            "tvmaze_id",
            "tvrage_id",
            "imdb_id",
            "tmdb_id",
            "rating",
            "votes",
            "imdb_rating",
            "imdb_votes",
            "genre",
            "network",
            "seasons_count",
            "monitored_seasons_count",
            "requested_profile_id",
            "is_current_year",
        ] {
            ctx_subset.insert(k.to_string(), ctx.get(k).cloned().unwrap_or(Value::Null));
        }
        return Json(json!({
            "service": service,
            "tvdb_id": tvdb_id,
            "title": lookup.get("title"),
            "context": Value::Object(ctx_subset),
            "rules_trace": trace,
            "final_profile": final_for(&hit),
            "rule_applied": hit.as_ref().and_then(|h| h.get("name")),
            "note": "Preview context comes from Sonarr lookup; monitored seasons come from the add request at apply time.",
        }))
        .into_response();
    }

    json_err(StatusCode::BAD_REQUEST, "service must be radarr or sonarr")
}

// ---------------- Settings, Actions, Password, Seerr Key ----------------

fn effective_services(rt: &GatewayRuntime) -> Value {
    json!({
        "radarr": match &rt.radarr {
            Some(r) => json!({"url": r.upstream_url, "backend_key": r.backend_key, "caller_key": r.caller_key}),
            None => json!({"url": "", "backend_key": "", "caller_key": ""}),
        },
        "sonarr": match &rt.sonarr {
            Some(s) => json!({"url": s.upstream_url, "backend_key": s.backend_key, "caller_key": s.caller_key}),
            None => json!({"url": "", "backend_key": "", "caller_key": ""}),
        },
        "tautulli": match &rt.tautulli {
            Some(t) => json!({"url": t.upstream_url, "backend_key": t.backend_key, "caller_key": t.caller_key}),
            None => json!({"url": "", "backend_key": "", "caller_key": ""}),
        },
    })
}

async fn build_settings_view(rt: &GatewayRuntime, headers: &HeaderMap, uri: &Uri) -> Value {
    let admin_pub = if let Some(ref lock) = rt.admin {
        let cfg = lock.read().await;
        Some(json!({
            "password_set": !cfg.password_hash.is_empty(),
            "admin_key": { "set": !cfg.admin_key.is_empty(), "fp": fingerprint(&cfg.admin_key) },
            "oidc_issuer": cfg.oidc_issuer,
            "oidc_audience": cfg.oidc_audience,
            "oidc_client_id": cfg.oidc_client_id,
            "oidc_provider": cfg.oidc_provider,
            "oidc_allowed_users": cfg.oidc_allowed_users.join(", "),
            "oidc_allowed_groups": cfg.oidc_allowed_groups.join(", "),
        }))
    } else {
        None
    };

    let mut view = rt.settings_store.public_view(&effective_services(rt), admin_pub);
    let proto = request_scheme(headers, uri);
    let hostport = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(http::header::HOST))
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(|a| a.as_str()))
        .unwrap_or("");
    let detected = if hostport.is_empty() {
        String::new()
    } else {
        format!("{proto}://{hostport}")
    };
    let manual = view["app"]
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let effective_url = if manual.is_empty() {
        detected.clone()
    } else {
        manual
    };
    if let Some(a) = view["app"].as_object_mut() {
        a.insert("detected_url".into(), Value::String(detected));
        a.insert("effective_url".into(), Value::String(effective_url));
        a.insert("listeners_split".into(), Value::Bool(rt.listeners_split));
        a.insert("data_port".into(), Value::from(relay_data_port(rt)));
    }
    view["runtime_effective"] = json!({
        "radarr_timeout": rt.radarr.as_ref().map(|r| r.request_timeout),
        "sonarr_timeout": rt.sonarr.as_ref().map(|s| s.request_timeout),
        "tautulli_timeout": rt.tautulli.as_ref().map(|t| t.request_timeout),
    });
    view["roots_effective"] = json!({
        "radarr": rt.radarr.as_ref().map(|r| r.allowed_root_folders.clone()).unwrap_or_default(),
        "sonarr": rt.sonarr.as_ref().map(|s| s.allowed_root_folders.clone()).unwrap_or_default(),
    });
    view["restart_pending"] = Value::Bool(false);
    view
}

async fn ep_actions_get(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let actions = rt.settings_store.actions_snapshot();
    if let Some(svc) = params.get("service").filter(|s| !s.is_empty()) {
        if catalog_for(svc).is_none() {
            return json_err(StatusCode::BAD_REQUEST, "unknown service");
        }
        return Json(json!({
            "service": svc,
            "actions": public_view_in(&actions, Some(svc)),
        }))
        .into_response();
    }
    Json(json!({ "actions": public_view_in(&actions, None) })).into_response()
}

async fn ep_actions_put(
    State(state): State<Arc<GatewayState>>,
    AxumPath(svc): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if catalog_for(&svc).is_none() {
        return json_err(StatusCode::BAD_REQUEST, "unknown service");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let patch = if val.get("reset") == Some(&Value::Bool(true)) {
        json!({ "actions": { &svc: Value::Null } })
    } else if let Some(inner) = val.get("actions").filter(|v| v.is_object()) {
        json!({ "actions": { &svc: inner } })
    } else {
        json!({ "actions": { &svc: val } })
    };
    if let Err(e) = rt.settings_store.update(&patch) {
        return json_err(StatusCode::BAD_REQUEST, &e.chars().take(300).collect::<String>());
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            &format!("/admin/api/actions/{svc}"),
            "PUT",
            &principal,
            "",
            &format!("updated {svc} API action policy"),
            200,
            AuditMeta::default(),
        );
    }
    let actions = rt.settings_store.actions_snapshot();
    Json(json!({
        "ok": true,
        "restart_required": false,
        "service": svc,
        "actions": public_view_in(&actions, Some(&svc)),
    }))
    .into_response()
}

async fn ep_settings_get(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    Json(build_settings_view(rt, &headers, &uri).await).into_response()
}

async fn ep_settings_put(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    if val
        .get("admin")
        .and_then(|a| a.as_object())
        .is_some_and(|a| a.contains_key("session_epoch"))
    {
        return json_err(StatusCode::BAD_REQUEST, "admin.session_epoch is managed internally");
    }
    if principal.starts_with("apikey") {
        let modifies_admin_creds = val
            .get("admin")
            .and_then(|a| a.as_object())
            .is_some_and(|a| {
                a.contains_key("password_hash")
                    || a.contains_key("admin_key")
                    || a.contains_key("oidc")
            });
        let modifies_gateway_creds = val
            .get("gateway")
            .and_then(|g| g.as_object())
            .is_some_and(|g| g.contains_key("seerr_key"));
        if modifies_admin_creds || modifies_gateway_creds {
            return json_err(
                StatusCode::FORBIDDEN,
                "API keys cannot modify admin or gateway credentials",
            );
        }
    }
    let prev_snapshot = rt.settings_store.snapshot();
    if let Err(e) = rt.settings_store.update(&val) {
        return json_err(StatusCode::BAD_REQUEST, &e.chars().take(300).collect::<String>());
    }
    let next = match state.hot_reload() {
        Ok(next) => next,
        Err(e) => {
            let _ = rt.settings_store.restore(prev_snapshot);
            return json_err(
                StatusCode::BAD_REQUEST,
                &format!("Settings rejected on reload: {}", e.chars().take(250).collect::<String>()),
            );
        }
    };
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            "/admin/api/settings",
            "PUT",
            &principal,
            "",
            "settings saved",
            200,
            AuditMeta::default(),
        );
    }
    let mut view = build_settings_view(&next.runtime, &headers, &uri).await;
    view["restart_pending"] = Value::Bool(false);
    Json(json!({
        "ok": true,
        "restart_required": false,
        "reloaded": true,
        "settings": view,
    }))
    .into_response()
}

async fn ep_change_password(
    State(state): State<Arc<GatewayState>>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, admin_lock) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let current = val.get("current_password").and_then(|v| v.as_str()).unwrap_or("");
    let new_pw = val.get("new_password").and_then(|v| v.as_str()).unwrap_or("");

    let peer_addr = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if state.login_limiter.is_limited(peer_addr, &headers) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Too many sign-in attempts. Try again later." })),
        )
            .into_response();
        resp.headers_mut().insert(
            http::header::RETRY_AFTER,
            HeaderValue::from_str(&(LOGIN_WINDOW_SECS as i64).to_string()).unwrap(),
        );
        return resp;
    }

    let mut cfg = admin_lock.write().await;
    let initial_password = cfg.password_hash.is_empty();
    if !initial_password && !verify_password(current, &cfg.password_hash) {
        state.login_limiter.record_failure(peer_addr, &headers);
        return json_err(StatusCode::UNAUTHORIZED, "current password incorrect");
    }
    if new_pw.len() < 8 || new_pw.len() > 256 {
        return json_err(StatusCode::BAD_REQUEST, "new password must be 8–256 characters");
    }
    let new_hash = hash_password(new_pw);
    let new_epoch = cfg.session_epoch + 1;
    if let Err(e) = rt.settings_store.update(&json!({
        "admin": {
            "password_hash": &new_hash,
            "session_epoch": new_epoch,
        }
    })) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    let base = if cfg.session_secret_base.is_empty() {
        cfg.session_secret.clone()
    } else {
        cfg.session_secret_base.clone()
    };
    cfg.password_hash = new_hash;
    cfg.session_epoch = new_epoch;
    cfg.session_secret_base = base.clone();
    cfg.session_secret = derive_session_secret(&base, new_epoch);
    let token = make_session_token(&cfg.session_secret, "admin", SESSION_TTL);
    drop(cfg);

    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            "/admin/api/settings/password",
            "POST",
            &principal,
            "",
            if initial_password {
                "initial local password set"
            } else {
                "password changed"
            },
            200,
            AuditMeta::default(),
        );
    }
    let mut resp = Json(json!({
        "ok": true,
        "restart_required": false,
        "sessions_reset": true,
    }))
    .into_response();
    resp.headers_mut()
        .insert(http::header::SET_COOKIE, set_session_cookie(&token, is_secure_request(&headers, &uri)));
    resp
}

async fn ep_seerr_key_copy(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if principal.starts_with("apikey") {
        return json_err(StatusCode::FORBIDDEN, "API keys cannot fetch the Seerr key");
    }
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let service = val.get("service").and_then(|v| v.as_str()).unwrap_or("shared");
    let key = match service {
        "shared" => {
            if rt.seerr_key.is_empty() {
                return json_err(StatusCode::CONFLICT, "no shared Seerr key configured");
            }
            rt.seerr_key.clone()
        }
        "radarr" => match &rt.radarr {
            Some(r) if !r.caller_key.is_empty() => r.caller_key.clone(),
            _ => return json_err(StatusCode::CONFLICT, "no caller key configured for radarr"),
        },
        "sonarr" => match &rt.sonarr {
            Some(s) if !s.caller_key.is_empty() => s.caller_key.clone(),
            _ => return json_err(StatusCode::CONFLICT, "no caller key configured for sonarr"),
        },
        "tautulli" => match &rt.tautulli {
            Some(t) if !t.caller_key.is_empty() => t.caller_key.clone(),
            _ => return json_err(StatusCode::CONFLICT, "no caller key configured for tautulli"),
        },
        _ => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "service must be shared|radarr|sonarr|tautulli",
            );
        }
    };
    let fp = fingerprint(&key);
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            "/admin/api/settings/seerr-key",
            "POST",
            &principal,
            "",
            &format!("seerr key copied ({fp})"),
            200,
            AuditMeta::default(),
        );
    }
    let mut resp = Json(json!({
        "service": service,
        "key": key,
        "fingerprint": fp,
    }))
    .into_response();
    resp.headers_mut()
        .insert(http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn ep_settings_test(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    _method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth_allow_read_post(rt, &headers).await {
        return r;
    }
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let service = val.get("service").and_then(|v| v.as_str()).unwrap_or("");

    if service == "seerr" {
        let client = build_http_client(8.0);
        let (saved_base, saved_key, _) = seerr_cfg(rt);
        let supplied_base = val
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string();
        let base_raw = if supplied_base.is_empty() {
            saved_base.clone()
        } else {
            supplied_base.clone()
        };
        let url_changed = !supplied_base.is_empty() && supplied_base != saved_base;
        let supplied_key = val.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let key = if !supplied_key.is_empty() {
            supplied_key
        } else if !url_changed {
            saved_key
        } else {
            String::new()
        };
        if base_raw.is_empty() {
            return Json(json!({ "ok": false, "status": 0, "error": "Seerr URL required" })).into_response();
        }
        let base = match validate_app_url(&base_raw) {
            Ok(u) => u,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "status": 0, "error": e })),
                )
                    .into_response();
            }
        };
        if key.is_empty() {
            let msg = if url_changed {
                "API key required when testing a different URL"
            } else {
                "Seerr instance not configured"
            };
            return (
                if url_changed {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::OK
                },
                Json(json!({ "ok": false, "status": 0, "error": msg })),
            )
                .into_response();
        }
        match client
            .get(format!("{base}/api/v1/settings/radarr"))
            .header("x-api-key", &key)
            .send()
            .await
        {
            Ok(r) => {
                let st = r.status().as_u16();
                let mut detail = String::new();
                if st == 200 {
                    if let Ok(Value::Array(arr)) = r.json::<Value>().await {
                        detail = format!("{} server(s)", arr.len());
                    }
                }
                return Json(json!({ "ok": st == 200, "status": st, "detail": detail })).into_response();
            }
            Err(_) => {
                return Json(json!({ "ok": false, "status": 0, "error": "HTTPError" })).into_response();
            }
        }
    }

    let eff_all = effective_services(rt);
    let Some(eff) = eff_all.get(service) else {
        return json_err(StatusCode::BAD_REQUEST, "unknown service");
    };
    let saved_url = eff
        .get("url")
        .or_else(|| eff.get("base_url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    let supplied_url = val
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let url_raw = if supplied_url.is_empty() {
        saved_url.clone()
    } else {
        supplied_url.clone()
    };
    let url_changed = !supplied_url.is_empty() && supplied_url != saved_url;
    let supplied_key = val.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let key = if !supplied_key.is_empty() {
        supplied_key
    } else if !url_changed {
        eff.get("backend_key")
            .or_else(|| eff.get("api_key"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };
    if url_raw.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "status": 0, "error": format!("{service} URL required") })),
        )
            .into_response();
    }
    let url = match validate_service_url(service, &url_raw) {
        Ok(u) => u.trim_end_matches('/').to_string(),
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "status": 0, "error": e })),
            )
                .into_response();
        }
    };
    if url_changed && key.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "status": 0, "error": "API key required when testing a different URL" })),
        )
            .into_response();
    }

    let client = match build_service_http_client(&url, 8.0) {
        Ok(client) => client,
        Err(e) => {
            return Json(json!({ "ok": false, "status": 0, "error": e })).into_response();
        }
    };
    let res = match service {
        "radarr" | "sonarr" => {
            client
                .get(format!("{url}/system/status"))
                .header("X-Api-Key", &key)
                .send()
                .await
        }
        "tautulli" => {
            client
                .get(&url)
                .query(&[("cmd", "get_tautulli_info"), ("apikey", key.as_str())])
                .send()
                .await
        }
        _ => return json_err(StatusCode::BAD_REQUEST, "unknown service"),
    };

    let Ok(r) = res else {
        return Json(json!({ "ok": false, "status": 0, "error": "HTTPError" })).into_response();
    };
    let mut status = r.status().as_u16();
    let mut detail = String::new();
    if status == 200 {
        if let Ok(j) = r.json::<Value>().await {
            match service {
                "radarr" | "sonarr" => {
                    detail = j.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string();
                }
                "tautulli" => {
                    let resp = j.get("response");
                    detail = resp
                        .and_then(|x| x.get("data"))
                        .and_then(|x| x.get("tautulli_version"))
                        .and_then(|v| v.as_str())
                        .or_else(|| resp.and_then(|x| x.get("result")).and_then(|v| v.as_str()))
                        .unwrap_or("")
                        .to_string();
                    if resp.and_then(|x| x.get("result")).and_then(|v| v.as_str()) != Some("success") {
                        status = 502;
                    }
                }
                _ => {}
            }
        }
    }
    Json(json!({ "ok": status == 200, "status": status, "detail": detail })).into_response()
}

// ---------------- Seerr Servers & Auto-Configure ----------------

struct SeerrTarget {
    hostname: String,
    port: u16,
    use_ssl: bool,
    url_base: String,
    api_key: String,
}

fn relay_data_port(rt: &GatewayRuntime) -> u16 {
    rt.env
        .get("RELAY_PORT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse().ok())
        .filter(|p: &u16| (1..=65535).contains(p))
        .unwrap_or(8791)
}

/// Host Seerr should call. Uses the Application URL when set, otherwise the
/// host on this request. A split install keeps that hostname and swaps in the
/// data port, because the admin listener is not the Seerr listener.
fn seerr_enrollment_base(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<String, String> {
    let snap = rt.settings_store.snapshot();
    let app_url = snap["app"]
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let raw = if !app_url.is_empty() {
        app_url
    } else {
        let proto = request_scheme(headers, uri);
        let hostport = headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(http::header::HOST))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| uri.authority().map(|a| a.as_str()))
            .unwrap_or("");
        if hostport.is_empty() {
            return Err("Set the Application URL so Seerr can be enrolled.".to_string());
        }
        format!("{proto}://{hostport}")
    };
    let mut u = Url::parse(&raw).map_err(|_| "Application URL is not a valid absolute URL".to_string())?;
    if u.host_str().unwrap_or("").is_empty() {
        return Err("Application URL is missing a host".to_string());
    }
    u.set_path("");
    u.set_query(None);
    u.set_fragment(None);
    if rt.listeners_split {
        u.set_port(Some(relay_data_port(rt)))
            .map_err(|_| "Could not use the data port for Seerr".to_string())?;
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

fn seerr_target(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    uri: &Uri,
    service: &str,
) -> Result<SeerrTarget, String> {
    let base = seerr_enrollment_base(rt, headers, uri)?;
    let u = Url::parse(&base).map_err(|_| "Application URL is not a valid absolute URL".to_string())?;
    let scheme = u.scheme().to_string();
    let host = u.host_str().unwrap_or("").to_string();
    if host.is_empty() {
        return Err("Application URL is missing a host".to_string());
    }
    let port = u.port().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let prefix = u.path().trim_end_matches('/').to_string();
    let mount = match service {
        "radarr" => "/radarr",
        "sonarr" => "/sonarr",
        "tautulli" => "/tautulli",
        _ => "",
    };
    let api_key = if !rt.seerr_key.is_empty() {
        rt.seerr_key.clone()
    } else {
        match service {
            "radarr" => rt.radarr.as_ref().map(|r| r.caller_key.clone()).unwrap_or_default(),
            "sonarr" => rt.sonarr.as_ref().map(|s| s.caller_key.clone()).unwrap_or_default(),
            "tautulli" => rt.tautulli.as_ref().map(|t| t.caller_key.clone()).unwrap_or_default(),
            _ => String::new(),
        }
    };
    Ok(SeerrTarget {
        hostname: host,
        port,
        use_ssl: scheme == "https",
        url_base: format!("{prefix}{mount}"),
        api_key,
    })
}

fn norm_base(v: &str) -> String {
    let s = v.trim().trim_matches('/');
    if s.is_empty() {
        String::new()
    } else {
        format!("/{s}")
    }
}

fn seerr_enrollment_row(svc: &str, ok: bool, detail: &str) -> Value {
    json!({
        "name": format!("{svc} in seerr"),
        "ok": ok,
        "detail": detail,
        "group": "seerr",
        "section": "seerr",
    })
}

fn describe_seerr_enrollment(svc: &str, entries: &[Value], target: &SeerrTarget) -> (bool, String) {
    let place = format!("{}:{}{}", target.hostname, target.port, target.url_base);
    let meaningful: Vec<&Value> = entries
        .iter()
        .filter(|e| {
            e.get("hostname")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
                || e.get("apiKey")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
        })
        .collect();
    if let Some(m) = meaningful.iter().copied().find(|e| entry_matches(e, target)) {
        if svc == "tautulli" || m.get("isDefault").and_then(|v| v.as_bool()).unwrap_or(false) {
            let detail = if svc == "tautulli" {
                format!("Points at {place}")
            } else {
                format!("Default at {place}")
            };
            return (true, detail);
        }
        return (false, format!("Points at {place} but is not the default"));
    }
    if meaningful.iter().any(|e| entry_same_endpoint(e, target)) {
        return (
            false,
            format!("Same host and port as {place}, wrong URL base or API key"),
        );
    }
    if meaningful.is_empty() {
        return (false, "Not added in Seerr".to_string());
    }
    (false, "Seerr server does not point at Relayarr".to_string())
}

async fn seerr_enrollment_checks(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    uri: &Uri,
    seerr_url: &str,
    seerr_key: &str,
    key_ok: bool,
    services: &[&str],
) -> Vec<Value> {
    if !key_ok {
        return services
            .iter()
            .map(|svc| seerr_enrollment_row(svc, false, "Seerr API key could not list servers"))
            .collect();
    }
    let client = SeerrAdminClient::new(seerr_url, seerr_key, 8.0);
    let mut out = Vec::with_capacity(services.len());
    for svc in services {
        let target = match seerr_target(rt, headers, uri, svc) {
            Ok(t) => t,
            Err(msg) => {
                out.push(seerr_enrollment_row(svc, false, &msg));
                continue;
            }
        };
        let listed = if *svc == "tautulli" {
            client.get_tautulli().await.map(|v| vec![v]).map_err(|e| e.message)
        } else if *svc == "sonarr" {
            client.list_sonarr().await.map(|v| match v {
                Value::Array(rows) => rows,
                _ => Vec::new(),
            }).map_err(|e| e.message)
        } else {
            client.list_radarr().await.map(|v| match v {
                Value::Array(rows) => rows,
                _ => Vec::new(),
            }).map_err(|e| e.message)
        };
        match listed {
            Err(msg) => out.push(seerr_enrollment_row(
                svc,
                false,
                &msg.chars().take(200).collect::<String>(),
            )),
            Ok(entries) => {
                let (ok, detail) = describe_seerr_enrollment(svc, &entries, &target);
                out.push(seerr_enrollment_row(svc, ok, &detail));
            }
        }
    }
    out
}

fn entry_matches(entry: &Value, target: &SeerrTarget) -> bool {
    let ub = entry
        .get("urlBase")
        .or_else(|| entry.get("baseUrl"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    entry.get("hostname").and_then(|v| v.as_str()).unwrap_or("") == target.hostname
        && entry.get("port").and_then(|v| v.as_i64()).unwrap_or(0) == target.port as i64
        && entry.get("useSsl").and_then(|v| v.as_bool()).unwrap_or(false) == target.use_ssl
        && norm_base(ub) == norm_base(&target.url_base)
        && entry.get("apiKey").and_then(|v| v.as_str()).unwrap_or("") == target.api_key
}

/// Seerr's OpenAPI schema marks `id` read-only. PUT /settings/radarr/{id}
/// returns HTTP 400 `request/body/id is read-only` when the body includes it.
fn seerr_put_body(body: &Value) -> Value {
    let mut out = body.clone();
    if let Some(obj) = out.as_object_mut() {
        obj.remove("id");
    }
    out
}

fn entry_same_endpoint(entry: &Value, target: &SeerrTarget) -> bool {
    entry
        .get("hostname")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(target.hostname.trim())
        && entry.get("port").and_then(|v| v.as_i64()).unwrap_or(0) == target.port as i64
}

fn entry_points_at_relayarr(entry: &Value, target: &SeerrTarget) -> bool {
    entry_same_endpoint(entry, target)
        && entry.get("useSsl").and_then(|v| v.as_bool()).unwrap_or(false) == target.use_ssl
}

fn entry_summary(entry: &Value, target: &SeerrTarget) -> Value {
    let api_key = entry.get("apiKey").and_then(|v| v.as_str()).unwrap_or("");
    let ub = entry
        .get("urlBase")
        .or_else(|| entry.get("baseUrl"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    json!({
        "id": entry.get("id"),
        "name": entry.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        "hostname": entry.get("hostname").and_then(|v| v.as_str()).unwrap_or(""),
        "port": entry.get("port"),
        "useSsl": entry.get("useSsl").and_then(|v| v.as_bool()).unwrap_or(false),
        "urlBase": ub,
        "apiKeyFp": if api_key.is_empty() { String::new() } else { fingerprint(api_key) },
        "isDefault": entry.get("isDefault").and_then(|v| v.as_bool()).unwrap_or(false),
        "matches": entry_matches(entry, target),
        "pointsAtRelayarr": entry_points_at_relayarr(entry, target),
    })
}

async fn ep_seerr_servers(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let (mut url, mut key, _) = seerr_cfg(rt);
    if method == Method::POST {
        if let Ok(val) = serde_json::from_slice::<Value>(&body) {
            if let Some(u) = val.get("url").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                url = u.trim_end_matches('/').to_string();
            }
            if let Some(k) = val.get("api_key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                key = k.to_string();
            }
        }
    }
    let configured = !url.is_empty() && !key.is_empty();
    let t_radarr = match seerr_target(rt, &headers, &uri, "radarr") {
        Ok(t) => t,
        Err(msg) => {
            return Json(json!({
                "configured": configured,
                "target": {},
                "error": msg,
                "services": {},
            }))
            .into_response();
        }
    };
    let t_sonarr = match seerr_target(rt, &headers, &uri, "sonarr") {
        Ok(t) => t,
        Err(msg) => {
            return Json(json!({
                "configured": configured,
                "target": {},
                "error": msg,
                "services": {},
            }))
            .into_response();
        }
    };
    let t_tautulli = match seerr_target(rt, &headers, &uri, "tautulli") {
        Ok(t) => t,
        Err(msg) => {
            return Json(json!({
                "configured": configured,
                "target": {},
                "error": msg,
                "services": {},
            }))
            .into_response();
        }
    };

    let target_pub = |t: &SeerrTarget| {
        json!({
            "hostname": t.hostname,
            "port": t.port,
            "useSsl": t.use_ssl,
            "urlBase": t.url_base,
        })
    };
    let mut out = json!({
        "configured": configured,
        "target": {
            "radarr": target_pub(&t_radarr),
            "sonarr": target_pub(&t_sonarr),
            "tautulli": target_pub(&t_tautulli),
        },
        "error": Value::Null,
        "services": {},
    });
    if !configured {
        return Json(out).into_response();
    }
    let client = SeerrAdminClient::new(&url, &key, 10.0);
    out["services"]["radarr"] = match client.list_radarr().await {
        Ok(Value::Array(arr)) => json!({ "entries": arr.iter().map(|e| entry_summary(e, &t_radarr)).collect::<Vec<_>>() }),
        Ok(_) => json!({ "entries": [] }),
        Err(e) => json!({ "entries": [], "error": format!("SeerrApiError: {}", e.message).chars().take(200).collect::<String>() }),
    };
    out["services"]["sonarr"] = match client.list_sonarr().await {
        Ok(Value::Array(arr)) => json!({ "entries": arr.iter().map(|e| entry_summary(e, &t_sonarr)).collect::<Vec<_>>() }),
        Ok(_) => json!({ "entries": [] }),
        Err(e) => json!({ "entries": [], "error": format!("SeerrApiError: {}", e.message).chars().take(200).collect::<String>() }),
    };
    out["services"]["tautulli"] = match client.get_tautulli().await {
        Ok(entry) if entry.get("hostname").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty())
            || entry.get("apiKey").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()) =>
        {
            json!({ "entry": entry_summary(&entry, &t_tautulli) })
        }
        Ok(_) => json!({ "entry": Value::Null }),
        Err(e) => json!({ "entry": Value::Null, "error": format!("SeerrApiError: {}", e.message).chars().take(200).collect::<String>() }),
    };
    Json(out).into_response()
}

async fn ep_seerr_auto_configure(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (url, key, configured) = seerr_cfg(rt);
    if !configured {
        return json_err(
            StatusCode::CONFLICT,
            "Seerr instance not configured — add its URL and API key first",
        );
    }
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let wanted: Option<Vec<String>> = val.get("services").and_then(|v| v.as_array()).map(|a| {
        a.iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    });
    // A missing or empty list means every service. The UI used to post [] for
    // Auto-configure all, and that filtered the loop down to nothing.
    let services: Vec<&str> = ["radarr", "sonarr", "tautulli"]
        .into_iter()
        .filter(|s| match &wanted {
            Some(w) if !w.is_empty() => w.iter().any(|x| x == s),
            _ => true,
        })
        .collect();

    let client = SeerrAdminClient::new(&url, &key, 10.0);
    let mut results = Map::new();

    for svc in &services {
        let backend_ready = match *svc {
            "radarr" => rt.radarr.is_some(),
            "sonarr" => rt.sonarr.is_some(),
            "tautulli" => rt.tautulli.is_some(),
            _ => false,
        };
        if !backend_ready {
            let label = match *svc {
                "radarr" => "Radarr",
                "sonarr" => "Sonarr",
                "tautulli" => "Tautulli",
                _ => svc,
            };
            results.insert(
                (*svc).to_string(),
                json!({
                    "action": "not_configured",
                    "detail": format!("Set the {label} URL and API key first"),
                }),
            );
            continue;
        }
        let target = match seerr_target(rt, &headers, &uri, svc) {
            Ok(t) => t,
            Err(msg) => return json_err(StatusCode::CONFLICT, &msg),
        };
        let target_body = json!({
            "hostname": target.hostname,
            "port": target.port,
            "useSsl": target.use_ssl,
            "baseUrl": target.url_base,
            "urlBase": target.url_base,
            "apiKey": target.api_key,
        });
        let res = if *svc == "tautulli" {
            match client.get_tautulli().await {
                Ok(existing)
                    if existing.get("hostname").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty())
                        || existing.get("apiKey").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()) =>
                {
                    if entry_matches(&existing, &target) {
                        json!({"action": "exists_match", "detail": "already points at Relayarr"})
                    } else if entry_same_endpoint(&existing, &target) {
                        match client.update_tautulli(&target_body).await {
                            Ok(_) => json!({"action": "repaired", "detail": "was pointing at Relayarr with the wrong URL base/key; corrected in Seerr"}),
                            Err(e) => json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()}),
                        }
                    } else {
                        json!({"action": "exists_different", "detail": "existing Tautulli config points elsewhere; left untouched"})
                    }
                }
                Ok(_) => match client.update_tautulli(&target_body).await {
                    Ok(_) => json!({"action": "created", "detail": "Tautulli pointed at Relayarr"}),
                    Err(e) => json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()}),
                },
                Err(e) => json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()}),
            }
        } else {
            let list_res = if *svc == "radarr" {
                client.list_radarr().await
            } else {
                client.list_sonarr().await
            };
            match list_res {
                Err(e) => json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()}),
                Ok(entries_val) => {
                    let entries = entries_val.as_array().cloned().unwrap_or_default();
                    if let Some(m) = entries.iter().find(|e| entry_matches(e, &target)) {
                        if m.get("isDefault") == Some(&Value::Bool(true)) {
                            json!({"action": "exists_match", "detail": "already points at Relayarr and is the default"})
                        } else {
                            let mut promoted = m.clone();
                            promoted["isDefault"] = Value::Bool(true);
                            let eid = as_strict_i64(m.get("id")).unwrap_or(0);
                            let payload = seerr_put_body(&promoted);
                            let upd = if *svc == "radarr" {
                                client.update_radarr(eid, &payload).await
                            } else {
                                client.update_sonarr(eid, &payload).await
                            };
                            match upd {
                                Ok(_) => json!({"action": "promoted_default", "detail": "was pointing at Relayarr; set as default in Seerr"}),
                                Err(e) => json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()}),
                            }
                        }
                    } else if let Some(m) = entries.iter().find(|e| entry_same_endpoint(e, &target)) {
                        let mut repaired = m.clone();
                        if let Some(obj) = repaired.as_object_mut() {
                            obj.insert("hostname".into(), json!(target.hostname));
                            obj.insert("port".into(), json!(target.port));
                            obj.insert("useSsl".into(), json!(target.use_ssl));
                            obj.insert("baseUrl".into(), json!(target.url_base));
                            obj.insert("urlBase".into(), json!(target.url_base));
                            obj.insert("apiKey".into(), json!(target.api_key));
                            obj.insert("isDefault".into(), Value::Bool(true));
                        }
                        let eid = as_strict_i64(m.get("id")).unwrap_or(0);
                        let payload = seerr_put_body(&repaired);
                        let upd = if *svc == "radarr" {
                            client.update_radarr(eid, &payload).await
                        } else {
                            client.update_sonarr(eid, &payload).await
                        };
                        match upd {
                            Ok(_) => json!({"action": "repaired", "detail": "was pointing at Relayarr with the wrong URL base/key; corrected in Seerr"}),
                            Err(e) => json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()}),
                        }
                    } else if !entries.is_empty() {
                        json!({"action": "exists_different", "detail": "existing server(s) point elsewhere; left untouched — fix or remove it in Seerr, then Auto-configure"})
                    } else {
                        let tested = if *svc == "radarr" {
                            client.test_radarr(&target_body).await
                        } else {
                            client.test_sonarr(&target_body).await
                        };
                        match tested {
                            Err(e) => json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()}),
                            Ok(tv) => {
                                let profs = tv.get("profiles").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                                let folders = tv.get("rootFolders").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                                if profs.is_empty() || folders.is_empty() {
                                    json!({"action": "test_failed", "detail": "Seerr could not read profiles/root folders from Relayarr"})
                                } else {
                                    let mut create_body = target_body.clone();
                                    if let Some(cb) = create_body.as_object_mut() {
                                        cb.insert("name".into(), Value::String("Relayarr".into()));
                                        cb.insert("activeProfileId".into(), profs[0]["id"].clone());
                                        cb.insert("activeProfileName".into(), profs[0].get("name").cloned().unwrap_or_else(|| Value::String(String::new())));
                                        cb.insert("activeDirectory".into(), folders[0].get("path").cloned().unwrap_or_else(|| Value::String(String::new())));
                                        cb.insert("tags".into(), json!([]));
                                        cb.insert("is4k".into(), Value::Bool(false));
                                        cb.insert("isDefault".into(), Value::Bool(true));
                                        cb.insert("syncEnabled".into(), Value::Bool(false));
                                        cb.insert("preventSearch".into(), Value::Bool(false));
                                        cb.insert("tagRequests".into(), Value::Bool(false));
                                        cb.insert("overrideRule".into(), json!([]));
                                        if *svc == "radarr" {
                                            cb.insert("minimumAvailability".into(), Value::String("released".into()));
                                        } else {
                                            cb.insert("seriesType".into(), Value::String("standard".into()));
                                            cb.insert("animeSeriesType".into(), Value::String("standard".into()));
                                            cb.insert("enableSeasonFolders".into(), Value::Bool(true));
                                            cb.insert("monitorNewItems".into(), Value::String("none".into()));
                                        }
                                    }
                                    let cr = if *svc == "radarr" {
                                        client.create_radarr(&create_body).await
                                    } else {
                                        client.create_sonarr(&create_body).await
                                    };
                                    match cr {
                                        Ok(_) => json!({"action": "created", "detail": "added to Seerr as the default server"}),
                                        Err(e) => json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()}),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };
        results.insert((*svc).to_string(), res);
    }

    if let Some(ref audit) = rt.audit {
        let keys: Vec<String> = results.keys().cloned().collect();
        audit.record(
            "admin-settings",
            "/admin/api/seerr/auto-configure",
            "POST",
            &principal,
            "",
            &format!("seerr auto-configure ({})", keys.join(", ")),
            200,
            AuditMeta::default(),
        );
    }
    Json(json!({ "results": Value::Object(results) })).into_response()
}

// ---------------- Search & System Restart ----------------

async fn do_search(rt: &GatewayRuntime, kind: &str, q: &str) -> Result<Vec<Value>, String> {
    match kind {
        "person" | "company" => Ok(vec![]),
        "series" => {
            let Some(ref s) = rt.sonarr else {
                return Ok(vec![]);
            };
            let client = build_service_http_client(&s.upstream_url, 10.0)
                .map_err(|_| "HTTPError".to_string())?;
            let r = client
                .get(format!("{}/series/lookup", s.upstream_url))
                .header("X-Api-Key", &s.backend_key)
                .query(&[("term", q)])
                .send()
                .await
                .map_err(|_| "HTTPError".to_string())?;
            if !r.status().is_success() {
                return Err("HTTPStatusError".to_string());
            }
            let Value::Array(rows) = r.json::<Value>().await.map_err(|_| "ValueError".to_string())? else {
                return Ok(vec![]);
            };
            Ok(rows
                .into_iter()
                .take(8)
                .filter_map(|x| {
                    let id = as_strict_i64(x.get("tvdbId"))?;
                    let name = x.get("title")?.as_str()?;
                    let detail = x
                        .get("year")
                        .and_then(|v| v.as_i64())
                        .map(|y| y.to_string())
                        .unwrap_or_default();
                    Some(json!({ "id": id, "name": name, "detail": detail }))
                })
                .collect())
        }
        "movie" => {
            let Some(ref rcfg) = rt.radarr else {
                return Ok(vec![]);
            };
            let client = build_service_http_client(&rcfg.upstream_url, 10.0)
                .map_err(|_| "HTTPError".to_string())?;
            let r = client
                .get(format!("{}/movie/lookup", rcfg.upstream_url))
                .header("X-Api-Key", &rcfg.backend_key)
                .query(&[("term", q)])
                .send()
                .await
                .map_err(|_| "HTTPError".to_string())?;
            if !r.status().is_success() {
                return Err("HTTPStatusError".to_string());
            }
            let Value::Array(rows) = r.json::<Value>().await.map_err(|_| "ValueError".to_string())? else {
                return Ok(vec![]);
            };
            Ok(rows
                .into_iter()
                .take(8)
                .filter_map(|x| {
                    let id = as_strict_i64(x.get("tmdbId"))?;
                    let name = x.get("title")?.as_str()?;
                    let detail = x
                        .get("year")
                        .and_then(|v| v.as_i64())
                        .map(|y| y.to_string())
                        .unwrap_or_default();
                    Some(json!({ "id": id, "name": name, "detail": detail }))
                })
                .collect())
        }
        _ => Ok(vec![]),
    }
}

async fn ep_search(
    State(state): State<Arc<GatewayState>>,
    AxumPath(kind): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if !matches!(kind.as_str(), "person" | "company" | "series" | "movie") {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    }
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let q = params.get("q").map(|s| s.trim()).unwrap_or("");
    if q.len() < 2 {
        return Json(json!({ "results": [] })).into_response();
    }
    match do_search(rt, &kind, q).await {
        Ok(rows) => Json(json!({ "results": rows })).into_response(),
        Err(e) => json_err(StatusCode::BAD_GATEWAY, &e),
    }
}

async fn ep_system_restart(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match state.hot_reload() {
        Ok(_) => {
            if let Some(ref audit) = rt.audit {
                audit.record(
                    "admin-restart",
                    "/admin/api/system/restart",
                    "POST",
                    &principal,
                    "",
                    "gateway runtime reloaded",
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({ "ok": true, "reloaded": true, "restarting": false })).into_response()
        }
        Err(e) => {
            if let Some(ref audit) = rt.audit {
                audit.record(
                    "admin-restart",
                    "/admin/api/system/restart",
                    "POST",
                    &principal,
                    "",
                    &format!("gateway runtime reload failed: {e}"),
                    500,
                    AuditMeta::default(),
                );
            }
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "reloaded": false, "error": e })),
            )
                .into_response()
        }
    }
}

// ---------------- SPA UI static file serving ----------------

fn content_type_for(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn serve_ui_file(ui_dir: &Path, rel: &str) -> Response {
    let index = ui_dir.join("index.html");
    if !index.is_file() {
        return json_err(StatusCode::NOT_FOUND, "ui not built");
    }
    let trimmed = rel.trim_matches('/');
    let mut chosen = index.clone();
    let mut is_asset = false;
    if !trimmed.is_empty() && !trimmed.contains("..") && !trimmed.contains('\\') {
        let candidate = ui_dir.join(trimmed);
        if let (Ok(canon_dir), Ok(canon_file)) = (fs::canonicalize(ui_dir), fs::canonicalize(&candidate)) {
            if canon_file.starts_with(&canon_dir) && canon_file.is_file() {
                chosen = canon_file;
                is_asset = trimmed.starts_with("assets/") || trimmed.contains("/assets/");
            }
        }
    }
    let Ok(bytes) = fs::read(&chosen) else {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    };
    let ct = content_type_for(&chosen);
    let cache = if is_asset {
        "public, max-age=31536000, immutable"
    } else if chosen == index {
        "no-cache"
    } else {
        "public, max-age=3600"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, ct)
        .header(http::header::CACHE_CONTROL, cache)
        .body(axum::body::Body::from(bytes))
        .unwrap()
}

async fn ep_ui_index(State(state): State<Arc<GatewayState>>) -> Response {
    let active = state.current();
    if active.runtime.admin.is_none() {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    }
    let Some(ref ui_dir) = active.runtime.ui_dir else {
        return json_err(StatusCode::NOT_FOUND, "ui not built");
    };
    serve_ui_file(ui_dir, "")
}

async fn ep_ui_path(
    State(state): State<Arc<GatewayState>>,
    AxumPath(rel): AxumPath<String>,
) -> Response {
    let active = state.current();
    if active.runtime.admin.is_none() {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    }
    let Some(ref ui_dir) = active.runtime.ui_dir else {
        return json_err(StatusCode::NOT_FOUND, "ui not built");
    };
    serve_ui_file(ui_dir, &rel)
}

async fn ep_not_found() -> Response {
    json_err(StatusCode::NOT_FOUND, "Not Found")
}

// ---------------- Router construction ----------------

fn finish_router(router: Router<Arc<GatewayState>>, state: Arc<GatewayState>) -> Router {
    router
        .fallback(ep_not_found)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            audit_middleware,
        ))
        .with_state(state)
}

fn data_routes(router: Router<Arc<GatewayState>>) -> Router<Arc<GatewayState>> {
    router
        .route("/radarr", any(handle_radarr))
        .route("/radarr/{*path}", any(handle_radarr))
        .route("/sonarr", any(handle_sonarr))
        .route("/sonarr/{*path}", any(handle_sonarr))
        .route("/tautulli", any(handle_tautulli))
        .route("/tautulli/{*path}", any(handle_tautulli))
}

fn presented_mcp_token(headers: &HeaderMap) -> String {
    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            return auth[7..].trim().to_string();
        }
    }
    headers
        .get("x-relayarr-admin-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn admin_loopback(rt: &GatewayRuntime) -> String {
    let port = if rt.listeners_split {
        rt.env
            .get("RELAY_ADMIN_PORT")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("8790")
    } else {
        rt.env
            .get("RELAY_PORT")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("8791")
    };
    let host = if rt.listeners_split {
        rt.env
            .get("RELAY_ADMIN_BIND")
            .or_else(|| rt.env.get("RELAY_BIND"))
    } else {
        rt.env.get("RELAY_BIND")
    }
    .map(|s| s.trim())
    .filter(|s| !s.is_empty())
    .unwrap_or("127.0.0.1");
    let host = if host == "0.0.0.0" || host == "::" {
        "127.0.0.1"
    } else {
        host
    };
    format!("http://{host}:{port}")
}

fn mcp_unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(http::header::WWW_AUTHENTICATE, "Bearer")],
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

async fn ep_mcp(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let active = state.current();
    let enabled = active
        .runtime
        .settings_store
        .snapshot()
        .get("mcp")
        .and_then(|m| m.get("enabled"))
        .and_then(|v| v.as_bool())
        == Some(true);
    if !enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let token = presented_mcp_token(&headers);
    if token.is_empty() {
        return mcp_unauthorized();
    }
    let Some(ref admin_lock) = active.runtime.admin else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let allowed = {
        let cfg = admin_lock.read().await;
        resolve_principal(&headers, &cfg).await.is_some()
    };
    if !allowed {
        return mcp_unauthorized();
    }
    let client = McpClient::new(admin_loopback(&active.runtime), token.clone());
    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            })),
        )
            .into_response();
    };
    match handle_rpc(&client, &req, Some(&token)).await {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

fn admin_routes(router: Router<Arc<GatewayState>>) -> Router<Arc<GatewayState>> {
    router
        .route("/", get(handle_root).head(handle_root))
        .route("/mcp", post(ep_mcp))
        // Admin Auth
        .route("/admin/api/auth/session", get(ep_session))
        .route("/admin/api/auth/setup", post(ep_auth_setup))
        .route("/admin/api/auth/login", post(ep_login))
        .route("/admin/api/auth/logout", post(ep_logout))
        .route("/admin/api/auth/apikey-verify", post(ep_apikey_verify))
        // Admin API keys
        .route("/admin/api/api-keys", get(ep_api_keys_list).post(ep_api_key_create))
        .route("/admin/api/api-keys/current", get(ep_api_key_current))
        .route("/admin/api/api-keys/current/rotate", post(ep_api_key_rotate_current))
        .route("/admin/api/api-keys/rotate-current", post(ep_api_key_rotate_current))
        .route("/admin/api/api-keys/{key_id}", delete(ep_api_key_revoke))
        .route("/admin/api/api-keys/{key_id}/rotate", post(ep_api_key_rotate))
        // Status, Checks, Audit, Notifications
        .route("/admin/api/status", get(ep_status))
        .route("/admin/api/ready", get(ep_ready))
        .route("/admin/api/setup-check", get(ep_setup_check))
        .route("/admin/api/journal", get(ep_journal_list))
        .route("/admin/api/journal/{service}/{key}", delete(ep_journal_clear))
        .route("/admin/api/audit", get(ep_audit))
        .route("/admin/api/notifications/test", post(ep_notify_test))
        // Profiles, Roots, Rules
        .route("/admin/api/profiles", get(ep_profiles))
        .route("/admin/api/root-folders", get(ep_root_folders))
        .route(
            "/admin/api/rules",
            get(ep_rules_list).put(ep_rules_put).post(ep_rules_create),
        )
        .route("/admin/api/rules/preview", post(ep_rules_preview))
        .route(
            "/admin/api/rules/{rule_id}",
            put(ep_rules_update).delete(ep_rules_delete),
        )
        // Settings, Actions, Seerr, Search, Restart
        .route("/admin/api/settings", get(ep_settings_get).put(ep_settings_put))
        .route("/admin/api/settings/test", post(ep_settings_test))
        .route("/admin/api/settings/seerr-key", post(ep_seerr_key_copy))
        .route("/admin/api/settings/password", post(ep_change_password))
        .route("/admin/api/actions", get(ep_actions_get))
        .route("/admin/api/actions/{service}", put(ep_actions_put))
        .route(
            "/admin/api/seerr/servers",
            get(ep_seerr_servers).post(ep_seerr_servers),
        )
        .route("/admin/api/seerr/auto-configure", post(ep_seerr_auto_configure))
        .route("/admin/api/search/{kind}", get(ep_search))
        .route("/admin/api/system/restart", post(ep_system_restart))
        // Admin UI SPA
        .route("/admin", get(ep_ui_index))
        .route("/admin/", get(ep_ui_index))
        .route("/admin/ui", get(ep_ui_index))
        .route("/admin/ui/", get(ep_ui_index))
        .route("/admin/ui/{*path}", get(ep_ui_path))
}

/// Every route on one socket. Used when `RELAY_ADMIN_PORT` is unset or equal to `RELAY_PORT`.
pub fn build_router(state: Arc<GatewayState>) -> Router {
    finish_router(admin_routes(data_routes(Router::new())), state)
}

/// Seerr mounts only. `/`, `/admin`, and `/admin/api` fall through to 404.
pub fn build_data_router(state: Arc<GatewayState>) -> Router {
    finish_router(data_routes(Router::new()), state)
}

/// Admin UI and admin API. Seerr mounts fall through to 404.
pub fn build_admin_router(state: Arc<GatewayState>) -> Router {
    finish_router(admin_routes(Router::new()), state)
}

#[cfg(test)]
mod seerr_enrollment_tests {
    use super::*;

    fn target() -> SeerrTarget {
        SeerrTarget {
            hostname: "relayarr.example.com".into(),
            port: 8791,
            use_ssl: true,
            url_base: "/radarr".into(),
            api_key: "caller-key".into(),
        }
    }

    #[test]
    fn seerr_enrollment_requires_a_matching_default() {
        let elsewhere = json!([{
            "hostname": "radarr",
            "port": 7878,
            "useSsl": false,
            "baseUrl": "",
            "apiKey": "other",
            "isDefault": true
        }]);
        let (ok, detail) = describe_seerr_enrollment("radarr", elsewhere.as_array().unwrap(), &target());
        assert!(!ok, "{detail}");
        assert!(detail.contains("does not point"));

        let not_default = json!([{
            "hostname": "relayarr.example.com",
            "port": 8791,
            "useSsl": true,
            "baseUrl": "/radarr",
            "apiKey": "caller-key",
            "isDefault": false
        }]);
        let (ok, detail) = describe_seerr_enrollment("radarr", not_default.as_array().unwrap(), &target());
        assert!(!ok, "{detail}");
        assert!(detail.contains("not the default"));

        let good = json!([{
            "hostname": "relayarr.example.com",
            "port": 8791,
            "useSsl": true,
            "baseUrl": "/radarr",
            "apiKey": "caller-key",
            "isDefault": true
        }]);
        let (ok, detail) = describe_seerr_enrollment("radarr", good.as_array().unwrap(), &target());
        assert!(ok, "{detail}");
        assert_eq!(detail, "Default at relayarr.example.com:8791/radarr");

        let (ok, detail) = describe_seerr_enrollment("radarr", &[], &target());
        assert!(!ok);
        assert_eq!(detail, "Not added in Seerr");
    }
}
