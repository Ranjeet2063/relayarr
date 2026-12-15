//! Isolated local dev mode (`relayarr dev [--reset]`).
//!
//! Starts four canonical-path loopback mock upstreams (Radarr, Sonarr, Tautulli,
//! Seerr) plus the live Relayarr gateway backed by an isolated state/secrets
//! directory (`$RELAYARR_DEV_HOME`, default `~/.local/share/relayarr-dev`).
//! Zero production credentials or databases are touched.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use rand::RngCore;
use serde_json::{json, Value};
use url::Url;

use crate::admin;
use crate::audit::{AuditLog, AuditMeta};
use crate::auth::hash_password;
use crate::journal::Journal;
use crate::rules::RulesStore;
use crate::runtime::GatewayState;
use crate::settings_store::SettingsStore;
use crate::version;

const DEV_CSRF: &str = "dev-xsrf-token";

fn dev_placeholder(label: &str) -> String {
    format!("dev-{label}-{}", "0".repeat(24))
}

fn random_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn write_secret_if_missing(path: &Path, value: &str) -> Result<(), String> {
    if !path.exists() {
        fs::write(path, format!("{value}\n")).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {}: {e}", path.display()))
}

fn write_secret_always(path: &Path, value: &str) -> Result<(), String> {
    fs::write(path, format!("{value}\n")).map_err(|e| format!("write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {}: {e}", path.display()))
}

fn seed_state(
    state_dir: &Path,
    seerr_url: &str,
    seerr_cred: &str,
    app_url: &str,
    oidc_provider: &str,
) -> Result<(), String> {
    let rules_file = state_dir.join("rules.json");
    if !rules_file.exists() {
        let store = RulesStore::open(&rules_file);
        store.save(&[
            json!({
                "id": "dev-imdb",
                "name": "Audience IMDb",
                "service": "radarr",
                "enabled": true,
                "priority": 10,
                "conditions": [
                    { "field": "imdb_rating", "op": "gte", "value": 7.5 },
                    { "field": "imdb_votes", "op": "gte", "value": 50000 }
                ],
                "action": { "profile_id": 14, "profile_name": "2160p Efficient" }
            }),
            json!({
                "id": "dev-dir",
                "name": "Good Director",
                "service": "radarr",
                "enabled": true,
                "priority": 20,
                "conditions": [
                    { "field": "director", "op": "contains_any", "value": ["Christopher Nolan", "Quentin Tarantino"] }
                ],
                "action": { "profile_id": 15, "profile_name": "2160p Quality" }
            }),
            json!({
                "id": "dev-new",
                "name": "New Release",
                "service": "radarr",
                "enabled": true,
                "priority": 30,
                "conditions": [
                    { "field": "year", "op": "gte", "value": 2026 }
                ],
                "action": { "profile_id": 14, "profile_name": "2160p Efficient" }
            }),
        ])?;
    }

    let settings_file = state_dir.join("settings.json");
    if !settings_file.exists() {
        let store = SettingsStore::open(&settings_file)?;
        let mut patch = serde_json::Map::new();
        patch.insert(
            "seerr".to_string(),
            json!({ "url": seerr_url, "api_key": seerr_cred }),
        );
        if !app_url.is_empty() {
            patch.insert("app".to_string(), json!({ "url": app_url }));
        }
        if !oidc_provider.is_empty() {
            patch.insert("admin".to_string(), json!({ "oidc_provider": oidc_provider }));
        }
        store.update(&Value::Object(patch))?;
    }

    let radarr_db = state_dir.join("radarr.db");
    if !radarr_db.exists() {
        let rj = Journal::open(&radarr_db).map_err(|e| e.to_string())?;
        let _ = rj.begin("dev-r-1", "radarr:27205");
        let _ = rj.complete("dev-r-1", 201, &json!({ "id": 1, "tmdbId": 27205 }));
    }

    let sonarr_db = state_dir.join("sonarr.db");
    if !sonarr_db.exists() {
        let sj = Journal::open(&sonarr_db).map_err(|e| e.to_string())?;
        let _ = sj.begin("dev-s-1", "sonarr:new:81189:1");
        let _ = sj.complete("dev-s-1", 200, &json!({ "id": 1, "tvdbId": 81189 }));
    }

    let audit_db = state_dir.join("audit.db");
    if !audit_db.exists() {
        let al = AuditLog::open(&audit_db)?;
        al.record(
            "success",
            "movie",
            "POST",
            "radarr",
            "dev",
            "tmdb:27205",
            201,
            AuditMeta {
                title: Some("Inception".to_string()),
                tmdb_id: Some(27205),
                rule_id: Some("dev-dir".to_string()),
                rule_name: Some("Good Director".to_string()),
                profile_submitted: Some("1080p Efficient".to_string()),
                profile_applied: Some("2160p Quality".to_string()),
                upgraded: Some(true),
                ..Default::default()
            },
        );
        al.record(
            "success",
            "movie",
            "POST",
            "radarr",
            "dev",
            "tmdb:157336",
            201,
            AuditMeta {
                title: Some("Interstellar".to_string()),
                tmdb_id: Some(157336),
                rule_id: Some("dev-imdb".to_string()),
                rule_name: Some("Audience IMDb".to_string()),
                profile_submitted: Some("1080p Efficient".to_string()),
                profile_applied: Some("2160p Efficient".to_string()),
                upgraded: Some(true),
                ..Default::default()
            },
        );
        al.record(
            "success",
            "series",
            "POST",
            "sonarr",
            "dev",
            "tvdb:81189",
            200,
            AuditMeta {
                title: Some("Breaking Bad".to_string()),
                tmdb_id: Some(1396),
                tvdb_id: Some(81189),
                seasons: Some(vec![1, 2]),
                profile_submitted: Some("HD-1080p".to_string()),
                profile_applied: Some("HD-1080p".to_string()),
                upgraded: Some(false),
                ..Default::default()
            },
        );
        al.record(
            "denied",
            "/api/v3/movie/1",
            "DELETE",
            "radarr",
            "dev",
            "DELETE blocked",
            403,
            AuditMeta::default(),
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Mock upstream servers (Radarr, Sonarr, Tautulli, Seerr)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockConfig {
    radarr_cred: String,
    sonarr_cred: String,
    tautulli_cred: String,
    seerr_cred: String,
    seerr_state: Arc<Mutex<SeerrMockState>>,
}

struct SeerrMockState {
    radarr: Vec<Value>,
    sonarr: Vec<Value>,
    tautulli: Value,
}

fn radarr_profiles() -> Value {
    json!([
        { "id": 1, "name": "Any" },
        { "id": 9, "name": "1080p Efficient" },
        { "id": 14, "name": "2160p Efficient" },
        { "id": 15, "name": "2160p Quality" }
    ])
}

fn sonarr_profiles() -> Value {
    json!([
        { "id": 4, "name": "HD-1080p" },
        { "id": 9, "name": "1080p Efficient" },
        { "id": 14, "name": "2160p Efficient" }
    ])
}

fn mock_movies() -> HashMap<i64, Value> {
    HashMap::from([
        (
            27205,
            json!({
                "id": 27205, "tmdbId": 27205, "title": "Inception", "year": 2010,
                "ratings": { "imdb": { "value": 8.8, "votes": 2580000 }, "tmdb": { "value": 8.4, "votes": 36500 } }
            }),
        ),
        (
            157336,
            json!({
                "id": 157336, "tmdbId": 157336, "title": "Interstellar", "year": 2014,
                "ratings": { "imdb": { "value": 8.7, "votes": 2150000 }, "tmdb": { "value": 8.4, "votes": 35200 } }
            }),
        ),
        (
            550,
            json!({
                "id": 550, "tmdbId": 550, "title": "Fight Club", "year": 1999,
                "ratings": { "imdb": { "value": 8.8, "votes": 2350000 }, "tmdb": { "value": 8.4, "votes": 29100 } }
            }),
        ),
        (
            680,
            json!({
                "id": 680, "tmdbId": 680, "title": "Pulp Fiction", "year": 1994,
                "ratings": { "imdb": { "value": 8.9, "votes": 2250000 }, "tmdb": { "value": 8.5, "votes": 27600 } }
            }),
        ),
    ])
}

fn mock_series() -> HashMap<i64, Value> {
    let bb_seasons: Vec<Value> = (1..=5)
        .map(|i| json!({ "seasonNumber": i, "monitored": true }))
        .collect();
    HashMap::from([
        (
            81189,
            json!({
                "tvdbId": 81189, "tmdbId": 1396, "title": "Breaking Bad", "year": 2008,
                "network": "AMC", "genres": ["Crime", "Drama", "Thriller"],
                "seasons": bb_seasons
            }),
        ),
        (
            361753,
            json!({
                "tvdbId": 361753, "tmdbId": 94997, "title": "House of the Dragon", "year": 2022,
                "network": "HBO", "genres": ["Drama", "Fantasy", "Action"],
                "seasons": [
                    { "seasonNumber": 1, "monitored": true },
                    { "seasonNumber": 2, "monitored": true }
                ]
            }),
        ),
    ])
}

fn header_matches(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == expected)
}

fn unauth_json() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response()
}

// ---- Radarr Mock ----

async fn radarr_status(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.radarr_cred) {
        return unauth_json();
    }
    Json(json!({ "appName": "Radarr", "version": "5.22.4-dev" })).into_response()
}

async fn radarr_profiles_handler(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.radarr_cred) {
        return unauth_json();
    }
    Json(radarr_profiles()).into_response()
}

async fn radarr_roots(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.radarr_cred) {
        return unauth_json();
    }
    Json(json!([
        { "id": 1, "path": "/media/movies", "accessible": true, "freeSpace": 12_400_000_000_000_i64 }
    ]))
    .into_response()
}

async fn radarr_lookup(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if !header_matches(&headers, &cfg.radarr_cred) {
        return unauth_json();
    }
    let movies = mock_movies();
    let term = params
        .get("term")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    if let Some(raw_id) = term.strip_prefix("tmdb:") {
        if let Ok(mid) = raw_id.parse::<i64>() {
            if let Some(m) = movies.get(&mid) {
                return Json(json!([m])).into_response();
            }
        }
        return Json(json!([])).into_response();
    }
    let matches: Vec<Value> = movies
        .into_values()
        .filter(|m| {
            term.is_empty()
                || m.get("title")
                    .and_then(|v| v.as_str())
                    .is_some_and(|t| t.to_lowercase().contains(&term))
        })
        .collect();
    Json(Value::Array(matches)).into_response()
}

async fn radarr_movie_item(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    AxumPath(mid): AxumPath<i64>,
) -> Response {
    if !header_matches(&headers, &cfg.radarr_cred) {
        return unauth_json();
    }
    let movies = mock_movies();
    let mapped_tmdb = match mid {
        1 => Some(550),
        2 => Some(27205),
        3 => Some(157336),
        4 => Some(680),
        _ => None,
    };
    if let Some(tmdb) = mapped_tmdb {
        if let Some(mut row) = movies.get(&tmdb).cloned() {
            row["id"] = json!(mid);
            return Json(row).into_response();
        }
    }
    if let Some(row) = movies.get(&mid) {
        return Json(row.clone()).into_response();
    }
    (StatusCode::NOT_FOUND, Json(json!({ "message": "NotFound" }))).into_response()
}

fn radarr_router(cfg: MockConfig) -> Router {
    Router::new()
        .route("/api/v3/system/status", get(radarr_status))
        .route("/api/v3/qualityProfile", get(radarr_profiles_handler))
        .route("/api/v3/rootfolder", get(radarr_roots))
        .route("/api/v3/movie/lookup", get(radarr_lookup))
        .route("/api/v3/movie/{mid}", get(radarr_movie_item))
        .with_state(cfg)
}

// ---- Sonarr Mock ----

async fn sonarr_status(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.sonarr_cred) {
        return unauth_json();
    }
    Json(json!({ "appName": "Sonarr", "version": "4.0.14-dev" })).into_response()
}

async fn sonarr_profiles_handler(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.sonarr_cred) {
        return unauth_json();
    }
    Json(sonarr_profiles()).into_response()
}

async fn sonarr_roots(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.sonarr_cred) {
        return unauth_json();
    }
    Json(json!([
        { "id": 1, "path": "/media/tv", "accessible": true, "freeSpace": 12_400_000_000_000_i64 }
    ]))
    .into_response()
}

async fn sonarr_lookup(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if !header_matches(&headers, &cfg.sonarr_cred) {
        return unauth_json();
    }
    let series = mock_series();
    let term = params
        .get("term")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    if let Some(raw_id) = term.strip_prefix("tvdb:") {
        if let Ok(tid) = raw_id.parse::<i64>() {
            if let Some(s) = series.get(&tid) {
                return Json(json!([s])).into_response();
            }
        }
        return Json(json!([])).into_response();
    }
    let matches: Vec<Value> = series
        .into_values()
        .filter(|s| {
            term.is_empty()
                || s.get("title")
                    .and_then(|v| v.as_str())
                    .is_some_and(|t| t.to_lowercase().contains(&term))
        })
        .collect();
    Json(Value::Array(matches)).into_response()
}

async fn sonarr_series_item(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    AxumPath(sid): AxumPath<i64>,
) -> Response {
    if !header_matches(&headers, &cfg.sonarr_cred) {
        return unauth_json();
    }
    let series = mock_series();
    let mapped_tvdb = match sid {
        1 => Some(81189),
        2 => Some(361753),
        _ => None,
    };
    if let Some(tvdb) = mapped_tvdb {
        if let Some(mut row) = series.get(&tvdb).cloned() {
            row["id"] = json!(sid);
            return Json(row).into_response();
        }
    }
    if let Some(row) = series.get(&sid) {
        return Json(row.clone()).into_response();
    }
    (StatusCode::NOT_FOUND, Json(json!({ "message": "NotFound" }))).into_response()
}

fn sonarr_router(cfg: MockConfig) -> Router {
    Router::new()
        .route("/api/v3/system/status", get(sonarr_status))
        .route("/api/v3/qualityProfile", get(sonarr_profiles_handler))
        .route("/api/v3/rootfolder", get(sonarr_roots))
        .route("/api/v3/series/lookup", get(sonarr_lookup))
        .route("/api/v3/series/{sid}", get(sonarr_series_item))
        .with_state(cfg)
}

// ---- Tautulli Mock ----

async fn tautulli_api(
    State(cfg): State<MockConfig>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if params.get("apikey").map(String::as_str) != Some(cfg.tautulli_cred.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "response": { "result": "error", "message": "Invalid apikey" } })),
        )
            .into_response();
    }
    Json(json!({ "response": { "result": "success", "data": { "tautulli_version": "v2.19.2-dev" } } }))
        .into_response()
}

fn tautulli_router(cfg: MockConfig) -> Router {
    Router::new()
        .route("/api/v2", get(tautulli_api))
        .with_state(cfg)
}

// ---- Seerr Mock ----

fn seerr_resp(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    if let Ok(val) = HeaderValue::from_str(&format!("XSRF-TOKEN={DEV_CSRF}; Path=/")) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

fn seerr_csrf_ok(headers: &HeaderMap) -> bool {
    headers
        .get("x-xsrf-token")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == DEV_CSRF)
}

async fn seerr_status() -> Response {
    seerr_resp(
        StatusCode::OK,
        json!({
            "version": "3.5.2-dev",
            "updateAvailable": false,
            "commitsBehind": 0,
            "restartRequired": false
        }),
    )
}

async fn seerr_public() -> Response {
    seerr_resp(
        StatusCode::OK,
        json!({ "initialized": true, "applicationTitle": "Seerr Dev" }),
    )
}

async fn seerr_requests(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    seerr_resp(
        StatusCode::OK,
        json!({
            "results": [
                {
                    "id": 101,
                    "createdAt": "2026-12-13T20:00:00Z",
                    "requestedBy": { "id": 1, "displayName": "tyler" },
                    "media": { "mediaType": "movie", "tmdbId": 27205 }
                },
                {
                    "id": 102,
                    "createdAt": "2026-12-13T19:30:00Z",
                    "requestedBy": { "id": 2, "displayName": "alex" },
                    "media": { "mediaType": "movie", "tmdbId": 157336 }
                },
                {
                    "id": 103,
                    "createdAt": "2026-12-13T18:00:00Z",
                    "requestedBy": { "id": 1, "displayName": "tyler" },
                    "media": { "mediaType": "tv", "tmdbId": 1396, "tvdbId": 81189 },
                    "seasons": [{ "seasonNumber": 1 }, { "seasonNumber": 2 }]
                }
            ]
        }),
    )
}

async fn seerr_radarr_get(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    let st = cfg.seerr_state.lock().unwrap();
    seerr_resp(StatusCode::OK, Value::Array(st.radarr.clone()))
}

async fn seerr_radarr_post(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    if !seerr_csrf_ok(&headers) {
        return seerr_resp(StatusCode::FORBIDDEN, json!({ "message": "invalid csrf token" }));
    }
    let mut st = cfg.seerr_state.lock().unwrap();
    let new_id = st
        .radarr
        .iter()
        .filter_map(|e| e.get("id").and_then(|v| v.as_i64()))
        .max()
        .unwrap_or(0)
        + 1;
    body["id"] = json!(new_id);
    st.radarr.push(body.clone());
    seerr_resp(StatusCode::CREATED, body)
}

async fn seerr_radarr_put(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    AxumPath(eid): AxumPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    if !seerr_csrf_ok(&headers) {
        return seerr_resp(StatusCode::FORBIDDEN, json!({ "message": "invalid csrf token" }));
    }
    let mut st = cfg.seerr_state.lock().unwrap();
    for entry in &mut st.radarr {
        if entry.get("id").and_then(|v| v.as_i64()) == Some(eid) {
            if let (Some(dst), Some(src)) = (entry.as_object_mut(), body.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
                dst.insert("id".to_string(), json!(eid));
            }
            return seerr_resp(StatusCode::OK, entry.clone());
        }
    }
    seerr_resp(StatusCode::NOT_FOUND, json!({ "message": "Not found" }))
}

async fn seerr_sonarr_get(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    let st = cfg.seerr_state.lock().unwrap();
    seerr_resp(StatusCode::OK, Value::Array(st.sonarr.clone()))
}

async fn seerr_sonarr_post(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    if !seerr_csrf_ok(&headers) {
        return seerr_resp(StatusCode::FORBIDDEN, json!({ "message": "invalid csrf token" }));
    }
    let mut st = cfg.seerr_state.lock().unwrap();
    let new_id = st
        .sonarr
        .iter()
        .filter_map(|e| e.get("id").and_then(|v| v.as_i64()))
        .max()
        .unwrap_or(0)
        + 1;
    body["id"] = json!(new_id);
    st.sonarr.push(body.clone());
    seerr_resp(StatusCode::CREATED, body)
}

async fn seerr_sonarr_put(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    AxumPath(eid): AxumPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    if !seerr_csrf_ok(&headers) {
        return seerr_resp(StatusCode::FORBIDDEN, json!({ "message": "invalid csrf token" }));
    }
    let mut st = cfg.seerr_state.lock().unwrap();
    for entry in &mut st.sonarr {
        if entry.get("id").and_then(|v| v.as_i64()) == Some(eid) {
            if let (Some(dst), Some(src)) = (entry.as_object_mut(), body.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
                dst.insert("id".to_string(), json!(eid));
            }
            return seerr_resp(StatusCode::OK, entry.clone());
        }
    }
    seerr_resp(StatusCode::NOT_FOUND, json!({ "message": "Not found" }))
}

async fn seerr_test(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    AxumPath(svc): AxumPath<String>,
) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    if !seerr_csrf_ok(&headers) {
        return seerr_resp(StatusCode::FORBIDDEN, json!({ "message": "invalid csrf token" }));
    }
    if svc == "radarr" {
        seerr_resp(
            StatusCode::OK,
            json!({
                "profiles": radarr_profiles(),
                "rootFolders": [{ "id": 1, "path": "/media/movies" }]
            }),
        )
    } else {
        seerr_resp(
            StatusCode::OK,
            json!({
                "profiles": sonarr_profiles(),
                "rootFolders": [{ "id": 1, "path": "/media/tv" }]
            }),
        )
    }
}

async fn seerr_tautulli_get(State(cfg): State<MockConfig>, headers: HeaderMap) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    let st = cfg.seerr_state.lock().unwrap();
    seerr_resp(StatusCode::OK, st.tautulli.clone())
}

async fn seerr_tautulli_post(
    State(cfg): State<MockConfig>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !header_matches(&headers, &cfg.seerr_cred) {
        return seerr_resp(StatusCode::UNAUTHORIZED, json!({ "message": "Unauthorized" }));
    }
    if !seerr_csrf_ok(&headers) {
        return seerr_resp(StatusCode::FORBIDDEN, json!({ "message": "invalid csrf token" }));
    }
    let mut st = cfg.seerr_state.lock().unwrap();
    if let (Some(dst), Some(src)) = (st.tautulli.as_object_mut(), body.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    seerr_resp(StatusCode::OK, st.tautulli.clone())
}

fn seerr_router(cfg: MockConfig) -> Router {
    Router::new()
        .route("/api/v1/status", get(seerr_status))
        .route("/api/v1/settings/public", get(seerr_public))
        .route("/api/v1/request", get(seerr_requests))
        .route("/api/v1/settings/{svc}/test", post(seerr_test))
        .route(
            "/api/v1/settings/radarr",
            get(seerr_radarr_get).post(seerr_radarr_post),
        )
        .route("/api/v1/settings/radarr/{eid}", put(seerr_radarr_put))
        .route(
            "/api/v1/settings/sonarr",
            get(seerr_sonarr_get).post(seerr_sonarr_post),
        )
        .route("/api/v1/settings/sonarr/{eid}", put(seerr_sonarr_put))
        .route(
            "/api/v1/settings/tautulli",
            get(seerr_tautulli_get).post(seerr_tautulli_post),
        )
        .with_state(cfg)
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

pub async fn run_dev(args: &[String]) -> Result<(), String> {
    let mut reset = false;
    for arg in args {
        match arg.as_str() {
            "--reset" => reset = true,
            other => return Err(format!("Unknown dev argument: {other} (usage: relayarr dev [--reset])")),
        }
    }

    let env_in: HashMap<String, String> = std::env::vars().collect();

    let dev_home = env_in
        .get("RELAYARR_DEV_HOME")
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = env_in
                .get("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            home.join(".local/share/relayarr-dev")
        });
    let state_dir = dev_home.join("state");
    let secrets_dir = dev_home.join("secrets");

    if reset && state_dir.exists() {
        fs::remove_dir_all(&state_dir).map_err(|e| format!("reset state dir: {e}"))?;
    }
    fs::create_dir_all(&state_dir).map_err(|e| format!("mkdir state: {e}"))?;
    fs::create_dir_all(&secrets_dir).map_err(|e| format!("mkdir secrets: {e}"))?;
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state: {e}"))?;
    fs::set_permissions(&secrets_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod secrets: {e}"))?;

    let mock_base_port: u16 = env_in
        .get("DEV_MOCK_BASE_PORT")
        .and_then(|s| s.parse().ok())
        .unwrap_or(18781);
    let gateway_port: u16 = env_in
        .get("DEV_GATEWAY_PORT")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8789);

    let radarr_url = format!("http://127.0.0.1:{mock_base_port}/api/v3");
    let sonarr_url = format!("http://127.0.0.1:{}/api/v3", mock_base_port + 1);
    let tautulli_url = format!("http://127.0.0.1:{}/api/v2", mock_base_port + 2);
    let seerr_url = format!("http://127.0.0.1:{}", mock_base_port + 3);

    let radarr_backend = dev_placeholder("radarr-backend");
    let sonarr_backend = dev_placeholder("sonarr-backend");
    let tautulli_backend = dev_placeholder("tautulli-backend");
    let seerr_cred = dev_placeholder("seerr-api");
    let radarr_caller = dev_placeholder("radarr-caller");
    let sonarr_caller = dev_placeholder("sonarr-caller");
    let tautulli_caller = dev_placeholder("tautulli-caller");
    let tmdb_cred = env_in
        .get("DEV_TMDB_KEY")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| dev_placeholder("tmdb"));

    write_secret_if_missing(&secrets_dir.join("radarr-backend"), &radarr_backend)?;
    write_secret_if_missing(&secrets_dir.join("sonarr-backend"), &sonarr_backend)?;
    write_secret_if_missing(&secrets_dir.join("tautulli-backend"), &tautulli_backend)?;
    write_secret_always(&secrets_dir.join("tmdb"), &tmdb_cred)?;
    write_secret_if_missing(&secrets_dir.join("radarr-caller"), &radarr_caller)?;
    write_secret_if_missing(&secrets_dir.join("sonarr-caller"), &sonarr_caller)?;
    write_secret_if_missing(&secrets_dir.join("tautulli-caller"), &tautulli_caller)?;

    let admin_cred = env_in
        .get("DEV_ADMIN_KEY")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| format!("dev-admin-{}", random_hex(24)));
    write_secret_if_missing(&secrets_dir.join("admin-key"), &admin_cred)?;
    write_secret_if_missing(&secrets_dir.join("admin-secret"), &random_hex(32))?;

    let pw_hash_file = secrets_dir.join("admin-password-hash");
    let explicit_pw = env_in.get("DEV_ADMIN_PASSWORD").filter(|s| !s.is_empty());
    if !pw_hash_file.exists() || explicit_pw.is_some() {
        let dev_pw = explicit_pw.map(String::as_str).unwrap_or("dev-password-123");
        write_secret_always(&pw_hash_file, &hash_password(dev_pw))?;
    }
    let pw_hash = fs::read_to_string(&pw_hash_file)
        .map_err(|e| format!("read password hash: {e}"))?
        .trim()
        .to_string();

    // Read actual persisted credentials so mock servers match pre-existing dev secret files.
    let read_sec = |name: &str, fallback: &str| -> String {
        fs::read_to_string(secrets_dir.join(name))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    };
    let radarr_backend = read_sec("radarr-backend", &radarr_backend);
    let sonarr_backend = read_sec("sonarr-backend", &sonarr_backend);
    let tautulli_backend = read_sec("tautulli-backend", &tautulli_backend);
    let radarr_caller = read_sec("radarr-caller", &radarr_caller);
    let sonarr_caller = read_sec("sonarr-caller", &sonarr_caller);
    let tautulli_caller = read_sec("tautulli-caller", &tautulli_caller);

    let app_url = env_in
        .get("DEV_APP_URL")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let oidc_provider = env_in
        .get("DEV_OIDC_PROVIDER")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    seed_state(&state_dir, &seerr_url, &seerr_cred, &app_url, &oidc_provider)?;

    // Also inspect persisted settings.json in case Seerr credential was already seeded.
    let active_seerr_cred = SettingsStore::open(state_dir.join("settings.json"))
        .ok()
        .and_then(|s| {
            s.snapshot()
                .get("seerr")
                .and_then(|v| v.get("api_key"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        })
        .unwrap_or(seerr_cred);

    let (pub_host, pub_port, pub_ssl) = if let Ok(u) = Url::parse(&app_url) {
        let host = u.host_str().unwrap_or("localhost").to_string();
        let ssl = u.scheme() == "https";
        let port = u.port().unwrap_or(if ssl { 443 } else { 80 });
        (host, port, ssl)
    } else {
        ("localhost".to_string(), 5173u16, false)
    };

    let mock_cfg = MockConfig {
        radarr_cred: radarr_backend,
        sonarr_cred: sonarr_backend,
        tautulli_cred: tautulli_backend,
        seerr_cred: active_seerr_cred,
        seerr_state: Arc::new(Mutex::new(SeerrMockState {
            radarr: vec![json!({
                "id": 1,
                "name": "Relayarr (Dev)",
                "hostname": pub_host,
                "port": pub_port,
                "useSsl": pub_ssl,
                "urlBase": "/radarr",
                "apiKey": radarr_caller,
                "isDefault": true,
                "activeProfileId": 9,
                "activeProfileName": "1080p Efficient",
                "activeDirectory": "/media/movies"
            })],
            sonarr: vec![json!({
                "id": 1,
                "name": "Relayarr (Dev)",
                "hostname": pub_host,
                "port": pub_port,
                "useSsl": pub_ssl,
                "urlBase": "/sonarr",
                "apiKey": sonarr_caller,
                "isDefault": true,
                "activeProfileId": 4,
                "activeProfileName": "HD-1080p",
                "activeDirectory": "/media/tv"
            })],
            tautulli: json!({
                "hostname": pub_host,
                "port": pub_port,
                "useSsl": pub_ssl,
                "urlBase": "/tautulli",
                "apiKey": tautulli_caller
            }),
        })),
    };

    // Bind mock listeners before starting gateway so health/setup checks pass immediately.
    let mock_specs: Vec<(SocketAddr, Router)> = vec![
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_base_port),
            radarr_router(mock_cfg.clone()),
        ),
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_base_port + 1),
            sonarr_router(mock_cfg.clone()),
        ),
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_base_port + 2),
            tautulli_router(mock_cfg.clone()),
        ),
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_base_port + 3),
            seerr_router(mock_cfg),
        ),
    ];

    let mut mock_handles = Vec::with_capacity(mock_specs.len());
    for (addr, app) in mock_specs {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("bind mock {addr}: {e}"))?;
        mock_handles.push(tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        }));
    }

    let policy_path = [
        PathBuf::from("config/policy.json"),
        PathBuf::from("/app/config/policy.json"),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .ok_or_else(|| "Could not find config/policy.json (run from the repo root)".to_string())?;
    let policy_abs = fs::canonicalize(&policy_path).unwrap_or(policy_path);

    let mut gw_env = env_in.clone();
    gw_env.insert("RELAY_BIND".into(), "127.0.0.1".into());
    gw_env.insert("RELAY_PORT".into(), gateway_port.to_string());
    gw_env.insert("RADARR_URL".into(), radarr_url);
    gw_env.insert("SONARR_URL".into(), sonarr_url);
    gw_env.insert("TAUTULLI_URL".into(), tautulli_url);
    gw_env.insert(
        "RADARR_CALLER_KEY_FILE".into(),
        secrets_dir.join("radarr-caller").to_string_lossy().into(),
    );
    gw_env.insert(
        "SONARR_CALLER_KEY_FILE".into(),
        secrets_dir.join("sonarr-caller").to_string_lossy().into(),
    );
    gw_env.insert(
        "TAUTULLI_CALLER_KEY_FILE".into(),
        secrets_dir.join("tautulli-caller").to_string_lossy().into(),
    );
    gw_env.insert(
        "RADARR_KEY_FILE".into(),
        secrets_dir.join("radarr-backend").to_string_lossy().into(),
    );
    gw_env.insert(
        "SONARR_KEY_FILE".into(),
        secrets_dir.join("sonarr-backend").to_string_lossy().into(),
    );
    gw_env.insert(
        "TAUTULLI_KEY_FILE".into(),
        secrets_dir.join("tautulli-backend").to_string_lossy().into(),
    );
    gw_env.insert(
        "TMDB_KEY_FILE".into(),
        secrets_dir.join("tmdb").to_string_lossy().into(),
    );
    gw_env.insert(
        "RADARR_POLICY_FILE".into(),
        policy_abs.to_string_lossy().into(),
    );
    gw_env.insert(
        "RADARR_STATE_FILE".into(),
        state_dir.join("radarr.db").to_string_lossy().into(),
    );
    gw_env.insert(
        "SONARR_STATE_FILE".into(),
        state_dir.join("sonarr.db").to_string_lossy().into(),
    );
    gw_env.insert("RADARR_ROOT_FOLDERS".into(), r#"["/media/movies"]"#.into());
    gw_env.insert("SONARR_ROOT_FOLDERS".into(), r#"["/media/tv"]"#.into());
    gw_env.insert(
        "RELAYARR_ADMIN_KEY_FILE".into(),
        secrets_dir.join("admin-key").to_string_lossy().into(),
    );
    gw_env.insert(
        "RELAYARR_ADMIN_SECRET_FILE".into(),
        secrets_dir.join("admin-secret").to_string_lossy().into(),
    );
    gw_env.insert("RELAYARR_ADMIN_PASSWORD_HASH".into(), pw_hash);
    gw_env.insert(
        "RELAYARR_RULES_FILE".into(),
        state_dir.join("rules.json").to_string_lossy().into(),
    );
    gw_env.insert(
        "RELAYARR_SETTINGS_FILE".into(),
        state_dir.join("settings.json").to_string_lossy().into(),
    );
    gw_env.insert(
        "RELAYARR_OIDC_ISSUER".into(),
        env_in.get("DEV_OIDC_ISSUER").cloned().unwrap_or_default(),
    );
    gw_env.insert(
        "RELAYARR_OIDC_AUDIENCE".into(),
        env_in.get("DEV_OIDC_AUDIENCE").cloned().unwrap_or_default(),
    );
    gw_env.insert(
        "RELAYARR_OIDC_CLIENT_ID".into(),
        env_in.get("DEV_OIDC_CLIENT_ID").cloned().unwrap_or_default(),
    );

    let gw_state = Arc::new(
        GatewayState::new(gw_env)
            .map_err(|e| format!("Dev gateway failed to initialize: {e}"))?,
    );
    let gw_router = admin::build_router(gw_state);
    let gw_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), gateway_port);
    let gw_listener = tokio::net::TcpListener::bind(gw_addr)
        .await
        .map_err(|e| format!("bind gateway {gw_addr}: {e}"))?;

    tracing::info!(
        "Relayarr dev {} ({}) mocks=127.0.0.1:{}-{} gateway={} state={}",
        version::VERSION,
        version::get_revision(),
        mock_base_port,
        mock_base_port + 3,
        gw_addr,
        state_dir.display()
    );

    let serve_res = axum::serve(
        gw_listener,
        gw_router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(crate::shutdown_signal())
    .await;

    for h in mock_handles {
        h.abort();
    }

    serve_res.map_err(|e| format!("Dev server error: {e}"))
}
