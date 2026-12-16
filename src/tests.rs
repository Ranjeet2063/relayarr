//! Comprehensive unit and HTTP integration tests for Relayarr.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use crate::actions::{classify_request, is_allowed_in, should_notify_denied_in};
use crate::admin::{build_admin_router, build_data_router, build_router, extract_arr_target, route_template};
use crate::api_keys::ApiKeyStore;
use crate::audit::{humanize_reason, AuditLog, AuditMeta, AuditQuery};
use crate::auth::{
    derive_session_secret, hash_password, make_session_token, verify_password, verify_session_token,
};
use crate::journal::{Journal, JournalError};
use crate::metadata::movie_lookup_to_metadata;
use crate::mcp::{admin_key_from_sources, handle_rpc, tools_list, McpClient};
use crate::policy::load_policy;
use crate::rules::{evaluate, radarr_context, sonarr_context, validate_rule, RulesStore};
use crate::runtime::{load_gateway_runtime, GatewayState};
use crate::settings_store::SettingsStore;
use crate::util::{
    is_local_http_host, is_valid_canonical_posix_root, parse_json_strict, validate_service_url,
};

fn repo_policy_path() -> PathBuf {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config/policy.json");
    fs::canonicalize(p).expect("config/policy.json must exist")
}

fn write_secret(dir: &TempDir, name: &str, value: &str) -> String {
    let p = dir.path().join(name);
    fs::write(&p, value).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p.to_string_lossy().to_string()
}

#[test]
fn test_scrypt_password_and_session_tokens() {
    let h = hash_password("super-secret-pass");
    assert!(h.starts_with("scrypt.16384.8.1."));
    assert!(verify_password("super-secret-pass", &h));
    assert!(!verify_password("wrong-pass", &h));

    // Also accept legacy `$` separator format
    let dollar = h.replace('.', "$");
    assert!(verify_password("super-secret-pass", &dollar));

    let base = b"0123456789abcdef0123456789abcdef";
    let s0 = derive_session_secret(base, 0);
    assert_eq!(s0, base);
    let s1 = derive_session_secret(base, 1);
    assert_ne!(s1, s0);

    let tok = make_session_token(&s0, "admin", 3600);
    assert_eq!(verify_session_token(&s0, &tok).as_deref(), Some("admin"));
    assert_eq!(verify_session_token(&s1, &tok), None);

    // Ensure jsonwebtoken 12 CryptoProvider is wired (prevents runtime panic on OIDC JWT verify)
    let claims = json!({
        "sub": "alice",
        "exp": (crate::util::now_secs() as u64) + 3600
    });
    let enc_key = jsonwebtoken::EncodingKey::from_secret(b"test-jwt-secret-0123456789abcdef").unwrap();
    let dec_key = jsonwebtoken::DecodingKey::from_secret(b"test-jwt-secret-0123456789abcdef").unwrap();
    let jwt = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &enc_key,
    )
    .expect("jsonwebtoken encode must have a CryptoProvider");
    let decoded = jsonwebtoken::decode::<Value>(
        &jwt,
        &dec_key,
        &jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256),
    )
    .expect("jsonwebtoken decode must succeed");
    assert_eq!(decoded.claims["sub"], json!("alice"));
}

#[test]
fn test_url_ssrf_and_strict_json() {
    assert!(is_local_http_host("localhost"));
    assert!(is_local_http_host("127.0.0.1"));
    assert!(is_local_http_host("192.168.1.50"));
    assert!(is_local_http_host("10.0.0.5"));
    assert!(is_local_http_host("radarr"));
    assert!(!is_local_http_host("radarr.example.com"));
    assert!(!is_local_http_host("8.8.8.8"));

    assert!(validate_service_url("radarr", "http://127.0.0.1:7878/api/v3").is_ok());
    assert!(validate_service_url("radarr", "http://radarr:7878/api/v3").is_ok());
    assert!(validate_service_url("radarr", "https://radarr.example.com/api/v3").is_ok());
    assert!(validate_service_url("radarr", "http://radarr.example.com/api/v3").is_err());
    assert!(validate_service_url("radarr", "http://127.0.0.1:7878/api/v2").is_err());
    assert!(validate_service_url("tmdb", "https://api.themoviedb.org/3").is_ok());
    assert!(validate_service_url("tmdb", "http://api.themoviedb.org/3").is_err());

    assert!(is_valid_canonical_posix_root("/movies"));
    assert!(is_valid_canonical_posix_root("/data/media/movies"));
    assert!(!is_valid_canonical_posix_root("/"));
    assert!(!is_valid_canonical_posix_root("/movies/"));
    assert!(!is_valid_canonical_posix_root("/movies/../etc"));
    assert!(!is_valid_canonical_posix_root("movies"));

    assert!(parse_json_strict(br#"{"a":1,"b":2}"#).is_ok());
    assert!(parse_json_strict(br#"{"a":1,"a":2}"#).is_err());
    assert!(parse_json_strict(br#"{"nested":{"x":1,"x":2}}"#).is_err());
}

#[test]
fn test_real_policy_snapshot_loads() {
    let snap = load_policy(repo_policy_path()).expect("real policy.json should load cleanly");
    assert!(!snap.version.is_empty());
}

#[test]
fn test_actions_firewall_defaults_and_unlisted() {
    let empty = json!({});
    assert!(is_allowed_in(&empty, "radarr", "reads"));
    assert!(is_allowed_in(&empty, "radarr", "add_movie"));
    assert!(!is_allowed_in(&empty, "radarr", "delete_movie"));
    assert!(!is_allowed_in(&empty, "radarr", "manage_tags"));
    assert!(!is_allowed_in(&empty, "sonarr", "delete_series"));
    assert!(is_allowed_in(&empty, "tautulli", "info"));

    assert_eq!(
        classify_request("/radarr/api/v3/movie/42", "DELETE", ""),
        (Some("radarr"), Some("delete_movie"))
    );
    assert_eq!(
        classify_request("/radarr/api/v3/system/backup", "GET", ""),
        (Some("radarr"), None)
    );
    // Unlisted endpoints ALWAYS notify
    assert!(should_notify_denied_in(&empty, "/radarr/api/v3/system/backup", "GET", ""));
    // RefreshMonitoredDownloads defaults notify=false
    assert!(!should_notify_denied_in(
        &empty,
        "/radarr/api/v3/command",
        "POST",
        "RefreshMonitoredDownloads"
    ));

    assert_eq!(route_template("/radarr/api/v3/movie/42"), "/api/v3/movie/{id}");
    assert_eq!(
        extract_arr_target("/radarr/api/v3/movie/42", ""),
        (Some("radarr"), Some("movie"), Some(42))
    );
}

#[test]
fn test_settings_store_fail_closed_and_secrets() {
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("settings.json");
    let store = SettingsStore::open(&p).unwrap();
    store
        .update(&json!({
            "services": {
                "radarr": {
                    "url": "http://127.0.0.1:7878/api/v3",
                    "backend_key": "a".repeat(32)
                }
            }
        }))
        .unwrap();
    // Blank secret keeps existing
    store
        .update(&json!({
            "services": { "radarr": { "backend_key": "" } }
        }))
        .unwrap();
    assert_eq!(
        store.snapshot()["services"]["radarr"]["backend_key"].as_str(),
        Some("a".repeat(32).as_str())
    );
    let seerr_key = "b".repeat(32);
    let ntfy = "https://ntfy.example/relayarr";
    store
        .update(&json!({
            "gateway": { "seerr_key": seerr_key },
            "notifications": { "ntfy_url": ntfy, "ntfy_topic": "library" }
        }))
        .unwrap();
    store
        .update(&json!({
            "gateway": { "seerr_key": "" },
            "notifications": { "ntfy_url": "  " }
        }))
        .unwrap();
    assert_eq!(store.snapshot()["gateway"]["seerr_key"].as_str(), Some(seerr_key.as_str()));
    assert_eq!(store.snapshot()["notifications"]["ntfy_url"].as_str(), Some(ntfy));
    store
        .update(&json!({
            "gateway": { "seerr_key": null },
            "notifications": { "ntfy_url": null }
        }))
        .unwrap();
    assert_eq!(store.snapshot()["gateway"]["seerr_key"].as_str(), Some(""));
    assert_eq!(store.snapshot()["notifications"]["ntfy_url"].as_str(), Some(""));
    // Corrupt live file recovers from .bak
    fs::write(&p, "{corrupt json").unwrap();
    let recovered = SettingsStore::open(&p).unwrap();
    assert!(recovered.load_error);
    assert_eq!(
        recovered.snapshot()["services"]["radarr"]["url"].as_str(),
        Some("http://127.0.0.1:7878/api/v3")
    );
    // Corrupt both fails closed
    fs::write(p.with_extension("json.bak"), "{also corrupt").unwrap();
    assert!(SettingsStore::open(&p).is_err());
}

#[test]
fn test_rules_engine_and_contexts() {
    let policy = load_policy(repo_policy_path()).unwrap();
    let rule = validate_rule(
        &json!({
            "name": "Top IMDb 4K",
            "priority": 10,
            "enabled": true,
            "conditions": [
                { "field": "imdb_rating", "op": "gte", "value": 8.0 },
                { "field": "genre", "op": "contains_any", "value": ["Sci-Fi", "Action"] }
            ],
            "action": { "profile_id": 5, "profile_name": "Ultra-HD" }
        }),
        "radarr",
        None,
    )
    .unwrap();

    let meta = json!({
        "id": 27205,
        "title": "Inception",
        "release_date": "2010-07-16",
        "vote_average": 8.4,
        "vote_count": 35000,
        "imdb_rating": 8.8,
        "imdb_votes": 2500000,
        "runtime": 148,
        "genres": [{"id": 28, "name": "Action"}, {"id": 878, "name": "Science Fiction"}],
        "adult": false
    });
    let ctx = radarr_context(&meta, &policy);
    let (hit, trace) = evaluate(&ctx, &[rule], "radarr");
    assert!(hit.is_some());
    assert_eq!(hit.unwrap()["action"]["profile_id"], json!(5));
    assert_eq!(trace.len(), 1);
    assert_eq!(trace[0]["matched"], json!(true));

    let s_ctx = sonarr_context(
        &json!({
            "tvdbId": 81189,
            "tvMazeId": 169,
            "tvRageId": 18164,
            "imdbId": "tt0903747",
            "tmdbId": 1396,
            "title": "Breaking Bad",
            "year": 2008,
            "ratings": { "value": 9.5, "votes": 2000000 },
            "genres": ["Drama", "Crime"],
            "network": "AMC",
            "seasons": [{"seasonNumber": 1}, {"seasonNumber": 2}]
        }),
        &[1],
        Some(4),
    );
    assert_eq!(s_ctx["tvdb_id"], json!(81189));
    assert_eq!(s_ctx["tvmaze_id"], json!(169));
    assert_eq!(s_ctx["tvrage_id"], json!(18164));
    assert_eq!(s_ctx["imdb_id"], json!("tt0903747"));
    assert_eq!(s_ctx["tmdb_id"], json!(1396));
    assert_eq!(s_ctx["imdb_rating"], json!(9.5));
    assert_eq!(s_ctx["imdb_votes"], json!(2000000));
    assert!(s_ctx["rating"].is_null());
    assert_eq!(s_ctx["monitored_seasons_count"], json!(1));

    let split = sonarr_context(
        &json!({
            "tvdbId": 81189,
            "tvRageId": 0,
            "title": "Breaking Bad",
            "year": 2008,
            "ratings": {
                "imdb": { "value": 9.5, "votes": 2000000 },
                "tmdb": { "value": 8.9, "votes": 14000 }
            }
        }),
        &[],
        None,
    );
    assert_eq!(split["imdb_rating"], json!(9.5));
    assert_eq!(split["rating"], json!(8.9));
    assert_eq!(split["votes"], json!(14000));
    assert!(split["tvrage_id"].is_null());

    let dir = TempDir::new().unwrap();
    let rs = RulesStore::open(dir.path().join("rules.json"));
    assert!(rs.all().unwrap().is_empty());
}

#[test]
fn test_radarr_lookup_supplies_imdb_and_tmdb_scores() {
    let policy = load_policy(repo_policy_path()).unwrap();
    let meta = movie_lookup_to_metadata(&json!({
        "tmdbId": 550,
        "imdbId": "tt0137523",
        "title": "Fight Club",
        "year": 1999,
        "runtime": 139,
        "inCinemas": "1999-10-15T00:00:00Z",
        "genres": ["Drama", "Thriller"],
        "studio": "Fox 2000 Pictures",
        "popularity": 42.5,
        "originalLanguage": { "id": 1, "name": "English" },
        "collection": { "title": "Fight Club Collection", "tmdbId": 424 },
        "ratings": {
            "imdb": { "value": 8.8, "votes": 2691383 },
            "tmdb": { "value": 8.4, "votes": 33599 },
            "trakt": { "value": 8.68772, "votes": 45684 },
            "metacritic": { "value": 67, "votes": 0 },
            "rottenTomatoes": { "value": 81, "votes": 0 }
        },
        "credits": [
            { "personName": "David Fincher", "job": "Director", "type": "crew" },
            { "personName": "Brad Pitt", "character": "Tyler Durden", "type": "cast" }
        ]
    }));
    let ctx = radarr_context(&meta, &policy);
    assert_eq!(ctx["tmdb_id"], json!(550));
    assert_eq!(ctx["imdb_id"], json!("tt0137523"));
    assert_eq!(ctx["title"], json!("Fight Club"));
    assert_eq!(ctx["year"], json!(1999));
    assert_eq!(ctx["imdb_rating"], json!(8.8));
    assert_eq!(ctx["imdb_votes"], json!(2691383));
    assert_eq!(ctx["rating"], json!(8.4));
    assert_eq!(ctx["votes"], json!(33599));
    assert_eq!(ctx["trakt_rating"], json!(8.68772));
    assert_eq!(ctx["trakt_votes"], json!(45684));
    assert_eq!(ctx["metacritic"], json!(67));
    assert_eq!(ctx["rotten_tomatoes"], json!(81));
    assert_eq!(ctx["runtime"], json!(139));
    assert_eq!(ctx["popularity"], json!(42.5));
    assert_eq!(ctx["original_language"], json!("English"));
    assert_eq!(ctx["genre"], json!(["Drama", "Thriller"]));
    assert_eq!(ctx["studio"], json!(["Fox 2000 Pictures"]));
    assert_eq!(ctx["collection_id"], json!(424));
    assert_eq!(ctx["director"], json!(["David Fincher"]));
    assert_eq!(ctx["cast"], json!(["Brad Pitt"]));
    assert_eq!(ctx["release_age_days"].as_i64().unwrap() > 180, true);

    let missing = movie_lookup_to_metadata(&json!({
        "tmdbId": 1,
        "ratings": {
            "tmdb": { "value": 0, "votes": 0 },
            "rottenTomatoes": { "value": 0, "votes": 0 }
        }
    }));
    let empty = radarr_context(&missing, &policy);
    assert!(empty["rating"].is_null());
    assert!(empty["votes"].is_null());
    assert!(empty["rotten_tomatoes"].is_null());
}

#[test]
fn test_audit_and_journal_and_api_keys() {
    let dir = TempDir::new().unwrap();

    let audit = AuditLog::open(dir.path().join("audit.db")).unwrap();
    audit.record(
        "success",
        "command",
        "POST",
        "radarr",
        "secret",
        "cmd:RefreshMonitoredDownloads",
        200,
        AuditMeta::default(),
    );
    audit.record(
        "success",
        "movie",
        "POST",
        "radarr",
        "secret",
        "tmdb:550",
        201,
        AuditMeta {
            title: Some("Fight Club".into()),
            tmdb_id: Some(550),
            rule_id: Some("r1".into()),
            rule_name: Some("Top IMDb".into()),
            profile_submitted: Some("HD-1080p".into()),
            profile_applied: Some("Ultra-HD".into()),
            upgraded: Some(true),
            ..Default::default()
        },
    );
    let counts = audit.counts();
    assert_eq!(counts.get("poll").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(counts.get("success").and_then(|v| v.as_i64()), Some(1));
    let summ = audit.summary(7);
    assert_eq!(summ["total"], json!(1));
    assert_eq!(summ["upgraded"], json!(1));
    assert_eq!(summ["kept"], json!(0));
    let rows = audit.query(&AuditQuery {
        kind: Some("success".into()),
        limit: 10,
        ..Default::default()
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["title"], json!("Fight Club"));
    let wrapped = audit.query(&AuditQuery {
        limit: 10,
        offset: usize::MAX,
        ..Default::default()
    });
    assert!(wrapped.is_empty(), "a huge offset must not wrap into a negative OFFSET");
    assert_eq!(
        humanize_reason("denied", "/api/v3/movie/{id}", "DELETE", "radarr", "DELETE blocked on movie #42 (status 403)", 403),
        "Blocked DELETE /api/v3/movie/{id} (movie #42) by gateway policy (403)"
    );

    let journal = Journal::open(dir.path().join("radarr.db")).unwrap();
    assert!(journal.begin("k1", "tmdb:550").unwrap().is_none());
    assert!(matches!(
        journal.begin("k2", "tmdb:550"),
        Err(JournalError::OutcomeUnknown)
    ));
    journal.complete("k1", 201, &json!({"id": 1})).unwrap();
    let replayed = journal.begin("k1", "tmdb:550").unwrap();
    assert_eq!(replayed, Some((201, json!({"id": 1}))));

    let keys = ApiKeyStore::open(dir.path().join("api-keys.json"));
    let (rec, plain) = keys.create("Claude", "read").unwrap();
    assert!(plain.starts_with("rly_"));
    assert!(keys.find_by_hash(&rec.key_hash).is_some());
    assert!(keys.revoke(&rec.id).unwrap());
    assert!(keys.find_by_hash(&rec.key_hash).is_none());
}

#[tokio::test]
async fn test_end_to_end_gateway_admin_adapters_and_mcp() {
    // 1. Spin up 3 separate mock servers on /api/v3 and /api/v2 (matching strict URL path validation)
    let radarr_mock = Router::new()
        .route(
            "/api/v3/system/status",
            get(|| async { Json(json!({"version": "5.14.0", "urlBase": "/radarr"})) }),
        )
        .route(
            "/api/v3/qualityprofile",
            get(|| async {
                Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 5, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/qualityProfile",
            get(|| async {
                Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 5, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/rootfolder",
            get(|| async { Json(json!([{"path": "/movies", "accessible": true, "freeSpace": 1000000}])) }),
        )
        .route(
            "/api/v3/movie",
            get(|| async { Json(json!([])) }).post(|Json(body): Json<Value>| async move {
                let mut out = body.clone();
                out["id"] = json!(99);
                (StatusCode::CREATED, Json(out))
            }),
        )
        .route(
            "/api/v3/movie/lookup",
            get(|| async {
                Json(json!([{
                    "tmdbId": 550,
                    "title": "Fight Club",
                    "year": 1999,
                    "ratings": { "imdb": { "value": 8.8, "votes": 2300000 } }
                }]))
            }),
        )
        .route(
            "/api/v3/movie/99",
            any(|| async { Json(json!({"deleted": true})) }),
        );

    let sonarr_mock = Router::new()
        .route(
            "/api/v3/system/status",
            get(|| async { Json(json!({"version": "4.0.9"})) }),
        )
        .route(
            "/api/v3/qualityProfile",
            get(|| async {
                Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 6, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/qualityprofile",
            get(|| async {
                Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 6, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/series",
            get(|| async { Json(json!([])) }).post(|Json(body): Json<Value>| async move {
                let mut out = body.clone();
                out["id"] = json!(77);
                out["path"] = json!("/tv/Breaking Bad");
                (StatusCode::CREATED, Json(out))
            }),
        )
        .route(
            "/api/v3/series/77",
            get(|| async {
                Json(json!({
                    "id": 77,
                    "tvdbId": 81189,
                    "tmdbId": 1396,
                    "title": "Breaking Bad",
                    "titleSlug": "breaking-bad",
                    "qualityProfileId": 6,
                    "path": "/tv/Breaking Bad",
                    "rootFolderPath": "/tv",
                    "monitored": true,
                    "seasons": [{"seasonNumber": 1, "monitored": true}]
                }))
            }),
        )
        .route(
            "/api/v3/series/lookup",
            get(|| async {
                Json(json!([{
                    "tvdbId": 81189,
                    "tmdbId": 1396,
                    "title": "Breaking Bad",
                    "titleSlug": "breaking-bad",
                    "year": 2008,
                    "seriesType": "standard",
                    "images": [],
                    "genres": ["Drama", "Crime"],
                    "network": "AMC",
                    "ratings": { "value": 9.5, "votes": 2000000 },
                    "seasons": [{"seasonNumber": 1, "monitored": false}]
                }]))
            }),
        )
        .route(
            "/api/v3/command",
            post(|| async { Json(json!({"id": 7, "name": "RefreshMonitoredDownloads"})) }),
        );

    let tautulli_mock = Router::new().route(
        "/api/v2",
        get(|| async {
            Json(json!({
                "response": {
                    "result": "success",
                    "data": { "tautulli_version": "2.14.5", "extra_secret": "stripped" }
                }
            }))
        }),
    );

    let r_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(r_listener, radarr_mock).await;
    });

    let s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s_addr = s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(s_listener, sonarr_mock).await;
    });

    let t_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let t_addr = t_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(t_listener, tautulli_mock).await;
    });

    let dir = TempDir::new().unwrap();
    let admin_key = "A".repeat(40);
    let r_caller = "R".repeat(36);
    let r_backend = "r".repeat(36);
    let s_caller = "S".repeat(36);
    let s_backend = "s".repeat(36);
    let t_caller = "T".repeat(36);
    let t_backend = "t".repeat(36);

    let mut env = HashMap::new();
    env.insert("RELAYARR_STATE_DIR".into(), dir.path().to_string_lossy().to_string());
    env.insert("RADARR_URL".into(), format!("http://{r_addr}/api/v3"));
    env.insert("SONARR_URL".into(), format!("http://{s_addr}/api/v3"));
    env.insert("TAUTULLI_URL".into(), format!("http://{t_addr}/api/v2"));
    env.insert("RADARR_CALLER_KEY_FILE".into(), write_secret(&dir, "r-caller", &r_caller));
    env.insert("RADARR_KEY_FILE".into(), write_secret(&dir, "r-backend", &r_backend));
    env.insert("SONARR_CALLER_KEY_FILE".into(), write_secret(&dir, "s-caller", &s_caller));
    env.insert("SONARR_KEY_FILE".into(), write_secret(&dir, "s-backend", &s_backend));
    env.insert("TAUTULLI_CALLER_KEY_FILE".into(), write_secret(&dir, "t-caller", &t_caller));
    env.insert("TAUTULLI_KEY_FILE".into(), write_secret(&dir, "t-backend", &t_backend));
    env.insert("RELAYARR_ADMIN_KEY_FILE".into(), write_secret(&dir, "admin", &admin_key));
    env.insert("RADARR_ROOT_FOLDERS".into(), r#"["/movies"]"#.into());
    env.insert("SONARR_ROOT_FOLDERS".into(), r#"["/tv"]"#.into());
    env.insert("RADARR_POLICY_FILE".into(), repo_policy_path().to_string_lossy().to_string());

    let state = Arc::new(GatewayState::new(env).expect("gateway state init"));
    let app = build_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Root redirects to /admin/ui/
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);

    // Radarr GET /system/status strips urlBase
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/radarr/api/v3/system/status")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["version"], json!("5.14.0"));
    assert_eq!(body["urlBase"], json!(""));

    // Radarr DELETE /movie/99 blocked by default -> 403 & recorded in audit.db
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/radarr/api/v3/movie/99")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Radarr unlisted endpoint (/system/backup) permanently blocked -> 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/radarr/api/v3/system/backup")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Enable delete_movie live via Admin API -> DELETE /movie/99 now returns 200
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/actions/radarr")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(r#"{"delete_movie":{"enabled":true}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/radarr/api/v3/movie/99")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Tautulli GET get_tautulli_info scrubs extra_secret; POST returns 405
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/tautulli/api/v2?cmd=get_tautulli_info")
                .header("X-Api-Key", &t_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tbody: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(tbody["response"]["data"]["tautulli_version"], json!("2.14.5"));
    assert!(tbody["response"]["data"].get("extra_secret").is_none());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/tautulli/api/v2?cmd=get_tautulli_info")
                .header("X-Api-Key", &t_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Sonarr RefreshMonitoredDownloads succeeds and records as kind=poll
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sonarr/api/v3/command")
                .header("X-Api-Key", &s_caller)
                .body(Body::from(r#"{"name":"RefreshMonitoredDownloads"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Admin API status & rules CRUD + read-only API key enforcement
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sbody: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(crate::version::VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(sbody["version"], json!(crate::version::VERSION));
    assert_eq!(sbody["configured_services"]["radarr"], json!(true));

    // Auto-detected Instance URL defaults to http:// on direct LAN access, https:// when X-Forwarded-Proto: https
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/api/settings")
                .header("Host", "192.168.1.50:8787")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_http: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(set_http["app"]["detected_url"], json!("http://192.168.1.50:8787"));
    assert_eq!(set_http["app"]["effective_url"], json!("http://192.168.1.50:8787"));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/api/settings")
                .header("Host", "relayarr.example.com")
                .header("X-Forwarded-Proto", "https, http")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_https: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    // Without RELAYARR_TRUST_PROXY=true, X-Forwarded-Proto must be ignored.
    assert_eq!(set_https["app"]["detected_url"], json!("http://relayarr.example.com"));
    assert_eq!(set_https["app"]["effective_url"], json!("http://relayarr.example.com"));

    // Create a read-only API key and verify GET works while POST returns 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/api-keys")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(r#"{"name":"ReadOnly","access":"read"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let kbody: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let ro_key = kbody["key"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("Authorization", format!("Bearer {ro_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/rules")
                .header("Authorization", format!("Bearer {ro_key}"))
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Live settings hot-reload via PUT /admin/api/settings
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(r#"{"runtime":{"radarr_timeout":22}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(set_body["reloaded"], json!(true));
    assert_eq!(set_body["settings"]["runtime_effective"]["radarr_timeout"], json!(22.0));

    // Verify MCP tool registry has all 27 tools + live RPC call over HTTP
    assert_eq!(tools_list().len(), 27);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_router = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gw_router).await;
    });
    let mcp_client = McpClient::new(format!("http://{gw_addr}"), admin_key.clone());
    let init_resp = handle_rpc(&mcp_client, &json!({"jsonrpc":"2.0","id":1,"method":"initialize"}), None)
        .await
        .unwrap();
    assert_eq!(init_resp["result"]["serverInfo"]["version"], json!(crate::version::VERSION));

    let call_resp = handle_rpc(
        &mcp_client,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"relayarr_status","arguments":{}}}),
        None,
    )
    .await
    .unwrap();
    assert_eq!(call_resp["result"]["isError"], json!(false));
    assert_eq!(call_resp["result"]["structuredContent"]["version"], json!(crate::version::VERSION));

    // Create a Sonarr rule upgrading IMDb >= 9.0 to profile 6 (Ultra-HD), then POST /sonarr/api/v3/series
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/rules")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(
                    json!({
                        "service": "sonarr",
                        "name": "Prestige TV 4K",
                        "priority": 10,
                        "enabled": true,
                        "conditions": [
                            {"field": "imdb_rating", "op": "gte", "value": 9.0}
                        ],
                        "action": {"profile_id": 6, "profile_name": "Ultra-HD"}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sonarr/api/v3/series")
                .header("X-Api-Key", &s_caller)
                .body(Body::from(
                    json!({
                        "title": "Breaking Bad",
                        "qualityProfileId": 4,
                        "tvdbId": 81189,
                        "rootFolderPath": "/tv",
                        "monitored": true,
                        "seriesType": "standard",
                        "seasonFolder": true,
                        "tags": [],
                        "seasons": [{"seasonNumber": 1, "monitored": true}],
                        "addOptions": {"searchForMissingEpisodes": true}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let added: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(added["qualityProfileId"], json!(6));

    // Verify audit recorded the upgrade accurately
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/audit?kind=success&caller=sonarr")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let abody: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let evs = abody["events"].as_array().unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["title"], json!("Breaking Bad"));
    assert_eq!(evs[0]["profile_submitted"], json!("HD-1080p"));
    assert_eq!(evs[0]["profile_applied"], json!("Ultra-HD"));
    assert_eq!(evs[0]["upgraded"], json!(true));
}

#[tokio::test]
async fn test_first_run_setup_login_rate_limit_and_password_change() {
    let dir = TempDir::new().unwrap();
    let mut env = HashMap::new();
    env.insert("RELAYARR_STATE_DIR".into(), dir.path().to_string_lossy().to_string());
    env.insert("RADARR_POLICY_FILE".into(), repo_policy_path().to_string_lossy().to_string());

    let state = Arc::new(GatewayState::new(env).expect("setup mode init"));
    let app = build_router(Arc::clone(&state));

    // Fresh install detects setup_required=true
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/admin/api/auth/session").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["setup_required"], json!(true));
    assert_eq!(body["authenticated"], json!(false));

    // Complete first-run setup
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/setup")
                .body(Body::from(r#"{"password":"initial-password-123"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get(http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Second setup attempt must be 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/setup")
                .body(Body::from(r#"{"password":"another-password-123"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Session cookie authenticates
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/auth/session")
                .header("Cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["authenticated"], json!(true));

    // Password change bumps epoch and invalidates old cookie
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/password")
                .header("Cookie", &cookie)
                .body(Body::from(
                    r#"{"current_password":"initial-password-123","new_password":"rotated-password-456"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/auth/session")
                .header("Cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["authenticated"], json!(false));

    // 8 failed logins trigger 429 rate limit
    for _ in 0..8 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/auth/login")
                    .body(Body::from(r#"{"password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/login")
                .body(Body::from(r#"{"password":"rotated-password-456"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited.headers().get(http::header::RETRY_AFTER).unwrap().to_str().unwrap(),
        "600"
    );
}

#[test]
fn test_rules_path_is_clean_and_isolated() {
    let dir = TempDir::new().unwrap();
    let policy = repo_policy_path().to_string_lossy().to_string();
    let mut env = HashMap::new();
    env.insert("RELAYARR_STATE_DIR".into(), dir.path().to_string_lossy().to_string());
    env.insert("RADARR_POLICY_FILE".into(), policy);
    env.insert("RELAYARR_RULES_FILE".into(), "rules.json".into());
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("relative rules path should be rejected"),
    };
    assert!(err.contains("Absolute"), "{err}");

    let settings = dir.path().join("settings.json");
    env.insert("RELAYARR_RULES_FILE".into(), settings.to_string_lossy().to_string());
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("rules path aliasing settings should be rejected"),
    };
    assert!(err.contains("isolated"), "{err}");

    let link = dir.path().join("rules-link.json");
    std::os::unix::fs::symlink(&settings, &link).unwrap();
    env.insert("RELAYARR_RULES_FILE".into(), link.to_string_lossy().to_string());
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("symlinked rules path should be rejected"),
    };
    assert!(err.contains("symlink") || err.contains("Absolute"), "{err}");
}

#[test]
fn test_generated_seerr_key_must_persist() {
    let dir = TempDir::new().unwrap();
    let mut env = HashMap::new();
    env.insert("RELAYARR_STATE_DIR".into(), dir.path().to_string_lossy().to_string());
    env.insert("RADARR_POLICY_FILE".into(), repo_policy_path().to_string_lossy().to_string());
    let rt = load_gateway_runtime(&env, None, None).unwrap();
    let saved = fs::read_to_string(dir.path().join("settings.json")).unwrap();
    assert!(saved.contains(&rt.seerr_key));
    assert!(rt.seerr_key.len() >= 32);

    // /proc rejects creating a regular file, including for root, and the
    // startup chmod of the parent cannot undo that.
    env.insert(
        "RELAYARR_SETTINGS_FILE".into(),
        "/proc/1/relayarr-settings.json".into(),
    );
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("unpersisted Seerr key should fail startup"),
    };
    assert!(err.contains("persist generated Seerr caller key"), "{err}");
    let saved = fs::read_to_string(dir.path().join("settings.json")).unwrap();
    assert!(saved.contains(&rt.seerr_key));
}

#[test]
fn test_mcp_admin_key_file_uses_secret_checks() {
    let dir = TempDir::new().unwrap();
    let key = "K".repeat(40);
    let path = write_secret(&dir, "admin-key", &key);
    assert_eq!(admin_key_from_sources(None, Some(&path)).unwrap(), key);
    assert_eq!(
        admin_key_from_sources(Some("inline-admin-key-value-32chars!!"), Some(&path)).unwrap(),
        "inline-admin-key-value-32chars!!"
    );

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let err = admin_key_from_sources(None, Some(&path)).unwrap_err();
    assert!(err.contains("permissions"), "{err}");
    assert!(admin_key_from_sources(None, None).is_err());
}

#[tokio::test]
async fn test_initial_password_and_audit_offset() {
    let dir = TempDir::new().unwrap();
    let admin_key = "A".repeat(40);
    let mut env = HashMap::new();
    env.insert("RELAYARR_STATE_DIR".into(), dir.path().to_string_lossy().to_string());
    env.insert("RADARR_POLICY_FILE".into(), repo_policy_path().to_string_lossy().to_string());
    env.insert("RELAYARR_ADMIN_KEY_FILE".into(), write_secret(&dir, "admin", &admin_key));
    let state = Arc::new(GatewayState::new(env).expect("admin-key gateway"));
    let app = build_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/password")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(r#"{"current_password":"","new_password":"first-password-123"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/login")
                .body(Body::from(r#"{"password":"first-password-123"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/password")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(r#"{"current_password":"","new_password":"second-password-456"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    for raw in ["-1", "1000001", "99999999999999999999"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/api/audit?offset={raw}"))
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "offset {raw}");
    }
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/audit?offset=0")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

fn admin_only_env(dir: &TempDir, admin_port: Option<&str>) -> (HashMap<String, String>, String) {
    let admin_key = "A".repeat(40);
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "RELAYARR_ADMIN_KEY_FILE".into(),
        write_secret(dir, "admin", &admin_key),
    );
    env.insert("RELAY_PORT".into(), "8787".into());
    if let Some(port) = admin_port {
        env.insert("RELAY_ADMIN_PORT".into(), port.to_string());
    }
    (env, admin_key)
}

async fn oneshot_status(app: &Router, uri: &str) -> StatusCode {
    app.clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

async fn read_json(resp: axum::http::Response<Body>) -> Value {
    serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[test]
fn test_parse_listeners_admin_port() {
    let mut env = HashMap::new();
    let plan = super::parse_listeners(&env).unwrap();
    assert!(plan.admin.is_none());
    assert_eq!(plan.data.port(), 8787);

    env.insert("RELAY_ADMIN_PORT".into(), "8787".into());
    assert!(super::parse_listeners(&env).unwrap().admin.is_none());

    env.insert("RELAY_ADMIN_PORT".into(), "".into());
    assert!(super::parse_listeners(&env).unwrap().admin.is_none());

    env.insert("RELAY_ADMIN_PORT".into(), "8790".into());
    let plan = super::parse_listeners(&env).unwrap();
    assert_eq!(plan.admin.unwrap().port(), 8790);
    assert_eq!(plan.admin.unwrap().ip().to_string(), "127.0.0.1");
    assert_eq!(plan.data.port(), 8787);

    env.insert("RELAY_ADMIN_BIND".into(), "0.0.0.0".into());
    let plan = super::parse_listeners(&env).unwrap();
    assert_eq!(plan.admin.unwrap().ip().to_string(), "0.0.0.0");
    assert_eq!(plan.data.ip().to_string(), "127.0.0.1");

    env.insert("RELAY_ADMIN_PORT".into(), "0".into());
    assert!(super::parse_listeners(&env).is_err());
}

#[tokio::test]
async fn test_admin_port_equal_to_data_port_stays_combined() {
    let dir = TempDir::new().unwrap();
    let (env, _) = admin_only_env(&dir, Some("8787"));
    let state = GatewayState::new(env).expect("equal ports");
    assert!(!state.current().runtime.listeners_split);
}

#[tokio::test]
async fn test_single_listener_serves_both_planes() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, None);
    let state = Arc::new(GatewayState::new(env).expect("single listener"));
    assert!(!state.current().runtime.listeners_split);
    let app = build_router(state);

    assert_eq!(oneshot_status(&app, "/healthz").await, StatusCode::NOT_FOUND);
    assert_eq!(
        oneshot_status(&app, "/radarr/api/v3/system/status").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        oneshot_status(&app, "/sonarr/api/v3/system/status").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        oneshot_status(&app, "/tautulli/api/v2").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::NOT_FOUND);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/api/seerr/servers")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("host", "relayarr.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert!(body["error"].is_null());
    assert_eq!(body["target"]["radarr"]["hostname"], json!("relayarr.example.com"));
    assert_eq!(body["target"]["radarr"]["port"], json!(80));
    assert_eq!(body["target"]["radarr"]["urlBase"], json!("/radarr"));
}

#[tokio::test]
async fn test_split_listeners_isolate_planes() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, Some("8790"));
    let state = Arc::new(GatewayState::new(env).expect("split gateway"));
    assert!(state.current().runtime.listeners_split);

    let data = build_data_router(Arc::clone(&state));
    let admin = build_admin_router(state);

    for uri in ["/", "/healthz", "/admin", "/admin/ui/", "/admin/api/status"] {
        assert_eq!(
            oneshot_status(&data, uri).await,
            StatusCode::NOT_FOUND,
            "{uri} on the data plane"
        );
    }
    assert_eq!(
        oneshot_status(&data, "/radarr/api/v3/system/status").await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    for uri in [
        "/healthz",
        "/radarr/api/v3/system/status",
        "/sonarr/api/v3/system/status",
        "/tautulli/api/v2",
    ] {
        assert_eq!(
            oneshot_status(&admin, uri).await,
            StatusCode::NOT_FOUND,
            "{uri} on the admin plane"
        );
    }
    assert_eq!(oneshot_status(&admin, "/").await, StatusCode::FOUND);

    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/seerr/servers")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("host", "relayarr.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert!(body["error"].is_null(), "{body}");
    assert_eq!(body["target"]["radarr"]["hostname"], json!("relayarr.example.com"));
    assert_eq!(body["target"]["radarr"]["port"], json!(8787));
    assert_eq!(body["target"]["radarr"]["useSsl"], json!(false));
    assert_eq!(body["target"]["radarr"]["urlBase"], json!("/radarr"));
    assert_eq!(body["target"]["sonarr"]["urlBase"], json!("/sonarr"));
    assert_eq!(body["target"]["tautulli"]["urlBase"], json!("/tautulli"));

    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"app":{"url":"https://relay.example.com"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{}", read_json(resp).await);

    let resp = admin
        .oneshot(
            Request::builder()
                .uri("/admin/api/seerr/servers")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert!(body["error"].is_null(), "{body}");
    assert_eq!(body["target"]["radarr"]["hostname"], json!("relay.example.com"));
    assert_eq!(body["target"]["radarr"]["port"], json!(8787));
    assert_eq!(body["target"]["radarr"]["useSsl"], json!(true));
    assert_eq!(body["target"]["radarr"]["urlBase"], json!("/radarr"));
}

#[tokio::test]
async fn test_radarr_save_without_roots_stays_visible() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, None);
    let state = Arc::new(GatewayState::new(env).expect("admin gateway"));
    let app = build_admin_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"services":{"radarr":{"url":"http://127.0.0.1:7878/api/v3","backend_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"seerr":{"url":"https://seerr.example.com","api_key":"seerr-admin-key-ok"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{}", read_json(resp).await);
    let active = state.current();
    let radarr = active.runtime.radarr.as_ref().expect("radarr stays configured");
    assert!(radarr.allowed_root_folders.is_empty());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = read_json(resp).await;
    assert_eq!(
        body["services"]["radarr"]["url"],
        json!("http://127.0.0.1:7878/api/v3")
    );
    assert_eq!(body["services"]["radarr"]["key"]["set"], json!(true));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/api/seerr/auto-configure")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"services":["sonarr","tautulli"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = read_json(resp).await;
    assert_eq!(body["results"]["sonarr"]["action"], json!("not_configured"));
    assert_eq!(body["results"]["tautulli"]["action"], json!("not_configured"));
    assert!(body["results"].get("radarr").is_none());

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/api/seerr/auto-configure")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = read_json(resp).await;
    assert_eq!(
        body["error"],
        json!("Set the Application URL so Seerr can be enrolled.")
    );
}

#[tokio::test]
async fn test_mcp_uses_admin_port_and_stays_off_the_data_plane() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, Some("8790"));
    let state = Arc::new(GatewayState::new(env).expect("admin gateway"));
    let admin = build_admin_router(Arc::clone(&state));
    let data = build_data_router(state);

    let off = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(off.status(), StatusCode::NOT_FOUND);

    let saved = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"mcp":{"enabled":true}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(saved.status(), StatusCode::OK, "{}", read_json(saved).await);

    let denied = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let init = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {admin_key}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init.status(), StatusCode::OK);
    let body = read_json(init).await;
    assert_eq!(body["result"]["serverInfo"]["name"], json!("relayarr"));

    let leaked = data
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {admin_key}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(leaked.status(), StatusCode::NOT_FOUND);
}
