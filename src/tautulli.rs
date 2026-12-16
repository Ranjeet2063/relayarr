//! Restricted, read-only Tautulli adapter for native Seerr consumers.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use regex::Regex;
use reqwest::Client;
use serde_json::{json, Map, Value};

use crate::actions::is_allowed_in;
use crate::settings_store::SettingsStore;
use crate::util::{as_strict_i64, build_service_http_client, ct_eq_str, validate_service_url};

#[derive(Clone)]
pub struct TautulliConfig {
    pub upstream_url: String,
    pub caller_key: String,
    pub backend_key: String,
    pub shared_caller_key: String,
    pub request_timeout: f64,
}

pub struct TautulliAdapter {
    pub cfg: TautulliConfig,
    pub settings_store: Option<Arc<SettingsStore>>,
    http_client: Client,
}

fn re_start_page() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:0|[1-9][0-9]*00)$").unwrap())
}

fn re_pos_int() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[1-9][0-9]*$").unwrap())
}

fn re_nonneg_int() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:0|[1-9][0-9]*)$").unwrap())
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn is_valid_nonneg_int_or_str(val: &Value) -> bool {
    if let Some(n) = as_strict_i64(Some(val)) {
        return n >= 0;
    }
    if let Some(s) = val.as_str() {
        return re_nonneg_int().is_match(s);
    }
    false
}

impl TautulliAdapter {
    pub fn new(
        cfg: TautulliConfig,
        settings_store: Option<Arc<SettingsStore>>,
    ) -> Result<Self, String> {
        validate_service_url("tautulli", &cfg.upstream_url)?;
        let valid_key = |k: &str| k.len() >= 32 && k.bytes().all(|b| (33..=126).contains(&b));
        if !valid_key(&cfg.caller_key)
            || !valid_key(&cfg.backend_key)
            || ct_eq_str(&cfg.caller_key, &cfg.backend_key)
        {
            return Err("Distinct long ASCII credentials required".to_string());
        }
        if !cfg.shared_caller_key.is_empty()
            && (cfg.shared_caller_key.len() < 32
                || ct_eq_str(&cfg.shared_caller_key, &cfg.backend_key))
        {
            return Err(
                "Shared caller key must be a long secret distinct from the backend key".to_string(),
            );
        }
        if !cfg.request_timeout.is_finite() || cfg.request_timeout <= 0.0 {
            return Err("A positive finite timeout is required".to_string());
        }
        let http_client = build_service_http_client(&cfg.upstream_url, cfg.request_timeout)?;
        Ok(Self {
            cfg,
            settings_store,
            http_client,
        })
    }

    fn is_action_allowed(&self, action_id: &str) -> bool {
        match &self.settings_store {
            Some(store) => is_allowed_in(&store.actions_snapshot(), "tautulli", action_id),
            None => true,
        }
    }

    pub async fn handle(&self, method: Method, uri: Uri, headers: HeaderMap, body_bytes: Bytes) -> Response {
        let raw_query = uri.query().unwrap_or("");
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(raw_query.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        let mut creds: Vec<String> = Vec::new();
        for hv in headers.get_all("x-api-key") {
            if let Ok(s) = hv.to_str() {
                creds.push(s.to_string());
            }
        }
        for (k, v) in &pairs {
            if k == "apikey" {
                creds.push(v.clone());
            }
        }
        if creds.len() != 1
            || !(ct_eq_str(&creds[0], &self.cfg.caller_key)
                || (!self.cfg.shared_caller_key.is_empty()
                    && ct_eq_str(&creds[0], &self.cfg.shared_caller_key)))
        {
            return json_err(StatusCode::UNAUTHORIZED, "Unauthorized");
        }

        let raw_path = uri.path();
        if !matches!(
            raw_path,
            "/tautulli/api/v2" | "/tautulli/api/v2/" | "/api/v2" | "/api/v2/"
        ) {
            return json_err(StatusCode::NOT_FOUND, "Unsupported path");
        }
        if method != Method::GET {
            return json_err(StatusCode::METHOD_NOT_ALLOWED, "Read-only endpoint");
        }
        if !body_bytes.is_empty() {
            return json_err(StatusCode::BAD_REQUEST, "Bodies are forbidden");
        }

        let mut seen = HashSet::new();
        let mut params = HashMap::new();
        for (k, v) in pairs {
            if !seen.insert(k.clone()) {
                return json_err(StatusCode::BAD_REQUEST, "Duplicate query arguments");
            }
            if k != "apikey" {
                params.insert(k, v);
            }
        }

        let command = params.get("cmd").map(String::as_str).unwrap_or("");
        match command {
            "get_tautulli_info" => {
                if !self.is_action_allowed("info") {
                    return json_err(StatusCode::FORBIDDEN, "Action disabled by policy");
                }
            }
            "get_item_watch_time_stats" | "get_item_user_stats" => {
                if !self.is_action_allowed("item_watch_stats") {
                    return json_err(StatusCode::FORBIDDEN, "Action disabled by policy");
                }
            }
            "get_user_watch_time_stats" => {
                if !self.is_action_allowed("user_watch_stats") {
                    return json_err(StatusCode::FORBIDDEN, "Action disabled by policy");
                }
            }
            "get_history" => {
                if !self.is_action_allowed("watch_history") {
                    return json_err(StatusCode::FORBIDDEN, "Action disabled by policy");
                }
            }
            _ => {}
        }

        let expected: Option<&[(&str, Option<&str>)]> = match command {
            "get_tautulli_info" => Some(&[]),
            "get_item_watch_time_stats" | "get_item_user_stats" => {
                Some(&[("rating_key", None), ("grouping", Some("1"))])
            }
            "get_user_watch_time_stats" => Some(&[
                ("user_id", None),
                ("query_days", Some("0")),
                ("grouping", Some("1")),
            ]),
            "get_history" => Some(&[
                ("grouping", Some("1")),
                ("order_column", Some("date")),
                ("order_dir", Some("desc")),
                ("user_id", None),
                ("media_type", Some("movie,episode")),
                ("length", Some("100")),
                ("start", None),
            ]),
            _ => None,
        };

        let mut valid = false;
        if let Some(exp_fields) = expected {
            if params.len() == exp_fields.len() + 1 && params.contains_key("cmd") {
                valid = exp_fields.iter().all(|(k, exact)| {
                    let Some(actual) = params.get(*k) else {
                        return false;
                    };
                    match exact {
                        Some(ex) => actual == ex,
                        None if *k == "start" => re_start_page().is_match(actual),
                        None => re_pos_int().is_match(actual),
                    }
                });
            }
        }
        if !valid {
            return json_err(StatusCode::FORBIDDEN, "Unsupported command arguments");
        }

        let req_fut = self
            .http_client
            .get(&self.cfg.upstream_url)
            .query(&params)
            .header("X-Api-Key", &self.cfg.backend_key)
            .send();

        let Ok(Ok(resp)) = tokio::time::timeout(
            Duration::from_secs_f64(self.cfg.request_timeout.max(0.1)),
            req_fut,
        )
        .await
        else {
            return json_err(StatusCode::BAD_GATEWAY, "Tautulli unavailable");
        };

        if resp.status().as_u16() != 200 {
            return json_err(StatusCode::BAD_GATEWAY, "Tautulli unavailable");
        }
        let Ok(body) = resp.json::<Value>().await else {
            return json_err(StatusCode::BAD_GATEWAY, "Tautulli unavailable");
        };
        let Some(envelope) = body.get("response").and_then(|v| v.as_object()) else {
            return json_err(StatusCode::BAD_GATEWAY, "Tautulli unavailable");
        };
        if envelope.get("result").and_then(|v| v.as_str()) != Some("success") {
            return json_err(StatusCode::BAD_GATEWAY, "Tautulli unavailable");
        }
        let Some(data) = envelope.get("data") else {
            return json_err(StatusCode::BAD_GATEWAY, "Tautulli unavailable");
        };

        let clean = match Self::sanitize_response(command, data) {
            Some(c) => c,
            None => return json_err(StatusCode::BAD_GATEWAY, "Tautulli unavailable"),
        };

        Json(json!({
            "response": {
                "result": "success",
                "data": clean,
            }
        }))
        .into_response()
    }

    fn sanitize_response(command: &str, data: &Value) -> Option<Value> {
        if command == "get_tautulli_info" {
            let ver = data.get("tautulli_version")?.as_str()?;
            return Some(json!({ "tautulli_version": ver }));
        }
        if command == "get_history" {
            let dobj = data.as_object()?;
            let arr = dobj.get("data")?.as_array()?;
            let mut clean = Map::new();
            for k in ["recordsTotal", "recordsFiltered", "draw"] {
                if let Some(v) = dobj.get(k) {
                    let n = as_strict_i64(Some(v))?;
                    if n < 0 {
                        return None;
                    }
                    clean.insert(k.to_string(), json!(n));
                }
            }
            const FIELDS: &[&str] = &[
                "media_type",
                "rating_key",
                "parent_rating_key",
                "grandparent_rating_key",
            ];
            let mut clean_rows = Vec::with_capacity(arr.len());
            for row in arr {
                let robj = row.as_object()?;
                let mut crow = Map::new();
                for &f in FIELDS {
                    let v = robj.get(f)?;
                    if f == "media_type" {
                        if !matches!(v.as_str(), Some("movie" | "episode")) {
                            return None;
                        }
                    } else if f != "rating_key" && (v.is_null() || v.as_str() == Some("")) {
                        // optional parent/grandparent keys may be null or empty string
                    } else if !is_valid_nonneg_int_or_str(v) {
                        return None;
                    }
                    crow.insert(f.to_string(), v.clone());
                }
                clean_rows.push(Value::Object(crow));
            }
            clean.insert("data".to_string(), Value::Array(clean_rows));
            return Some(Value::Object(clean));
        }

        let arr = data.as_array()?;
        let fields: &[&str] = match command {
            "get_item_watch_time_stats" => &["query_days", "total_plays"],
            "get_item_user_stats" => &["user_id"],
            "get_user_watch_time_stats" => &["total_plays"],
            _ => return None,
        };
        let mut out = Vec::with_capacity(arr.len());
        for row in arr {
            let robj = row.as_object()?;
            let mut crow = Map::new();
            for &f in fields {
                let v = robj.get(f)?;
                if !is_valid_nonneg_int_or_str(v) {
                    return None;
                }
                crow.insert(f.to_string(), v.clone());
            }
            out.push(Value::Object(crow));
        }
        Some(Value::Array(out))
    }
}
