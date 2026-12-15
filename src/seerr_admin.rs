//! Minimal Seerr Admin API client for server status, auto-configure, and audit enrichment.

use std::collections::HashMap;
use std::sync::OnceLock;

use chrono::DateTime;
use regex::Regex;
use reqwest::Method;
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::metadata::build_http_client;

#[derive(Debug)]
pub struct SeerrApiError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for SeerrApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub struct SeerrAdminClient {
    base_url: String,
    api_key: String,
    timeout_secs: f64,
    cookies: Mutex<HashMap<String, String>>,
}

impl SeerrAdminClient {
    pub fn new(base_url: &str, api_key: &str, timeout_secs: f64) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            timeout_secs,
            cookies: Mutex::new(HashMap::new()),
        }
    }

    async fn raw(&self, method: Method, path: &str, body: Option<&Value>, write: bool) -> Result<reqwest::Response, SeerrApiError> {
        let client = build_http_client(self.timeout_secs);
        let url = format!("{}{}", self.base_url, path);
        let mut req = client.request(method, &url).header("x-api-key", &self.api_key);
        {
            let cookies = self.cookies.lock().await;
            if write {
                if let Some(tok) = cookies.get("XSRF-TOKEN") {
                    req = req.header("x-xsrf-token", tok);
                }
            }
            if !cookies.is_empty() {
                let header_val = cookies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                req = req.header(http::header::COOKIE, header_val);
            }
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|e| SeerrApiError {
            status: 503,
            message: format!("Seerr request failed: {e}"),
        })?;
        // Capture Set-Cookie headers
        {
            let mut cookies = self.cookies.lock().await;
            for val in resp.headers().get_all(http::header::SET_COOKIE) {
                if let Ok(s) = val.to_str() {
                    if let Some(pair) = s.split(';').next() {
                        if let Some((k, v)) = pair.split_once('=') {
                            let k = k.trim();
                            let v = v.trim();
                            if !k.is_empty() && !v.is_empty() {
                                cookies.insert(k.to_string(), v.to_string());
                            }
                        }
                    }
                }
            }
        }
        Ok(resp)
    }

    async fn prime_csrf(&self) {
        if self.cookies.lock().await.contains_key("XSRF-TOKEN") {
            return;
        }
        let _ = self.raw(Method::GET, "/api/v1/settings/public", None, false).await;
    }

    async fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value, SeerrApiError> {
        let write = method != Method::GET;
        if write {
            self.prime_csrf().await;
        }
        let m_str = method.as_str().to_string();
        let resp = self.raw(method, path, body, write).await?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status >= 400 {
            let mut detail = if let Ok(v) = serde_json::from_str::<Value>(&text) {
                v.get("message")
                    .or_else(|| v.get("error"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string()
            } else {
                text.chars().take(150).collect()
            };
            if !self.api_key.is_empty() {
                detail = detail.replace(&self.api_key, "***");
            }
            detail = detail.chars().take(200).collect();
            let suffix = if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            };
            return Err(SeerrApiError {
                status,
                message: format!("Seerr API {m_str} {path} failed: HTTP {status}{suffix}"),
            });
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({})))
    }

    pub async fn list_radarr(&self) -> Result<Value, SeerrApiError> {
        self.request(Method::GET, "/api/v1/settings/radarr", None).await
    }

    pub async fn list_sonarr(&self) -> Result<Value, SeerrApiError> {
        self.request(Method::GET, "/api/v1/settings/sonarr", None).await
    }

    pub async fn get_tautulli(&self) -> Result<Value, SeerrApiError> {
        self.request(Method::GET, "/api/v1/settings/tautulli", None).await
    }

    pub async fn list_requests(&self, take: usize) -> Result<Vec<Value>, SeerrApiError> {
        let data = self
            .request(
                Method::GET,
                &format!("/api/v1/request?take={take}&skip=0&sort=added&filter=all"),
                None,
            )
            .await?;
        Ok(data
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default())
    }

    pub async fn test_radarr(&self, target: &Value) -> Result<Value, SeerrApiError> {
        self.request(Method::POST, "/api/v1/settings/radarr/test", Some(target))
            .await
    }

    pub async fn test_sonarr(&self, target: &Value) -> Result<Value, SeerrApiError> {
        self.request(Method::POST, "/api/v1/settings/sonarr/test", Some(target))
            .await
    }

    pub async fn create_radarr(&self, body: &Value) -> Result<Value, SeerrApiError> {
        self.request(Method::POST, "/api/v1/settings/radarr", Some(body))
            .await
    }

    pub async fn update_radarr(&self, entry_id: i64, body: &Value) -> Result<Value, SeerrApiError> {
        self.request(
            Method::PUT,
            &format!("/api/v1/settings/radarr/{entry_id}"),
            Some(body),
        )
        .await
    }

    pub async fn create_sonarr(&self, body: &Value) -> Result<Value, SeerrApiError> {
        self.request(Method::POST, "/api/v1/settings/sonarr", Some(body))
            .await
    }

    pub async fn update_sonarr(&self, entry_id: i64, body: &Value) -> Result<Value, SeerrApiError> {
        self.request(
            Method::PUT,
            &format!("/api/v1/settings/sonarr/{entry_id}"),
            Some(body),
        )
        .await
    }

    pub async fn update_tautulli(&self, body: &Value) -> Result<Value, SeerrApiError> {
        self.request(Method::POST, "/api/v1/settings/tautulli", Some(body))
            .await
    }
}

fn re_tmdb_upper() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"TMDB (\d+)").unwrap())
}

fn re_tvdb_upper() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"TVDB (\d+)").unwrap())
}

fn request_epoch(val: Option<&Value>) -> Option<f64> {
    let s = val?.as_str()?;
    let dt = DateTime::parse_from_rfc3339(s).ok()?;
    Some(dt.timestamp() as f64 + dt.timestamp_subsec_nanos() as f64 / 1e9)
}

pub fn match_seerr_request<'a>(event: &Value, requests: &'a [Value]) -> Option<&'a Value> {
    let caller = event.get("caller").and_then(|v| v.as_str()).unwrap_or("");
    let media_type = match caller {
        "radarr" => "movie",
        "sonarr" => "tv",
        _ => return None,
    };
    let reason = event.get("reason").and_then(|v| v.as_str()).unwrap_or("");
    let mut tmdb_id = event.get("tmdb_id").and_then(|v| v.as_i64());
    let mut tvdb_id = event.get("tvdb_id").and_then(|v| v.as_i64());
    if tmdb_id.is_none() {
        tmdb_id = re_tmdb_upper()
            .captures(reason)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<i64>().ok());
    }
    if tvdb_id.is_none() {
        tvdb_id = re_tvdb_upper()
            .captures(reason)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<i64>().ok());
    }
    if tmdb_id.is_none() && tvdb_id.is_none() {
        return None;
    }
    let ts = event.get("ts").and_then(|v| v.as_f64())?;
    let mut best: Option<&Value> = None;
    let mut best_ts: Option<f64> = None;
    for req in requests {
        let Some(media) = req.get("media").and_then(|v| v.as_object()) else {
            continue;
        };
        if let Some(mt) = media.get("mediaType").and_then(|v| v.as_str()) {
            if mt != media_type {
                continue;
            }
        }
        let tmdb_match = tmdb_id.is_some_and(|id| media.get("tmdbId").and_then(|v| v.as_i64()) == Some(id));
        let tvdb_match = tvdb_id.is_some_and(|id| media.get("tvdbId").and_then(|v| v.as_i64()) == Some(id));
        if !tmdb_match && !tvdb_match {
            continue;
        }
        let Some(created) = request_epoch(req.get("createdAt")) else {
            continue;
        };
        if created > ts + 300.0 {
            continue;
        }
        if best_ts.is_none_or(|bt| created > bt) {
            best = Some(req);
            best_ts = Some(created);
        }
    }
    best
}
