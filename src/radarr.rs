//! Fail-closed Radarr API security firewall & selective quality-upgrade adapter.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use regex::Regex;
use reqwest::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::actions::is_allowed_in;
use crate::audit::{AuditLog, AuditMeta};
use crate::journal::{Journal, JournalError};
use crate::metadata::MetadataClassifier;
use crate::notify::Notifier;
use crate::settings_store::SettingsStore;
use crate::util::{
    as_pos_i64, canonical_json, ct_eq_str, is_valid_canonical_posix_root, parse_json_strict,
};

#[derive(Clone)]
pub struct RadarrConfig {
    pub upstream_url: String,
    pub caller_key: String,
    pub backend_key: String,
    pub shared_caller_key: String,
    pub state_path: PathBuf,
    pub upstream_host: Option<String>,
    pub request_timeout: f64,
    pub max_body_bytes: usize,
    pub allowed_root_folders: Vec<String>,
    pub allowed_tag_ids: Vec<i64>,
    pub minimum_availability: String,
}

pub struct RadarrAdapter {
    pub cfg: RadarrConfig,
    pub classifier: MetadataClassifier,
    pub journal: Journal,
    pub settings_store: Option<Arc<SettingsStore>>,
    pub audit: Option<Arc<AuditLog>>,
    pub notifier: Option<Arc<Notifier>>,
    mutation_lock: Mutex<()>,
    http_client: Client,
}

fn re_movie_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^movie/[1-9][0-9]*$").unwrap())
}

fn re_tag_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^tag/[1-9][0-9]*$").unwrap())
}

fn re_term_tmdb() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^tmdb:[1-9][0-9]*$").unwrap())
}

fn re_pos_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[1-9][0-9]{0,9}$").unwrap())
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

/// Seerr's Radarr client expresses its search toggle as `searchNow`, while the
/// Radarr API expects `addOptions.searchForMovie`. Normalize that one field
/// before applying the normal strict request validation.
fn normalize_seerr_search_now(body: &mut Value) -> bool {
    let Some(object) = body.as_object_mut() else {
        return false;
    };
    let Some(search_now) = object.remove("searchNow") else {
        return true;
    };
    if object.contains_key("addOptions") {
        return false;
    }
    let Some(search_now) = search_now.as_bool() else {
        return false;
    };
    object.insert("addOptions".into(), json!({ "searchForMovie": search_now }));
    true
}

fn parent_posix(path: &str) -> String {
    match path.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((p, _)) => p.to_string(),
        None => String::new(),
    }
}

impl RadarrAdapter {
    pub fn new(
        cfg: RadarrConfig,
        classifier: MetadataClassifier,
        settings_store: Option<Arc<SettingsStore>>,
        audit: Option<Arc<AuditLog>>,
        notifier: Option<Arc<Notifier>>,
    ) -> Result<Self, String> {
        if cfg.caller_key.len() < 32
            || cfg.backend_key.len() < 32
            || ct_eq_str(&cfg.caller_key, &cfg.backend_key)
        {
            return Err("Caller and backend credentials must be distinct, long secrets".to_string());
        }
        if !cfg.shared_caller_key.is_empty()
            && (cfg.shared_caller_key.len() < 32
                || ct_eq_str(&cfg.shared_caller_key, &cfg.backend_key))
        {
            return Err(
                "Shared caller key must be a long secret distinct from the backend key".to_string(),
            );
        }
        if cfg
            .allowed_root_folders
            .iter()
            .any(|p| !is_valid_canonical_posix_root(p))
        {
            return Err("Explicit canonical root folders required".to_string());
        }
        if cfg.allowed_tag_ids.iter().any(|&t| t <= 0) {
            return Err("Positive tag IDs required".to_string());
        }
        if !matches!(
            cfg.minimum_availability.as_str(),
            "announced" | "inCinemas" | "released"
        ) {
            return Err("Unsupported minimum availability".to_string());
        }
        let journal = Journal::open(&cfg.state_path).map_err(|e| e.to_string())?;
        let http_client = crate::util::build_service_http_client(&cfg.upstream_url, cfg.request_timeout)?;
        Ok(Self {
            cfg,
            classifier,
            journal,
            settings_store,
            audit,
            notifier,
            mutation_lock: Mutex::new(()),
            http_client,
        })
    }

    fn is_action_allowed(&self, action_id: &str) -> bool {
        match &self.settings_store {
            Some(store) => is_allowed_in(&store.actions_snapshot(), "radarr", action_id),
            None => true,
        }
    }

    fn record_success(
        &self,
        route: &str,
        method: &str,
        subject: &str,
        presented_key: &str,
        status: u16,
        meta: AuditMeta,
    ) {
        if let Some(ref audit) = self.audit {
            audit.record("success", route, method, "radarr", presented_key, subject, status, meta.clone());
        }
        if meta.upgraded == Some(true) {
            if let Some(ref notifier) = self.notifier {
                let title = meta.title.as_deref().unwrap_or(subject);
                let prof = meta.profile_applied.as_deref().unwrap_or("upgraded profile");
                let rname = meta.rule_name.as_deref().unwrap_or("rule");
                let msg = format!(
                    "Radarr request upgraded to {prof} by rule '{rname}' (submitted: {}).",
                    meta.profile_submitted.as_deref().unwrap_or("default")
                );
                notifier.notify_event(
                    "upgraded",
                    "upgraded",
                    &format!("[Relayarr] Upgraded {title} -> {prof}"),
                    &msg,
                    true,
                );
            }
        }
    }

    fn upstream_request(&self, method: reqwest::Method, route: &str) -> reqwest::RequestBuilder {
        let url = format!("{}/{}", self.cfg.upstream_url.trim_end_matches('/'), route);
        let mut req = self
            .http_client
            .request(method, &url)
            .header("X-Api-Key", &self.cfg.backend_key);
        if let Some(ref host) = self.cfg.upstream_host {
            req = req.header("Host", host);
        }
        req
    }

    pub async fn handle(&self, method: Method, uri: Uri, headers: HeaderMap, body_bytes: Bytes) -> Response {
        // 1. Credential extraction: exactly 1 credential across X-Api-Key + apikey query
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
        let presented_key = creds.remove(0);

        // 2. Raw path hardening
        let raw_path = uri.path();
        let sub_path = raw_path.strip_prefix("/radarr").unwrap_or(raw_path);
        if raw_path.contains('%')
            || raw_path.contains("//")
            || raw_path.contains('\\')
            || sub_path.contains("..")
            || !sub_path.starts_with("/api/v3/")
        {
            return json_err(StatusCode::BAD_REQUEST, "Request rejected");
        }
        let route = &sub_path["/api/v3/".len()..];

        // 3. Duplicate query key rejection
        let mut seen_q = HashSet::new();
        for (k, _) in &pairs {
            if !seen_q.insert(k.as_str()) {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
        }
        let params: HashMap<String, String> = pairs
            .into_iter()
            .filter(|(k, _)| k != "apikey")
            .collect();

        // 4. Route & action policy validation
        let m_str = method.as_str();
        if method == Method::GET {
            if !self.is_action_allowed("reads") {
                return json_err(StatusCode::FORBIDDEN, "Request rejected");
            }
            let allowed = matches!(
                route,
                "system/status"
                    | "qualityProfile"
                    | "qualityprofile"
                    | "rootfolder"
                    | "tag"
                    | "movie"
                    | "movie/lookup"
                    | "queue"
            );
            if !allowed && !re_movie_id().is_match(route) {
                return json_err(StatusCode::FORBIDDEN, "Request rejected");
            }
            let allowed_keys: &[&str] = match route {
                "movie" => &["tmdbId"],
                "movie/lookup" => &["term"],
                "queue" => &["includeEpisode", "page", "pageSize"],
                _ => &[],
            };
            for (k, v) in &params {
                if !allowed_keys.contains(&k.as_str()) {
                    return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                }
                if k == "term" && !re_term_tmdb().is_match(v) {
                    return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                }
                if k == "includeEpisode" && v != "true" {
                    return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                }
                if matches!(k.as_str(), "tmdbId" | "page" | "pageSize") {
                    if !re_pos_id().is_match(v) {
                        return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                    }
                    if matches!(k.as_str(), "page" | "pageSize")
                        && v.parse::<u64>().unwrap_or(u64::MAX) > 1000
                    {
                        return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                    }
                }
            }
            if route == "movie/lookup" && !params.contains_key("term") {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
            if !body_bytes.is_empty() {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
            return self.handle_get(route, &params).await;
        }

        // Opt-in DELETE /movie/{id}
        if method == Method::DELETE && re_movie_id().is_match(route) {
            if self.settings_store.is_some() && self.is_action_allowed("delete_movie") {
                for (k, v) in &params {
                    if !matches!(k.as_str(), "deleteFiles" | "addImportExclusion")
                        || !matches!(v.as_str(), "true" | "false")
                    {
                        return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                    }
                }
                return self
                    .forward_opt_in(reqwest::Method::DELETE, route, &params, None, &presented_key)
                    .await;
            }
            return json_err(StatusCode::FORBIDDEN, "Request rejected");
        }

        // Opt-in POST /tag and PUT /tag/{id}
        if (method == Method::POST && route == "tag")
            || (method == Method::PUT && re_tag_id().is_match(route))
        {
            if self.settings_store.is_none() || !self.is_action_allowed("manage_tags") {
                return json_err(StatusCode::FORBIDDEN, "Request rejected");
            }
            if !params.is_empty() {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
            if body_bytes.len() > 8192 {
                return json_err(StatusCode::PAYLOAD_TOO_LARGE, "Request rejected");
            }
            let Ok(tag_val) = parse_json_strict(&body_bytes) else {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            };
            let Some(tobj) = tag_val.as_object() else {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            };
            if !tobj
                .get("label")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
            {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
            if method == Method::POST {
                if tobj.len() != 1 || !tobj.contains_key("label") {
                    return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                }
            } else {
                let tid: i64 = route.split_once('/').and_then(|(_, x)| x.parse().ok()).unwrap_or(0);
                if tobj.len() != 2
                    || !tobj.contains_key("id")
                    || !tobj.contains_key("label")
                    || as_pos_i64(tobj.get("id")) != Some(tid)
                {
                    return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                }
            }
            let req_m = if method == Method::POST {
                reqwest::Method::POST
            } else {
                reqwest::Method::PUT
            };
            return self
                .forward_opt_in(req_m, route, &params, Some(tag_val), &presented_key)
                .await;
        }

        // Only POST/PUT /movie and POST /command allowed beyond here
        if !((matches!(method, Method::POST | Method::PUT) && route == "movie")
            || (method == Method::POST && route == "command"))
        {
            return json_err(StatusCode::FORBIDDEN, "Request rejected");
        }
        if !params.is_empty() {
            return json_err(StatusCode::BAD_REQUEST, "Request rejected");
        }
        if body_bytes.len() > self.cfg.max_body_bytes {
            return json_err(StatusCode::PAYLOAD_TOO_LARGE, "Request rejected");
        }

        let Ok(mut body_val) = parse_json_strict(&body_bytes) else {
            return json_err(StatusCode::BAD_REQUEST, "Request rejected");
        };
        if method == Method::POST && route == "movie" && !normalize_seerr_search_now(&mut body_val)
        {
            return json_err(StatusCode::BAD_REQUEST, "Request rejected");
        }
        let Some(body_obj) = body_val.as_object() else {
            return json_err(StatusCode::BAD_REQUEST, "Request rejected");
        };

        // Command validation
        let mut refresh_only = false;
        let mut submitted_profile: Option<i64> = None;

        if route == "command" {
            if body_obj.len() == 1
                && body_obj.get("name").and_then(|v| v.as_str()) == Some("RefreshMonitoredDownloads")
            {
                if !self.is_action_allowed("refresh_downloads") {
                    return json_err(StatusCode::FORBIDDEN, "Request rejected");
                }
                refresh_only = true;
            } else if body_obj.len() == 2
                && body_obj.get("name").and_then(|v| v.as_str()) == Some("MoviesSearch")
                && body_obj
                    .get("movieIds")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| a.len() == 1 && as_pos_i64(a.first()).is_some())
            {
                if !self.is_action_allowed("search_movie") {
                    return json_err(StatusCode::FORBIDDEN, "Request rejected");
                }
            } else {
                return json_err(StatusCode::FORBIDDEN, "Request rejected");
            }
        } else {
            if method == Method::POST && !self.is_action_allowed("add_movie") {
                return json_err(StatusCode::FORBIDDEN, "Request rejected");
            }
            if method == Method::PUT && !self.is_action_allowed("update_movie") {
                return json_err(StatusCode::FORBIDDEN, "Request rejected");
            }
            let Some(sp) = as_pos_i64(body_obj.get("qualityProfileId")) else {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            };
            if let Some(pid_val) = body_obj.get("profileId") {
                if as_pos_i64(Some(pid_val)) != Some(sp) {
                    return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                }
            }
            submitted_profile = Some(sp);

            const POST_FIELDS: &[&str] = &[
                "title",
                "qualityProfileId",
                "profileId",
                "titleSlug",
                "minimumAvailability",
                "tmdbId",
                "year",
                "rootFolderPath",
                "monitored",
                "tags",
                "addOptions",
            ];
            const ASSERTION_FIELDS: &[&str] = &[
                "id",
                "path",
                "folderName",
                "originalTitle",
                "originalLanguage",
                "alternateTitles",
                "secondaryYear",
                "sortTitle",
                "sizeOnDisk",
                "status",
                "overview",
                "inCinemas",
                "physicalRelease",
                "digitalRelease",
                "physicalReleaseNote",
                "images",
                "website",
                "youTubeTrailerId",
                "studio",
                "runtime",
                "cleanTitle",
                "imdbId",
                "titleSlug",
                "certification",
                "genres",
                "keywords",
                "ratings",
                "collection",
                "popularity",
                "isAvailable",
                "hasFile",
                "movieFileId",
                "movieFile",
                "added",
                "lastSearchTime",
                "statistics",
                "remotePoster",
                "isSaving",
                "languageProfileId",
                "movieFolder",
                "releaseDate",
                "recommendations",
            ];
            for k in body_obj.keys() {
                let ok = POST_FIELDS.contains(&k.as_str())
                    || (method == Method::PUT && ASSERTION_FIELDS.contains(&k.as_str()));
                if !ok {
                    return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                }
            }
            if as_pos_i64(body_obj.get("tmdbId")).is_none()
                || (method == Method::PUT && as_pos_i64(body_obj.get("id")).is_none())
            {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
            if body_obj.get("monitored") != Some(&Value::Bool(true)) {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
            let rf = body_obj.get("rootFolderPath").and_then(|v| v.as_str()).unwrap_or("");
            if !self.cfg.allowed_root_folders.iter().any(|r| r == rf) {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
            let min_avail = body_obj
                .get("minimumAvailability")
                .and_then(|v| v.as_str())
                .unwrap_or(&self.cfg.minimum_availability);
            if !matches!(min_avail, "announced" | "inCinemas" | "released") {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
            let tags_val = body_obj.get("tags");
            let tags: Vec<i64> = match tags_val {
                None => vec![],
                Some(Value::Array(arr)) => {
                    let mut out = Vec::with_capacity(arr.len());
                    let mut seen = HashSet::new();
                    for item in arr {
                        let Some(t) = as_pos_i64(Some(item)) else {
                            return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                        };
                        if !seen.insert(t) {
                            return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                        }
                        out.push(t);
                    }
                    out
                }
                _ => return json_err(StatusCode::BAD_REQUEST, "Request rejected"),
            };
            if method == Method::POST && !self.cfg.allowed_tag_ids.is_empty() {
                if !tags.iter().all(|t| self.cfg.allowed_tag_ids.contains(t)) {
                    return json_err(StatusCode::BAD_REQUEST, "Request rejected");
                }
            }
            let Some(opts) = body_obj.get("addOptions").and_then(|v| v.as_object()) else {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            };
            if opts.len() != 1
                || !opts.get("searchForMovie").is_some_and(|v| v.is_boolean())
            {
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
        }

        // Pre-mutation upstream readback / lookup checks (matches radarr_security.py)
        let mut work_body = body_val;
        let mut approved_tag_additions: Vec<i64> = Vec::new();
        let mut expected_target: Option<Value> = None;

        if method == Method::PUT
            || (route == "command"
                && work_body.get("name").and_then(|v| v.as_str()) == Some("MoviesSearch"))
        {
            let target = if method == Method::PUT {
                as_pos_i64(work_body.get("id")).unwrap()
            } else {
                as_pos_i64(work_body["movieIds"].get(0)).unwrap()
            };
            let Ok(resp) = self
                .upstream_request(reqwest::Method::GET, &format!("movie/{target}"))
                .send()
                .await
            else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            if resp.status().as_u16() != 200 {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            }
            let Ok(trusted) = resp.json::<Value>().await else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            let Some(tobj) = trusted.as_object() else {
                return json_err(StatusCode::CONFLICT, "Request rejected");
            };
            let Some(t_tmdb) = as_pos_i64(tobj.get("tmdbId")) else {
                return json_err(StatusCode::CONFLICT, "Request rejected");
            };
            if as_pos_i64(tobj.get("id")) != Some(target) {
                return json_err(StatusCode::CONFLICT, "Request rejected");
            }
            if tobj.get("hasFile").and_then(|v| v.as_bool()) == Some(true)
                || as_pos_i64(tobj.get("movieFileId")).is_some()
                || tobj.get("movieFile").is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
            {
                return json_err(StatusCode::CONFLICT, "Request rejected");
            }
            let path_s = tobj.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let root_folder = tobj
                .get("rootFolderPath")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| parent_posix(path_s));
            if !self.cfg.allowed_root_folders.iter().any(|r| r == &root_folder) {
                return json_err(StatusCode::CONFLICT, "Request rejected");
            }
            expected_target = Some(json!({
                "id": target,
                "tmdbId": t_tmdb,
                "path": tobj.get("path").cloned().unwrap_or(Value::Null),
                "rootFolderPath": root_folder,
                "title": tobj.get("title").and_then(|v| v.as_str()),
            }));
            if method == Method::PUT {
                let bobj = work_body.as_object().unwrap();
                if as_pos_i64(bobj.get("tmdbId")) != Some(t_tmdb)
                    || bobj.get("rootFolderPath").and_then(|v| v.as_str())
                        != Some(root_folder.as_str())
                {
                    return json_err(StatusCode::CONFLICT, "Request rejected");
                }
                const MUTABLE: &[&str] = &[
                    "qualityProfileId",
                    "profileId",
                    "monitored",
                    "minimumAvailability",
                    "tags",
                    "addOptions",
                    "rootFolderPath",
                ];
                for (k, v) in bobj {
                    if MUTABLE.contains(&k.as_str()) {
                        continue;
                    }
                    if k == "titleSlug" && v.as_str() == Some(&t_tmdb.to_string()) {
                        continue;
                    }
                    let Some(tv) = tobj.get(k) else {
                        return json_err(StatusCode::CONFLICT, "Request rejected");
                    };
                    if canonical_json(v) != canonical_json(tv) {
                        return json_err(StatusCode::CONFLICT, "Request rejected");
                    }
                }
                let Some(old_tags_arr) = tobj.get("tags").and_then(|v| v.as_array()) else {
                    return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
                };
                let mut old_tags: Vec<i64> = Vec::new();
                for t in old_tags_arr {
                    let Some(ti) = as_pos_i64(Some(t)) else {
                        return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
                    };
                    old_tags.push(ti);
                }
                let req_tags: Vec<i64> = bobj
                    .get("tags")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| as_pos_i64(Some(x))).collect())
                    .unwrap_or_default();
                if !self.cfg.allowed_tag_ids.is_empty() {
                    for t in &req_tags {
                        if !old_tags.contains(t) && !self.cfg.allowed_tag_ids.contains(t) {
                            return json_err(StatusCode::CONFLICT, "Request rejected");
                        }
                    }
                }
                approved_tag_additions = req_tags
                    .iter()
                    .copied()
                    .filter(|t| {
                        !old_tags.contains(t)
                            && (self.cfg.allowed_tag_ids.is_empty()
                                || self.cfg.allowed_tag_ids.contains(t))
                    })
                    .collect();
                let mut merged = trusted.clone();
                let mut combined_tags = old_tags.clone();
                for t in &req_tags {
                    if !combined_tags.contains(t) {
                        combined_tags.push(*t);
                    }
                }
                let min_a = bobj
                    .get("minimumAvailability")
                    .cloned()
                    .unwrap_or_else(|| Value::String(self.cfg.minimum_availability.clone()));
                if let Some(m) = merged.as_object_mut() {
                    m.insert("monitored".into(), Value::Bool(true));
                    m.insert("minimumAvailability".into(), min_a);
                    m.insert(
                        "tags".into(),
                        Value::Array(combined_tags.into_iter().map(|t| json!(t)).collect()),
                    );
                    m.insert("addOptions".into(), bobj["addOptions"].clone());
                }
                work_body = merged;
            }
        }

        if method == Method::POST && route == "movie" {
            let tmdb_id = as_pos_i64(work_body.get("tmdbId")).unwrap();
            let Ok(existing_resp) = self
                .upstream_request(reqwest::Method::GET, "movie")
                .query(&[("tmdbId", tmdb_id.to_string())])
                .send()
                .await
            else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            if existing_resp.status().as_u16() != 200 {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            }
            let Ok(Value::Array(existing_arr)) = existing_resp.json::<Value>().await else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            if !existing_arr.is_empty() {
                return json_err(StatusCode::CONFLICT, "Request rejected");
            }
            let Ok(lookup_resp) = self
                .upstream_request(reqwest::Method::GET, "movie/lookup")
                .query(&[("term", format!("tmdb:{tmdb_id}"))])
                .send()
                .await
            else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            if lookup_resp.status().as_u16() != 200 {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            }
            let Ok(Value::Array(rows)) = lookup_resp.json::<Value>().await else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            if rows.len() != 1 || as_pos_i64(rows[0].get("tmdbId")) != Some(tmdb_id) {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            }
            let Some(trusted) = rows[0].as_object() else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            if as_pos_i64(trusted.get("id")).is_some()
                || trusted.get("hasFile").and_then(|v| v.as_bool()) == Some(true)
                || as_pos_i64(trusted.get("movieFileId")).is_some()
                || trusted
                    .get("movieFile")
                    .is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
            {
                return json_err(StatusCode::CONFLICT, "Request rejected");
            }
            let Some(title) = trusted
                .get("title")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            let Some(year) = as_pos_i64(trusted.get("year")) else {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Request rejected");
            };
            if let Some(m) = work_body.as_object_mut() {
                m.insert("title".into(), Value::String(title.to_string()));
                m.insert("year".into(), json!(year));
                m.insert("titleSlug".into(), Value::String(tmdb_id.to_string()));
                if !m.contains_key("minimumAvailability") {
                    m.insert(
                        "minimumAvailability".into(),
                        Value::String(self.cfg.minimum_availability.clone()),
                    );
                }
                if let Some(imgs) = trusted.get("images") {
                    m.insert("images".into(), imgs.clone());
                }
            }
        }

        // 5. Execute mutation under lock + deadline (matches relay.py)
        let deadline = Instant::now() + Duration::from_secs_f64(self.cfg.request_timeout);
        let fut = async {
            let _guard = self.mutation_lock.lock().await;
            self.perform_mutation(
                m_str,
                route,
                work_body,
                refresh_only,
                submitted_profile,
                approved_tag_additions,
                expected_target,
                &presented_key,
                deadline,
            )
            .await
        };
        match tokio::time::timeout(
            Duration::from_secs_f64(self.cfg.request_timeout.max(0.1)),
            fut,
        )
        .await
        {
            Ok(resp) => resp,
            Err(_) => json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Handoff failed or outcome uncertain; no automatic retry",
            ),
        }
    }

    async fn handle_get(&self, route: &str, params: &HashMap<String, String>) -> Response {
        let limit: usize = if matches!(route, "movie" | "queue") {
            32 * 1024 * 1024
        } else {
            4 * 1024 * 1024
        };
        let mut req = self.upstream_request(reqwest::Method::GET, route);
        if !params.is_empty() {
            req = req.query(params);
        }
        let Ok(mut resp) = req.send().await else {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Handoff failed or outcome uncertain; no automatic retry",
            );
        };
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Upstream rejected handoff or is unavailable",
            );
        }
        let mut raw = Vec::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            if raw.len() + chunk.len() > limit {
                return json_err(StatusCode::SERVICE_UNAVAILABLE, "Upstream response too large");
            }
            raw.extend_from_slice(&chunk);
        }
        if route == "system/status" {
            if let Ok(mut payload) = serde_json::from_slice::<Value>(&raw) {
                if let Some(obj) = payload.as_object_mut() {
                    if obj.contains_key("urlBase") {
                        obj.insert("urlBase".into(), Value::String(String::new()));
                    }
                }
                return (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), Json(payload))
                    .into_response();
            }
        }
        Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(raw))
            .unwrap()
    }

    async fn forward_opt_in(
        &self,
        method: reqwest::Method,
        route: &str,
        params: &HashMap<String, String>,
        json_body: Option<Value>,
        presented_key: &str,
    ) -> Response {
        let m_str = method.as_str().to_string();
        let mut req = self.upstream_request(method, route);
        if !params.is_empty() {
            req = req.query(params);
        }
        if let Some(body) = json_body {
            req = req.json(&body);
        }
        let Ok(resp) = req.send().await else {
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "Upstream unavailable");
        };
        let status = resp.status().as_u16();
        let ct = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .split(';')
            .next()
            .unwrap_or("application/json")
            .to_string();
        let bytes = resp.bytes().await.unwrap_or_default();
        let capped = if bytes.len() > 4 * 1024 * 1024 {
            bytes.slice(..4 * 1024 * 1024)
        } else {
            bytes
        };
        if (200..300).contains(&status) {
            self.record_success(
                route,
                &m_str,
                &format!("{m_str} {route}"),
                presented_key,
                status,
                AuditMeta::default(),
            );
        }
        Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, ct)
            .body(axum::body::Body::from(capped))
            .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    async fn perform_mutation(
        &self,
        method: &str,
        route: &str,
        mut body: Value,
        refresh_only: bool,
        submitted_profile: Option<i64>,
        approved_tag_additions: Vec<i64>,
        expected_target: Option<Value>,
        presented_key: &str,
        deadline: Instant,
    ) -> Response {
        let mut movie: Option<Value> = None;
        let mut tmdb_id: i64 = 0;
        let mut target_profile: i64 = 0;
        let mut decision_meta = AuditMeta::default();

        if !refresh_only {
            if route == "command" {
                let mid = as_pos_i64(body["movieIds"].get(0)).unwrap();
                let Ok(resp) = self
                    .upstream_request(reqwest::Method::GET, &format!("movie/{mid}"))
                    .send()
                    .await
                else {
                    return json_err(StatusCode::SERVICE_UNAVAILABLE, "Movie identity unavailable");
                };
                if resp.status().as_u16() != 200 {
                    return json_err(StatusCode::SERVICE_UNAVAILABLE, "Movie identity unavailable");
                }
                let Ok(mval) = resp.json::<Value>().await else {
                    return json_err(StatusCode::SERVICE_UNAVAILABLE, "Movie identity unavailable");
                };
                let Some(tid) = as_pos_i64(mval.get("tmdbId")) else {
                    return json_err(StatusCode::SERVICE_UNAVAILABLE, "Movie identity unavailable");
                };
                tmdb_id = tid;
                movie = Some(mval);
            } else {
                tmdb_id = as_pos_i64(body.get("tmdbId")).unwrap();
                if method == "PUT" {
                    let mid = as_pos_i64(body.get("id")).unwrap();
                    let Ok(resp) = self
                        .upstream_request(reqwest::Method::GET, &format!("movie/{mid}"))
                        .send()
                        .await
                    else {
                        return json_err(StatusCode::CONFLICT, "Existing movie identity mismatch");
                    };
                    if resp.status().as_u16() != 200 {
                        return json_err(StatusCode::CONFLICT, "Existing movie identity mismatch");
                    }
                    let Ok(mval) = resp.json::<Value>().await else {
                        return json_err(StatusCode::CONFLICT, "Existing movie identity mismatch");
                    };
                    if as_pos_i64(mval.get("tmdbId")) != Some(tmdb_id) {
                        return json_err(StatusCode::CONFLICT, "Existing movie identity mismatch");
                    }
                    if let Some(bpath) = body.get("path") {
                        if Some(bpath) != mval.get("path") {
                            return json_err(
                                StatusCode::CONFLICT,
                                "Existing movie path changes are forbidden",
                            );
                        }
                    }
                    movie = Some(mval);
                }
            }

            // Fresh readback checks for PUT and MoviesSearch
            if route == "command" || method == "PUT" {
                let (Some(mval), Some(exp)) = (&movie, &expected_target) else {
                    return json_err(StatusCode::CONFLICT, "Fresh movie identity mismatch");
                };
                if as_pos_i64(mval.get("id")) != as_pos_i64(exp.get("id"))
                    || as_pos_i64(mval.get("tmdbId")) != as_pos_i64(exp.get("tmdbId"))
                {
                    return json_err(StatusCode::CONFLICT, "Fresh movie identity mismatch");
                }
                let path_s = mval.get("path").and_then(|v| v.as_str()).unwrap_or("");
                if !is_valid_canonical_posix_root(path_s)
                    || Some(path_s) != exp.get("path").and_then(|v| v.as_str())
                {
                    return json_err(StatusCode::CONFLICT, "Fresh movie path mismatch");
                }
                let root_folder = mval
                    .get("rootFolderPath")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| parent_posix(path_s));
                if !self.cfg.allowed_root_folders.iter().any(|r| r == &root_folder)
                    || Some(root_folder.as_str()) != exp.get("rootFolderPath").and_then(|v| v.as_str())
                    || parent_posix(path_s) != root_folder
                {
                    return json_err(StatusCode::CONFLICT, "Fresh movie root mismatch");
                }
                if mval.get("hasFile").and_then(|v| v.as_bool()) == Some(true)
                    || as_pos_i64(mval.get("movieFileId")).is_some()
                    || mval
                        .get("movieFile")
                        .is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
                {
                    return json_err(
                        StatusCode::CONFLICT,
                        "Movie already has a file; no changes made",
                    );
                }
                if method == "PUT" {
                    let mut fresh_tags: Vec<i64> = mval
                        .get("tags")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| as_pos_i64(Some(x))).collect())
                        .unwrap_or_default();
                    for t in &approved_tag_additions {
                        if (self.cfg.allowed_tag_ids.is_empty()
                            || self.cfg.allowed_tag_ids.contains(t))
                            && !fresh_tags.contains(t)
                        {
                            fresh_tags.push(*t);
                        }
                    }
                    let add_opts = body["addOptions"].clone();
                    let mut rebuilt = mval.clone();
                    if let Some(obj) = rebuilt.as_object_mut() {
                        obj.insert("monitored".into(), Value::Bool(true));
                        obj.insert(
                            "minimumAvailability".into(),
                            Value::String(self.cfg.minimum_availability.clone()),
                        );
                        obj.insert(
                            "tags".into(),
                            Value::Array(fresh_tags.into_iter().map(|t| json!(t)).collect()),
                        );
                        obj.insert("addOptions".into(), add_opts);
                    }
                    body = rebuilt;
                }
            }

            if let Err(JournalError::OutcomeUnknown) = self.journal.check_subject(&format!("tmdb:{tmdb_id}")) {
                return json_err(
                    StatusCode::CONFLICT,
                    "Earlier acquisition outcome is uncertain; automatic retry blocked",
                );
            }

            let Ok(decision) = self.classifier.classify(tmdb_id).await else {
                return json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Rule evaluation unavailable; acquisition not forwarded",
                );
            };

            let baseline_profile = if route == "command" {
                movie.as_ref().and_then(|m| as_pos_i64(m.get("qualityProfileId")))
            } else {
                submitted_profile.or_else(|| as_pos_i64(body.get("qualityProfileId")))
            };

            let expected_name: Option<String>;
            match decision.profile_id {
                None => {
                    let Some(bp) = baseline_profile else {
                        return json_err(
                            StatusCode::BAD_REQUEST,
                            "A positive submitted profile is required",
                        );
                    };
                    target_profile = bp;
                    expected_name = None;
                }
                Some(dp) if dp > 0 => {
                    target_profile = dp;
                    expected_name = decision.profile_name.clone();
                }
                _ => {
                    return json_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Rule evaluation unavailable; acquisition not forwarded",
                    );
                }
            }

            // Verify target profile against live Radarr /qualityprofile
            let Ok(prof_resp) = self
                .upstream_request(reqwest::Method::GET, "qualityprofile")
                .send()
                .await
            else {
                return json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Target profile identity changed; acquisition not forwarded",
                );
            };
            if prof_resp.status().as_u16() != 200 {
                return json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Target profile identity changed; acquisition not forwarded",
                );
            }
            let Ok(Value::Array(profile_rows)) = prof_resp.json::<Value>().await else {
                return json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Target profile identity changed; acquisition not forwarded",
                );
            };
            let matched_prof = profile_rows.iter().any(|p| {
                as_pos_i64(p.get("id")) == Some(target_profile)
                    && expected_name
                        .as_deref()
                        .is_none_or(|en| p.get("name").and_then(|v| v.as_str()) == Some(en))
            });
            if !matched_prof {
                return json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Target profile identity changed; acquisition not forwarded",
                );
            }

            let pmap: HashMap<i64, String> = profile_rows
                .iter()
                .filter_map(|p| {
                    let id = as_pos_i64(p.get("id"))?;
                    let name = p
                        .get("name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("#{id}"));
                    Some((id, name))
                })
                .collect();

            decision_meta.rule_id = decision.rule_id.clone();
            decision_meta.rule_name = decision.rule_name.clone();
            decision_meta.profile_submitted = baseline_profile.map(|bp| {
                pmap.get(&bp)
                    .cloned()
                    .unwrap_or_else(|| format!("#{bp}"))
            });
            decision_meta.profile_applied = Some(
                pmap.get(&target_profile)
                    .cloned()
                    .or(expected_name)
                    .unwrap_or_else(|| format!("#{target_profile}")),
            );
            decision_meta.upgraded = Some(decision.profile_id.is_some());

            if let Some(ref rule_root) = decision.root_folder {
                if method == "POST" && route == "movie" {
                    if !self.cfg.allowed_root_folders.iter().any(|r| r == rule_root) {
                        return json_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "Rule root folder not in allowed roots; acquisition not forwarded",
                        );
                    }
                    if let Some(m) = body.as_object_mut() {
                        m.insert("rootFolderPath".into(), Value::String(rule_root.clone()));
                    }
                }
            }

            if route == "command" || method == "PUT" {
                let target_id = if route == "command" {
                    as_pos_i64(movie.as_ref().and_then(|m| m.get("id"))).unwrap()
                } else {
                    as_pos_i64(body.get("id")).unwrap()
                };
                let Ok(q_resp) = self
                    .upstream_request(reqwest::Method::GET, "queue")
                    .query(&[("page", "1"), ("pageSize", "1000")])
                    .send()
                    .await
                else {
                    return json_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Cannot verify acquisition queue",
                    );
                };
                if q_resp.status().as_u16() != 200 {
                    return json_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Cannot verify acquisition queue",
                    );
                }
                let Ok(q_val) = q_resp.json::<Value>().await else {
                    return json_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Cannot verify acquisition queue",
                    );
                };
                if q_val
                    .get("totalRecords")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    > 1000
                {
                    return json_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Cannot verify acquisition queue",
                    );
                }
                if q_val
                    .get("records")
                    .and_then(|v| v.as_array())
                    .is_some_and(|recs| {
                        recs.iter()
                            .any(|item| as_pos_i64(item.get("movieId")) == Some(target_id))
                    })
                {
                    return json_err(
                        StatusCode::CONFLICT,
                        "Movie already has an active acquisition; no changes made",
                    );
                }
            }

            if route != "command" {
                if let Some(m) = body.as_object_mut() {
                    m.insert("qualityProfileId".into(), json!(target_profile));
                    m.insert("profileId".into(), json!(target_profile));
                }
            }
        }

        if Instant::now() >= deadline {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Handoff failed or outcome uncertain; no automatic retry",
            );
        }

        let mut operation_key: Option<String> = None;
        if !refresh_only {
            let key_input = canonical_json(&json!([method, route, &body]));
            let op_key = hex::encode(Sha256::digest(key_input.as_bytes()));
            match self.journal.begin(&op_key, &format!("tmdb:{tmdb_id}")) {
                Ok(Some((code, cached_val))) => {
                    return (
                        StatusCode::from_u16(code).unwrap_or(StatusCode::OK),
                        Json(cached_val),
                    )
                        .into_response();
                }
                Ok(None) => {
                    operation_key = Some(op_key);
                }
                Err(JournalError::OutcomeUnknown) => {
                    return json_err(
                        StatusCode::CONFLICT,
                        "Earlier acquisition outcome is uncertain; automatic retry blocked",
                    );
                }
                Err(_) => {
                    return json_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Handoff failed or outcome uncertain; no automatic retry",
                    );
                }
            }

            if route == "command" {
                if let Some(ref mval) = movie {
                    if as_pos_i64(mval.get("qualityProfileId")) != Some(target_profile) {
                        let mut changed = mval.clone();
                        if let Some(obj) = changed.as_object_mut() {
                            obj.insert("qualityProfileId".into(), json!(target_profile));
                            obj.insert("profileId".into(), json!(target_profile));
                        }
                        if Instant::now() >= deadline {
                            if let Some(ref op_key) = operation_key {
                                let _ = self.journal.abandon(op_key);
                            }
                            return json_err(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "Handoff failed or outcome uncertain; no automatic retry",
                            );
                        }
                        let Ok(upd) = self
                            .upstream_request(reqwest::Method::PUT, "movie")
                            .json(&changed)
                            .send()
                            .await
                        else {
                            if let Some(ref op_key) = operation_key {
                                let _ = self.journal.abandon(op_key);
                            }
                            return json_err(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "Profile update failed; search not forwarded",
                            );
                        };
                        if !matches!(upd.status().as_u16(), 200 | 202) {
                            if let Some(ref op_key) = operation_key {
                                let _ = self.journal.abandon(op_key);
                            }
                            return json_err(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "Profile update failed; search not forwarded",
                            );
                        }
                        let mid = as_pos_i64(mval.get("id")).unwrap();
                        let Ok(ver) = self
                            .upstream_request(reqwest::Method::GET, &format!("movie/{mid}"))
                            .send()
                            .await
                        else {
                            if let Some(ref op_key) = operation_key {
                                let _ = self.journal.abandon(op_key);
                            }
                            return json_err(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "Profile verification failed; search not forwarded",
                            );
                        };
                        let ok = ver.status().as_u16() == 200
                            && ver
                                .json::<Value>()
                                .await
                                .ok()
                                .and_then(|v| as_pos_i64(v.get("qualityProfileId")))
                                == Some(target_profile);
                        if !ok {
                            if let Some(ref op_key) = operation_key {
                                let _ = self.journal.abandon(op_key);
                            }
                            return json_err(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "Profile verification failed; search not forwarded",
                            );
                        }
                    }
                }
            }
        }

        if Instant::now() >= deadline {
            if let Some(ref op_key) = operation_key {
                let _ = self.journal.abandon(op_key);
            }
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Handoff failed or outcome uncertain; no automatic retry",
            );
        }

        let req_m = if method == "POST" {
            reqwest::Method::POST
        } else {
            reqwest::Method::PUT
        };
        let mut upstream = match self
            .upstream_request(req_m, route)
            .json(&body)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                if e.is_connect() {
                    if let Some(ref op_key) = operation_key {
                        let _ = self.journal.abandon(op_key);
                    }
                }
                return json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Handoff failed or outcome uncertain; no automatic retry",
                );
            }
        };
        let status_code = upstream.status().as_u16();
        let limit = 4 * 1024 * 1024;
        let mut raw = Vec::new();
        if (200..300).contains(&status_code) {
            while let Ok(Some(chunk)) = upstream.chunk().await {
                if raw.len() + chunk.len() > limit {
                    return json_err(StatusCode::SERVICE_UNAVAILABLE, "Upstream response too large");
                }
                raw.extend_from_slice(&chunk);
            }
        }
        if !(200..300).contains(&status_code) {
            let safe = json!({ "error": "Upstream rejected handoff or is unavailable" });
            if let Some(ref op_key) = operation_key {
                if (400..500).contains(&status_code) {
                    let _ = self.journal.reject(op_key, status_code, &safe);
                }
            }
            return (StatusCode::SERVICE_UNAVAILABLE, Json(safe)).into_response();
        }
        if let Some(ref op_key) = operation_key {
            if let Ok(parsed) = serde_json::from_slice::<Value>(&raw) {
                let _ = self.journal.complete(op_key, status_code, &parsed);
            }
        }

        // Audit success
        let mut subject = String::new();
        if let Some(tid) = as_pos_i64(body.get("tmdbId")) {
            subject = format!("tmdb:{tid}");
        }
        if let Some(name) = body.get("name").and_then(|v| v.as_str()) {
            subject = format!("cmd:{name}");
        }
        decision_meta.title = body
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                expected_target
                    .as_ref()
                    .and_then(|e| e.get("title"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
        decision_meta.tmdb_id = as_pos_i64(body.get("tmdbId"))
            .or_else(|| expected_target.as_ref().and_then(|e| as_pos_i64(e.get("tmdbId"))));
        self.record_success(
            route,
            method,
            &subject,
            presented_key,
            status_code,
            decision_meta,
        );

        Response::builder()
            .status(status_code)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(raw))
            .unwrap()
    }
}

#[cfg(test)]
mod seerr_compat_tests {
    use super::normalize_seerr_search_now;
    use serde_json::json;

    #[test]
    fn normalizes_seerr_search_now_to_radarr_add_options() {
        let mut body = json!({ "searchNow": true, "tmdbId": 26539 });
        assert!(normalize_seerr_search_now(&mut body));
        assert_eq!(body["addOptions"]["searchForMovie"], json!(true));
        assert!(body.get("searchNow").is_none());

        let mut no_search = json!({ "searchNow": false });
        assert!(normalize_seerr_search_now(&mut no_search));
        assert_eq!(no_search["addOptions"]["searchForMovie"], json!(false));
    }

    #[test]
    fn keeps_native_radarr_add_options_and_rejects_ambiguous_search_flags() {
        let mut native = json!({ "addOptions": { "searchForMovie": true } });
        assert!(normalize_seerr_search_now(&mut native));
        assert_eq!(native["addOptions"]["searchForMovie"], json!(true));

        let mut conflicting = json!({
            "searchNow": true,
            "addOptions": { "searchForMovie": false }
        });
        assert!(!normalize_seerr_search_now(&mut conflicting));

        let mut invalid = json!({ "searchNow": "yes" });
        assert!(!normalize_seerr_search_now(&mut invalid));
    }
}
