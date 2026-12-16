//! Fail-closed Sonarr API security firewall & selective quality-upgrade adapter.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use regex::Regex;
use reqwest::Client;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::actions::is_allowed_in;
use crate::audit::{AuditLog, AuditMeta};
use crate::journal::Journal;
use crate::metadata::fetch_tmdb_tv;
use crate::notify::Notifier;
use crate::rules::{evaluate, sonarr_context, RulesStore};
use crate::settings_store::SettingsStore;
use crate::util::{
    as_pos_i64, as_strict_i64, canonical_json, ct_eq_str, is_valid_canonical_posix_root,
    build_service_http_client, parse_json_strict, validate_service_url,
};

#[derive(Clone)]
pub struct SonarrConfig {
    pub upstream_url: String,
    pub caller_key: String,
    pub backend_key: String,
    pub shared_caller_key: String,
    pub state_path: PathBuf,
    pub allowed_root_folders: Vec<String>,
    pub request_timeout: f64,
    pub tmdb_key: String,
    pub tmdb_base_url: String,
}

#[derive(Debug)]
enum SonarrErr {
    Rejected(u16),
    UpstreamRejected(u16),
    NotSent,
    CachedResponse(u16, Value),
}

pub struct SonarrAdapter {
    pub cfg: SonarrConfig,
    pub journal: Journal,
    pub rules_store: Option<Arc<RulesStore>>,
    pub settings_store: Option<Arc<SettingsStore>>,
    pub audit: Option<Arc<AuditLog>>,
    pub notifier: Option<Arc<Notifier>>,
    mutation_lock: Mutex<()>,
    http_client: Client,
}

fn re_series_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^series/[1-9][0-9]{0,9}$").unwrap())
}

fn re_tag_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^tag/[1-9][0-9]{0,9}$").unwrap())
}

fn re_tvdb_term() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^tvdb:[1-9][0-9]{0,9}$").unwrap())
}

fn re_pos_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[1-9][0-9]{0,9}$").unwrap())
}

fn json_err(status: u16, msg: &str) -> Response {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        Json(json!({ "error": msg })),
    )
        .into_response()
}

fn req_cond(cond: bool, code: u16) -> Result<(), SonarrErr> {
    if cond {
        Ok(())
    } else {
        Err(SonarrErr::Rejected(code))
    }
}

fn parent_posix(path: &str) -> String {
    match path.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((p, _)) => p.to_string(),
        None => String::new(),
    }
}

fn without_statistics(value: &Value) -> Value {
    let mut result = value.clone();
    if let Some(obj) = result.as_object_mut() {
        for f in ["statistics", "nextAiring", "previousAiring"] {
            obj.remove(f);
        }
        if let Some(Value::Array(seasons)) = obj.get_mut("seasons") {
            for s in seasons.iter_mut() {
                if let Some(sobj) = s.as_object_mut() {
                    sobj.remove("statistics");
                }
            }
        }
    }
    result
}

fn eligible_episode_ids(
    rows: &[Value],
    seasons: &HashSet<i64>,
    queued: &HashSet<i64>,
) -> Result<Vec<i64>, SonarrErr> {
    let mut eligible = Vec::new();
    let now = Utc::now();
    for row in rows {
        let sn = row.get("seasonNumber").and_then(|v| v.as_i64()).unwrap_or(-1);
        let mon = row.get("monitored").and_then(|v| v.as_bool()) == Some(true);
        let has_file = row.get("hasFile").and_then(|v| v.as_bool()) == Some(true);
        let ef_id = row.get("episodeFileId").and_then(|v| v.as_i64()).unwrap_or(0);
        let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        if !seasons.contains(&sn) || !mon || has_file || ef_id != 0 || queued.contains(&id) {
            continue;
        }
        let Some(date_val) = row.get("airDateUtc") else {
            continue;
        };
        if date_val.is_null() {
            continue;
        }
        let Some(date_s) = date_val.as_str() else {
            return Err(SonarrErr::Rejected(503));
        };
        let Ok(aired) = DateTime::parse_from_rfc3339(date_s) else {
            return Err(SonarrErr::Rejected(503));
        };
        if aired.with_timezone(&Utc) <= now {
            eligible.push(id);
        }
    }
    Ok(eligible)
}

impl SonarrAdapter {
    pub fn new(
        cfg: SonarrConfig,
        rules_store: Option<Arc<RulesStore>>,
        settings_store: Option<Arc<SettingsStore>>,
        audit: Option<Arc<AuditLog>>,
        notifier: Option<Arc<Notifier>>,
    ) -> Result<Self, String> {
        validate_service_url("sonarr", &cfg.upstream_url)?;
        if cfg.caller_key.len() < 32
            || cfg.backend_key.len() < 32
            || ct_eq_str(&cfg.caller_key, &cfg.backend_key)
            || (!cfg.shared_caller_key.is_empty()
                && (cfg.shared_caller_key.len() < 32
                    || ct_eq_str(&cfg.shared_caller_key, &cfg.backend_key)))
            || cfg.request_timeout <= 0.0
        {
            return Err("Invalid security settings".to_string());
        }
        if cfg.allowed_root_folders.is_empty()
            || cfg
                .allowed_root_folders
                .iter()
                .any(|p| !is_valid_canonical_posix_root(p))
        {
            return Err("Canonical explicit roots required".to_string());
        }
        let journal = Journal::open(&cfg.state_path).map_err(|e| e.to_string())?;
        let http_client = build_service_http_client(&cfg.upstream_url, cfg.request_timeout)?;
        Ok(Self {
            cfg,
            journal,
            rules_store,
            settings_store,
            audit,
            notifier,
            mutation_lock: Mutex::new(()),
            http_client,
        })
    }

    fn is_action_allowed(&self, action_id: &str) -> bool {
        match &self.settings_store {
            Some(store) => is_allowed_in(&store.actions_snapshot(), "sonarr", action_id),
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
            audit.record(
                "success",
                route,
                method,
                "sonarr",
                presented_key,
                subject,
                status,
                meta.clone(),
            );
        }
        if meta.upgraded == Some(true) {
            if let Some(ref notifier) = self.notifier {
                let title = meta.title.as_deref().unwrap_or(subject);
                let prof = meta.profile_applied.as_deref().unwrap_or("upgraded profile");
                let rname = meta.rule_name.as_deref().unwrap_or("rule");
                let msg = format!(
                    "Sonarr request upgraded to {prof} by rule '{rname}' (submitted: {}).",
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

    async fn backend(
        &self,
        method: reqwest::Method,
        route: &str,
        payload: Option<&Value>,
        params: Option<&HashMap<String, String>>,
        deadline: Instant,
    ) -> Result<Value, SonarrErr> {
        let now = Instant::now();
        if method != reqwest::Method::GET && now >= deadline {
            return Err(SonarrErr::NotSent);
        }
        let remaining = deadline
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        let url = format!("{}/{}", self.cfg.upstream_url.trim_end_matches('/'), route);
        let mut req = self
            .http_client
            .request(method.clone(), &url)
            .header("X-Api-Key", &self.cfg.backend_key)
            .header("Accept-Encoding", "identity")
            .timeout(remaining);
        if let Some(p) = params {
            if !p.is_empty() {
                req = req.query(p);
            }
        }
        if let Some(b) = payload {
            req = req.json(b);
        }
        let mut resp = req.send().await.map_err(|e| {
            if e.is_connect() {
                SonarrErr::NotSent
            } else {
                SonarrErr::Rejected(503)
            }
        })?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            if (400..500).contains(&status) {
                return Err(SonarrErr::UpstreamRejected(status));
            }
            return Err(SonarrErr::Rejected(503));
        }
        let ce = resp
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("identity");
        req_cond(ce == "identity", 503)?;
        let first_seg = route.split('/').next().unwrap_or("");
        let limit: usize = if method == reqwest::Method::GET
            && matches!(first_seg, "series" | "episode" | "queue")
        {
            32 * 1024 * 1024
        } else {
            4 * 1024 * 1024
        };
        let mut raw = Vec::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            req_cond(raw.len() + chunk.len() <= limit, 503)?;
            raw.extend_from_slice(&chunk);
        }
        if raw.is_empty() && method == reqwest::Method::DELETE {
            return Ok(json!({ "ok": true }));
        }
        parse_json_strict(&raw).map_err(|_| SonarrErr::Rejected(503))
    }

    async fn series_readback(&self, target: i64, deadline: Instant) -> Result<Value, SonarrErr> {
        let fresh = self
            .backend(reqwest::Method::GET, &format!("series/{target}"), None, None, deadline)
            .await?;
        let obj = fresh.as_object().ok_or(SonarrErr::Rejected(503))?;
        req_cond(
            as_pos_i64(obj.get("id")) == Some(target) && as_pos_i64(obj.get("tvdbId")).is_some(),
            503,
        )?;
        let path_s = obj.get("path").and_then(|v| v.as_str()).unwrap_or("");
        req_cond(is_valid_canonical_posix_root(path_s), 503)?;
        let root = obj
            .get("rootFolderPath")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| parent_posix(path_s));
        if !self.cfg.allowed_root_folders.iter().any(|r| r == &root)
            || !path_s.starts_with(&format!("{root}/"))
        {
            return Err(SonarrErr::Rejected(409));
        }
        let seasons = obj
            .get("seasons")
            .and_then(|v| v.as_array())
            .ok_or(SonarrErr::Rejected(503))?;
        let mut seen = HashSet::new();
        for s in seasons {
            let sn = as_strict_i64(s.get("seasonNumber")).ok_or(SonarrErr::Rejected(503))?;
            req_cond(sn >= 0 && seen.insert(sn), 503)?;
        }
        Ok(fresh)
    }

    fn check_identity(&self, fresh: &Value) -> Result<(), SonarrErr> {
        let tvdb = as_pos_i64(fresh.get("tvdbId")).ok_or(SonarrErr::Rejected(503))?;
        let sid = as_pos_i64(fresh.get("id"));
        self.journal
            .check_sonarr_identity(tvdb, sid)
            .map_err(|_| SonarrErr::Rejected(503))
    }

    async fn episodes_for(&self, target: i64, deadline: Instant) -> Result<Vec<Value>, SonarrErr> {
        let mut p = HashMap::new();
        p.insert("seriesId".to_string(), target.to_string());
        let val = self
            .backend(reqwest::Method::GET, "episode", None, Some(&p), deadline)
            .await?;
        let rows = val.as_array().ok_or(SonarrErr::Rejected(503))?;
        req_cond(rows.len() <= 100_000, 503)?;
        let mut seen = HashSet::with_capacity(rows.len());
        for row in rows {
            let obj = row.as_object().ok_or(SonarrErr::Rejected(503))?;
            let id = as_pos_i64(obj.get("id")).ok_or(SonarrErr::Rejected(503))?;
            req_cond(
                as_strict_i64(obj.get("seriesId")) == Some(target)
                    && as_strict_i64(obj.get("seasonNumber")).is_some_and(|n| n >= 0)
                    && obj.get("hasFile").is_some_and(|v| v.is_boolean())
                    && as_strict_i64(obj.get("episodeFileId")).is_some_and(|n| n >= 0)
                    && obj.get("monitored").is_some_and(|v| v.is_boolean())
                    && seen.insert(id),
                503,
            )?;
        }
        Ok(rows.clone())
    }

    async fn queued_ids(&self, deadline: Instant) -> Result<HashSet<i64>, SonarrErr> {
        let mut ids = HashSet::new();
        let mut seen = HashSet::new();
        let mut total: Option<i64> = None;
        let mut page: i64 = 1;
        while total.is_none_or(|t| (seen.len() as i64) < t) {
            req_cond(page <= 100, 503)?;
            let mut p = HashMap::new();
            p.insert("includeEpisode".into(), "true".into());
            p.insert("page".into(), page.to_string());
            p.insert("pageSize".into(), "100".into());
            let data = self
                .backend(reqwest::Method::GET, "queue", None, Some(&p), deadline)
                .await?;
            let count = as_strict_i64(data.get("totalRecords")).ok_or(SonarrErr::Rejected(503))?;
            let rows = data
                .get("records")
                .and_then(|v| v.as_array())
                .ok_or(SonarrErr::Rejected(503))?;
            req_cond(
                (0..=10_000).contains(&count)
                    && total.is_none_or(|t| t == count)
                    && rows.len() <= 100
                    && as_strict_i64(data.get("page")) == Some(page)
                    && as_strict_i64(data.get("pageSize")) == Some(100),
                503,
            )?;
            total = Some(count);
            req_cond(!rows.is_empty() || seen.len() as i64 == count, 503)?;
            for row in rows {
                let rid = as_pos_i64(row.get("id")).ok_or(SonarrErr::Rejected(503))?;
                req_cond(!seen.contains(&rid) && as_pos_i64(row.get("seriesId")).is_some(), 503)?;
                let ep_id = as_pos_i64(row.get("episodeId"))
                    .or_else(|| as_pos_i64(row.get("episode").and_then(|e| e.get("id"))))
                    .ok_or(SonarrErr::Rejected(503))?;
                seen.insert(rid);
                ids.insert(ep_id);
            }
            req_cond(seen.len() as i64 <= count, 503)?;
            page += 1;
        }
        Ok(ids)
    }

    async fn add_series(
        &self,
        body: &Value,
        deadline: Instant,
        decision_meta: &mut AuditMeta,
    ) -> Result<Value, SonarrErr> {
        let obj = body.as_object().ok_or(SonarrErr::Rejected(400))?;
        const REQUIRED: &[&str] = &[
            "title",
            "qualityProfileId",
            "seasons",
            "rootFolderPath",
            "monitored",
            "tvdbId",
            "seriesType",
            "seasonFolder",
            "tags",
            "addOptions",
        ];
        const OPTIONAL: &[&str] = &["titleSlug", "images", "monitorNewItems"];
        for f in REQUIRED {
            req_cond(obj.contains_key(*f), 400)?;
        }
        for k in obj.keys() {
            req_cond(REQUIRED.contains(&k.as_str()) || OPTIONAL.contains(&k.as_str()), 400)?;
        }
        let req_pid = as_pos_i64(obj.get("qualityProfileId")).ok_or(SonarrErr::Rejected(400))?;
        let tvdb_id = as_pos_i64(obj.get("tvdbId")).ok_or(SonarrErr::Rejected(400))?;
        req_cond(obj.get("monitored") == Some(&Value::Bool(true)), 400)?;
        let rf = obj.get("rootFolderPath").and_then(|v| v.as_str()).unwrap_or("");
        req_cond(self.cfg.allowed_root_folders.iter().any(|r| r == rf), 400)?;
        req_cond(
            obj.get("title")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty()),
            400,
        )?;
        if let Some(ts) = obj.get("titleSlug") {
            req_cond(ts.as_str().is_some_and(|s| !s.is_empty()), 400)?;
        }
        if let Some(imgs) = obj.get("images") {
            req_cond(imgs.is_array(), 400)?;
        }
        if let Some(mni) = obj.get("monitorNewItems") {
            req_cond(matches!(mni.as_str(), Some("all" | "none")), 400)?;
        }

        let seasons_in = obj
            .get("seasons")
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
            .ok_or(SonarrErr::Rejected(400))?;
        let mut monitored_seasons: Vec<i64> = Vec::new();
        let mut seen_seasons = HashSet::new();
        for entry in seasons_in {
            let eobj = entry.as_object().ok_or(SonarrErr::Rejected(400))?;
            let sn = as_strict_i64(eobj.get("seasonNumber")).ok_or(SonarrErr::Rejected(400))?;
            req_cond(sn >= 0 && seen_seasons.insert(sn), 400)?;
            if let Some(mv) = eobj.get("monitored") {
                let b = mv.as_bool().ok_or(SonarrErr::Rejected(400))?;
                if b {
                    monitored_seasons.push(sn);
                }
            }
        }
        req_cond(!monitored_seasons.is_empty(), 400)?;
        req_cond(
            matches!(
                obj.get("seriesType").and_then(|v| v.as_str()),
                Some("standard" | "daily" | "anime")
            ) && obj.get("seasonFolder").is_some_and(|v| v.is_boolean()),
            400,
        )?;

        let tags_arr = obj
            .get("tags")
            .and_then(|v| v.as_array())
            .ok_or(SonarrErr::Rejected(400))?;
        let mut seen_tags = HashSet::new();
        for t in tags_arr {
            let ti = as_pos_i64(Some(t)).ok_or(SonarrErr::Rejected(400))?;
            req_cond(seen_tags.insert(ti), 400)?;
        }

        let opts = obj
            .get("addOptions")
            .and_then(|v| v.as_object())
            .ok_or(SonarrErr::Rejected(400))?;
        const ALLOWED_OPTS: &[&str] = &[
            "ignoreEpisodesWithFiles",
            "ignoreEpisodesWithoutFiles",
            "searchForMissingEpisodes",
            "searchForCutoffUnmetEpisodes",
        ];
        for (k, v) in opts {
            req_cond(ALLOWED_OPTS.contains(&k.as_str()) && v.is_boolean(), 400)?;
        }
        let search_now = opts
            .get("searchForMissingEpisodes")
            .and_then(|v| v.as_bool())
            .ok_or(SonarrErr::Rejected(400))?;

        self.journal
            .check_sonarr_identity(tvdb_id, None)
            .map_err(|_| SonarrErr::Rejected(503))?;

        let mut p_exist = HashMap::new();
        p_exist.insert("tvdbId".into(), tvdb_id.to_string());
        let existing_val = self
            .backend(reqwest::Method::GET, "series", None, Some(&p_exist), deadline)
            .await?;
        let existing = existing_val.as_array().ok_or(SonarrErr::Rejected(503))?;

        let mut intent_seasons = monitored_seasons.clone();
        intent_seasons.sort_unstable();
        let subj_hash = hex::encode(Sha256::digest(
            canonical_json(&json!([tvdb_id, &intent_seasons])).as_bytes(),
        ));
        let subject = format!("sonarr:new:{tvdb_id}:{}", &subj_hash[..40]);

        if !existing.is_empty() {
            req_cond(
                existing.len() == 1
                    && as_pos_i64(existing[0].get("tvdbId")) == Some(tvdb_id)
                    && as_pos_i64(existing[0].get("id")).is_some(),
                503,
            )?;
            if self.journal.check_subject(&subject).is_err() {
                return Err(SonarrErr::Rejected(503));
            }
            return Err(SonarrErr::Rejected(409));
        }
        self.journal
            .check_subject(&subject)
            .map_err(|_| SonarrErr::Rejected(503))?;

        let mut p_lookup = HashMap::new();
        p_lookup.insert("term".into(), format!("tvdb:{tvdb_id}"));
        let lookup_val = self
            .backend(reqwest::Method::GET, "series/lookup", None, Some(&p_lookup), deadline)
            .await?;
        let lookup_arr = lookup_val.as_array().ok_or(SonarrErr::Rejected(503))?;
        req_cond(
            lookup_arr.len() == 1
                && lookup_arr[0].is_object()
                && as_pos_i64(lookup_arr[0].get("tvdbId")) == Some(tvdb_id)
                && as_pos_i64(lookup_arr[0].get("id")).is_none(),
            503,
        )?;
        let trusted = &lookup_arr[0];
        let t_seasons = trusted
            .get("seasons")
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
            .ok_or(SonarrErr::Rejected(503))?;
        let mut numbers = Vec::with_capacity(t_seasons.len());
        let mut num_set = HashSet::new();
        for s in t_seasons {
            let n = as_strict_i64(s.get("seasonNumber")).ok_or(SonarrErr::Rejected(503))?;
            req_cond(n >= 0 && num_set.insert(n), 503)?;
            numbers.push(n);
        }
        req_cond(monitored_seasons.iter().all(|s| num_set.contains(s)), 503)?;
        let t_title = trusted
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(SonarrErr::Rejected(503))?;
        let t_slug = trusted
            .get("titleSlug")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(SonarrErr::Rejected(503))?;
        let t_stype = trusted
            .get("seriesType")
            .and_then(|v| v.as_str())
            .filter(|s| matches!(*s, "standard" | "daily" | "anime"))
            .ok_or(SonarrErr::Rejected(503))?;
        let t_images = trusted
            .get("images")
            .filter(|v| v.is_array())
            .ok_or(SonarrErr::Rejected(503))?;

        // Visual rules evaluation
        let mut effective_profile = req_pid;
        let mut effective_root = rf.to_string();
        let mut expected_name: Option<String> = None;
        let mut hit_rule_id: Option<String> = None;
        let mut hit_rule_name: Option<String> = None;

        if let Some(ref rstore) = self.rules_store {
            let rules = rstore.get("sonarr").map_err(|_| SonarrErr::Rejected(503))?;
            if !rules.is_empty() {
                // Lazy TMDB TV fetch only if an enabled Sonarr rule uses `rating` or `votes`
                let needs_tmdb = rules.iter().any(|r| {
                    r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true)
                        && r.get("conditions")
                            .and_then(|v| v.as_array())
                            .is_some_and(|cs| {
                                cs.iter().any(|c| {
                                    matches!(
                                        c.get("field").and_then(|v| v.as_str()),
                                        Some("rating" | "votes")
                                    )
                                })
                            })
                });
                let tmdb_details = if needs_tmdb && !self.cfg.tmdb_key.is_empty() {
                    if let Some(tid) = as_pos_i64(trusted.get("tmdbId")) {
                        fetch_tmdb_tv(tid, &self.cfg.tmdb_key, &self.cfg.tmdb_base_url, 5.0).await
                    } else {
                        None
                    }
                } else {
                    None
                };
                let ctx = sonarr_context(trusted, &monitored_seasons, Some(req_pid), tmdb_details.as_ref());
                let (hit, _trace) = evaluate(&ctx, &rules, "sonarr");
                if let Some(rule) = hit {
                    hit_rule_id = rule.get("id").and_then(|v| v.as_str()).map(str::to_string);
                    hit_rule_name = rule.get("name").and_then(|v| v.as_str()).map(str::to_string);
                    let act = rule
                        .get("action")
                        .and_then(|v| v.as_object())
                        .ok_or(SonarrErr::Rejected(503))?;
                    if act.get("type").and_then(|v| v.as_str()) != Some("keep_default") {
                        let pid = as_pos_i64(act.get("profile_id")).ok_or(SonarrErr::Rejected(503))?;
                        let pname = act
                            .get("profile_name")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.trim().is_empty())
                            .ok_or(SonarrErr::Rejected(503))?;
                        effective_profile = pid;
                        expected_name = Some(pname.to_string());
                    }
                    if let Some(rrf) = act.get("root_folder").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        req_cond(
                            self.cfg.allowed_root_folders.iter().any(|r| r == rrf),
                            503,
                        )?;
                        effective_root = rrf.to_string();
                    }
                }
            }
        }

        // Verify profile (strict when rule changed it; best-effort name lookup otherwise)
        let mut pmap: HashMap<i64, String> = HashMap::new();
        if let Some(ref en) = expected_name {
            let prof_val = self
                .backend(reqwest::Method::GET, "qualityprofile", None, None, deadline)
                .await?;
            let profs = prof_val.as_array().ok_or(SonarrErr::Rejected(503))?;
            let ok = profs.iter().any(|pr| {
                as_pos_i64(pr.get("id")) == Some(effective_profile)
                    && pr.get("name").and_then(|v| v.as_str()) == Some(en.as_str())
            });
            req_cond(ok, 503)?;
            for pr in profs {
                if let Some(id) = as_pos_i64(pr.get("id")) {
                    let name = pr
                        .get("name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("#{id}"));
                    pmap.insert(id, name);
                }
            }
        } else if let Ok(Value::Array(profs)) = self
            .backend(reqwest::Method::GET, "qualityprofile", None, None, deadline)
            .await
        {
            for pr in &profs {
                if let Some(id) = as_pos_i64(pr.get("id")) {
                    let name = pr
                        .get("name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("#{id}"));
                    pmap.insert(id, name);
                }
            }
        }

        decision_meta.rule_id = hit_rule_id;
        decision_meta.rule_name = hit_rule_name;
        decision_meta.profile_submitted = Some(
            pmap.get(&req_pid)
                .cloned()
                .unwrap_or_else(|| format!("#{req_pid}")),
        );
        decision_meta.profile_applied = Some(
            expected_name
                .clone()
                .or_else(|| pmap.get(&effective_profile).cloned())
                .unwrap_or_else(|| format!("#{effective_profile}")),
        );
        decision_meta.upgraded = Some(expected_name.is_some());

        let op_key = hex::encode(Sha256::digest(
            canonical_json(&json!([&subject, "add-series", effective_profile, &intent_seasons]))
                .as_bytes(),
        ));
        let seasons_payload: Vec<Value> = numbers
            .iter()
            .map(|&n| {
                json!({
                    "seasonNumber": n,
                    "monitored": monitored_seasons.contains(&n),
                })
            })
            .collect();
        let payload = json!({
            "title": t_title,
            "qualityProfileId": effective_profile,
            "titleSlug": t_slug,
            "images": t_images,
            "rootFolderPath": effective_root,
            "monitored": true,
            "monitorNewItems": obj.get("monitorNewItems").and_then(|v| v.as_str()).unwrap_or("none"),
            "tvdbId": tvdb_id,
            "seriesType": t_stype,
            "seasonFolder": true,
            "tags": obj["tags"],
            "seasons": seasons_payload,
            "addOptions": {
                "ignoreEpisodesWithFiles": opts.get("ignoreEpisodesWithFiles").and_then(|v| v.as_bool()).unwrap_or(true),
                "ignoreEpisodesWithoutFiles": opts.get("ignoreEpisodesWithoutFiles").and_then(|v| v.as_bool()).unwrap_or(false),
                "searchForMissingEpisodes": search_now,
                "searchForCutoffUnmetEpisodes": opts.get("searchForCutoffUnmetEpisodes").and_then(|v| v.as_bool()).unwrap_or(false),
            },
        });

        if let Some((code, cached)) = self
            .journal
            .begin(&op_key, &subject)
            .map_err(|_| SonarrErr::Rejected(503))?
        {
            if (200..300).contains(&code) {
                return Ok(cached);
            }
            return Err(SonarrErr::CachedResponse(code, cached));
        }

        let created = match self
            .backend(reqwest::Method::POST, "series", Some(&payload), None, deadline)
            .await
        {
            Ok(v) => v,
            Err(SonarrErr::NotSent) => {
                let _ = self.journal.abandon(&op_key);
                return Err(SonarrErr::Rejected(503));
            }
            Err(SonarrErr::UpstreamRejected(code)) => {
                let _ = self
                    .journal
                    .reject(&op_key, code, &json!({"error": "upstream rejected"}));
                return Err(SonarrErr::Rejected(503));
            }
            Err(e) => return Err(e),
        };
        let target = as_pos_i64(created.get("id")).ok_or(SonarrErr::Rejected(503))?;
        req_cond(
            as_pos_i64(created.get("tvdbId")) == Some(tvdb_id)
                && as_pos_i64(created.get("qualityProfileId")) == Some(effective_profile),
            503,
        )?;
        let fresh = self.series_readback(target, deadline).await?;
        let fresh_nums: HashSet<i64> = fresh
            .get("seasons")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| as_strict_i64(s.get("seasonNumber")))
                    .collect()
            })
            .unwrap_or_default();
        req_cond(
            as_pos_i64(fresh.get("tvdbId")) == Some(tvdb_id)
                && as_pos_i64(fresh.get("qualityProfileId")) == Some(effective_profile)
                && intent_seasons.iter().all(|s| fresh_nums.contains(s)),
            503,
        )?;
        self.journal
            .complete(&op_key, 200, &created)
            .map_err(|_| SonarrErr::Rejected(503))?;
        Ok(created)
    }

    async fn journaled_write(
        &self,
        route: &str,
        method: reqwest::Method,
        payload: &Value,
        target: i64,
        deadline: Instant,
    ) -> Result<(String, Value, bool), SonarrErr> {
        let subj_hash = hex::encode(Sha256::digest(
            canonical_json(&json!([route, payload])).as_bytes(),
        ));
        let subject = format!("sonarr:{target}:{}", &subj_hash[..40]);
        self.journal
            .check_subject(&subject)
            .map_err(|_| SonarrErr::Rejected(503))?;
        let op_key = hex::encode(Sha256::digest(
            canonical_json(&json!([&subject, route, payload])).as_bytes(),
        ));
        if let Some((code, cached)) = self
            .journal
            .begin(&op_key, &subject)
            .map_err(|_| SonarrErr::Rejected(503))?
        {
            if !(200..300).contains(&code) {
                return Err(SonarrErr::CachedResponse(code, cached));
            }
            return Ok((op_key, cached, true));
        }
        let result = match self
            .backend(method, route, Some(payload), None, deadline)
            .await
        {
            Ok(v) => v,
            Err(SonarrErr::NotSent) => {
                let _ = self.journal.abandon(&op_key);
                return Err(SonarrErr::Rejected(503));
            }
            Err(SonarrErr::UpstreamRejected(code)) => {
                let _ = self
                    .journal
                    .reject(&op_key, code, &json!({"error": "upstream rejected"}));
                return Err(SonarrErr::Rejected(503));
            }
            Err(e) => return Err(e),
        };
        if route == "command" {
            req_cond(
                result.is_object()
                    && as_pos_i64(result.get("id")).is_some()
                    && result.get("name") == payload.get("name"),
                503,
            )?;
        }
        Ok((op_key, result, false))
    }

    async fn mutate(
        &self,
        route: &str,
        body: &Value,
        deadline: Instant,
        decision_meta: &mut AuditMeta,
    ) -> Result<Value, SonarrErr> {
        let obj = body.as_object().ok_or(SonarrErr::Rejected(400))?;

        // PUT /series
        if route == "series" && as_pos_i64(obj.get("id")).is_some() {
            let sid = as_pos_i64(obj.get("id")).unwrap();
            let fresh = self.series_readback(sid, deadline).await?;
            self.check_identity(&fresh)?;
            let fresh_obj = fresh.as_object().ok_or(SonarrErr::Rejected(503))?;

            const LOOKUP_FIELDS: &[&str] = &["folder", "folders", "remotePoster"];
            for k in obj.keys() {
                req_cond(
                    fresh_obj.contains_key(k)
                        || k == "rootFolderPath"
                        || LOOKUP_FIELDS.contains(&k.as_str()),
                    400,
                )?;
            }
            req_cond(obj.get("monitored") == Some(&Value::Bool(true)), 400)?;

            let mut trusted_lookup: Option<Map<String, Value>> = None;
            if LOOKUP_FIELDS.iter().any(|f| obj.contains_key(*f)) {
                let tvdb_id = as_pos_i64(fresh_obj.get("tvdbId")).unwrap();
                let mut p = HashMap::new();
                p.insert("term".into(), format!("tvdb:{tvdb_id}"));
                let rows_val = self
                    .backend(reqwest::Method::GET, "series/lookup", None, Some(&p), deadline)
                    .await?;
                let rows = rows_val.as_array().ok_or(SonarrErr::Rejected(503))?;
                req_cond(rows.len() == 1 && rows[0].is_object(), 503)?;
                let tl = rows[0].as_object().unwrap().clone();
                req_cond(
                    as_pos_i64(tl.get("id")) == Some(sid)
                        && as_pos_i64(tl.get("tvdbId")) == Some(tvdb_id),
                    503,
                )?;
                trusted_lookup = Some(tl);
            }

            let fresh_parent = parent_posix(fresh_obj.get("path").and_then(|v| v.as_str()).unwrap_or(""));
            for (k, v) in obj {
                if k == "monitored" || k == "seasons" {
                    continue;
                }
                if k == "statistics" {
                    req_cond(v.is_object(), 400)?;
                    continue;
                }
                if k == "translations" {
                    req_cond(v.is_array(), 400)?;
                    continue;
                }
                if LOOKUP_FIELDS.contains(&k.as_str()) {
                    let ok = trusted_lookup
                        .as_ref()
                        .and_then(|tl| tl.get(k))
                        .is_some_and(|tv| canonical_json(v) == canonical_json(tv));
                    req_cond(ok, 409)?;
                    continue;
                }
                let expected = fresh_obj.get(k).cloned().unwrap_or_else(|| {
                    if k == "rootFolderPath" {
                        Value::String(fresh_parent.clone())
                    } else {
                        Value::Null
                    }
                });
                req_cond(canonical_json(v) == canonical_json(&expected), 409)?;
            }

            let incoming = obj
                .get("seasons")
                .and_then(|v| v.as_array())
                .ok_or(SonarrErr::Rejected(400))?;
            let fresh_seasons = fresh_obj
                .get("seasons")
                .and_then(|v| v.as_array())
                .ok_or(SonarrErr::Rejected(503))?;
            req_cond(incoming.len() == fresh_seasons.len(), 400)?;

            let mut updated = fresh.clone();
            let dest_seasons = updated
                .get_mut("seasons")
                .and_then(|v| v.as_array_mut())
                .unwrap();

            for ((old, new_val), dest) in fresh_seasons.iter().zip(incoming.iter()).zip(dest_seasons.iter_mut()) {
                let old_obj = old.as_object().ok_or(SonarrErr::Rejected(503))?;
                let new_obj = new_val.as_object().ok_or(SonarrErr::Rejected(400))?;
                let old_keys: HashSet<&str> = old_obj
                    .keys()
                    .map(String::as_str)
                    .filter(|&k| k != "statistics")
                    .collect();
                let new_keys: HashSet<&str> = new_obj
                    .keys()
                    .map(String::as_str)
                    .filter(|&k| k != "statistics")
                    .collect();
                req_cond(
                    old_keys == new_keys
                        && new_obj.get("monitored").is_some_and(|v| v.is_boolean())
                        && as_strict_i64(new_obj.get("seasonNumber")).is_some(),
                    400,
                )?;
                for (k, v) in new_obj {
                    if k == "monitored" || k == "statistics" {
                        continue;
                    }
                    let ov = old_obj.get(k).ok_or(SonarrErr::Rejected(409))?;
                    req_cond(canonical_json(v) == canonical_json(ov), 409)?;
                }
                if let Some(st) = new_obj.get("statistics") {
                    req_cond(st.is_object(), 400)?;
                }
                if let Some(nm) = new_obj.get("monitored") {
                    if old_obj.get("monitored") != Some(nm) {
                        dest["monitored"] = nm.clone();
                    }
                }
            }
            updated["monitored"] = Value::Bool(true);

            if let Some(cur_pid) = as_pos_i64(fresh_obj.get("qualityProfileId")) {
                let mut pname = format!("#{cur_pid}");
                if let Ok(Value::Array(profs)) = self
                    .backend(reqwest::Method::GET, "qualityprofile", None, None, deadline)
                    .await
                {
                    for pr in &profs {
                        if as_pos_i64(pr.get("id")) == Some(cur_pid) {
                            if let Some(n) = pr.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                                pname = n.to_string();
                                break;
                            }
                        }
                    }
                }
                decision_meta.profile_submitted = Some(pname.clone());
                decision_meta.profile_applied = Some(pname);
                decision_meta.upgraded = Some(false);
            }

            let (op_key, result, from_cache) = self
                .journaled_write("series", reqwest::Method::PUT, &updated, sid, deadline)
                .await?;
            if !from_cache {
                let actual = self.series_readback(sid, deadline).await?;
                req_cond(
                    canonical_json(&without_statistics(&actual))
                        == canonical_json(&without_statistics(&updated)),
                    503,
                )?;
                self.journal
                    .complete(&op_key, 200, &result)
                    .map_err(|_| SonarrErr::Rejected(503))?;
            }
            return Ok(result);
        }

        // PUT /episode/monitor
        if route == "episode/monitor" {
            req_cond(
                obj.len() == 2
                    && obj.contains_key("episodeIds")
                    && obj.get("monitored") == Some(&Value::Bool(true)),
                400,
            )?;
            let ids_arr = obj
                .get("episodeIds")
                .and_then(|v| v.as_array())
                .filter(|a| !a.is_empty() && a.len() <= 10_000)
                .ok_or(SonarrErr::Rejected(400))?;
            let mut ids = Vec::with_capacity(ids_arr.len());
            let mut seen = HashSet::new();
            for item in ids_arr {
                let id = as_pos_i64(Some(item)).ok_or(SonarrErr::Rejected(400))?;
                req_cond(seen.insert(id), 400)?;
                ids.push(id);
            }
            let first = self
                .backend(
                    reqwest::Method::GET,
                    &format!("episode/{}", ids[0]),
                    None,
                    None,
                    deadline,
                )
                .await?;
            req_cond(as_pos_i64(first.get("id")) == Some(ids[0]), 503)?;
            let target = as_pos_i64(first.get("seriesId")).ok_or(SonarrErr::Rejected(503))?;
            let fresh = self.series_readback(target, deadline).await?;
            self.check_identity(&fresh)?;
            let rows = self.episodes_for(target, deadline).await?;
            let row_map: HashMap<i64, &Value> = rows
                .iter()
                .filter_map(|e| Some((as_pos_i64(e.get("id"))?, e)))
                .collect();
            req_cond(ids.iter().all(|i| row_map.contains_key(i)), 409)?;
            let eligible: Vec<i64> = ids
                .into_iter()
                .filter(|i| {
                    let e = row_map[i];
                    e.get("hasFile") == Some(&Value::Bool(false))
                        && as_strict_i64(e.get("episodeFileId")) == Some(0)
                })
                .collect();
            if eligible.is_empty() {
                return Ok(json!([]));
            }
            let payload = json!({ "episodeIds": &eligible, "monitored": true });
            let (op_key, result, from_cache) = self
                .journaled_write("episode/monitor", reqwest::Method::PUT, &payload, target, deadline)
                .await?;
            if !from_cache {
                let latest = self.episodes_for(target, deadline).await?;
                let latest_map: HashMap<i64, &Value> = latest
                    .iter()
                    .filter_map(|e| Some((as_pos_i64(e.get("id"))?, e)))
                    .collect();
                req_cond(
                    eligible.iter().all(|i| {
                        latest_map
                            .get(i)
                            .and_then(|e| e.get("monitored"))
                            .and_then(|v| v.as_bool())
                            == Some(true)
                    }),
                    503,
                )?;
                self.journal
                    .complete(&op_key, 200, &result)
                    .map_err(|_| SonarrErr::Rejected(503))?;
            }
            return Ok(result);
        }

        // POST /series
        if route == "series" {
            return self.add_series(body, deadline, decision_meta).await;
        }

        // POST /command (MissingEpisodeSearch)
        req_cond(
            obj.len() == 2
                && obj.get("name").and_then(|v| v.as_str()) == Some("MissingEpisodeSearch")
                && as_pos_i64(obj.get("seriesId")).is_some(),
            403,
        )?;
        let target = as_pos_i64(obj.get("seriesId")).unwrap();
        let fresh = self.series_readback(target, deadline).await?;
        self.check_identity(&fresh)?;
        let rows = self.episodes_for(target, deadline).await?;
        let queued = self.queued_ids(deadline).await?;
        let mut monitored_seasons: Vec<i64> = fresh
            .get("seasons")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter(|s| s.get("monitored") == Some(&Value::Bool(true)))
                    .filter_map(|s| as_strict_i64(s.get("seasonNumber")))
                    .collect()
            })
            .unwrap_or_default();
        monitored_seasons.sort_unstable();
        let mon_set: HashSet<i64> = monitored_seasons.iter().copied().collect();
        let eligible = eligible_episode_ids(&rows, &mon_set, &queued)?;

        let subj_hash = hex::encode(Sha256::digest(
            canonical_json(&json!([target, &monitored_seasons, &eligible])).as_bytes(),
        ));
        let subject = format!("sonarr:{target}:{}", &subj_hash[..40]);
        self.journal
            .check_subject(&subject)
            .map_err(|_| SonarrErr::Rejected(503))?;
        let op_key = hex::encode(Sha256::digest(
            canonical_json(&json!([&subject, "acquisition", &eligible])).as_bytes(),
        ));
        if let Some((code, cached)) = self
            .journal
            .begin(&op_key, &subject)
            .map_err(|_| SonarrErr::Rejected(503))?
        {
            if (200..300).contains(&code) {
                return Ok(cached);
            }
            return Err(SonarrErr::CachedResponse(code, cached));
        }

        let mut result = json!({ "id": 0, "name": "EpisodeSearch", "status": "completed" });
        let mut dispatched = false;
        for chunk in eligible.chunks(100) {
            let payload = json!({ "name": "EpisodeSearch", "episodeIds": chunk });
            match self
                .backend(reqwest::Method::POST, "command", Some(&payload), None, deadline)
                .await
            {
                Ok(v) => {
                    dispatched = true;
                    req_cond(
                        v.is_object()
                            && as_pos_i64(v.get("id")).is_some()
                            && v.get("name").and_then(|x| x.as_str()) == Some("EpisodeSearch"),
                        503,
                    )?;
                    result = v;
                }
                Err(SonarrErr::NotSent) => {
                    if !dispatched {
                        let _ = self.journal.abandon(&op_key);
                    }
                    return Err(SonarrErr::Rejected(503));
                }
                Err(SonarrErr::UpstreamRejected(code)) => {
                    if !dispatched {
                        let _ = self
                            .journal
                            .reject(&op_key, code, &json!({"error": "upstream rejected"}));
                    }
                    return Err(SonarrErr::Rejected(503));
                }
                Err(e) => return Err(e),
            }
        }
        self.journal
            .complete(&op_key, 200, &result)
            .map_err(|_| SonarrErr::Rejected(503))?;
        Ok(result)
    }

    pub async fn handle(&self, method: Method, uri: Uri, headers: HeaderMap, body_bytes: Bytes) -> Response {
        let deadline = Instant::now() + Duration::from_secs_f64(self.cfg.request_timeout);
        let fut = self.handle_inner(method, uri, headers, body_bytes, deadline);
        match tokio::time::timeout(
            Duration::from_secs_f64(self.cfg.request_timeout.max(0.1)),
            fut,
        )
        .await
        {
            Ok(Ok(resp)) => resp,
            Ok(Err(SonarrErr::Rejected(code))) => json_err(code, "Request rejected"),
            Ok(Err(SonarrErr::UpstreamRejected(_))) | Ok(Err(SonarrErr::NotSent)) => {
                json_err(503, "Request rejected")
            }
            Ok(Err(SonarrErr::CachedResponse(code, val))) => (
                StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                Json(val),
            )
                .into_response(),
            Err(_) => json_err(503, "Sonarr operation unavailable"),
        }
    }

    async fn handle_inner(
        &self,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body_bytes: Bytes,
        deadline: Instant,
    ) -> Result<Response, SonarrErr> {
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
        req_cond(
            creds.len() == 1
                && (ct_eq_str(&creds[0], &self.cfg.caller_key)
                    || (!self.cfg.shared_caller_key.is_empty()
                        && ct_eq_str(&creds[0], &self.cfg.shared_caller_key))),
            401,
        )?;
        let presented_key = creds.remove(0);

        let raw_path = uri.path();
        let sub_path = raw_path.strip_prefix("/sonarr").unwrap_or(raw_path);
        req_cond(
            !raw_path.contains('%')
                && !raw_path.contains("//")
                && !raw_path.contains('\\')
                && sub_path.starts_with("/api/v3/")
                && !sub_path.contains(".."),
            400,
        )?;
        let route = &sub_path["/api/v3/".len()..];

        let mut seen_q = HashSet::new();
        for (k, _) in &pairs {
            req_cond(seen_q.insert(k.as_str()), 400)?;
        }
        let params: HashMap<String, String> = pairs
            .into_iter()
            .filter(|(k, _)| k != "apikey")
            .collect();

        if method == Method::GET {
            req_cond(self.is_action_allowed("reads"), 403)?;
            let allowed = matches!(
                route,
                "system/status"
                    | "qualityProfile"
                    | "qualityprofile"
                    | "languageprofile"
                    | "rootfolder"
                    | "tag"
                    | "queue"
                    | "series"
                    | "series/lookup"
                    | "episode"
            );
            req_cond(allowed || re_series_id().is_match(route), 403)?;
            let allowed_keys: &[&str] = match route {
                "queue" => &["includeEpisode", "page", "pageSize"],
                "series" => &["tvdbId"],
                "series/lookup" => &["term"],
                "episode" => &["seriesId"],
                _ => &[],
            };
            for (k, v) in &params {
                req_cond(allowed_keys.contains(&k.as_str()), 400)?;
                if k == "term" {
                    req_cond(
                        !v.is_empty()
                            && v.len() <= 200
                            && !v.chars().any(|c| (c as u32) < 32)
                            && (!v.starts_with("tvdb:") || re_tvdb_term().is_match(v)),
                        400,
                    )?;
                } else if k == "includeEpisode" {
                    req_cond(v == "true", 400)?;
                } else {
                    req_cond(
                        re_pos_id().is_match(v)
                            && (!matches!(k.as_str(), "page" | "pageSize")
                                || v.parse::<u64>().unwrap_or(u64::MAX) <= 1000),
                        400,
                    )?;
                }
            }
            req_cond(route != "episode" || params.contains_key("seriesId"), 400)?;
            req_cond(route != "series/lookup" || params.contains_key("term"), 400)?;
            req_cond(body_bytes.is_empty(), 400)?;
            let res = self
                .backend(reqwest::Method::GET, route, None, Some(&params), deadline)
                .await?;
            return Ok(Json(res).into_response());
        }

        // Opt-in DELETE /series/{id}
        if method == Method::DELETE && re_series_id().is_match(route) {
            if self.settings_store.is_some() && self.is_action_allowed("delete_series") {
                for (k, v) in &params {
                    req_cond(
                        matches!(k.as_str(), "deleteFiles" | "addImportExclusion")
                            && matches!(v.as_str(), "true" | "false"),
                        400,
                    )?;
                }
                let res = self
                    .backend(reqwest::Method::DELETE, route, None, Some(&params), deadline)
                    .await?;
                self.record_success(
                    route,
                    "DELETE",
                    &format!("DELETE {route}"),
                    &presented_key,
                    200,
                    AuditMeta::default(),
                );
                let body_out = if res.is_object() || res.is_array() {
                    res
                } else {
                    json!({"ok": true})
                };
                return Ok(Json(body_out).into_response());
            }
            return Err(SonarrErr::Rejected(403));
        }

        // Opt-in POST /tag, PUT /tag/{id}
        if (method == Method::POST && route == "tag")
            || (method == Method::PUT && re_tag_id().is_match(route))
        {
            if self.settings_store.is_none() || !self.is_action_allowed("manage_tags") {
                return Err(SonarrErr::Rejected(403));
            }
            req_cond(params.is_empty(), 400)?;
            req_cond(body_bytes.len() <= 8192, 413)?;
            let tag_body = parse_json_strict(&body_bytes).map_err(|_| SonarrErr::Rejected(400))?;
            let tobj = tag_body.as_object().ok_or(SonarrErr::Rejected(400))?;
            req_cond(
                tobj.get("label")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty()),
                400,
            )?;
            if method == Method::POST {
                req_cond(tobj.len() == 1 && tobj.contains_key("label"), 400)?;
            } else {
                let tid: i64 = route.split_once('/').and_then(|(_, x)| x.parse().ok()).unwrap_or(0);
                req_cond(
                    tobj.len() == 2
                        && tobj.contains_key("id")
                        && tobj.contains_key("label")
                        && as_pos_i64(tobj.get("id")) == Some(tid),
                    400,
                )?;
            }
            let req_m = if method == Method::POST {
                reqwest::Method::POST
            } else {
                reqwest::Method::PUT
            };
            let res = self
                .backend(req_m, route, Some(&tag_body), None, deadline)
                .await?;
            self.record_success(
                route,
                method.as_str(),
                &format!("{} {route}", method.as_str()),
                &presented_key,
                200,
                AuditMeta::default(),
            );
            let body_out = if res.is_object() || res.is_array() {
                res
            } else {
                json!({"ok": true})
            };
            return Ok(Json(body_out).into_response());
        }

        // Only PUT series / episode/monitor and POST series / command allowed
        let ok_route = (method == Method::PUT && matches!(route, "series" | "episode/monitor"))
            || (method == Method::POST && matches!(route, "series" | "command"));
        req_cond(ok_route, 403)?;
        req_cond(params.is_empty(), 400)?;
        req_cond(body_bytes.len() <= 1024 * 1024, 413)?;

        let body = parse_json_strict(&body_bytes).map_err(|_| SonarrErr::Rejected(400))?;
        let bobj = body.as_object().ok_or(SonarrErr::Rejected(400))?;

        // Fast-path RefreshMonitoredDownloads outside mutation lock
        if route == "command"
            && bobj.len() == 1
            && bobj.get("name").and_then(|v| v.as_str()) == Some("RefreshMonitoredDownloads")
        {
            req_cond(self.is_action_allowed("refresh_downloads"), 403)?;
            let res = self
                .backend(reqwest::Method::POST, "command", Some(&body), None, deadline)
                .await?;
            req_cond(
                res.is_object()
                    && res.get("name").and_then(|v| v.as_str()) == Some("RefreshMonitoredDownloads"),
                503,
            )?;
            self.record_success(
                route,
                method.as_str(),
                "RefreshMonitoredDownloads",
                &presented_key,
                200,
                AuditMeta::default(),
            );
            return Ok(Json(res).into_response());
        }

        if route == "series" && method == Method::POST {
            req_cond(self.is_action_allowed("add_series"), 403)?;
        } else if route == "series" && method == Method::PUT {
            req_cond(self.is_action_allowed("update_series"), 403)?;
        } else if route == "episode/monitor" && method == Method::PUT {
            req_cond(self.is_action_allowed("monitor_episodes"), 403)?;
        } else if route == "command" && method == Method::POST {
            if matches!(
                bobj.get("name").and_then(|v| v.as_str()),
                Some("MissingEpisodeSearch" | "EpisodeSearch")
            ) {
                req_cond(self.is_action_allowed("search_episodes"), 403)?;
            } else {
                return Err(SonarrErr::Rejected(403));
            }
        }

        let mut decision_meta = AuditMeta::default();
        let result = {
            let _guard = self.mutation_lock.lock().await;
            self.mutate(route, &body, deadline, &mut decision_meta).await?
        };

        let mut parts = Vec::new();
        if let Some(tvdb) = as_pos_i64(bobj.get("tvdbId")) {
            parts.push(format!("tvdb:{tvdb}"));
        }
        if let Some(name) = bobj.get("name").and_then(|v| v.as_str()) {
            parts.push(format!("cmd:{name}"));
        }
        if let Some(id) = as_pos_i64(bobj.get("id")) {
            parts.push(format!("id:{id}"));
        }
        if let Some(robj) = result.as_object() {
            if let Some(t) = robj.get("title").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                decision_meta.title = Some(t.to_string());
            }
            if let Some(tm) = as_pos_i64(robj.get("tmdbId")) {
                decision_meta.tmdb_id = Some(tm);
            }
            decision_meta.tvdb_id = as_pos_i64(robj.get("tvdbId")).or_else(|| as_pos_i64(bobj.get("tvdbId")));
            if let Some(Value::Array(seasons)) = robj.get("seasons") {
                let mut s_nums: Vec<i64> = seasons
                    .iter()
                    .filter(|s| s.get("monitored") == Some(&Value::Bool(true)))
                    .filter_map(|s| as_strict_i64(s.get("seasonNumber")).filter(|&n| n >= 0))
                    .collect();
                s_nums.sort_unstable();
                s_nums.dedup();
                if !s_nums.is_empty() {
                    decision_meta.seasons = Some(s_nums);
                }
            }
        }
        self.record_success(
            route,
            method.as_str(),
            &parts.join(" "),
            &presented_key,
            200,
            decision_meta,
        );
        Ok(Json(result).into_response())
    }
}
