//! Read-only TMDB details and Radarr native rating lookup for rule evaluation.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde_json::{Map, Value};

use crate::policy::{load_policy, Decision};
use crate::rules::{evaluate, radarr_context, RulesStore};
use crate::util::build_service_http_client;

/// Build a hardened HTTP client (no env proxy, no redirects).
pub fn build_http_client(timeout_secs: f64) -> Client {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs_f64(timeout_secs.max(1.0)))
        .build()
        .expect("reqwest client build")
}

/// Best-effort read-only TMDB TV lookup for Sonarr rating rules.
pub async fn fetch_tmdb_tv(
    tmdb_id: i64,
    tmdb_key: &str,
    tmdb_base_url: &str,
    timeout_secs: f64,
) -> Option<Value> {
    if tmdb_key.is_empty() || tmdb_id <= 0 {
        return None;
    }
    let client = build_http_client(timeout_secs);
    let url = format!("{}/tv/{tmdb_id}", tmdb_base_url.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .query(&[("api_key", tmdb_key)])
        .send()
        .await
        .ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let data: Value = resp.json().await.ok()?;
    if data.is_object() && data.get("id").and_then(|v| v.as_i64()) == Some(tmdb_id) {
        Some(data)
    } else {
        None
    }
}

#[derive(Clone)]
pub struct MetadataClassifier {
    pub policy_path: PathBuf,
    pub upstream_url: String,
    pub backend_key: String,
    pub tmdb_key: String,
    pub upstream_host: Option<String>,
    pub tmdb_base_url: String,
    pub timeout_secs: f64,
    pub rules_store: Option<Arc<RulesStore>>,
}

impl MetadataClassifier {
    pub async fn fetch_metadata(&self, tmdb_id: i64) -> Result<Value, String> {
        let client = build_service_http_client(&self.upstream_url, self.timeout_secs)?;
        let tmdb_url = format!("{}/movie/{tmdb_id}", self.tmdb_base_url.trim_end_matches('/'));
        let lookup_url = format!("{}/movie/lookup", self.upstream_url.trim_end_matches('/'));

        let details_fut = client
            .get(&tmdb_url)
            .query(&[
                ("api_key", self.tmdb_key.as_str()),
                ("append_to_response", "credits,external_ids"),
            ])
            .send();

        let mut lookup_req = client
            .get(&lookup_url)
            .query(&[("term", format!("tmdb:{tmdb_id}"))])
            .header("X-Api-Key", &self.backend_key);
        if let Some(ref host) = self.upstream_host {
            lookup_req = lookup_req.header("Host", host);
        }
        let lookup_fut = lookup_req.send();

        let (details_res, lookup_res) = tokio::join!(details_fut, lookup_fut);
        let details_resp = details_res.map_err(|e| e.to_string())?;
        if !details_resp.status().is_success() {
            return Err(format!("TMDB status {}", details_resp.status()));
        }
        let lookup_resp = lookup_res.map_err(|e| e.to_string())?;
        if !lookup_resp.status().is_success() {
            return Err(format!("Radarr lookup status {}", lookup_resp.status()));
        }

        let mut metadata: Value = details_resp.json().await.map_err(|e| e.to_string())?;
        if !metadata.is_object() || metadata.get("id").and_then(|v| v.as_i64()) != Some(tmdb_id) {
            return Err("TMDB identity mismatch".to_string());
        }
        let lookup_val: Value = lookup_resp.json().await.map_err(|e| e.to_string())?;
        let rows: Vec<&Value> = lookup_val
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|m| m.get("tmdbId").and_then(|v| v.as_i64()) == Some(tmdb_id))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                "imdb_rating_status".to_string(),
                Value::String("unknown".to_string()),
            );
            if rows.len() == 1 {
                if let Some(imdb) = rows[0]
                    .get("ratings")
                    .and_then(|r| r.get("imdb"))
                    .and_then(|v| v.as_object())
                {
                    if let Some(v) = imdb.get("value") {
                        obj.insert("imdb_rating".to_string(), v.clone());
                    }
                    if let Some(v) = imdb.get("votes") {
                        obj.insert("imdb_votes".to_string(), v.clone());
                    }
                    obj.insert(
                        "imdb_rating_status".to_string(),
                        Value::String("ok".to_string()),
                    );
                }
            }
        }
        Ok(metadata)
    }

    pub async fn classify(&self, tmdb_id: i64) -> Result<Decision, String> {
        let metadata = self.fetch_metadata(tmdb_id).await?;
        let policy = load_policy(&self.policy_path)?;
        let rules = match &self.rules_store {
            Some(store) => store.get("radarr")?,
            None => Vec::new(),
        };
        if !rules.is_empty() {
            let ctx = radarr_context(&metadata, &policy);
            let (hit, _trace) = evaluate(&ctx, &rules, "radarr");
            if let Some(rule) = hit {
                let rule_id = rule.get("id").and_then(|v| v.as_str()).map(str::to_string);
                let rule_name = rule.get("name").and_then(|v| v.as_str()).map(str::to_string);
                let label = rule_id
                    .as_deref()
                    .or(rule_name.as_deref())
                    .unwrap_or("rule");
                let act = rule
                    .get("action")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_else(Map::new);
                let root_folder = act
                    .get("root_folder")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if act.get("type").and_then(|v| v.as_str()) == Some("keep_default") {
                    return Ok(Decision {
                        profile_id: None,
                        reasons: vec![format!("rule:{label}")],
                        version: policy.version.clone(),
                        profile_name: None,
                        rule_id,
                        rule_name,
                        root_folder,
                    });
                }
                let profile_id = act.get("profile_id").and_then(|v| v.as_i64());
                let profile_name = act
                    .get("profile_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                return Ok(Decision {
                    profile_id,
                    reasons: vec![format!("rule:{label}")],
                    version: policy.version.clone(),
                    profile_name,
                    rule_id,
                    rule_name,
                    root_folder,
                });
            }
        }
        Ok(Decision {
            profile_id: None,
            reasons: vec!["no_matching_rule".to_string()],
            version: policy.version.clone(),
            profile_name: None,
            rule_id: None,
            rule_name: None,
            root_folder: None,
        })
    }
}
