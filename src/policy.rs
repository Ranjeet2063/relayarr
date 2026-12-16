//! Selective-4K policy snapshot loader & Decision struct.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::util::{as_finite_f64, as_pos_i64, as_strict_i64};

#[derive(Debug, Clone)]
pub struct Decision {
    pub profile_id: Option<i64>,
    pub reasons: Vec<String>,
    pub version: String,
    pub profile_name: Option<String>,
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub root_folder: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    pub version: String,
    pub approved_4k_tmdb_ids: HashSet<i64>,
}

type CacheKey = (String, i64, i64, u64);
type PolicyCacheEntry = Option<(CacheKey, Arc<PolicySnapshot>)>;

fn policy_cache() -> &'static Mutex<PolicyCacheEntry> {
    static CACHE: OnceLock<Mutex<PolicyCacheEntry>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn require(cond: bool) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err("Invalid selective-4K policy snapshot".to_string())
    }
}

fn parse_rfc3339_tz(s: &str) -> bool {
    DateTime::parse_from_rfc3339(s).is_ok()
}

pub fn load_policy(path: impl AsRef<Path>) -> Result<Arc<PolicySnapshot>, String> {
    let p = path.as_ref();
    let cache_key = fs::metadata(p).ok().map(|m| {
        (
            p.to_string_lossy().to_string(),
            m.mtime(),
            m.mtime_nsec(),
            m.size(),
        )
    });

    if let Some(ref ck) = cache_key {
        let guard = policy_cache().lock().unwrap();
        if let Some((ref existing_key, ref snap)) = *guard {
            if existing_key == ck {
                return Ok(Arc::clone(snap));
            }
        }
    }

    let text = fs::read_to_string(p).map_err(|_| "Invalid selective-4K policy snapshot".to_string())?;
    let policy: Value =
        serde_json::from_str(&text).map_err(|_| "Invalid selective-4K policy snapshot".to_string())?;

    let version = policy
        .get("version")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("1")
        .to_string();

    if let Some(mode) = policy.get("curated_source_policy").and_then(|v| v.as_str()) {
        require(mode == "rolling" || mode == "approved_snapshot")?;
        if mode == "approved_snapshot" {
            if let Some(approval) = policy.get("source_snapshot_approval").and_then(|v| v.as_object()) {
                require(
                    approval
                        .get("approved_by")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.trim().is_empty()),
                )?;
                require(
                    approval
                        .get("approved_at_utc")
                        .and_then(|v| v.as_str())
                        .is_some_and(parse_rfc3339_tz),
                )?;
            }
        }
    }

    if let Some(profiles) = policy.get("profiles") {
        let p4k = as_pos_i64(profiles.get("4k"))
            .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
        let p1080 = as_pos_i64(profiles.get("1080p"))
            .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
        require(p4k != p1080)?;
    }

    let mut approved_set = HashSet::new();
    let mut held_set = HashSet::new();
    for field in [
        "approved_4k_tmdb_ids",
        "held_tmdb_ids",
        "company_ids",
        "uncertain_company_ids",
        "collection_ids",
        "compilation_tmdb_ids",
        "director_ids",
        "actor_ids",
    ] {
        let Some(raw_field) = policy.get(field) else {
            if field == "approved_4k_tmdb_ids" {
                return Err("Invalid selective-4K policy snapshot".to_string());
            }
            continue;
        };
        let arr = raw_field
            .as_array()
            .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
        let mut seen = HashSet::with_capacity(arr.len());
        for item in arr {
            let id = as_pos_i64(Some(item))
                .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
            require(seen.insert(id))?;
        }
        if field == "approved_4k_tmdb_ids" {
            approved_set = seen;
        } else if field == "held_tmdb_ids" {
            held_set = seen;
        }
    }
    require(held_set.is_disjoint(&approved_set))?;

    if let Some(raw_billing) = policy.get("maximum_billing_order") {
        let max_billing = as_strict_i64(Some(raw_billing))
            .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
        require(max_billing >= 0)?;
    }
    if let Some(raw_age) = policy.get("max_source_age_days") {
        require(as_pos_i64(Some(raw_age)).is_some())?;
    }
    if let Some(raw_utc) = policy.get("source_snapshot_utc") {
        require(raw_utc.as_str().is_some_and(parse_rfc3339_tz))?;
    }

    if let Some(audience) = policy.get("audience") {
        for lane in ["imdb", "tmdb"] {
            if let Some(thr) = audience.get(lane) {
                let min_r = as_finite_f64(thr.get("minimum_rating"))
                    .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
                require((0.0..=10.0).contains(&min_r))?;
                let min_v = as_strict_i64(thr.get("minimum_votes"))
                    .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
                require(min_v >= 0)?;
            }
        }
    }

    if let Some(raw_sources) = policy.get("sources") {
        let sources = raw_sources
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
        for src in sources {
            require(src.get("name").and_then(|v| v.as_str()).is_some())?;
            require(src.get("complete").and_then(|v| v.as_bool()).is_some())?;
            let entries = src
                .get("entries")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
            for entry in entries {
                require(
                    entry
                        .get("title")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.is_empty()),
                )?;
                let yr = as_strict_i64(entry.get("year"))
                    .ok_or_else(|| "Invalid selective-4K policy snapshot".to_string())?;
                require(yr > 1800)?;
                require(
                    entry
                        .get("url")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s.starts_with("https://")),
                )?;
            }
        }
    }

    let _ = Utc::now();
    let snap = Arc::new(PolicySnapshot {
        version,
        approved_4k_tmdb_ids: approved_set,
    });
    if let Some(ck) = cache_key {
        let mut guard = policy_cache().lock().unwrap();
        *guard = Some((ck, Arc::clone(&snap)));
    }
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_policy_snapshot_loads_without_unused_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        fs::write(&path, r#"{"version":"custom-1","approved_4k_tmdb_ids":[603,155]}"#).unwrap();
        let snap = load_policy(&path).unwrap();
        assert_eq!(snap.version, "custom-1");
        assert!(snap.approved_4k_tmdb_ids.contains(&603));
        assert!(snap.approved_4k_tmdb_ids.contains(&155));
    }
}
