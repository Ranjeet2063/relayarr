//! Visual upgrade rules for Radarr (movie quality) and Sonarr (series profile).

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{Datelike, NaiveDate, Utc};
use serde_json::{json, Map, Value};

use crate::policy::PolicySnapshot;
use crate::util::{
    as_finite_f64, as_pos_i64, as_strict_i64, atomic_write_0600, is_valid_canonical_posix_root,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Int,
    Float,
    Str,
    Bool,
    ListStr,
    ListInt,
}

fn schema_field(service: &str, field: &str) -> Option<(FieldKind, &'static [&'static str])> {
    const NUM_OPS: &[&str] = &["eq", "ne", "gt", "gte", "lt", "lte"];
    const ID_OPS: &[&str] = &["eq", "ne", "in_list"];
    const STR_OPS: &[&str] = &["eq", "ne", "contains"];
    const LIST_OPS: &[&str] = &["contains", "not_contains", "contains_any", "contains_all"];
    const BOOL_OPS: &[&str] = &["is_true", "is_false"];

    match service {
        "radarr" => match field {
            "tmdb_id" | "collection_id" => Some((FieldKind::Int, ID_OPS)),
            "imdb_id" => Some((FieldKind::Str, ID_OPS)),
            "title" => Some((FieldKind::Str, STR_OPS)),
            "year" | "votes" | "imdb_votes" | "trakt_votes" | "runtime" | "release_age_days" => {
                Some((FieldKind::Int, NUM_OPS))
            }
            "rating" | "imdb_rating" | "trakt_rating" | "metacritic" | "rotten_tomatoes" | "popularity" => {
                Some((FieldKind::Float, NUM_OPS))
            }
            "original_language" => Some((FieldKind::Str, ID_OPS)),
            "genre" | "studio" | "director" | "cast" => Some((FieldKind::ListStr, LIST_OPS)),
            "studio_id" => Some((FieldKind::ListInt, LIST_OPS)),
            "in_approved_snapshot" | "adult" | "is_current_year" => {
                Some((FieldKind::Bool, BOOL_OPS))
            }
            _ => None,
        },
        "sonarr" => match field {
            "tvdb_id" | "tvmaze_id" | "tvrage_id" | "tmdb_id" | "requested_profile_id" => {
                Some((FieldKind::Int, ID_OPS))
            }
            "imdb_id" => Some((FieldKind::Str, ID_OPS)),
            "title" | "network" => Some((FieldKind::Str, STR_OPS)),
            "year" | "votes" | "imdb_votes" | "seasons_count" | "monitored_seasons_count" => {
                Some((FieldKind::Int, NUM_OPS))
            }
            "rating" | "imdb_rating" => Some((FieldKind::Float, NUM_OPS)),
            "genre" => Some((FieldKind::ListStr, LIST_OPS)),
            "is_current_year" => Some((FieldKind::Bool, BOOL_OPS)),
            _ => None,
        },
        _ => None,
    }
}

pub fn validate_rule(
    raw: &Value,
    service: &str,
    allowed_profile_ids: Option<&HashSet<i64>>,
) -> Result<Value, String> {
    if service != "radarr" && service != "sonarr" {
        return Err(format!("unknown service '{service}'"));
    }
    let obj = raw
        .as_object()
        .ok_or_else(|| "rule must be an object".to_string())?;
    let rule_id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty() && s.len() <= 100)
        .ok_or_else(|| "rule name required (max 100 chars)".to_string())?;

    let priority = match obj.get("priority") {
        None => 100,
        Some(v) => as_strict_i64(Some(v)).ok_or_else(|| "priority must be an integer".to_string())?,
    };

    let conditions = obj
        .get("conditions")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty() && a.len() <= 20)
        .ok_or_else(|| "conditions must be a non-empty list (max 20)".to_string())?;

    let mut checked = Vec::with_capacity(conditions.len());
    for cond in conditions {
        let cobj = cond
            .as_object()
            .ok_or_else(|| "condition must be an object".to_string())?;
        let field = cobj
            .get("field")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("unknown {service} field None"))?;
        let (kind, allowed_ops) = schema_field(service, field)
            .ok_or_else(|| format!("unknown {service} field '{field}'"))?;
        let op = cobj
            .get("op")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("op None not allowed for field '{field}'"))?;
        if !allowed_ops.contains(&op) {
            return Err(format!("op '{op}' not allowed for field '{field}'"));
        }
        let value = cobj.get("value").cloned().unwrap_or(Value::Null);

        if op == "is_true" || op == "is_false" {
            // no value requirement
        } else if op == "in_list" && matches!(kind, FieldKind::Int | FieldKind::Str) {
            let arr = value
                .as_array()
                .filter(|a| !a.is_empty())
                .ok_or_else(|| format!("field {field} in_list expects a non-empty list"))?;
            if kind == FieldKind::Int && !arr.iter().all(|v| as_strict_i64(Some(v)).is_some()) {
                return Err(format!("field {field} in_list expects integers"));
            }
            if kind == FieldKind::Str && !arr.iter().all(|v| v.is_string()) {
                return Err(format!("field {field} in_list expects strings"));
            }
        } else {
            match kind {
                FieldKind::Int => {
                    if as_strict_i64(Some(&value)).is_none() {
                        return Err(format!("field {field} expects integer value"));
                    }
                }
                FieldKind::Float => {
                    if as_finite_f64(Some(&value)).is_none() {
                        return Err(format!("field {field} expects numeric value"));
                    }
                }
                FieldKind::Str => {
                    if !value.is_string() {
                        return Err(format!("field {field} expects string value"));
                    }
                }
                FieldKind::ListInt => {
                    if op == "contains_any" || op == "contains_all" {
                        let ok = value.as_array().is_some_and(|arr| {
                            !arr.is_empty()
                                && arr.len() <= 50
                                && arr.iter().all(|v| as_strict_i64(Some(v)).is_some())
                        });
                        if !ok {
                            return Err(format!(
                                "field {field} {op} expects a non-empty list of integers (max 50)"
                            ));
                        }
                    } else if as_strict_i64(Some(&value)).is_none() {
                        return Err(format!("field {field} expects integer value(s)"));
                    }
                }
                FieldKind::ListStr => {
                    if op == "contains_any" || op == "contains_all" {
                        let ok = value.as_array().is_some_and(|arr| {
                            !arr.is_empty()
                                && arr.len() <= 50
                                && arr
                                    .iter()
                                    .all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
                        });
                        if !ok {
                            return Err(format!(
                                "field {field} {op} expects a non-empty list of strings (max 50)"
                            ));
                        }
                    } else if !value.is_string() {
                        return Err(format!("field {field} expects string value"));
                    }
                }
                FieldKind::Bool => {
                    return Err(format!("field {field} only supports is_true/is_false"));
                }
            }
        }

        checked.push(json!({
            "field": field,
            "op": op,
            "value": value,
        }));
    }

    let action = obj
        .get("action")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "action required".to_string())?;

    let match_mode = obj
        .get("match")
        .and_then(|v| v.as_str())
        .unwrap_or("all");
    if match_mode != "all" && match_mode != "any" {
        return Err("match must be 'all' or 'any'".to_string());
    }

    let action_type = action
        .get("type")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("apply_profile");
    if action_type != "apply_profile" && action_type != "keep_default" {
        return Err("action.type must be 'apply_profile' or 'keep_default'".to_string());
    }

    let mut clean_action = Map::new();
    if action_type == "keep_default" {
        clean_action.insert("type".to_string(), Value::String("keep_default".to_string()));
    } else {
        let pid = as_pos_i64(action.get("profile_id"))
            .ok_or_else(|| "action needs positive profile_id and profile_name".to_string())?;
        let pname = action
            .get("profile_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "action needs positive profile_id and profile_name".to_string())?;
        if let Some(allowed) = allowed_profile_ids {
            if !allowed.contains(&pid) {
                let mut sorted: Vec<i64> = allowed.iter().copied().collect();
                sorted.sort_unstable();
                return Err(format!("profile_id {pid} not in allowed profiles {sorted:?}"));
            }
        }
        clean_action.insert("profile_id".to_string(), Value::Number(pid.into()));
        clean_action.insert(
            "profile_name".to_string(),
            Value::String(pname.trim().to_string()),
        );
    }

    if let Some(rf_val) = action.get("root_folder") {
        if !rf_val.is_null() && rf_val.as_str() != Some("") {
            let rf = rf_val
                .as_str()
                .filter(|s| is_valid_canonical_posix_root(s))
                .ok_or_else(|| {
                    "action.root_folder must be a clean canonical absolute path".to_string()
                })?;
            clean_action.insert("root_folder".to_string(), Value::String(rf.to_string()));
        }
    }

    let enabled = match obj.get("enabled") {
        None => true,
        Some(v) => v.as_bool() == Some(true),
    };

    let mut out = Map::new();
    out.insert(
        "id".to_string(),
        match rule_id {
            Some(id) => Value::String(id),
            None => Value::Null,
        },
    );
    out.insert("service".to_string(), Value::String(service.to_string()));
    out.insert("name".to_string(), Value::String(name.trim().to_string()));
    out.insert("enabled".to_string(), Value::Bool(enabled));
    out.insert("priority".to_string(), Value::Number(priority.into()));
    out.insert("conditions".to_string(), Value::Array(checked));
    out.insert("action".to_string(), Value::Object(clean_action));
    if match_mode != "all" {
        out.insert("match".to_string(), Value::String(match_mode.to_string()));
    }
    Ok(Value::Object(out))
}

pub fn validate_rules(
    raw_list: &Value,
    service: &str,
    allowed_profile_ids: Option<&HashSet<i64>>,
) -> Result<Vec<Value>, String> {
    let arr = raw_list
        .as_array()
        .ok_or_else(|| "rules must be a list".to_string())?;
    let mut rules = Vec::with_capacity(arr.len());
    let mut seen_names = HashSet::new();
    let mut seen_ids = HashSet::new();
    let mut seen_priorities = HashSet::new();
    for raw in arr {
        let rule = validate_rule(raw, service, allowed_profile_ids)?;
        let name = rule["name"].as_str().unwrap_or("").to_string();
        if !seen_names.insert(name.clone()) {
            return Err(format!("duplicate rule name '{name}'"));
        }
        if let Some(id) = rule.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            if !seen_ids.insert(id.to_string()) {
                return Err(format!("duplicate rule id '{id}'"));
            }
        }
        if let Some(prio) = rule.get("priority").and_then(|v| v.as_i64()) {
            if !seen_priorities.insert(prio) {
                return Err(format!("duplicate rule priority {prio}"));
            }
        }
        rules.push(rule);
    }
    Ok(rules)
}

fn contains_one(actual: &Value, expected: &Value) -> bool {
    match actual {
        Value::Array(arr) => {
            if let Some(exp_s) = expected.as_str() {
                let exp_low = exp_s.to_lowercase();
                arr.iter()
                    .any(|x| x.as_str().is_some_and(|s| s.to_lowercase() == exp_low))
            } else {
                arr.iter().any(|x| values_equal(x, expected))
            }
        }
        Value::String(s) => expected
            .as_str()
            .is_some_and(|e| s.to_lowercase().contains(&e.to_lowercase())),
        _ => false,
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64()) {
                ia == ib
            } else if let (Some(fa), Some(fb)) = (na.as_f64(), nb.as_f64()) {
                fa == fb
            } else {
                false
            }
        }
        _ => a == b,
    }
}

fn cmp_numbers(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    let fa = as_finite_f64(Some(a))?;
    let fb = as_finite_f64(Some(b))?;
    fa.partial_cmp(&fb)
}

fn check_cond(cond: &Value, actual: Option<&Value>) -> bool {
    let op = cond.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let expected = cond.get("value").unwrap_or(&Value::Null);
    if op == "is_true" {
        return actual == Some(&Value::Bool(true));
    }
    if op == "is_false" {
        return actual == Some(&Value::Bool(false));
    }
    let Some(act) = actual.filter(|v| !v.is_null()) else {
        return false;
    };
    match op {
        "eq" => values_equal(act, expected),
        "ne" => !values_equal(act, expected),
        "gt" => cmp_numbers(act, expected) == Some(std::cmp::Ordering::Greater),
        "gte" => matches!(
            cmp_numbers(act, expected),
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
        ),
        "lt" => cmp_numbers(act, expected) == Some(std::cmp::Ordering::Less),
        "lte" => matches!(
            cmp_numbers(act, expected),
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
        ),
        "contains" => contains_one(act, expected),
        "not_contains" => !contains_one(act, expected),
        "contains_any" => expected
            .as_array()
            .is_some_and(|arr| arr.iter().any(|e| contains_one(act, e))),
        "contains_all" => expected
            .as_array()
            .is_some_and(|arr| arr.iter().all(|e| contains_one(act, e))),
        "in_list" => expected
            .as_array()
            .is_some_and(|arr| arr.iter().any(|e| values_equal(act, e))),
        _ => false,
    }
}

pub fn evaluate(context: &Value, rules: &[Value], service: &str) -> (Option<Value>, Vec<Value>) {
    let mut ordered: Vec<&Value> = rules
        .iter()
        .filter(|r| r.get("service").and_then(|v| v.as_str()).unwrap_or(service) == service)
        .collect();
    ordered.sort_by(|a, b| {
        let pa = a.get("priority").and_then(|v| v.as_i64()).unwrap_or(100);
        let pb = b.get("priority").and_then(|v| v.as_i64()).unwrap_or(100);
        let na = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let nb = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
        (pa, na).cmp(&(pb, nb))
    });

    let mut trace = Vec::new();
    for rule in ordered {
        let enabled = rule.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        if !enabled {
            trace.push(json!({
                "rule": rule.get("name").cloned().unwrap_or(Value::Null),
                "id": rule.get("id").cloned().unwrap_or(Value::Null),
                "matched": false,
                "skipped": true,
                "checks": [],
            }));
            continue;
        }
        let mode = if rule.get("match").and_then(|v| v.as_str()) == Some("any") {
            "any"
        } else {
            "all"
        };
        let mut checks = Vec::new();
        let conds = rule
            .get("conditions")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for cond in &conds {
            let field = cond.get("field").and_then(|v| v.as_str()).unwrap_or("");
            let op = cond.get("op").and_then(|v| v.as_str()).unwrap_or("");
            let actual = context.get(field);
            let passed = check_cond(cond, actual);
            checks.push(json!({
                "field": field,
                "op": op,
                "expected": cond.get("value").cloned().unwrap_or(Value::Null),
                "actual": actual.cloned().unwrap_or(Value::Null),
                "pass": passed,
            }));
        }
        let matched = if checks.is_empty() {
            false
        } else if mode == "any" {
            checks.iter().any(|c| c["pass"].as_bool() == Some(true))
        } else {
            checks.iter().all(|c| c["pass"].as_bool() == Some(true))
        };
        trace.push(json!({
            "rule": rule.get("name").cloned().unwrap_or(Value::Null),
            "id": rule.get("id").cloned().unwrap_or(Value::Null),
            "match": mode,
            "matched": matched,
            "checks": checks,
        }));
        if matched {
            return (Some(rule.clone()), trace);
        }
    }
    (None, trace)
}

fn extract_names(items: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(Value::Array(arr)) = items {
        for it in arr {
            if let Some(s) = it.get("name").and_then(|v| v.as_str()) {
                out.push(s.to_string());
            } else if let Some(s) = it.as_str() {
                out.push(s.to_string());
            }
        }
    }
    out
}

pub fn radarr_context(metadata: &Value, policy: &PolicySnapshot) -> Value {
    let companies = metadata
        .get("production_companies")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let crew = metadata
        .get("credits")
        .and_then(|c| c.get("crew"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let cast = metadata
        .get("credits")
        .and_then(|c| c.get("cast"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let now_date = Utc::now().date_naive();
    let release = metadata.get("release_date").and_then(|v| v.as_str()).unwrap_or("");
    let mut year = as_strict_i64(metadata.get("year"));
    let mut release_age_days: Option<i64> = None;
    if release.len() >= 4 && release[..4].chars().all(|c| c.is_ascii_digit()) {
        if year.is_none() {
            year = release[..4].parse::<i64>().ok();
        }
        if release.len() >= 10 {
            if let Ok(rel_date) = NaiveDate::parse_from_str(&release[..10], "%Y-%m-%d") {
                release_age_days = Some((now_date - rel_date).num_days());
            }
        }
    }

    let studio_id: Vec<i64> = companies
        .iter()
        .filter_map(|c| as_strict_i64(c.get("id")))
        .collect();
    let director: Vec<String> = crew
        .iter()
        .filter(|c| c.get("job").and_then(|v| v.as_str()) == Some("Director"))
        .filter_map(|c| c.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    let cast_names: Vec<String> = cast
        .iter()
        .take(10)
        .filter_map(|c| c.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    let tmdb_id = as_strict_i64(metadata.get("id"));
    let in_approved = tmdb_id.is_some_and(|id| policy.approved_4k_tmdb_ids.contains(&id));
    let coll_id = metadata
        .get("belongs_to_collection")
        .and_then(|c| c.get("id"))
        .cloned()
        .unwrap_or(Value::Null);
    let is_current_year = year.is_some_and(|y| y >= now_date.year() as i64);

    json!({
        "tmdb_id": metadata.get("id").cloned().unwrap_or(Value::Null),
        "imdb_id": metadata.get("imdb_id").cloned().unwrap_or(Value::Null),
        "title": metadata.get("title").cloned().unwrap_or(Value::Null),
        "year": year,
        "rating": metadata.get("vote_average").cloned().unwrap_or(Value::Null),
        "votes": metadata.get("vote_count").cloned().unwrap_or(Value::Null),
        "imdb_rating": metadata.get("imdb_rating").cloned().unwrap_or(Value::Null),
        "imdb_votes": metadata.get("imdb_votes").cloned().unwrap_or(Value::Null),
        "trakt_rating": metadata.get("trakt_rating").cloned().unwrap_or(Value::Null),
        "trakt_votes": metadata.get("trakt_votes").cloned().unwrap_or(Value::Null),
        "metacritic": metadata.get("metacritic").cloned().unwrap_or(Value::Null),
        "rotten_tomatoes": metadata.get("rotten_tomatoes").cloned().unwrap_or(Value::Null),
        "runtime": metadata.get("runtime").cloned().unwrap_or(Value::Null),
        "popularity": metadata.get("popularity").cloned().unwrap_or(Value::Null),
        "original_language": metadata.get("original_language").cloned().unwrap_or(Value::Null),
        "genre": extract_names(metadata.get("genres")),
        "studio_id": studio_id,
        "studio": extract_names(metadata.get("production_companies")),
        "collection_id": coll_id,
        "director": director,
        "cast": cast_names,
        "in_approved_snapshot": in_approved,
        "adult": metadata.get("adult").and_then(|v| v.as_bool()) == Some(true),
        "release_age_days": release_age_days,
        "is_current_year": is_current_year,
    })
}

fn rating_child(ratings: Option<&Map<String, Value>>, key: &str) -> (Option<f64>, Option<i64>) {
    let Some(obj) = ratings.and_then(|r| r.get(key)).and_then(|v| v.as_object()) else {
        return (None, None);
    };
    (
        as_finite_f64(obj.get("value")).filter(|&v| v > 0.0),
        as_strict_i64(obj.get("votes")).filter(|&v| v > 0),
    )
}

pub fn sonarr_context(
    lookup: &Value,
    monitored_seasons: &[i64],
    requested_profile_id: Option<i64>,
) -> Value {
    let mut year = as_strict_i64(lookup.get("year"));
    if year.is_none() {
        if let Some(fa) = lookup.get("firstAired").and_then(|v| v.as_str()) {
            if fa.len() >= 4 {
                year = fa[..4].parse::<i64>().ok();
            }
        }
    }
    let network = match lookup.get("network") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Object(m)) => m
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    };
    let ratings = lookup.get("ratings").and_then(|v| v.as_object());
    let (nested_imdb, nested_imdb_votes) = rating_child(ratings, "imdb");
    let (tmdb_rating, tmdb_votes) = rating_child(ratings, "tmdb");
    let flat_rating = ratings
        .and_then(|r| as_finite_f64(r.get("value")))
        .filter(|&v| v > 0.0);
    let flat_votes = ratings
        .and_then(|r| as_strict_i64(r.get("votes")))
        .filter(|&v| v > 0);
    // Sonarr sends one rating, plus TVDB, TVmaze, IMDb, and TMDB ids.
    // The single rating is what series rules compare. Nested imdb/tmdb
    // objects are used when a lookup actually includes both.
    let imdb_rating = nested_imdb.or(flat_rating);
    let imdb_votes = nested_imdb_votes.or(flat_votes);
    let tvmaze_id = as_strict_i64(lookup.get("tvMazeId")).filter(|&n| n > 0);
    let tvrage_id = as_strict_i64(lookup.get("tvRageId")).filter(|&n| n > 0);
    let imdb_id = lookup
        .get("imdbId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let seasons_count = lookup
        .get("seasons")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let is_current_year = year.is_some_and(|y| y >= Utc::now().year() as i64);

    json!({
        "tvdb_id": lookup.get("tvdbId").cloned().unwrap_or(Value::Null),
        "tvmaze_id": tvmaze_id,
        "tvrage_id": tvrage_id,
        "imdb_id": imdb_id,
        "tmdb_id": lookup.get("tmdbId").cloned().unwrap_or(Value::Null),
        "title": lookup.get("title").cloned().unwrap_or(Value::Null),
        "year": year,
        "rating": tmdb_rating,
        "votes": tmdb_votes,
        "imdb_rating": imdb_rating,
        "imdb_votes": imdb_votes,
        "genre": extract_names(lookup.get("genres")),
        "network": network,
        "seasons_count": seasons_count,
        "monitored_seasons_count": monitored_seasons.len(),
        "requested_profile_id": requested_profile_id,
        "is_current_year": is_current_year,
    })
}

fn parse_rules_file(path: &Path) -> Result<Vec<Value>, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let arr = val
        .as_array()
        .ok_or_else(|| "rules file must contain a list".to_string())?;
    Ok(arr
        .iter()
        .filter(|r| {
            r.is_object()
                && matches!(
                    r.get("service").and_then(|v| v.as_str()),
                    Some("radarr" | "sonarr")
                )
        })
        .cloned()
        .collect())
}

struct RulesCache {
    mtime: Option<(i64, i64)>,
    rules: Vec<Value>,
    load_error: bool,
}

pub struct RulesStore {
    path: PathBuf,
    state: Mutex<RulesCache>,
}

impl RulesStore {
    pub fn open(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            state: Mutex::new(RulesCache {
                mtime: None,
                rules: Vec::new(),
                load_error: false,
            }),
        }
    }

    fn bak(&self) -> PathBuf {
        self.path.with_extension("json.bak")
    }

    pub fn load_error(&self) -> bool {
        self.state.lock().unwrap().load_error
    }

    fn load_locked(&self, cache: &mut RulesCache) -> Result<Vec<Value>, String> {
        let meta = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let bak = self.bak();
                if bak.exists() {
                    match parse_rules_file(&bak) {
                        Ok(rules) => {
                            cache.load_error = true;
                            return Ok(rules);
                        }
                        Err(_) => {
                            cache.load_error = true;
                            return Err("rules file missing and backup corrupt/unreadable".to_string());
                        }
                    }
                }
                cache.load_error = false;
                return Ok(Vec::new());
            }
            Err(e) => {
                let bak = self.bak();
                cache.load_error = true;
                if bak.exists() {
                    if let Ok(rules) = parse_rules_file(&bak) {
                        return Ok(rules);
                    }
                }
                return Err(format!("rules file unreadable ({e}) and no valid backup"));
            }
        };
        let mtime = (meta.mtime(), meta.mtime_nsec());
        if !cache.rules.is_empty() && cache.mtime == Some(mtime) {
            return Ok(cache.rules.clone());
        }
        let rules = match parse_rules_file(&self.path) {
            Ok(r) => {
                cache.load_error = false;
                r
            }
            Err(_) => {
                cache.load_error = true;
                parse_rules_file(&self.bak())
                    .map_err(|_| "rules file corrupt and no valid backup".to_string())?
            }
        };
        cache.mtime = Some(mtime);
        cache.rules = rules.clone();
        Ok(rules)
    }

    pub fn get(&self, service: &str) -> Result<Vec<Value>, String> {
        let mut cache = self.state.lock().unwrap();
        let all = self.load_locked(&mut cache)?;
        Ok(all
            .into_iter()
            .filter(|r| r.get("service").and_then(|v| v.as_str()) == Some(service))
            .collect())
    }

    pub fn all(&self) -> Result<Vec<Value>, String> {
        let mut cache = self.state.lock().unwrap();
        self.load_locked(&mut cache)
    }

    pub fn save(&self, rules: &[Value]) -> Result<Vec<Value>, String> {
        let serialized = serde_json::to_string_pretty(rules).map_err(|e| e.to_string())?;
        atomic_write_0600(&self.path, &serialized, true).map_err(|e| e.to_string())?;
        let mut cache = self.state.lock().unwrap();
        cache.mtime = None;
        cache.rules.clear();
        cache.load_error = false;
        self.load_locked(&mut cache)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn missing_rules_file_is_empty_without_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = RulesStore::open(dir.path().join("rules.json"));
        let rules = store.all().unwrap();
        assert!(rules.is_empty());
        assert!(!store.load_error());
    }

    #[test]
    fn corrupt_rules_file_without_backup_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        fs::write(&path, "{not valid json").unwrap();
        let store = RulesStore::open(&path);
        assert!(store.all().is_err());
        assert!(store.load_error());
    }

    #[test]
    fn unreadable_rules_file_without_backup_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        fs::write(&path, "[]").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let store = RulesStore::open(&path);
        let res = store.all();
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        if res.is_err() {
            assert!(store.load_error());
        }
    }
}
