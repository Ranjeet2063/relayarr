//! Per-service Seerr API permissions: live-applied allow/block + notify-on-block controls.
//!
//! Only documented endpoints used by Seerr (seerr-team/seerr) are listed here.
//! Any API endpoint or command outside Seerr's documented surface is always
//! blocked (403/405) with no override. Destructive / optional write permissions
//! default OFF. Changes persist in settings.json under `actions` and take effect
//! immediately without a gateway restart.

use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ActionSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub default_enabled: bool,
    pub default_notify: bool,
    pub danger: &'static str,
    pub warning_when_off: &'static str,
    pub warning_when_on: &'static str,
}

pub const RADARR_ACTIONS: &[ActionSpec] = &[
    ActionSpec {
        id: "reads",
        label: "Library & status reads",
        description: "GET /system/status, /qualityProfile, /rootfolder, /tag, /queue, /movie, /movie/{id}, /movie/lookup",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Turning off reads breaks Seerr connectivity, profiles, and library sync.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "add_movie",
        label: "Add movies",
        description: "POST /movie — add new movie requests (visual quality rules applied)",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr will not be able to add new movie requests.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "update_movie",
        label: "Update movie monitoring",
        description: "PUT /movie — re-monitor an existing movie and apply rules",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr will not be able to re-monitor existing movies.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "search_movie",
        label: "Trigger movie search",
        description: "POST /command (MoviesSearch) — trigger search for a requested movie",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr manual/auto movie searches will be blocked.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "refresh_downloads",
        label: "Refresh download queue",
        description: "POST /command (RefreshMonitoredDownloads) — polled every 30s by Seerr",
        default_enabled: true,
        default_notify: false,
        danger: "none",
        warning_when_off: "Disabling breaks Seerr's 30-second download status polling.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "manage_tags",
        label: "Create & rename tags",
        description: "POST /tag, PUT /tag/{id} — only needed if Seerr \"Tag Requests\" is enabled",
        default_enabled: false,
        default_notify: true,
        danger: "warn",
        warning_when_off: "",
        warning_when_on: "Allows Seerr to create and rename Radarr tags (used by Seerr's Tag Requests setting).",
    },
    ActionSpec {
        id: "delete_movie",
        label: "Delete movies",
        description: "DELETE /movie/{id} — permanently remove movies and media files from Radarr",
        default_enabled: false,
        default_notify: true,
        danger: "high",
        warning_when_off: "",
        warning_when_on: "Dangerous: allows callers with a Radarr caller key to permanently delete movies and files.",
    },
];

pub const SONARR_ACTIONS: &[ActionSpec] = &[
    ActionSpec {
        id: "reads",
        label: "Library & status reads",
        description: "GET /system/status, /qualityProfile, /languageprofile, /rootfolder, /tag, /queue, /series, /series/{id}, /series/lookup, /episode",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Turning off reads breaks Seerr connectivity, profiles, and library sync.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "add_series",
        label: "Add series",
        description: "POST /series — add new series requests (visual quality rules + native Sonarr search)",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr will not be able to add new TV series.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "update_series",
        label: "Update series monitoring",
        description: "PUT /series — monitor additional seasons on an existing series",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr will not be able to request additional seasons of existing series.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "monitor_episodes",
        label: "Monitor episodes",
        description: "PUT /episode/monitor — mark requested episodes as monitored on existing series",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr will not be able to monitor episodes when adding seasons to an existing series.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "search_episodes",
        label: "Trigger episode search",
        description: "POST /command (MissingEpisodeSearch) — search missing monitored episodes",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr episode searches will be blocked.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "refresh_downloads",
        label: "Refresh download queue",
        description: "POST /command (RefreshMonitoredDownloads) — polled every 30s by Seerr",
        default_enabled: true,
        default_notify: false,
        danger: "none",
        warning_when_off: "Disabling breaks Seerr's 30-second download status polling.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "manage_tags",
        label: "Create & rename tags",
        description: "POST /tag, PUT /tag/{id} — only needed if Seerr \"Tag Requests\" is enabled",
        default_enabled: false,
        default_notify: true,
        danger: "warn",
        warning_when_off: "",
        warning_when_on: "Allows Seerr to create and rename Sonarr tags (used by Seerr's Tag Requests setting).",
    },
    ActionSpec {
        id: "delete_series",
        label: "Delete series",
        description: "DELETE /series/{id} — permanently remove series and media files from Sonarr",
        default_enabled: false,
        default_notify: true,
        danger: "high",
        warning_when_off: "",
        warning_when_on: "Dangerous: allows callers with a Sonarr caller key to permanently delete series and files.",
    },
];

pub const TAUTULLI_ACTIONS: &[ActionSpec] = &[
    ActionSpec {
        id: "info",
        label: "Server info",
        description: "GET /api/v2?cmd=get_tautulli_info — connection & version check",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Turning off breaks Seerr's Tautulli connection check.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "item_watch_stats",
        label: "Item play stats & watchers",
        description: "GET /api/v2?cmd=get_item_watch_time_stats, get_item_user_stats — play counts & watchers per title",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr will not show play counts or who watched a title.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "user_watch_stats",
        label: "User watch time stats",
        description: "GET /api/v2?cmd=get_user_watch_time_stats — watch-time totals on user profiles",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr user profiles will not display Tautulli watch-time stats.",
        warning_when_on: "",
    },
    ActionSpec {
        id: "watch_history",
        label: "Watch history",
        description: "GET /api/v2?cmd=get_history — recently watched Plex history",
        default_enabled: true,
        default_notify: true,
        danger: "none",
        warning_when_off: "Seerr will not be able to read Plex watch history from Tautulli.",
        warning_when_on: "",
    },
];

pub const ACTION_SERVICES: &[&str] = &["radarr", "sonarr", "tautulli"];

pub fn catalog_for(service: &str) -> Option<&'static [ActionSpec]> {
    match service {
        "radarr" => Some(RADARR_ACTIONS),
        "sonarr" => Some(SONARR_ACTIONS),
        "tautulli" => Some(TAUTULLI_ACTIONS),
        _ => None,
    }
}

pub fn find_spec(service: &str, action_id: &str) -> Option<&'static ActionSpec> {
    catalog_for(service)?.iter().find(|s| s.id == action_id)
}

pub fn validate_actions_patch(raw: &Value) -> Result<(), String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| "actions must be an object".to_string())?;
    for (svc, svc_cfg) in obj {
        if catalog_for(svc).is_none() {
            return Err(format!("unknown actions service '{svc}'"));
        }
        if svc_cfg.is_null() {
            continue;
        }
        let svc_obj = svc_cfg
            .as_object()
            .ok_or_else(|| format!("actions.{svc} must be an object"))?;
        for (aid, entry) in svc_obj {
            if find_spec(svc, aid).is_none() {
                return Err(format!("unknown action {svc}.'{aid}'"));
            }
            if entry.is_null() {
                continue;
            }
            let entry_obj = entry
                .as_object()
                .ok_or_else(|| format!("actions.{svc}.{aid} must be an object"))?;
            for (k, v) in entry_obj {
                if k != "enabled" && k != "notify" {
                    return Err(format!("unknown field actions.{svc}.{aid}.{k}"));
                }
                if !v.is_boolean() {
                    return Err(format!("actions.{svc}.{aid}.{k} must be boolean"));
                }
            }
        }
    }
    Ok(())
}

/// Evaluate `is_allowed` against a raw `actions` overrides JSON object.
pub fn is_allowed_in(actions_obj: &Value, service: &str, action_id: &str) -> bool {
    let Some(spec) = find_spec(service, action_id) else {
        return false;
    };
    if let Some(b) = actions_obj
        .get(service)
        .and_then(|s| s.get(action_id))
        .and_then(|e| e.get("enabled"))
        .and_then(|v| v.as_bool())
    {
        return b;
    }
    spec.default_enabled
}

/// Evaluate `should_notify` against a raw `actions` overrides JSON object.
pub fn should_notify_in(actions_obj: &Value, service: &str, action_id: &str) -> bool {
    let Some(spec) = find_spec(service, action_id) else {
        return true;
    };
    if let Some(b) = actions_obj
        .get(service)
        .and_then(|s| s.get(action_id))
        .and_then(|e| e.get("notify"))
        .and_then(|v| v.as_bool())
    {
        return b;
    }
    spec.default_notify
}

fn re_movie_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^movie/[1-9][0-9]*$").unwrap())
}

fn re_tag_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^tag/[1-9][0-9]*$").unwrap())
}

fn re_series_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^series/[1-9][0-9]{0,9}$").unwrap())
}

fn re_sonarr_tag_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^tag/[1-9][0-9]{0,9}$").unwrap())
}

/// Map an HTTP request path + method (+ optional command name) to `(service, action_id)`.
/// Returns `(Some(service), None)` for non-Seerr endpoints (always blocked, always alert).
pub fn classify_request(path: &str, method: &str, command_name: &str) -> (Option<&'static str>, Option<&'static str>) {
    let m = method.to_uppercase();
    let p = path.trim_matches('/');
    let mut parts = p.split('/');
    let Some(svc) = parts.next() else {
        return (None, None);
    };
    if catalog_for(svc).is_none() {
        return (None, None);
    }
    let rest: String = parts.collect::<Vec<_>>().join("/");
    match svc {
        "radarr" => {
            let route = rest.strip_prefix("api/v3/").unwrap_or(&rest);
            if m == "GET" {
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
                if allowed || re_movie_id().is_match(route) {
                    return (Some("radarr"), Some("reads"));
                }
                return (Some("radarr"), None);
            }
            if m == "DELETE" && re_movie_id().is_match(route) {
                return (Some("radarr"), Some("delete_movie"));
            }
            if m == "POST" && route == "movie" {
                return (Some("radarr"), Some("add_movie"));
            }
            if m == "PUT" && route == "movie" {
                return (Some("radarr"), Some("update_movie"));
            }
            if (m == "POST" && route == "tag") || (m == "PUT" && re_tag_id().is_match(route)) {
                return (Some("radarr"), Some("manage_tags"));
            }
            if m == "POST" && route == "command" {
                return match command_name {
                    "RefreshMonitoredDownloads" => (Some("radarr"), Some("refresh_downloads")),
                    "MoviesSearch" => (Some("radarr"), Some("search_movie")),
                    _ => (Some("radarr"), None),
                };
            }
            (Some("radarr"), None)
        }
        "sonarr" => {
            let route = rest.strip_prefix("api/v3/").unwrap_or(&rest);
            if m == "GET" {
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
                if allowed || re_series_id().is_match(route) {
                    return (Some("sonarr"), Some("reads"));
                }
                return (Some("sonarr"), None);
            }
            if m == "DELETE" && re_series_id().is_match(route) {
                return (Some("sonarr"), Some("delete_series"));
            }
            if m == "POST" && route == "series" {
                return (Some("sonarr"), Some("add_series"));
            }
            if m == "PUT" && route == "series" {
                return (Some("sonarr"), Some("update_series"));
            }
            if m == "PUT" && route == "episode/monitor" {
                return (Some("sonarr"), Some("monitor_episodes"));
            }
            if (m == "POST" && route == "tag") || (m == "PUT" && re_sonarr_tag_id().is_match(route)) {
                return (Some("sonarr"), Some("manage_tags"));
            }
            if m == "POST" && route == "command" {
                return match command_name {
                    "RefreshMonitoredDownloads" => (Some("sonarr"), Some("refresh_downloads")),
                    "MissingEpisodeSearch" | "EpisodeSearch" => (Some("sonarr"), Some("search_episodes")),
                    _ => (Some("sonarr"), None),
                };
            }
            (Some("sonarr"), None)
        }
        "tautulli" => {
            if m != "GET" {
                return (Some("tautulli"), None);
            }
            match command_name {
                "get_tautulli_info" => (Some("tautulli"), Some("info")),
                "get_item_watch_time_stats" | "get_item_user_stats" => (Some("tautulli"), Some("item_watch_stats")),
                "get_user_watch_time_stats" => (Some("tautulli"), Some("user_watch_stats")),
                "get_history" => (Some("tautulli"), Some("watch_history")),
                _ => (Some("tautulli"), None),
            }
        }
        _ => (None, None),
    }
}

pub fn should_notify_denied_in(actions_obj: &Value, path: &str, method: &str, command_name: &str) -> bool {
    let (svc, aid) = classify_request(path, method, command_name);
    match (svc, aid) {
        (Some(s), Some(a)) => should_notify_in(actions_obj, s, a),
        _ => true,
    }
}

pub fn public_view_in(actions_obj: &Value, service: Option<&str>) -> Value {
    let services: Vec<&str> = match service {
        Some(s) => vec![s],
        None => ACTION_SERVICES.to_vec(),
    };
    let mut out = Map::new();
    for svc in &services {
        let mut rows = Vec::new();
        if let Some(specs) = catalog_for(svc) {
            for spec in specs {
                let enabled = is_allowed_in(actions_obj, svc, spec.id);
                let notify = should_notify_in(actions_obj, svc, spec.id);
                let mut row = serde_json::to_value(spec).unwrap_or(Value::Null);
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("enabled".into(), Value::Bool(enabled));
                    obj.insert("notify".into(), Value::Bool(notify));
                    obj.insert(
                        "modified".into(),
                        Value::Bool(enabled != spec.default_enabled || notify != spec.default_notify),
                    );
                }
                rows.push(row);
            }
        }
        out.insert((*svc).to_string(), Value::Array(rows));
    }
    if let Some(s) = service {
        out.remove(s).unwrap_or_else(|| Value::Array(vec![]))
    } else {
        Value::Object(out)
    }
}
