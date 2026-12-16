//! Persisted operator settings (`settings.json`) with fail-closed `.bak` recovery.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde_json::{json, Map, Value};
use url::Url;

use crate::actions::{catalog_for, find_spec, validate_actions_patch};
use crate::util::{
    as_finite_f64, as_strict_i64, atomic_write_0600, fingerprint, is_valid_canonical_posix_root,
    validate_app_url, validate_service_url,
};

pub fn default_settings_value() -> Value {
    json!({
        "version": 2,
        "services": {
            "radarr": { "url": "", "backend_key": "", "caller_key": "" },
            "sonarr": { "url": "", "backend_key": "", "caller_key": "" },
            "tautulli": { "url": "", "backend_key": "", "caller_key": "" }
        },
        "smtp": {
            "host": "",
            "port": 587,
            "username": "",
            "password": "",
            "from": "",
            "to": [],
            "starttls": true
        },
        "runtime": {},
        "roots": { "radarr": [], "sonarr": [] },
        "app": { "url": "", "service_url": "" },
        "mcp": { "enabled": false },
        "gateway": { "seerr_key": "" },
        "seerr": { "url": "", "api_key": "" },
        "admin": {},
        "actions": {},
        "notifications": {
            "discord_url": "",
            "ntfy_url": "",
            "ntfy_topic": "",
            "ntfy_token": "",
            "webhook_url": "",
            "events": { "blocked": true, "upgraded": false }
        }
    })
}

fn service_fields(svc: &str) -> Option<&'static [&'static str]> {
    match svc {
        "radarr" | "sonarr" | "tautulli" => Some(&["url", "backend_key", "caller_key"]),
        _ => None,
    }
}

fn is_key_field(field: &str) -> bool {
    matches!(field, "backend_key" | "caller_key" | "api_key")
}

fn is_runtime_number(field: &str) -> bool {
    matches!(field, "radarr_timeout" | "sonarr_timeout" | "tautulli_timeout")
}

fn validate_key(field: &str, value: &str) -> Result<(), String> {
    let minimum = if matches!(field, "backend_key" | "caller_key") {
        32
    } else {
        8
    };
    if value.len() < minimum {
        return Err(format!(
            "{field} must be at least {minimum} characters (or omit/null to keep/clear)"
        ));
    }
    Ok(())
}

fn validate_mcp_patch(sec: &Value) -> Result<(), String> {
    if sec.is_null() {
        return Ok(());
    }
    let sobj = sec
        .as_object()
        .ok_or_else(|| "mcp must be an object".to_string())?;
    for (field, value) in sobj {
        match field.as_str() {
            "enabled" => {
                if !(value.is_boolean() || value.is_null()) {
                    return Err("mcp.enabled must be a boolean".to_string());
                }
            }
            "url" => {
                if value.is_null() {
                    continue;
                }
                let s = value
                    .as_str()
                    .ok_or_else(|| "mcp.url must be a string or null".to_string())?;
                if !s.trim().is_empty() {
                    validate_app_url(s).map_err(|e| e.replace("app.url", "mcp.url"))?;
                }
            }
            _ => return Err(format!("unknown mcp field '{field}'")),
        }
    }
    Ok(())
}

fn validate_url_fields(section: &str, sec: &Value, allowed: &[&str]) -> Result<(), String> {
    if sec.is_null() {
        return Ok(());
    }
    let sobj = sec
        .as_object()
        .ok_or_else(|| format!("{section} must be an object"))?;
    for (field, value) in sobj {
        if !allowed.contains(&field.as_str()) {
            return Err(format!("unknown {section} field '{field}'"));
        }
        if value.is_null() {
            continue;
        }
        let s = value
            .as_str()
            .ok_or_else(|| format!("{section}.{field} must be a string or null"))?;
        if !s.trim().is_empty() {
            validate_app_url(s).map_err(|e| e.replace("app.url", &format!("{section}.{field}")))?;
        }
    }
    Ok(())
}

pub fn validate_patch(patch: &Value) -> Result<(), String> {
    let obj = patch
        .as_object()
        .ok_or_else(|| "patch must be an object".to_string())?;

    if let Some(services) = obj.get("services") {
        if !services.is_null() {
            let svcs = services
                .as_object()
                .ok_or_else(|| "services must be an object".to_string())?;
            for (name, fields) in svcs {
                let allowed = service_fields(name)
                    .ok_or_else(|| format!("unknown service '{name}'"))?;
                let fobj = fields
                    .as_object()
                    .ok_or_else(|| format!("services.{name} must be an object"))?;
                for (field, value) in fobj {
                    if !allowed.contains(&field.as_str()) {
                        return Err(format!("unknown field {name}.{field}"));
                    }
                    if value.is_null() {
                        continue;
                    }
                    let s = value
                        .as_str()
                        .ok_or_else(|| format!("{name}.{field} must be a string or null"))?;
                    if is_key_field(field) {
                        if !s.is_empty() {
                            validate_key(field, s)?;
                        }
                    } else if !s.trim().is_empty() {
                        validate_service_url(name, s)?;
                    }
                }
            }
        }
    }

    if let Some(smtp) = obj.get("smtp") {
        if !smtp.is_null() {
            let sobj = smtp
                .as_object()
                .ok_or_else(|| "smtp must be an object".to_string())?;
            for (field, value) in sobj {
                if !matches!(
                    field.as_str(),
                    "host" | "port" | "username" | "password" | "from" | "to" | "starttls"
                ) {
                    return Err(format!("unknown smtp field '{field}'"));
                }
                if value.is_null() {
                    continue;
                }
                match field.as_str() {
                    "port" => {
                        let p = as_strict_i64(Some(value))
                            .ok_or_else(|| "smtp.port must be 1..65535".to_string())?;
                        if !(1..=65535).contains(&p) {
                            return Err("smtp.port must be 1..65535".to_string());
                        }
                    }
                    "to" => {
                        let arr = value
                            .as_array()
                            .ok_or_else(|| "smtp.to must be a list of email addresses".to_string())?;
                        if !arr.iter().all(|x| x.as_str().is_some_and(|s| s.contains('@'))) {
                            return Err("smtp.to must be a list of email addresses".to_string());
                        }
                    }
                    "starttls" => {
                        if !value.is_boolean() {
                            return Err("smtp.starttls must be boolean".to_string());
                        }
                    }
                    "password" => {
                        if !value.is_string() {
                            return Err("smtp.password must be a string".to_string());
                        }
                    }
                    _ => {
                        if !value.is_string() {
                            return Err(format!("smtp.{field} must be a string"));
                        }
                    }
                }
            }
        }
    }

    if let Some(runtime) = obj.get("runtime") {
        if !runtime.is_null() {
            let robj = runtime
                .as_object()
                .ok_or_else(|| "runtime must be an object".to_string())?;
            for (field, value) in robj {
                if value.is_null() {
                    continue;
                }
                if is_runtime_number(field) {
                    let n = as_finite_f64(Some(value)).ok_or_else(|| {
                        format!("runtime.{field} must be a positive number (max 86400)")
                    })?;
                    if !(n > 0.0 && n <= 86400.0) {
                        return Err(format!(
                            "runtime.{field} must be a positive number (max 86400)"
                        ));
                    }
                } else {
                    return Err(format!("unknown runtime field '{field}'"));
                }
            }
        }
    }

    if let Some(roots) = obj.get("roots") {
        if !roots.is_null() {
            let robj = roots
                .as_object()
                .ok_or_else(|| "roots must be an object".to_string())?;
            for (name, values) in robj {
                if name != "radarr" && name != "sonarr" {
                    return Err(format!("unknown roots section '{name}'"));
                }
                if values.is_null() {
                    continue;
                }
                let arr = values
                    .as_array()
                    .ok_or_else(|| format!("roots.{name} must be a list (max 16)"))?;
                if arr.len() > 16 {
                    return Err(format!("roots.{name} must be a list (max 16)"));
                }
                let mut seen = HashSet::new();
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        format!("invalid root folder {item} (canonical absolute path required)")
                    })?;
                    if !is_valid_canonical_posix_root(s) {
                        return Err(format!(
                            "invalid root folder '{s}' (canonical absolute path required)"
                        ));
                    }
                    if !seen.insert(s) {
                        return Err(format!("roots.{name} has duplicates"));
                    }
                }
            }
        }
    }

    if let Some(admin) = obj.get("admin") {
        if !admin.is_null() {
            let aobj = admin
                .as_object()
                .ok_or_else(|| "admin must be an object".to_string())?;
            for (field, value) in aobj {
                if value.is_null() {
                    continue;
                }
                match field.as_str() {
                    "password_hash" => {
                        let s = value.as_str().unwrap_or("");
                        if !s.starts_with("scrypt") || s.len() < 20 {
                            return Err(
                                "admin.password_hash must be a scrypt hash from hash_password()"
                                    .to_string(),
                            );
                        }
                    }
                    "admin_key" => {
                        let s = value.as_str().unwrap_or("");
                        if s.len() < 16 {
                            return Err("admin.admin_key must be at least 16 characters".to_string());
                        }
                    }
                    "oidc_provider" => {
                        let s = value
                            .as_str()
                            .ok_or_else(|| "admin.oidc_provider must be a known provider id".to_string())?;
                        if !matches!(
                            s,
                            "" | "pocket-id"
                                | "google"
                                | "microsoft"
                                | "authentik"
                                | "keycloak"
                                | "okta"
                                | "auth0"
                                | "generic"
                        ) {
                            return Err("admin.oidc_provider must be a known provider id".to_string());
                        }
                    }
                    "session_epoch" => {
                        let e = as_strict_i64(Some(value))
                            .ok_or_else(|| "admin.session_epoch must be a non-negative integer".to_string())?;
                        if !(0..=1_000_000).contains(&e) {
                            return Err("admin.session_epoch must be a non-negative integer".to_string());
                        }
                    }
                    "oidc_issuer"
                    | "oidc_audience"
                    | "oidc_client_id"
                    | "oidc_allowed_users"
                    | "oidc_allowed_groups" => {
                        let s = value
                            .as_str()
                            .ok_or_else(|| format!("admin.{field} must be a string"))?;
                        if s.len() > 2000 {
                            return Err(format!("admin.{field} must be a string"));
                        }
                        if field == "oidc_issuer" && !s.trim().is_empty() {
                            let u = Url::parse(s)
                                .map_err(|_| "admin.oidc_issuer must be a clean https URL".to_string())?;
                            if u.scheme() != "https"
                                || u.host_str().is_none()
                                || u.query().is_some()
                                || u.fragment().is_some()
                            {
                                return Err("admin.oidc_issuer must be a clean https URL".to_string());
                            }
                        }
                    }
                    _ => return Err(format!("unknown admin field '{field}'")),
                }
            }
        }
    }

    if let Some(seerr) = obj.get("seerr") {
        if !seerr.is_null() {
            let sobj = seerr
                .as_object()
                .ok_or_else(|| "seerr must be an object".to_string())?;
            for (field, value) in sobj {
                if field != "url" && field != "api_key" {
                    return Err(format!("unknown seerr field '{field}'"));
                }
                if value.is_null() {
                    continue;
                }
                let s = value
                    .as_str()
                    .ok_or_else(|| format!("seerr.{field} must be a string or null"))?;
                if field == "url" {
                    if !s.trim().is_empty() {
                        validate_app_url(s)?;
                    }
                } else if !s.trim().is_empty() && s.trim().len() < 16 {
                    return Err("seerr.api_key must be at least 16 characters (or null to clear)".to_string());
                }
            }
        }
    }

    if let Some(gw) = obj.get("gateway") {
        if !gw.is_null() {
            let gobj = gw
                .as_object()
                .ok_or_else(|| "gateway must be an object".to_string())?;
            for (field, value) in gobj {
                if field != "seerr_key" {
                    return Err(format!("unknown gateway field '{field}'"));
                }
                if value.is_null() {
                    continue;
                }
                let s = value
                    .as_str()
                    .ok_or_else(|| "gateway.seerr_key must be a string or null".to_string())?;
                if !s.trim().is_empty() && s.trim().len() < 32 {
                    return Err("gateway.seerr_key must be at least 32 characters (or null to clear)".to_string());
                }
            }
        }
    }

    if let Some(sec) = obj.get("mcp") {
        validate_mcp_patch(sec)?;
    }
    if let Some(sec) = obj.get("app") {
        validate_url_fields("app", sec, &["url", "service_url"])?;
    }

    if let Some(actions) = obj.get("actions") {
        if !actions.is_null() {
            validate_actions_patch(actions)?;
        }
    }

    if let Some(notif) = obj.get("notifications") {
        if !notif.is_null() {
            let nobj = notif
                .as_object()
                .ok_or_else(|| "notifications must be an object".to_string())?;
            for (field, value) in nobj {
                if !matches!(
                    field.as_str(),
                    "discord_url" | "ntfy_url" | "ntfy_topic" | "ntfy_token" | "webhook_url" | "events"
                ) {
                    return Err(format!("unknown notifications field '{field}'"));
                }
                if value.is_null() {
                    continue;
                }
                match field.as_str() {
                    "events" => {
                        let eobj = value
                            .as_object()
                            .ok_or_else(|| "notifications.events must be an object".to_string())?;
                        for (ek, ev) in eobj {
                            if ek != "blocked" && ek != "upgraded" {
                                return Err(format!("unknown notifications.events.{ek}"));
                            }
                            if !ev.is_boolean() {
                                return Err(format!("notifications.events.{ek} must be boolean"));
                            }
                        }
                    }
                    "discord_url" | "ntfy_url" | "webhook_url" => {
                        let s = value
                            .as_str()
                            .ok_or_else(|| format!("notifications.{field} must be a string or null"))?;
                        if !s.trim().is_empty() {
                            validate_app_url(s)?;
                        }
                    }
                    "ntfy_topic" | "ntfy_token" => {
                        let s = value
                            .as_str()
                            .ok_or_else(|| format!("notifications.{field} must be a string"))?;
                        if s.len() > 512 {
                            return Err(format!("notifications.{field} must be a string"));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

fn merge_loaded(raw: &Map<String, Value>) -> Value {
    let mut data = default_settings_value();

    if let Some(services) = raw.get("services").and_then(|v| v.as_object()) {
        for name in ["radarr", "sonarr", "tautulli"] {
            if let Some(saved) = services.get(name).and_then(|v| v.as_object()) {
                for field in service_fields(name).unwrap_or(&[]) {
                    if let Some(s) = saved.get(*field).and_then(|v| v.as_str()) {
                        data["services"][name][*field] = Value::String(s.to_string());
                    }
                }
            }
        }
    }

    if let Some(smtp) = raw.get("smtp").and_then(|v| v.as_object()) {
        for k in ["host", "port", "username", "password", "from", "to", "starttls"] {
            if let Some(v) = smtp.get(k) {
                data["smtp"][k] = v.clone();
            }
        }
    }

    if let Some(runtime) = raw.get("runtime").and_then(|v| v.as_object()) {
        let mut r = Map::new();
        for (k, v) in runtime {
            if is_runtime_number(k) {
                r.insert(k.clone(), v.clone());
            }
        }
        data["runtime"] = Value::Object(r);
    }

    if let Some(roots) = raw.get("roots").and_then(|v| v.as_object()) {
        for name in ["radarr", "sonarr"] {
            if let Some(arr) = roots.get(name).and_then(|v| v.as_array()) {
                let list: Vec<Value> = arr
                    .iter()
                    .filter(|x| x.is_string())
                    .cloned()
                    .collect();
                data["roots"][name] = Value::Array(list);
            }
        }
    }

    if let Some(seerr) = raw.get("seerr").and_then(|v| v.as_object()) {
        if let Some(u) = seerr.get("url").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            data["seerr"]["url"] = Value::String(u.to_string());
        } else if let Some(host) = seerr.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            let ssl = seerr.get("use_ssl").and_then(|v| v.as_bool()) != Some(false);
            let default_port = if ssl { 443 } else { 80 };
            let port = as_strict_i64(seerr.get("port")).unwrap_or(default_port);
            let netloc = if port == default_port {
                host.to_string()
            } else {
                format!("{host}:{port}")
            };
            let ub = seerr
                .get("url_base")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .trim_matches('/');
            let prefix = if ub.is_empty() {
                String::new()
            } else {
                format!("/{ub}")
            };
            let scheme = if ssl { "https" } else { "http" };
            data["seerr"]["url"] = Value::String(format!("{scheme}://{netloc}{prefix}"));
        }
        if let Some(k) = seerr.get("api_key").and_then(|v| v.as_str()) {
            data["seerr"]["api_key"] = Value::String(k.to_string());
        }
    }

    if let Some(k) = raw
        .get("gateway")
        .and_then(|v| v.get("seerr_key"))
        .and_then(|v| v.as_str())
    {
        data["gateway"]["seerr_key"] = Value::String(k.to_string());
    }

    if let Some(u) = raw
        .get("app")
        .and_then(|v| v.get("url"))
        .and_then(|v| v.as_str())
    {
        data["app"]["url"] = Value::String(u.to_string());
    } else if let Some(u) = raw
        .get("mcp")
        .and_then(|v| v.get("url"))
        .and_then(|v| v.as_str())
    {
        data["app"]["url"] = Value::String(u.to_string());
    }
    if let Some(u) = raw
        .get("app")
        .and_then(|v| v.get("service_url"))
        .and_then(|v| v.as_str())
    {
        data["app"]["service_url"] = Value::String(u.to_string());
    }
    if let Some(enabled) = raw
        .get("mcp")
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
    {
        data["mcp"]["enabled"] = Value::Bool(enabled);
    }

    if let Some(admin) = raw.get("admin").and_then(|v| v.as_object()) {
        let mut clean = Map::new();
        for (k, v) in admin {
            if k == "session_epoch" {
                if let Some(e) = as_strict_i64(Some(v)) {
                    if (0..=1_000_000).contains(&e) {
                        clean.insert(k.clone(), Value::Number(e.into()));
                    }
                }
            } else if matches!(
                k.as_str(),
                "password_hash"
                    | "admin_key"
                    | "oidc_issuer"
                    | "oidc_audience"
                    | "oidc_client_id"
                    | "oidc_provider"
                    | "oidc_allowed_users"
                    | "oidc_allowed_groups"
            ) && v.is_string()
            {
                clean.insert(k.clone(), v.clone());
            }
        }
        data["admin"] = Value::Object(clean);
    }

    if let Some(actions) = raw.get("actions").and_then(|v| v.as_object()) {
        let mut clean_actions = Map::new();
        for (svc, svc_cfg) in actions {
            if catalog_for(svc).is_none() {
                continue;
            }
            let Some(sobj) = svc_cfg.as_object() else {
                continue;
            };
            let mut cleaned = Map::new();
            for (aid, entry) in sobj {
                if find_spec(svc, aid).is_none() {
                    continue;
                }
                let Some(eobj) = entry.as_object() else {
                    continue;
                };
                let mut item = Map::new();
                for k in ["enabled", "notify"] {
                    if let Some(b) = eobj.get(k).and_then(|v| v.as_bool()) {
                        item.insert(k.to_string(), Value::Bool(b));
                    }
                }
                if !item.is_empty() {
                    cleaned.insert(aid.clone(), Value::Object(item));
                }
            }
            if !cleaned.is_empty() {
                clean_actions.insert(svc.clone(), Value::Object(cleaned));
            }
        }
        data["actions"] = Value::Object(clean_actions);
    }

    if let Some(rn) = raw.get("notifications").and_then(|v| v.as_object()) {
        for k in ["discord_url", "ntfy_url", "ntfy_topic", "ntfy_token", "webhook_url"] {
            if let Some(s) = rn.get(k).and_then(|v| v.as_str()) {
                data["notifications"][k] = Value::String(s.to_string());
            }
        }
        if let Some(events) = rn.get("events").and_then(|v| v.as_object()) {
            for ek in ["blocked", "upgraded"] {
                if let Some(b) = events.get(ek).and_then(|v| v.as_bool()) {
                    data["notifications"]["events"][ek] = Value::Bool(b);
                }
            }
        }
    }

    data
}

pub struct SettingsStore {
    path: PathBuf,
    pub load_error: bool,
    data: RwLock<Value>,
}

impl SettingsStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let bak = path.with_extension("json.bak");
        let mut saw_existing = false;
        let mut load_error = false;

        for (idx, candidate) in [&path, &bak].iter().enumerate() {
            match fs::read_to_string(candidate) {
                Ok(text) => {
                    saw_existing = true;
                    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) {
                        if idx == 1 {
                            load_error = true;
                        }
                        return Ok(Self {
                            path,
                            load_error,
                            data: RwLock::new(merge_loaded(&map)),
                        });
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    saw_existing = true;
                    continue;
                }
            }
        }
        if saw_existing {
            return Err("settings file corrupt and no valid backup".to_string());
        }
        Ok(Self {
            path,
            load_error: false,
            data: RwLock::new(default_settings_value()),
        })
    }

    pub fn snapshot(&self) -> Value {
        self.data.read().unwrap().clone()
    }

    pub fn actions_snapshot(&self) -> Value {
        self.data
            .read()
            .unwrap()
            .get("actions")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()))
    }

    pub fn notifications_snapshot(&self) -> Value {
        self.data
            .read()
            .unwrap()
            .get("notifications")
            .cloned()
            .unwrap_or_else(|| default_settings_value()["notifications"].clone())
    }

    pub fn update(&self, patch: &Value) -> Result<Value, String> {
        validate_patch(patch)?;
        let mut guard = self.data.write().unwrap();
        let mut new = guard.clone();
        let defaults = default_settings_value();

        if let Some(svcs) = patch.get("services").and_then(|v| v.as_object()) {
            for (name, fields) in svcs {
                if let Some(fobj) = fields.as_object() {
                    for (field, value) in fobj {
                        if value.is_null() {
                            new["services"][name][field] = Value::String(String::new());
                        } else if let Some(s) = value.as_str() {
                            if is_key_field(field) && s.is_empty() {
                                continue;
                            } else if field == "url" || field == "base_url" {
                                let clean = if s.trim().is_empty() {
                                    String::new()
                                } else {
                                    validate_service_url(name, s)?
                                };
                                new["services"][name][field] = Value::String(clean);
                            } else {
                                new["services"][name][field] = Value::String(s.to_string());
                            }
                        }
                    }
                }
            }
        }

        if let Some(smtp) = patch.get("smtp").and_then(|v| v.as_object()) {
            for (field, value) in smtp {
                if value.is_null() {
                    new["smtp"][field] = defaults["smtp"][field].clone();
                } else if field == "password" && value.as_str() == Some("") {
                    continue;
                } else {
                    new["smtp"][field] = value.clone();
                }
            }
        }

        if let Some(runtime) = patch.get("runtime").and_then(|v| v.as_object()) {
            if let Some(r) = new["runtime"].as_object_mut() {
                for (field, value) in runtime {
                    if value.is_null() {
                        r.remove(field);
                    } else {
                        r.insert(field.clone(), value.clone());
                    }
                }
            }
        }

        if let Some(roots) = patch.get("roots").and_then(|v| v.as_object()) {
            for (name, values) in roots {
                new["roots"][name] = if values.is_null() {
                    Value::Array(vec![])
                } else {
                    values.clone()
                };
            }
        }

        if let Some(seerr) = patch.get("seerr").and_then(|v| v.as_object()) {
            for (field, value) in seerr {
                if field == "api_key" && value.as_str().is_some_and(|s| s.trim().is_empty()) {
                    continue;
                }
                if value.is_null() || value.as_str().is_some_and(|s| s.trim().is_empty()) {
                    new["seerr"][field] = Value::String(String::new());
                } else if let Some(s) = value.as_str() {
                    if field == "url" {
                        new["seerr"][field] = Value::String(validate_app_url(s)?);
                    } else {
                        new["seerr"][field] = Value::String(s.trim().to_string());
                    }
                }
            }
        }

        if let Some(gw) = patch.get("gateway").and_then(|v| v.as_object()) {
            for (field, value) in gw {
                if value.is_null() {
                    new["gateway"][field] = Value::String(String::new());
                } else if let Some(s) = value.as_str() {
                    if s.trim().is_empty() {
                        continue;
                    }
                    new["gateway"][field] = Value::String(s.trim().to_string());
                }
            }
        }

        if let Some(sec) = patch.get("mcp").and_then(|v| v.as_object()) {
            if let Some(enabled) = sec.get("enabled").and_then(|v| v.as_bool()) {
                new["mcp"]["enabled"] = Value::Bool(enabled);
            }
            if let Some(value) = sec.get("url") {
                if value.is_null() || value.as_str().is_some_and(|s| s.trim().is_empty()) {
                    new["app"]["url"] = Value::String(String::new());
                } else if let Some(s) = value.as_str() {
                    new["app"]["url"] = Value::String(validate_app_url(s)?);
                }
            }
        }

        for section_name in ["app"] {
            if let Some(sec) = patch.get(section_name).and_then(|v| v.as_object()) {
                for (field, value) in sec {
                    if value.is_null() || value.as_str().is_some_and(|s| s.trim().is_empty()) {
                        new["app"][field] = Value::String(String::new());
                    } else if let Some(s) = value.as_str() {
                        let cleaned = validate_app_url(s).map_err(|e| {
                            if field == "service_url" {
                                e.replace("app.url", "app.service_url")
                            } else {
                                e
                            }
                        })?;
                        new["app"][field] = Value::String(cleaned);
                    }
                }
            }
        }

        if let Some(admin) = patch.get("admin").and_then(|v| v.as_object()) {
            if !new["admin"].is_object() {
                new["admin"] = Value::Object(Map::new());
            }
            let a = new["admin"].as_object_mut().unwrap();
            for (field, value) in admin {
                if value.is_null() {
                    a.remove(field);
                } else if field == "oidc_issuer" {
                    if let Some(s) = value.as_str() {
                        let cleaned = s.trim_end_matches('/');
                        if cleaned.trim().is_empty() {
                            a.remove(field);
                        } else {
                            a.insert(field.clone(), Value::String(cleaned.to_string()));
                        }
                    }
                } else {
                    a.insert(field.clone(), value.clone());
                }
            }
        }

        if let Some(actions) = patch.get("actions") {
            if actions.is_null() {
                new["actions"] = Value::Object(Map::new());
            } else if let Some(aobj) = actions.as_object() {
                if !new["actions"].is_object() {
                    new["actions"] = Value::Object(Map::new());
                }
                let root_actions = new["actions"].as_object_mut().unwrap();
                for (svc, svc_cfg) in aobj {
                    if svc_cfg.is_null() {
                        root_actions.remove(svc);
                        continue;
                    }
                    if let Some(sobj) = svc_cfg.as_object() {
                        let entry_val = root_actions
                            .entry(svc.clone())
                            .or_insert_with(|| Value::Object(Map::new()));
                        let cur = entry_val.as_object_mut().unwrap();
                        for (aid, entry) in sobj {
                            if entry.is_null() {
                                cur.remove(aid);
                            } else if let Some(eobj) = entry.as_object() {
                                let item = cur
                                    .entry(aid.clone())
                                    .or_insert_with(|| Value::Object(Map::new()));
                                let iobj = item.as_object_mut().unwrap();
                                for (k, v) in eobj {
                                    iobj.insert(k.clone(), v.clone());
                                }
                            }
                        }
                        if cur.is_empty() {
                            root_actions.remove(svc);
                        }
                    }
                }
            }
        }

        if let Some(notif) = patch.get("notifications").and_then(|v| v.as_object()) {
            if !new["notifications"].is_object() {
                new["notifications"] = defaults["notifications"].clone();
            }
            for (field, value) in notif {
                match field.as_str() {
                    "events" => {
                        if value.is_null() {
                            new["notifications"]["events"] = defaults["notifications"]["events"].clone();
                        } else if let Some(eobj) = value.as_object() {
                            for (ek, ev) in eobj {
                                new["notifications"]["events"][ek] = ev.clone();
                            }
                        }
                    }
                    "discord_url" | "ntfy_url" | "ntfy_token" | "webhook_url" => {
                        if value.is_null() {
                            new["notifications"][field] = Value::String(String::new());
                        } else if let Some(s) = value.as_str() {
                            if s.trim().is_empty() {
                                continue;
                            }
                            let cleaned = if field == "ntfy_token" {
                                s.trim().to_string()
                            } else {
                                validate_app_url(s)?
                            };
                            new["notifications"][field] = Value::String(cleaned);
                        }
                    }
                    "ntfy_topic" => {
                        let s = value.as_str().unwrap_or("").trim().to_string();
                        new["notifications"][field] = Value::String(s);
                    }
                    _ => {}
                }
            }
        }

        let serialized = serde_json::to_string_pretty(&new).map_err(|e| e.to_string())?;
        atomic_write_0600(&self.path, &serialized, true).map_err(|e| e.to_string())?;
        *guard = new.clone();
        Ok(new)
    }

    pub fn restore(&self, previous: Value) -> Result<(), String> {
        let mut guard = self.data.write().unwrap();
        let serialized = serde_json::to_string_pretty(&previous).map_err(|e| e.to_string())?;
        atomic_write_0600(&self.path, &serialized, true).map_err(|e| e.to_string())?;
        *guard = previous;
        Ok(())
    }

    pub fn public_view(&self, effective: &Value, admin_effective: Option<Value>) -> Value {
        let data = self.data.read().unwrap();
        let mut services = Map::new();
        for name in ["radarr", "sonarr", "tautulli"] {
            let eff = effective.get(name);
            let saved = &data["services"][name];
            let saved_url = saved.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let eff_url = eff
                .and_then(|e| e.get("url"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(saved_url);
            let saved_key = saved.get("backend_key").and_then(|v| v.as_str()).unwrap_or("");
            let eff_key = eff
                .and_then(|e| e.get("backend_key"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(saved_key);
            let saved_ck = saved.get("caller_key").and_then(|v| v.as_str()).unwrap_or("");
            let eff_ck = eff
                .and_then(|e| e.get("caller_key"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            services.insert(
                name.to_string(),
                json!({
                    "url": eff_url,
                    "url_override": !saved_url.is_empty(),
                    "key": {
                        "set": !eff_key.is_empty(),
                        "fp": fingerprint(eff_key),
                        "override_set": !saved_key.is_empty(),
                    },
                    "caller_key": {
                        "set": !eff_ck.is_empty(),
                        "fp": fingerprint(eff_ck),
                        "override_set": !saved_ck.is_empty(),
                    },
                }),
            );
        }

        let smtp = &data["smtp"];
        let notif = &data["notifications"];
        let discord_url = notif.get("discord_url").and_then(|v| v.as_str()).unwrap_or("");
        let ntfy_url = notif.get("ntfy_url").and_then(|v| v.as_str()).unwrap_or("");
        let ntfy_topic = notif.get("ntfy_topic").and_then(|v| v.as_str()).unwrap_or("");
        let ntfy_token = notif.get("ntfy_token").and_then(|v| v.as_str()).unwrap_or("");
        let webhook_url = notif.get("webhook_url").and_then(|v| v.as_str()).unwrap_or("");
        let app_url = data["app"].get("url").and_then(|v| v.as_str()).unwrap_or("");
        let service_url = data["app"]
            .get("service_url")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let seerr_url = data["seerr"].get("url").and_then(|v| v.as_str()).unwrap_or("");
        let seerr_key = data["seerr"].get("api_key").and_then(|v| v.as_str()).unwrap_or("");
        let gw_seerr_key = data["gateway"].get("seerr_key").and_then(|v| v.as_str()).unwrap_or("");

        let mut view = json!({
            "services": Value::Object(services),
            "smtp": {
                "host": smtp.get("host").and_then(|v| v.as_str()).unwrap_or(""),
                "port": smtp.get("port").and_then(|v| v.as_i64()).unwrap_or(587),
                "username": smtp.get("username").and_then(|v| v.as_str()).unwrap_or(""),
                "from": smtp.get("from").and_then(|v| v.as_str()).unwrap_or(""),
                "to": smtp.get("to").cloned().unwrap_or_else(|| json!([])),
                "starttls": smtp.get("starttls").and_then(|v| v.as_bool()).unwrap_or(true),
                "password_set": !smtp.get("password").and_then(|v| v.as_str()).unwrap_or("").is_empty(),
            },
            "notifications": {
                "discord_url": { "set": !discord_url.is_empty(), "fp": fingerprint(discord_url) },
                "ntfy_url": ntfy_url,
                "ntfy_topic": ntfy_topic,
                "ntfy_token": { "set": !ntfy_token.is_empty(), "fp": fingerprint(ntfy_token) },
                "webhook_url": { "set": !webhook_url.is_empty(), "fp": fingerprint(webhook_url) },
                "events": notif.get("events").cloned().unwrap_or_else(|| json!({"blocked": true, "upgraded": false})),
            },
            "runtime": data.get("runtime").cloned().unwrap_or_else(|| json!({})),
            "roots": {
                "radarr": data["roots"].get("radarr").cloned().unwrap_or_else(|| json!([])),
                "sonarr": data["roots"].get("sonarr").cloned().unwrap_or_else(|| json!([])),
            },
            "app": {
                "url": app_url,
                "url_override": !app_url.is_empty(),
                "service_url": service_url,
            },
            "seerr": {
                "url": seerr_url,
                "configured": !seerr_url.is_empty() && !seerr_key.is_empty(),
                "api_key": {
                    "set": !seerr_key.is_empty(),
                    "fp": fingerprint(seerr_key),
                    "override_set": !seerr_key.is_empty(),
                },
            },
            "gateway": {
                "seerr_key": {
                    "set": !gw_seerr_key.is_empty(),
                    "fp": fingerprint(gw_seerr_key),
                    "override_set": !gw_seerr_key.is_empty(),
                },
            },
            "mcp": {
                "enabled": data
                    .get("mcp")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            },
            "load_error": self.load_error,
        });
        if let Some(adm) = admin_effective {
            view["admin"] = adm;
        }
        view
    }
}
