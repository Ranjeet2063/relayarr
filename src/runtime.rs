//! Gateway configuration loading, credential isolation, and atomic ArcSwap live hot-reload.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use rand::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::api_keys::ApiKeyStore;
use crate::audit::AuditLog;
use crate::auth::{derive_session_secret, hash_password, AdminConfig, LoginRateLimiter};
use crate::metadata::MetadataClassifier;
use crate::notify::{Notifier, SmtpSettings};
use crate::policy::load_policy;
use crate::radarr::{RadarrAdapter, RadarrConfig};
use crate::rules::RulesStore;
use crate::settings_store::SettingsStore;
use crate::sonarr::{SonarrAdapter, SonarrConfig};
use crate::tautulli::{TautulliAdapter, TautulliConfig};
use crate::util::{
    fingerprint, is_valid_canonical_posix_root, load_secret_file, parse_json_strict,
    validate_service_url,
};

type TmdbDetailMap = HashMap<(String, i64), (Option<String>, Option<String>)>;
type ProfileNameMap = HashMap<String, (f64, HashMap<i64, String>)>;
type ExtProfileMap = HashMap<(String, i64), (f64, Option<i64>)>;

#[derive(Default)]
pub struct AdminCaches {
    pub tmdb_details: Mutex<TmdbDetailMap>,
    pub seerr_requests: Mutex<(f64, String, Vec<Value>)>,
    pub arr_items: Mutex<HashMap<(String, i64), (f64, Value)>>,
    pub profile_names: Mutex<ProfileNameMap>,
    pub arr_ext_profiles: Mutex<ExtProfileMap>,
}

pub struct GatewayRuntime {
    pub radarr: Option<RadarrConfig>,
    pub sonarr: Option<SonarrConfig>,
    pub tautulli: Option<TautulliConfig>,
    pub policy_path: PathBuf,
    pub tmdb_key: String,
    pub tmdb_base_url: String,
    pub seerr_key: String,
    pub state_dir: PathBuf,
    pub env: HashMap<String, String>,
    pub admin: Option<Arc<tokio::sync::RwLock<AdminConfig>>>,
    pub settings_store: Arc<SettingsStore>,
    pub rules_store: Arc<RulesStore>,
    pub audit: Option<Arc<AuditLog>>,
    pub notifier: Option<Arc<Notifier>>,
    pub caller_fps: HashMap<String, String>,
    pub ui_dir: Option<PathBuf>,
    /// True when `RELAY_ADMIN_PORT` is set and differs from `RELAY_PORT`.
    pub listeners_split: bool,
}

pub struct ActiveGateway {
    pub runtime: Arc<GatewayRuntime>,
    pub radarr: Option<Arc<RadarrAdapter>>,
    pub sonarr: Option<Arc<SonarrAdapter>>,
    pub tautulli: Option<Arc<TautulliAdapter>>,
    pub caches: Arc<AdminCaches>,
}

pub struct GatewayState {
    pub active: ArcSwap<ActiveGateway>,
    pub login_limiter: LoginRateLimiter,
    pub env: HashMap<String, String>,
}

impl GatewayState {
    pub fn new(env: HashMap<String, String>) -> Result<Self, String> {
        let rt = load_gateway_runtime(&env, None, None)?;
        let active = build_active_gateway(Arc::new(rt))?;
        Ok(Self {
            active: ArcSwap::from(Arc::new(active)),
            login_limiter: LoginRateLimiter::default(),
            env,
        })
    }

    pub fn current(&self) -> Arc<ActiveGateway> {
        self.active.load_full()
    }

    pub fn hot_reload(&self) -> Result<Arc<ActiveGateway>, String> {
        let prev = self.current();
        let rt = load_gateway_runtime(
            &self.env,
            Some(Arc::clone(&prev.runtime.rules_store)),
            prev.runtime.audit.clone(),
        )?;
        let next = Arc::new(build_active_gateway(Arc::new(rt))?);
        self.active.store(Arc::clone(&next));
        Ok(next)
    }
}

pub fn build_active_gateway(runtime: Arc<GatewayRuntime>) -> Result<ActiveGateway, String> {
    let radarr = if let Some(ref rcfg) = runtime.radarr {
        if !runtime.tmdb_key.is_empty() {
            let classifier = MetadataClassifier {
                policy_path: runtime.policy_path.clone(),
                upstream_url: rcfg.upstream_url.clone(),
                backend_key: rcfg.backend_key.clone(),
                tmdb_key: runtime.tmdb_key.clone(),
                upstream_host: rcfg.upstream_host.clone(),
                tmdb_base_url: runtime.tmdb_base_url.clone(),
                timeout_secs: 8.0,
                rules_store: Some(Arc::clone(&runtime.rules_store)),
            };
            Some(Arc::new(RadarrAdapter::new(
                rcfg.clone(),
                classifier,
                Some(Arc::clone(&runtime.settings_store)),
                runtime.audit.clone(),
                runtime.notifier.clone(),
            )?))
        } else {
            None
        }
    } else {
        None
    };

    let sonarr = if let Some(ref scfg) = runtime.sonarr {
        Some(Arc::new(SonarrAdapter::new(
            scfg.clone(),
            Some(Arc::clone(&runtime.rules_store)),
            Some(Arc::clone(&runtime.settings_store)),
            runtime.audit.clone(),
            runtime.notifier.clone(),
        )?))
    } else {
        None
    };

    let tautulli = if let Some(ref tcfg) = runtime.tautulli {
        Some(Arc::new(TautulliAdapter::new(
            tcfg.clone(),
            Some(Arc::clone(&runtime.settings_store)),
        )?))
    } else {
        None
    };

    Ok(ActiveGateway {
        runtime,
        radarr,
        sonarr,
        tautulli,
        caches: Arc::new(AdminCaches::default()),
    })
}

fn check_clean_abs_path(raw: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(raw);
    if !p.is_absolute() {
        return Err("Absolute non-symlink paths required".to_string());
    }
    for c in p.components() {
        if matches!(c, Component::ParentDir) {
            return Err("Absolute non-symlink paths required".to_string());
        }
    }
    let mut cur: &Path = &p;
    loop {
        if let Ok(meta) = fs::symlink_metadata(cur) {
            if meta.file_type().is_symlink() {
                return Err("Absolute non-symlink paths required".to_string());
            }
        }
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != cur => cur = parent,
            _ => break,
        }
    }
    Ok(p)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FileId {
    Inode(u64, u64),
    Path(PathBuf),
}

fn file_identity(p: &Path) -> Result<FileId, String> {
    match fs::metadata(p) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.nlink() != 1 {
                return Err("Unaliased regular state and configuration files required".to_string());
            }
            Ok(FileId::Inode(meta.dev(), meta.ino()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileId::Path(p.to_path_buf())),
        Err(_) => Err("Unaliased regular state and configuration files required".to_string()),
    }
}

fn find_default_policy_path() -> PathBuf {
    let candidates = [
        PathBuf::from("/app/config/policy.json"),
        PathBuf::from("config/policy.json"),
        PathBuf::from("../config/policy.json"),
    ];
    for c in &candidates {
        if c.is_file() {
            return fs::canonicalize(c).unwrap_or_else(|_| c.clone());
        }
    }
    PathBuf::from("/app/config/policy.json")
}

fn find_ui_dir(env: &HashMap<String, String>) -> Option<PathBuf> {
    if let Some(raw) = env.get("RELAYARR_UI_DIR").filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_dir() {
            return Some(p);
        }
    }
    let candidates = [
        PathBuf::from("/app/ui"),
        PathBuf::from("ui/dist"),
        PathBuf::from("../ui/dist"),
        PathBuf::from("ui"),
    ];
    for c in candidates {
        if c.join("index.html").is_file() {
            return Some(fs::canonicalize(&c).unwrap_or(c));
        }
    }
    None
}

fn env_nonempty<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key).map(String::as_str).filter(|s| !s.is_empty())
}

fn parse_env_roots(env: &HashMap<String, String>, key: &str) -> Result<Vec<String>, String> {
    let raw = env_nonempty(env, key).ok_or_else(|| format!("{key} required"))?;
    let val = parse_json_strict(raw.as_bytes())?;
    let arr = val
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "Root array required".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .filter(|p| is_valid_canonical_posix_root(p))
            .ok_or_else(|| "Explicit canonical root folders required".to_string())?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_env_number(env: &HashMap<String, String>, key: &str, default: f64) -> Result<f64, String> {
    match env.get(key) {
        Some(raw) if !raw.is_empty() => {
            let v = raw
                .parse::<f64>()
                .map_err(|_| "Positive finite duration required".to_string())?;
            if !v.is_finite() || v <= 0.0 {
                return Err("Positive finite duration required".to_string());
            }
            Ok(v)
        }
        _ => Ok(default),
    }
}

pub fn load_gateway_runtime(
    env: &HashMap<String, String>,
    existing_rules: Option<Arc<RulesStore>>,
    existing_audit: Option<Arc<AuditLog>>,
) -> Result<GatewayRuntime, String> {
    let state_dir = if let Some(s) = env_nonempty(env, "RELAYARR_STATE_DIR") {
        check_clean_abs_path(s)?
    } else if let Some(s) = env_nonempty(env, "SONARR_STATE_FILE") {
        check_clean_abs_path(s)?
            .parent()
            .ok_or_else(|| "Invalid SONARR_STATE_FILE".to_string())?
            .to_path_buf()
    } else if let Some(s) = env_nonempty(env, "RADARR_STATE_FILE") {
        check_clean_abs_path(s)?
            .parent()
            .ok_or_else(|| "Invalid RADARR_STATE_FILE".to_string())?
            .to_path_buf()
    } else if let Some(s) = env_nonempty(env, "RELAYARR_SETTINGS_FILE") {
        check_clean_abs_path(s)?
            .parent()
            .ok_or_else(|| "Invalid RELAYARR_SETTINGS_FILE".to_string())?
            .to_path_buf()
    } else {
        return Err("RELAYARR_STATE_DIR or *_STATE_FILE required".to_string());
    };

    let settings_path = if let Some(s) = env_nonempty(env, "RELAYARR_SETTINGS_FILE") {
        check_clean_abs_path(s)?
    } else {
        state_dir.join("settings.json")
    };
    let settings_store = Arc::new(SettingsStore::open(&settings_path)?);
    let saved = settings_store.snapshot();

    // Admin / setup mode detection
    let adm = saved.get("admin").and_then(|v| v.as_object());
    let env_admin_key = if let Some(kf) = env_nonempty(env, "RELAYARR_ADMIN_KEY_FILE") {
        load_secret_file(kf)?.0
    } else {
        env.get("RELAYARR_ADMIN_KEY")
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let eff_admin_key = adm
        .and_then(|a| a.get("admin_key"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(env_admin_key);

    let mut eff_pw_hash = adm
        .and_then(|a| a.get("password_hash"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_nonempty(env, "RELAYARR_ADMIN_PASSWORD_HASH").map(str::to_string))
        .unwrap_or_default();
    if eff_pw_hash.is_empty() {
        if let Some(raw_pw) = env.get("RELAYARR_ADMIN_PASSWORD").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            eff_pw_hash = hash_password(raw_pw);
        }
    }

    let oidc_issuer = adm
        .and_then(|a| a.get("oidc_issuer"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| env_nonempty(env, "RELAYARR_OIDC_ISSUER"))
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    let oidc_audience = adm
        .and_then(|a| a.get("oidc_audience"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| env_nonempty(env, "RELAYARR_OIDC_AUDIENCE"))
        .unwrap_or("")
        .to_string();
    let oidc_client_id = adm
        .and_then(|a| a.get("oidc_client_id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| env_nonempty(env, "RELAYARR_OIDC_CLIENT_ID"))
        .unwrap_or("")
        .to_string();
    let eff_oidc = !oidc_issuer.is_empty() && !oidc_audience.is_empty() && !oidc_client_id.is_empty();

    let has_auth = !eff_admin_key.is_empty()
        || !eff_pw_hash.is_empty()
        || eff_oidc
        || env_nonempty(env, "RELAYARR_ADMIN_KEY_FILE").is_some()
        || env_nonempty(env, "RELAYARR_FORWARDAUTH_SECRET_FILE").is_some();

    let first_run_setup = env_nonempty(env, "RELAYARR_STATE_DIR").is_some()
        && !has_auth
        && env_nonempty(env, "RADARR_URL").is_none()
        && env_nonempty(env, "SONARR_URL").is_none();
    let admin_enabled = has_auth || first_run_setup;

    let ov = |svc: &str, field: &str| -> Option<String> {
        saved
            .get("services")
            .and_then(|s| s.get(svc))
            .and_then(|s| s.get(field))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
    };

    let svc_url = |svc: &str, env_name: &str| -> Result<String, String> {
        let raw = match ov(svc, "url") {
            Some(u) => u,
            None => env_nonempty(env, env_name)
                .ok_or_else(|| format!("{env_name} required"))?
                .to_string(),
        };
        validate_service_url(svc, &raw)
    };

    let backend_key = |svc: &str, env_file: &str| -> Result<String, String> {
        if let Some(k) = ov(svc, "backend_key") {
            return Ok(k);
        }
        let kf = env_nonempty(env, env_file).ok_or_else(|| format!("{env_file} required"))?;
        Ok(load_secret_file(kf)?.0)
    };

    let runtime_obj = saved.get("runtime").and_then(|v| v.as_object());
    let num_setting = |env_name: &str, default: f64, rt_key: &str| -> Result<f64, String> {
        if let Some(v) = runtime_obj.and_then(|r| r.get(rt_key)).and_then(|v| v.as_f64()) {
            if v.is_finite() && v > 0.0 {
                return Ok(v);
            }
        }
        parse_env_number(env, env_name, default)
    };

    // Shared Seerr key
    let mut shared_seerr = saved
        .get("gateway")
        .and_then(|g| g.get("seerr_key"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if shared_seerr.is_empty() {
        if let Some(kf) = env_nonempty(env, "RELAYARR_SEERR_KEY_FILE") {
            shared_seerr = load_secret_file(kf)?.0;
        } else if let Some(k) = env.get("RELAYARR_SEERR_KEY").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            shared_seerr = k.to_string();
        } else if admin_enabled
            && env_nonempty(env, "RELAYARR_STATE_DIR").is_some()
            && env_nonempty(env, "RADARR_CALLER_KEY_FILE").is_none()
            && env_nonempty(env, "SONARR_CALLER_KEY_FILE").is_none()
        {
            let mut bytes = [0u8; 24];
            rand::rng().fill_bytes(&mut bytes);
            shared_seerr = hex::encode(bytes);
            settings_store
                .update(&json!({ "gateway": { "seerr_key": &shared_seerr } }))
                .map_err(|e| format!("failed to persist generated Seerr caller key: {e}"))?;
        }
    }
    if !shared_seerr.is_empty() && shared_seerr.len() < 32 {
        return Err("Shared Seerr caller key must be at least 32 characters".to_string());
    }

    let svc_caller = |svc: &str, env_file: &str| -> Result<String, String> {
        if let Some(k) = ov(svc, "caller_key") {
            return Ok(k);
        }
        if let Some(kf) = env_nonempty(env, env_file) {
            if let Ok((val, _)) = load_secret_file(kf) {
                return Ok(val);
            }
        }
        if !shared_seerr.is_empty() {
            return Ok(shared_seerr.clone());
        }
        Err(format!("{env_file} required"))
    };

    let svc_roots = |svc: &str, env_name: &str| -> Result<Vec<String>, String> {
        if let Some(arr) = saved
            .get("roots")
            .and_then(|r| r.get(svc))
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
        {
            let list: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            if !list.is_empty() {
                return Ok(list);
            }
        }
        if env_nonempty(env, env_name).is_none() {
            // URL and API key can be saved before a root folder is chosen.
            // An empty list allows no adds until one is selected.
            return Ok(Vec::new());
        }
        parse_env_roots(env, env_name)
    };

    // TMDB
    let tmdb_base_url = match ov("tmdb", "base_url") {
        Some(raw) => validate_service_url("tmdb", &raw)?,
        None => "https://api.themoviedb.org/3".to_string(),
    };
    let tmdb_key = if let Some(k) = ov("tmdb", "api_key") {
        k
    } else if let Some(kf) = env_nonempty(env, "TMDB_KEY_FILE") {
        load_secret_file(kf)?.0
    } else if let Some(k) = env.get("TMDB_API_KEY").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        k.to_string()
    } else if admin_enabled {
        String::new()
    } else {
        return Err("TMDB_KEY_FILE required".to_string());
    };
    if !tmdb_key.is_empty() && tmdb_key.len() < 8 {
        return Err("TMDB API key must be at least 8 characters".to_string());
    }

    // Radarr
    let radarr_configured = ov("radarr", "url").is_some() || env_nonempty(env, "RADARR_URL").is_some();
    let radarr: Option<RadarrConfig> = if radarr_configured {
        let state_path = if let Some(s) = env_nonempty(env, "RADARR_STATE_FILE") {
            check_clean_abs_path(s)?
        } else {
            state_dir.join("radarr.db")
        };
        let built = (|| -> Result<RadarrConfig, String> {
            let url = svc_url("radarr", "RADARR_URL")?;
            let caller = svc_caller("radarr", "RADARR_CALLER_KEY_FILE")?;
            let backend = backend_key("radarr", "RADARR_KEY_FILE")?;
            let roots = svc_roots("radarr", "RADARR_ROOT_FOLDERS")?;
            let timeout = num_setting("RADARR_TIMEOUT", 15.0, "radarr_timeout")?;
            if caller.len() < 32 || backend.len() < 32 || caller == backend {
                return Err("Caller and backend credentials must be distinct, long secrets".to_string());
            }
            if !shared_seerr.is_empty() && (shared_seerr.len() < 32 || shared_seerr == backend) {
                return Err("Shared caller key must differ from backend key".to_string());
            }
            Ok(RadarrConfig {
                upstream_url: url,
                caller_key: caller,
                backend_key: backend,
                shared_caller_key: shared_seerr.clone(),
                state_path,
                upstream_host: None,
                request_timeout: timeout,
                max_body_bytes: 1024 * 1024,
                allowed_root_folders: roots,
                allowed_tag_ids: vec![],
                minimum_availability: "released".to_string(),
            })
        })();
        match built {
            Ok(cfg) => Some(cfg),
            Err(_) if admin_enabled && env_nonempty(env, "RADARR_URL").is_none() => None,
            Err(e) => return Err(e),
        }
    } else if !admin_enabled {
        return Err("RADARR_URL required".to_string());
    } else {
        None
    };

    // Sonarr
    let sonarr_configured = ov("sonarr", "url").is_some() || env_nonempty(env, "SONARR_URL").is_some();
    let sonarr: Option<SonarrConfig> = if sonarr_configured {
        let state_path = if let Some(s) = env_nonempty(env, "SONARR_STATE_FILE") {
            check_clean_abs_path(s)?
        } else {
            state_dir.join("sonarr.db")
        };
        let built = (|| -> Result<SonarrConfig, String> {
            let url = svc_url("sonarr", "SONARR_URL")?;
            let caller = svc_caller("sonarr", "SONARR_CALLER_KEY_FILE")?;
            let backend = backend_key("sonarr", "SONARR_KEY_FILE")?;
            let roots = svc_roots("sonarr", "SONARR_ROOT_FOLDERS")?;
            let timeout = num_setting("SONARR_TIMEOUT", 15.0, "sonarr_timeout")?;
            if caller.len() < 32 || backend.len() < 32 || caller == backend {
                return Err("Invalid security settings".to_string());
            }
            Ok(SonarrConfig {
                upstream_url: url,
                caller_key: caller,
                backend_key: backend,
                shared_caller_key: shared_seerr.clone(),
                state_path,
                allowed_root_folders: roots,
                request_timeout: timeout,
                tmdb_key: tmdb_key.clone(),
                tmdb_base_url: tmdb_base_url.clone(),
            })
        })();
        match built {
            Ok(cfg) => Some(cfg),
            Err(_) if admin_enabled && env_nonempty(env, "SONARR_URL").is_none() => None,
            Err(e) => return Err(e),
        }
    } else if !admin_enabled {
        return Err("SONARR_URL required".to_string());
    } else {
        None
    };

    // Tautulli (optional)
    let tautulli_configured =
        ov("tautulli", "url").is_some() || env_nonempty(env, "TAUTULLI_URL").is_some();
    let tautulli: Option<TautulliConfig> = if tautulli_configured {
        let built = (|| -> Result<TautulliConfig, String> {
            let url = svc_url("tautulli", "TAUTULLI_URL")?;
            let caller = svc_caller("tautulli", "TAUTULLI_CALLER_KEY_FILE")?;
            let backend = backend_key("tautulli", "TAUTULLI_KEY_FILE")?;
            let timeout = num_setting("TAUTULLI_TIMEOUT", 8.0, "tautulli_timeout")?;
            if caller.len() < 32 || backend.len() < 32 || caller == backend {
                return Err("Distinct long ASCII credentials required".to_string());
            }
            Ok(TautulliConfig {
                upstream_url: url,
                caller_key: caller,
                backend_key: backend,
                shared_caller_key: shared_seerr.clone(),
                request_timeout: timeout,
            })
        })();
        match built {
            Ok(cfg) => Some(cfg),
            Err(_) if admin_enabled && env_nonempty(env, "TAUTULLI_URL").is_none() => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    // Credential isolation: caller keys + seerr_key disjoint from backend keys + tmdb_key
    let mut caller_set: HashSet<&str> = HashSet::new();
    let mut backend_set: HashSet<&str> = HashSet::new();
    if let Some(ref r) = radarr {
        caller_set.insert(&r.caller_key);
        backend_set.insert(&r.backend_key);
    }
    if let Some(ref s) = sonarr {
        caller_set.insert(&s.caller_key);
        backend_set.insert(&s.backend_key);
    }
    if let Some(ref t) = tautulli {
        caller_set.insert(&t.caller_key);
        backend_set.insert(&t.backend_key);
    }
    if !shared_seerr.is_empty() {
        caller_set.insert(&shared_seerr);
    }
    if !tmdb_key.is_empty() {
        backend_set.insert(&tmdb_key);
    }
    if !caller_set.is_disjoint(&backend_set) {
        return Err("Independent caller credentials required".to_string());
    }
    if !shared_seerr.is_empty() && !eff_admin_key.is_empty() && shared_seerr == eff_admin_key {
        return Err("Seerr key must differ from the admin key".to_string());
    }

    // Policy file & state file identity isolation
    let policy_path = if let Some(s) = env_nonempty(env, "RADARR_POLICY_FILE") {
        check_clean_abs_path(s)?
    } else {
        find_default_policy_path()
    };
    let rules_path = if let Some(s) = env_nonempty(env, "RELAYARR_RULES_FILE") {
        check_clean_abs_path(s)?
    } else {
        state_dir.join("rules.json")
    };
    let mut state_paths = Vec::new();
    state_paths.push(settings_path.clone());
    state_paths.push(rules_path.clone());
    if let Some(ref r) = radarr {
        state_paths.push(r.state_path.clone());
    }
    if let Some(ref s) = sonarr {
        state_paths.push(s.state_path.clone());
    }
    let mut protected_ids = HashSet::new();
    protected_ids.insert(file_identity(&policy_path)?);
    for (k, v) in env {
        if v.is_empty() {
            continue;
        }
        if k.ends_with("_KEY_FILE") || k.ends_with("_SECRET_FILE") || k.ends_with("_PASSWORD_FILE")
        {
            protected_ids.insert(file_identity(&check_clean_abs_path(v)?)?);
        }
    }
    let mut state_ids = HashSet::new();
    for sp in &state_paths {
        let fid = file_identity(sp)?;
        if !state_ids.insert(fid.clone()) || protected_ids.contains(&fid) {
            return Err("State and configuration files must be isolated".to_string());
        }
    }
    load_policy(&policy_path)?;

    let rules_store = existing_rules.unwrap_or_else(|| Arc::new(RulesStore::open(&rules_path)));

    let mut caller_fps = HashMap::new();
    if let Some(ref r) = radarr {
        caller_fps.insert(fingerprint(&r.caller_key), "radarr".to_string());
    }
    if let Some(ref s) = sonarr {
        caller_fps.insert(fingerprint(&s.caller_key), "sonarr".to_string());
    }
    if let Some(ref t) = tautulli {
        caller_fps.insert(fingerprint(&t.caller_key), "tautulli".to_string());
    }

    let mut admin = None;
    let mut audit = None;
    let mut notifier = None;

    if admin_enabled {
        let sess_base: Vec<u8> = if let Some(sf) = env_nonempty(env, "RELAYARR_ADMIN_SECRET_FILE") {
            load_secret_file(sf)?.0.into_bytes()
        } else if !eff_admin_key.is_empty() {
            Sha256::digest(eff_admin_key.as_bytes()).to_vec()
        } else {
            let sess_path = state_dir.join(".session-secret");
            match fs::read_to_string(&sess_path)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| s.len() >= 32)
            {
                Some(raw) => raw.into_bytes(),
                None => {
                    let mut bytes = [0u8; 32];
                    rand::rng().fill_bytes(&mut bytes);
                    let raw = hex::encode(bytes);
                    if let Some(parent) = sess_path.parent() {
                        let _ = fs::create_dir_all(parent);
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                    if fs::write(&sess_path, format!("{raw}\n")).is_ok() {
                        let _ = fs::set_permissions(&sess_path, fs::Permissions::from_mode(0o600));
                    }
                    raw.into_bytes()
                }
            }
        };

        let epoch = adm
            .and_then(|a| a.get("session_epoch"))
            .and_then(|v| v.as_i64())
            .filter(|&e| e >= 0)
            .unwrap_or(0);
        let csv_vec = |raw: &str| -> Vec<String> {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        let allowed_users = if let Some(v) = adm.and_then(|a| a.get("oidc_allowed_users")).and_then(|v| v.as_str()) {
            csv_vec(v)
        } else {
            csv_vec(env.get("RELAYARR_OIDC_ALLOWED_USERS").map(String::as_str).unwrap_or(""))
        };
        let allowed_groups = if let Some(v) = adm.and_then(|a| a.get("oidc_allowed_groups")).and_then(|v| v.as_str()) {
            csv_vec(v)
        } else {
            csv_vec(env.get("RELAYARR_OIDC_ALLOWED_GROUPS").map(String::as_str).unwrap_or(""))
        };
        let oidc_provider = adm
            .and_then(|a| a.get("oidc_provider"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| env_nonempty(env, "RELAYARR_OIDC_PROVIDER"))
            .unwrap_or("")
            .trim()
            .to_string();
        let forwardauth_secret = if let Some(ff) = env_nonempty(env, "RELAYARR_FORWARDAUTH_SECRET_FILE") {
            load_secret_file(ff)?.0
        } else {
            String::new()
        };

        if !eff_admin_key.is_empty() {
            caller_fps.insert(fingerprint(&eff_admin_key), "admin".to_string());
        }

        let api_keys_path = settings_path
            .parent()
            .unwrap_or(&state_dir)
            .join("api-keys.json");
        let api_key_store = Arc::new(ApiKeyStore::open(&api_keys_path));

        let adm_cfg = AdminConfig::new(
            eff_admin_key,
            eff_pw_hash,
            first_run_setup,
            derive_session_secret(&sess_base, epoch),
            sess_base,
            epoch,
            oidc_issuer,
            oidc_audience,
            oidc_client_id,
            oidc_provider,
            allowed_users,
            allowed_groups,
            forwardauth_secret,
            Some(api_key_store),
        );
        admin = Some(Arc::new(tokio::sync::RwLock::new(adm_cfg)));
        audit = Some(match existing_audit {
            Some(a) => a,
            None => Arc::new(AuditLog::open(state_dir.join("audit.db"))?),
        });

        // SMTP settings (settings.json overrides env)
        let smtp_saved = saved.get("smtp").and_then(|v| v.as_object());
        let saved_host = smtp_saved
            .and_then(|s| s.get("host"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let smtp_cfg = if !saved_host.is_empty() {
            let s = smtp_saved.unwrap();
            SmtpSettings {
                host: saved_host.to_string(),
                port: s.get("port").and_then(|v| v.as_u64()).unwrap_or(587) as u16,
                username: s.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                password: s.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                from_addr: s.get("from").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                to_addrs: s
                    .get("to")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                use_tls: s.get("starttls").and_then(|v| v.as_bool()).unwrap_or(true),
            }
        } else {
            let smtp_pw = if let Some(pf) = env_nonempty(env, "RELAYARR_SMTP_PASSWORD_FILE") {
                fs::read_to_string(pf).map(|s| s.trim().to_string()).unwrap_or_default()
            } else {
                env.get("RELAYARR_SMTP_PASSWORD").cloned().unwrap_or_default()
            };
            let starttls_raw = env
                .get("RELAYARR_SMTP_STARTTLS")
                .map(|s| s.to_lowercase())
                .unwrap_or_else(|| "true".to_string());
            SmtpSettings {
                host: env.get("RELAYARR_SMTP_HOST").cloned().unwrap_or_default(),
                port: env
                    .get("RELAYARR_SMTP_PORT")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(587),
                username: env.get("RELAYARR_SMTP_USERNAME").cloned().unwrap_or_default(),
                password: smtp_pw,
                from_addr: env.get("RELAYARR_SMTP_FROM").cloned().unwrap_or_default(),
                to_addrs: env
                    .get("RELAYARR_SMTP_TO")
                    .map(|s| {
                        s.split(',')
                            .map(str::trim)
                            .filter(|x| !x.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default(),
                use_tls: !matches!(starttls_raw.as_str(), "false" | "0" | "no"),
            }
        };
        notifier = Some(Arc::new(Notifier::new(
            smtp_cfg,
            300.0,
            Some(Arc::clone(&settings_store)),
        )));
    }

    Ok(GatewayRuntime {
        radarr,
        sonarr,
        tautulli,
        policy_path,
        tmdb_key,
        tmdb_base_url,
        seerr_key: shared_seerr,
        state_dir,
        env: env.clone(),
        admin,
        settings_store,
        rules_store,
        audit,
        notifier,
        caller_fps,
        ui_dir: find_ui_dir(env),
        listeners_split: listeners_are_split(env),
    })
}

fn listeners_are_split(env: &HashMap<String, String>) -> bool {
    let data = env
        .get("RELAY_PORT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("8787");
    match env
        .get("RELAY_ADMIN_PORT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(admin) => admin != data,
        None => false,
    }
}
