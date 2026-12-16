//! Shared security, crypto, filesystem, URL, and strict-JSON helpers.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::IpAddr;
use std::net::ToSocketAddrs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Constant-time comparison of two byte slices.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Constant-time comparison of two strings.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

/// Full lowercase hex SHA-256 of UTF-8 string.
pub fn sha256_hex(value: &str) -> String {
    let mut h = Sha256::new();
    h.update(value.as_bytes());
    hex::encode(h.finalize())
}

/// 16-char SHA-256 fingerprint for safe logging and secret identification.
pub fn fingerprint(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let full = sha256_hex(trimmed);
    full[..16].to_string()
}

/// True for loopback, RFC1918/ULA/CGNAT IPs, single-label Docker names, and internal DNS suffixes.
fn is_cgnat_v4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

fn is_allowed_v4_http(v4: std::net::Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_private() || is_cgnat_v4(v4)
}

pub fn is_local_http_host(hostname: &str) -> bool {
    if hostname.is_empty() {
        return false;
    }
    let clean = hostname
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(hostname);
    let lower = clean.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_allowed_v4_http(v4),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unique_local()
                    || v6.to_ipv4_mapped().is_some_and(is_allowed_v4_http)
            }
        };
    }
    if !lower.contains('.') {
        return !lower.is_empty();
    }
    matches!(
        lower.as_str(),
        s if s.ends_with(".local")
            || s.ends_with(".internal")
            || s.ends_with(".lan")
            || s.ends_with(".home")
            || s.ends_with(".home.arpa")
            || s.ends_with(".ts.net")
    )
}

/// Canonical POSIX absolute path check (no trailing slash, no `.` or `..` segments).
pub fn is_valid_canonical_posix_root(p: &str) -> bool {
    if p.is_empty() || !p.starts_with('/') || p == "/" || p.contains('\\') || p.contains('\0') {
        return false;
    }
    if p.ends_with('/') || p.contains("//") {
        return false;
    }
    let segments: Vec<&str> = p[1..].split('/').collect();
    if segments.is_empty() {
        return false;
    }
    for seg in segments {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Validate service URL (`radarr`, `sonarr`, `tautulli`, `tmdb`).
pub fn validate_service_url(service: &str, raw: &str) -> Result<String, String> {
    if service == "tmdb" {
        let u = Url::parse(raw).map_err(|_| "tmdb base_url must be a clean https URL".to_string())?;
        if u.scheme() != "https"
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err("tmdb base_url must be a clean https URL".to_string());
        }
        return Ok(raw.trim_end_matches('/').to_string());
    }
    let suffix = match service {
        "radarr" | "sonarr" => "/api/v3",
        "tautulli" => "/api/v2",
        _ => return Err(format!("unknown service '{service}'")),
    };
    let err = || {
        format!("invalid {service} url (https, or private-LAN/Docker http; path must be {suffix})")
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| matches!(c, '?' | '#' | '%' | '\\') || c.is_whitespace() || (c as u32) < 32)
    {
        return Err(err());
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let mut u = Url::parse(&with_scheme).map_err(|_| err())?;
    let path = u.path().trim_end_matches('/');
    if !path.is_empty() && path != suffix {
        return Err(err());
    }
    u.set_path(suffix);
    let host = match u.host_str() {
        Some(h) if !h.is_empty() => h,
        _ => return Err(err()),
    };
    let scheme_ok = u.scheme() == "https" || (u.scheme() == "http" && is_local_http_host(host));
    let has_userinfo = !u.username().is_empty() || u.password().is_some() || with_scheme.contains('@');
    if has_userinfo || !scheme_ok || u.port() == Some(0) {
        return Err(err());
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

/// Build an HTTP client pinned to private addresses resolved for a plaintext
/// backend hostname, preventing a later DNS answer from receiving API keys.
pub fn build_service_http_client(raw: &str, timeout_secs: f64) -> Result<reqwest::Client, String> {
    let url = Url::parse(raw).map_err(|_| "Invalid service URL".to_string())?;
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs_f64(timeout_secs.max(1.0)));
    if url.scheme() == "http" {
        let host = url.host_str().ok_or_else(|| "Invalid service URL".to_string())?;
        let port = url.port_or_known_default().ok_or_else(|| "Invalid service URL".to_string())?;
        // `host_str` keeps the brackets around an IPv6 literal.
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if bare.parse::<IpAddr>().is_ok() {
            if !is_local_http_host(host) {
                return Err(
                    "Plaintext service host resolves outside private address ranges".to_string(),
                );
            }
        } else {
            let addrs: Vec<std::net::SocketAddr> = (bare, port)
                .to_socket_addrs()
                .map_err(|_| "Unable to resolve private HTTP service host".to_string())?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|a| !is_local_http_host(&a.ip().to_string())) {
                return Err(
                    "Plaintext service host resolves outside private address ranges".to_string(),
                );
            }
            builder = builder.resolve_to_addrs(bare, &addrs);
        }
    }
    builder.build().map_err(|_| "Unable to build service HTTP client".to_string())
}

/// Validate public/app/seerr/webhook URL (http or https, no userinfo/query/fragment).
pub fn validate_app_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(|c| matches!(c, '?' | '#' | '%' | '\\') || c.is_whitespace() || (c as u32) < 32) {
        return Err("app.url must be a clean absolute http(s) URL".to_string());
    }
    let u = Url::parse(raw).map_err(|_| "app.url must be a clean absolute http(s) URL".to_string())?;
    let has_userinfo = !u.username().is_empty() || u.password().is_some() || raw.contains('@');
    if (u.scheme() != "http" && u.scheme() != "https")
        || u.host_str().is_none()
        || has_userinfo
        || u.query().is_some()
        || u.fragment().is_some()
        || u.port() == Some(0)
    {
        return Err("app.url must be a clean absolute http(s) URL".to_string());
    }
    let trimmed = raw.trim();
    let stripped = trimmed.trim_end_matches('/');
    Ok(if stripped.is_empty() {
        trimmed.to_string()
    } else {
        stripped.to_string()
    })
}

/// Atomic write with 0700 parent dir, 0600 file perms, optional `.bak` copy.
pub fn atomic_write_0600(path: &Path, content: &str, write_bak: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, content)?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path)?;
    if write_bak {
        let bak = path.with_extension("json.bak");
        if fs::copy(path, &bak).is_ok() {
            let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

/// Securely load a secret file (`*_KEY_FILE`, `RELAYARR_ADMIN_SECRET_FILE`, etc.).
/// Enforces: absolute path, no `..`, no symlinks in path or leaf (`O_NOFOLLOW`),
/// regular file, `mode & 0o077 == 0`, `uid == geteuid()`, `nlink == 1`,
/// 32..=4096 printable ASCII bytes (`33..=126`).
pub fn load_secret_file(path_str: &str) -> Result<(String, (u64, u64)), String> {
    let p = Path::new(path_str);
    if !p.is_absolute() {
        return Err("Secret file path must be absolute".to_string());
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("Secret file path may not contain ..".to_string());
        }
    }
    // Check no ancestor is a symlink
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if parent.as_os_str().is_empty() || parent == Path::new("/") {
            break;
        }
        let meta = fs::symlink_metadata(parent).map_err(|_| "Secret file parent inaccessible".to_string())?;
        if meta.file_type().is_symlink() {
            return Err("Secret file parent may not be a symlink".to_string());
        }
        cur = parent;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .map_err(|_| "Unable to open secret file".to_string())?;
    let meta = file.metadata().map_err(|_| "Unable to stat secret file".to_string())?;
    if !meta.file_type().is_file() {
        return Err("Secret file must be a regular file".to_string());
    }
    if meta.mode() & 0o077 != 0 {
        return Err("Secret file permissions too broad".to_string());
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err("Secret file owner mismatch".to_string());
    }
    if meta.nlink() != 1 {
        return Err("Secret file must have nlink == 1".to_string());
    }
    let mut buf = Vec::new();
    file.take(4098)
        .read_to_end(&mut buf)
        .map_err(|_| "Unable to read secret file".to_string())?;
    let s = std::str::from_utf8(&buf)
        .map_err(|_| "Secret file must be UTF-8".to_string())?
        .trim_end_matches(['\r', '\n']);
    if s.len() < 32 || s.len() > 4096 || !s.bytes().all(|b| (33..=126).contains(&b)) {
        return Err("Secret value must be 32..4096 printable ASCII characters".to_string());
    }
    Ok((s.to_string(), (meta.dev(), meta.ino())))
}

/// Parse JSON strictly: rejects duplicate keys at any nesting level (and NaN/Infinity via serde_json).
pub fn parse_json_strict(bytes: &[u8]) -> Result<Value, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "Invalid UTF-8".to_string())?;
    let mut de = serde_json::Deserializer::from_str(s);
    let val = StrictValueSeed
        .deserialize(&mut de)
        .map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(val)
}

struct StrictValueSeed;

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor)
    }
}

struct StrictValueVisitor;

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any valid JSON value without duplicate keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite float"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed)? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate key: {key}")));
            }
            let val = map.next_value_seed(StrictValueSeed)?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

/// Canonical JSON serialization with sorted keys for deterministic equality checks.
pub fn canonical_json(v: &Value) -> String {
    fn sort_value(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                let mut sorted = Map::new();
                for k in keys {
                    sorted.insert(k.clone(), sort_value(&m[k]));
                }
                Value::Object(sorted)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort_value(v)).unwrap_or_default()
}

/// Check if a JSON Value is a strict positive integer (> 0, not bool/float).
pub fn as_pos_i64(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64().filter(|&x| x > 0),
        _ => None,
    }
}

/// Check if a JSON Value is a strict integer (not bool/float).
pub fn as_strict_i64(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64(),
        _ => None,
    }
}

/// Check if a JSON Value is a finite number (int or float).
pub fn as_finite_f64(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Number(n)) => n.as_f64().filter(|x| x.is_finite()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_http_allowlist_blocks_link_local_and_public_allows_private_cgnat_and_internal_dns() {
        // Allowed plaintext http hosts
        assert!(validate_service_url("radarr", "http://127.0.0.1:7878/api/v3").is_ok());
        assert!(validate_service_url("radarr", "http://localhost:7878/api/v3").is_ok());
        assert!(validate_service_url("radarr", "http://192.168.1.10:7878/api/v3").is_ok());
        assert!(validate_service_url("radarr", "http://10.0.0.5:7878/api/v3").is_ok());
        assert!(validate_service_url("radarr", "http://172.16.5.4:7878/api/v3").is_ok());
        assert!(validate_service_url("sonarr", "http://100.64.0.1:8989/api/v3").is_ok());
        assert!(validate_service_url("sonarr", "http://sonarr:8989/api/v3").is_ok());
        assert!(validate_service_url("radarr", "http://radarr.local:7878/api/v3").is_ok());
        assert!(validate_service_url("sonarr", "http://sonarr.ts.net:8989/api/v3").is_ok());
        assert!(validate_service_url("tautulli", "http://tautulli.internal:8181/api/v2").is_ok());
        assert_eq!(
            validate_service_url("radarr", "http://127.0.0.1:7878/api/v3").unwrap(),
            "http://127.0.0.1:7878/api/v3"
        );
        assert_eq!(
            validate_service_url("radarr", "http://192.168.1.20:7878").unwrap(),
            "http://192.168.1.20:7878/api/v3"
        );
        assert_eq!(
            validate_service_url("radarr", "radarr:7878").unwrap(),
            "http://radarr:7878/api/v3"
        );
        assert_eq!(
            validate_service_url("sonarr", "http://192.168.1.20:8989/").unwrap(),
            "http://192.168.1.20:8989/api/v3"
        );
        assert_eq!(
            validate_service_url("tautulli", "http://192.168.1.20:8181").unwrap(),
            "http://192.168.1.20:8181/api/v2"
        );

        // Blocked plaintext http hosts
        assert!(validate_service_url("radarr", "http://169.254.169.254/api/v3").is_err());
        assert!(validate_service_url("radarr", "http://0.0.0.0:7878/api/v3").is_err());
        assert!(validate_service_url("radarr", "http://[::]:7878/api/v3").is_err());
        assert!(validate_service_url("radarr", "http://[fe80::1]:7878/api/v3").is_err());
        assert!(validate_service_url("radarr", "http://radarr.example.com:7878/api/v3").is_err());

        // HTTPS allowed for any valid host
        assert!(validate_service_url("radarr", "https://radarr.example.com/api/v3").is_ok());
    }

    #[test]
    fn service_http_client_rejects_public_targets() {
        assert!(build_service_http_client("http://127.0.0.1:7878/api/v3", 5.0).is_ok());
        assert!(build_service_http_client("http://[::1]:7878/api/v3", 5.0).is_ok());
        let v6_public = build_service_http_client("http://[2001:db8::1]:7878/api/v3", 5.0).unwrap_err();
        assert!(v6_public.contains("private address"), "{v6_public}");
        let literal = build_service_http_client("http://192.0.2.1:7878/api/v3", 5.0).unwrap_err();
        assert!(literal.contains("private address"), "{literal}");
        let named = build_service_http_client("http://example.com/", 5.0).unwrap_err();
        assert!(
            named.contains("private address") || named.contains("Unable to resolve"),
            "{named}"
        );
    }
}
