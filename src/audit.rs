//! Append-only audit log (`audit.db`) for denied calls, media requests, and admin actions.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use rusqlite::{params_from_iter, types::Value as SqlValue, Connection};
use serde_json::{json, Map, Value};

use crate::util::{fingerprint, now_secs};

pub const POLL_RETENTION_SECONDS: f64 = 86400.0;

fn re_tvdb() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"tvdb:(\d+)").unwrap())
}

fn re_tmdb() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"tmdb:(\d+)").unwrap())
}

fn re_target() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(movie|series) #(\d+)\b").unwrap())
}

pub fn humanize_reason(
    kind: &str,
    route: &str,
    method: &str,
    caller: &str,
    reason: &str,
    status: u16,
) -> String {
    let text = reason.trim();
    let low = text.to_lowercase();

    for prefix in [
        "Checking download queue",
        "Added new",
        "Updated series",
        "Updated movie",
        "Searched for",
        "Refreshing series metadata",
        "Blocked ",
        "Rejected —",
        "Admin ",
        "Ran a command in",
    ] {
        if text.starts_with(prefix) {
            return text.to_string();
        }
    }

    if matches!(kind, "success" | "poll" | "command") {
        let service = match caller {
            "sonarr" => "Sonarr",
            "radarr" => "Radarr",
            "tautulli" => "Tautulli",
            "" => "Gateway",
            other => other,
        };
        if low.contains("refreshmonitoreddownloads") {
            return "Checking download queue — refreshing monitored downloads".to_string();
        }
        let tvdb = re_tvdb().captures(text).and_then(|c| c.get(1)).map(|m| m.as_str());
        let tmdb = re_tmdb().captures(text).and_then(|c| c.get(1)).map(|m| m.as_str());
        if caller == "sonarr" && route == "series" && method == "POST" {
            return match tvdb {
                Some(id) => format!("Added new series to Sonarr (TVDB {id})"),
                None => "Added new series to Sonarr".to_string(),
            };
        }
        if caller == "sonarr" && route == "series" && method == "PUT" {
            return match tvdb {
                Some(id) => format!("Updated series monitoring in Sonarr (TVDB {id})"),
                None => "Updated series monitoring in Sonarr".to_string(),
            };
        }
        if low.contains("missingepisodesearch") || low.contains("episodesearch") {
            return "Searched for missing episodes in Sonarr".to_string();
        }
        if low.contains("refreshseries") {
            return "Refreshing series metadata in Sonarr".to_string();
        }
        if low.contains("moviessearch") {
            return match tmdb {
                Some(id) => format!("Searched for a missing movie in Radarr (TMDB {id})"),
                None => "Searched for a missing movie in Radarr".to_string(),
            };
        }
        if caller == "radarr" && route == "movie" && method == "POST" {
            return match tmdb {
                Some(id) => format!("Added new movie to Radarr (TMDB {id})"),
                None => "Added new movie to Radarr".to_string(),
            };
        }
        if caller == "radarr" && route.starts_with("movie") && method == "PUT" {
            return match tmdb {
                Some(id) => format!("Updated movie in Radarr (TMDB {id})"),
                None => "Updated movie in Radarr".to_string(),
            };
        }
        if route == "command" {
            return if text.is_empty() {
                format!("Ran a command in {service}")
            } else {
                format!("Ran a command in {service} ({text})")
            };
        }
        let base = format!("{service}: {method} {route} succeeded");
        return if text.is_empty() {
            base
        } else {
            format!("{base} ({text})")
        };
    }

    let target_suffix = re_target()
        .captures(text)
        .map(|c| format!(" ({} #{})", &c[1], &c[2]))
        .unwrap_or_default();

    if kind == "auth-failed" {
        return format!("Rejected — bad or missing API key{target_suffix} ({status})");
    }
    if kind == "denied" {
        return format!("Blocked {method} {route}{target_suffix} by gateway policy ({status})");
    }
    if kind == "admin-denied" {
        return format!("Admin API access denied ({status})");
    }
    match text {
        "password login" => return "Admin signed in (password)".to_string(),
        "settings saved" => return "Admin changed settings".to_string(),
        "password changed" => return "Admin changed the admin password".to_string(),
        "gateway restart requested" => return "Admin restarted the gateway".to_string(),
        _ => {}
    }
    if text.starts_with("rule ") && text.ends_with(" deleted") {
        return "Admin deleted a rule".to_string();
    }
    if text.starts_with("rule ") && text.ends_with(" updated") {
        return "Admin updated a rule".to_string();
    }
    if low.contains("rules saved") {
        return "Admin saved rules".to_string();
    }
    if text.is_empty() {
        kind.to_string()
    } else {
        text.to_string()
    }
}

#[derive(Debug, Default, Clone)]
pub struct AuditMeta {
    pub title: Option<String>,
    pub tmdb_id: Option<i64>,
    pub tvdb_id: Option<i64>,
    pub seasons: Option<Vec<i64>>,
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub profile_submitted: Option<String>,
    pub profile_applied: Option<String>,
    pub upgraded: Option<bool>,
}

/// Upper bound for `OFFSET` so a `usize` that does not fit in `i64` cannot wrap negative.
pub const MAX_AUDIT_OFFSET: usize = 1_000_000;

#[derive(Debug, Default, Clone)]
pub struct AuditQuery {
    pub kind: Option<String>,
    pub limit: usize,
    pub method: Option<String>,
    pub caller: Option<String>,
    pub q: Option<String>,
    pub since: Option<f64>,
    pub until: Option<f64>,
    pub offset: usize,
}

pub struct AuditLog {
    path: PathBuf,
    poll_writes: AtomicUsize,
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let db = Self::connect(&path).map_err(|e| e.to_string())?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                kind TEXT NOT NULL,
                route TEXT NOT NULL,
                method TEXT NOT NULL,
                caller TEXT NOT NULL,
                key_fp TEXT NOT NULL,
                reason TEXT NOT NULL,
                status INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_kind_ts ON audit(kind, ts);",
        )
        .map_err(|e| e.to_string())?;

        // Idempotent column migrations
        let mut existing_cols = std::collections::HashSet::new();
        {
            let mut stmt = db.prepare("PRAGMA table_info(audit)").map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| e.to_string())?;
            for c in rows.flatten() {
                existing_cols.insert(c);
            }
        }
        for (col, typ) in [
            ("title", "TEXT"),
            ("tmdb_id", "INTEGER"),
            ("tvdb_id", "INTEGER"),
            ("seasons", "TEXT"),
            ("rule_id", "TEXT"),
            ("rule_name", "TEXT"),
            ("profile_submitted", "TEXT"),
            ("profile_applied", "TEXT"),
            ("upgraded", "INTEGER"),
        ] {
            if !existing_cols.contains(col) {
                db.execute(&format!("ALTER TABLE audit ADD COLUMN {col} {typ}"), [])
                    .map_err(|e| e.to_string())?;
            }
        }
        let _ = db.execute(
            "UPDATE audit SET kind='poll' WHERE kind='success' AND \
             (lower(reason) LIKE '%refreshmonitoreddownloads%' OR reason LIKE 'Checking download queue%')",
            [],
        );
        let _ = db.execute(
            "UPDATE audit SET kind='command' WHERE kind='success' AND \
             (route='command' OR route='episode/monitor' OR route='tag' OR route LIKE 'tag/%')",
            [],
        );
        let _ = db.execute(
            "DELETE FROM audit WHERE kind='poll' AND ts < ?1",
            [now_secs() - POLL_RETENTION_SECONDS],
        );
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        Ok(Self {
            path,
            poll_writes: AtomicUsize::new(0),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn connect(path: &Path) -> rusqlite::Result<Connection> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        Ok(db)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        kind: &str,
        route: &str,
        method: &str,
        caller: &str,
        presented_key: &str,
        reason: &str,
        status: u16,
        meta: AuditMeta,
    ) {
        let mut effective_kind = kind;
        if effective_kind == "success" {
            if reason.to_lowercase().contains("refreshmonitoreddownloads") {
                effective_kind = "poll";
            } else if matches!(route, "command" | "episode/monitor" | "tag") || route.starts_with("tag/") {
                effective_kind = "command";
            }
        }
        let plain = humanize_reason(effective_kind, route, method, caller, reason, status);

        let clean_str = |opt: Option<String>, lim: usize| -> Option<String> {
            opt.and_then(|s| {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.chars().take(lim).collect())
                }
            })
        };
        let pos_int = |opt: Option<i64>| -> Option<i64> { opt.filter(|&v| v > 0) };
        let seasons_str = meta.seasons.and_then(|mut nums| {
            nums.retain(|&v| v >= 0);
            nums.sort_unstable();
            nums.dedup();
            if nums.is_empty() {
                None
            } else {
                Some(
                    nums.into_iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                )
            }
        });
        let upgraded_int: Option<i64> = meta.upgraded.map(|b| if b { 1 } else { 0 });

        let Ok(db) = Self::connect(&self.path) else {
            return;
        };
        let trunc = |s: &str, lim: usize| -> String { s.chars().take(lim).collect() };
        let _ = db.execute(
            "INSERT INTO audit(ts,kind,route,method,caller,key_fp,reason,status,title,tmdb_id,tvdb_id,seasons,\
             rule_id,rule_name,profile_submitted,profile_applied,upgraded) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            rusqlite::params![
                now_secs(),
                trunc(effective_kind, 32),
                trunc(route, 200),
                trunc(method, 10),
                trunc(caller, 32),
                fingerprint(presented_key),
                trunc(&plain, 200),
                status as i64,
                clean_str(meta.title, 200),
                pos_int(meta.tmdb_id),
                pos_int(meta.tvdb_id),
                seasons_str,
                clean_str(meta.rule_id, 64),
                clean_str(meta.rule_name, 120),
                clean_str(meta.profile_submitted, 120),
                clean_str(meta.profile_applied, 120),
                upgraded_int,
            ],
        );
        if effective_kind == "poll" {
            let count = self.poll_writes.fetch_add(1, Ordering::Relaxed) + 1;
            if count >= 100 {
                self.poll_writes.store(0, Ordering::Relaxed);
                let _ = db.execute(
                    "DELETE FROM audit WHERE kind='poll' AND ts < ?1",
                    [now_secs() - POLL_RETENTION_SECONDS],
                );
            }
        }
    }

    pub fn query(&self, q: &AuditQuery) -> Vec<Value> {
        let limit = q.limit.clamp(1, 500) as i64;
        let offset = i64::try_from(q.offset.min(MAX_AUDIT_OFFSET)).unwrap_or(MAX_AUDIT_OFFSET as i64);
        let mut clauses: Vec<String> = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();

        if let Some(ref k) = q.kind {
            let kinds: Vec<&str> = k.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
            if kinds.len() == 1 {
                clauses.push("kind=?".to_string());
                params.push(SqlValue::Text(kinds[0].to_string()));
            } else if !kinds.is_empty() {
                let ph = vec!["?"; kinds.len()].join(",");
                clauses.push(format!("kind IN ({ph})"));
                for item in kinds {
                    params.push(SqlValue::Text(item.to_string()));
                }
            }
        }
        if let Some(ref m) = q.method {
            if !m.is_empty() {
                clauses.push("method=?".to_string());
                params.push(SqlValue::Text(m.to_uppercase()));
            }
        }
        if let Some(ref c) = q.caller {
            let callers: Vec<&str> = c.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
            if callers.len() == 1 {
                clauses.push("caller=?".to_string());
                params.push(SqlValue::Text(callers[0].to_string()));
            } else if !callers.is_empty() {
                let ph = vec!["?"; callers.len()].join(",");
                clauses.push(format!("caller IN ({ph})"));
                for item in callers {
                    params.push(SqlValue::Text(item.to_string()));
                }
            }
        }
        if let Some(ref search) = q.q {
            if !search.is_empty() {
                clauses.push(
                    "(route LIKE ? OR reason LIKE ? OR caller LIKE ? OR title LIKE ? OR rule_name LIKE ? OR profile_applied LIKE ?)"
                        .to_string(),
                );
                let like = format!("%{search}%");
                for _ in 0..6 {
                    params.push(SqlValue::Text(like.clone()));
                }
            }
        }
        if let Some(since) = q.since {
            clauses.push("ts>=?".to_string());
            params.push(SqlValue::Real(since));
        }
        if let Some(until) = q.until {
            clauses.push("ts<=?".to_string());
            params.push(SqlValue::Real(until));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        params.push(SqlValue::Integer(limit));
        params.push(SqlValue::Integer(offset));

        let Ok(db) = Self::connect(&self.path) else {
            return Vec::new();
        };
        let sql = format!(
            "SELECT ts,kind,route,method,caller,key_fp,reason,status,title,tmdb_id,tvdb_id,seasons,\
             rule_id,rule_name,profile_submitted,profile_applied,upgraded FROM audit{where_sql} \
             ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let Ok(mut stmt) = db.prepare(&sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params_from_iter(params.iter()), |r| {
            let seasons_raw: Option<String> = r.get(11)?;
            let seasons: Vec<i64> = seasons_raw
                .unwrap_or_default()
                .split(',')
                .filter_map(|s| s.trim().parse::<i64>().ok())
                .collect();
            let upgraded_raw: Option<i64> = r.get(16)?;
            let upgraded: Value = match upgraded_raw {
                None => Value::Null,
                Some(v) => Value::Bool(v != 0),
            };
            Ok(json!({
                "ts": r.get::<_, f64>(0)?,
                "kind": r.get::<_, String>(1)?,
                "route": r.get::<_, String>(2)?,
                "method": r.get::<_, String>(3)?,
                "caller": r.get::<_, String>(4)?,
                "key_fp": r.get::<_, String>(5)?,
                "reason": r.get::<_, String>(6)?,
                "status": r.get::<_, i64>(7)?,
                "title": r.get::<_, Option<String>>(8)?,
                "tmdb_id": r.get::<_, Option<i64>>(9)?,
                "tvdb_id": r.get::<_, Option<i64>>(10)?,
                "seasons": seasons,
                "rule_id": r.get::<_, Option<String>>(12)?,
                "rule_name": r.get::<_, Option<String>>(13)?,
                "profile_submitted": r.get::<_, Option<String>>(14)?,
                "profile_applied": r.get::<_, Option<String>>(15)?,
                "upgraded": upgraded,
            }))
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    pub fn counts(&self) -> Map<String, Value> {
        let mut out = Map::new();
        let Ok(db) = Self::connect(&self.path) else {
            return out;
        };
        if let Ok(mut stmt) = db.prepare("SELECT kind, count(*) FROM audit GROUP BY kind") {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
                for (k, c) in rows.flatten() {
                    out.insert(k, Value::Number(c.into()));
                }
            }
        }
        out
    }

    pub fn rule_stats(&self) -> Value {
        let mut out: HashMap<String, Value> = HashMap::new();
        let Ok(db) = Self::connect(&self.path) else {
            return Value::Object(Map::new());
        };
        if let Ok(mut stmt) = db.prepare(
            "SELECT rule_id, rule_name, count(*), max(ts) FROM audit \
             WHERE kind='success' AND (rule_id IS NOT NULL OR rule_name IS NOT NULL) \
             GROUP BY rule_id, rule_name",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<f64>>(3)?,
                ))
            }) {
                for (rid, rname, hits, last_ts) in rows.flatten() {
                    let entry = json!({
                        "hits": hits,
                        "last_ts": last_ts.unwrap_or(0.0),
                    });
                    if let Some(ref id) = rid {
                        if !id.is_empty() {
                            out.insert(id.clone(), entry.clone());
                        }
                    }
                    if let Some(ref name) = rname {
                        if !name.is_empty() && !out.contains_key(name) {
                            out.insert(name.clone(), entry);
                        }
                    }
                }
            }
        }
        Value::Object(out.into_iter().collect())
    }

    pub fn summary(&self, days: i64) -> Value {
        let d = days.max(1);
        let since = now_secs() - (d as f64) * 86400.0;
        let Ok(db) = Self::connect(&self.path) else {
            return json!({"days": days, "total": 0, "upgraded": 0, "kept": 0, "blocked": 0});
        };
        let (total, upgraded, kept) = db
            .query_row(
                "SELECT count(*), \
                 sum(CASE WHEN upgraded=1 THEN 1 ELSE 0 END), \
                 sum(CASE WHEN upgraded=1 THEN 0 ELSE 1 END) \
                 FROM audit WHERE kind='success' AND caller IN ('radarr','sonarr') AND ts>=?1",
                [since],
                |r| {
                    Ok((
                        r.get::<_, Option<i64>>(0)?.unwrap_or(0),
                        r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                        r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                    ))
                },
            )
            .unwrap_or((0, 0, 0));
        let blocked = db
            .query_row(
                "SELECT count(*) FROM audit WHERE kind IN ('denied','auth-failed') AND ts>=?1",
                [since],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        json!({
            "days": days,
            "total": total,
            "upgraded": upgraded,
            "kept": kept,
            "blocked": blocked,
        })
    }
}
