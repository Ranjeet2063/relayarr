//! Named, scoped API keys for Admin API / MCP bearer authentication (`api-keys.json`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::util::{atomic_write_0600, ct_eq_str, now_secs, sha256_hex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub name: String,
    pub key_hash: String,
    pub access: String,
    pub created_at: f64,
    pub last_used_at: f64,
    pub revoked: bool,
}

pub struct ApiKeyStore {
    path: PathBuf,
    pub load_error: bool,
    records: Mutex<Vec<ApiKeyRecord>>,
}

impl ApiKeyStore {
    pub fn open(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref().to_path_buf();
        let mut load_error = false;
        let records = match fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<Value>(&text) {
                Ok(Value::Array(arr)) => arr
                    .into_iter()
                    .filter_map(|v| {
                        let obj = v.as_object()?;
                        let id = obj.get("id").and_then(|x| x.as_str()).filter(|s| !s.is_empty())?;
                        let key_hash = obj
                            .get("key_hash")
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())?;
                        let name: String = obj
                            .get("name")
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("API key")
                            .chars()
                            .take(60)
                            .collect();
                        let access = if obj.get("access").and_then(|x| x.as_str()) == Some("read") {
                            "read"
                        } else {
                            "full"
                        };
                        Some(ApiKeyRecord {
                            id: id.to_string(),
                            name,
                            key_hash: key_hash.to_string(),
                            access: access.to_string(),
                            created_at: obj.get("created_at").and_then(|x| x.as_f64()).unwrap_or(0.0),
                            last_used_at: obj.get("last_used_at").and_then(|x| x.as_f64()).unwrap_or(0.0),
                            revoked: obj.get("revoked").and_then(|x| x.as_bool()).unwrap_or(false),
                        })
                    })
                    .collect(),
                _ => {
                    load_error = true;
                    Vec::new()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => {
                load_error = true;
                Vec::new()
            }
        };
        Self {
            path,
            load_error,
            records: Mutex::new(records),
        }
    }

    fn save_locked(&self, records: &[ApiKeyRecord]) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(records).map_err(std::io::Error::other)?;
        atomic_write_0600(&self.path, &json, false)
    }

    fn new_key() -> String {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        format!("rly_{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    fn new_id() -> String {
        let mut bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    pub fn masked(&self) -> Vec<Value> {
        let mut list = self.records.lock().unwrap().clone();
        list.sort_by(|a, b| a.created_at.total_cmp(&b.created_at));
        list.into_iter()
            .map(|r| {
                let fp: String = r.key_hash.chars().take(16).collect();
                json!({
                    "id": r.id,
                    "name": r.name,
                    "fingerprint": fp,
                    "access": r.access,
                    "created_at": r.created_at,
                    "last_used_at": r.last_used_at,
                    "revoked": r.revoked,
                })
            })
            .collect()
    }

    pub fn create(&self, name: &str, access: &str) -> std::io::Result<(ApiKeyRecord, String)> {
        let key = Self::new_key();
        let trimmed = name.trim();
        let clean_name: String = if trimmed.is_empty() {
            "MCP key".to_string()
        } else {
            trimmed.chars().take(60).collect()
        };
        let rec = ApiKeyRecord {
            id: Self::new_id(),
            name: clean_name,
            key_hash: sha256_hex(&key),
            access: if access == "read" { "read" } else { "full" }.to_string(),
            created_at: now_secs(),
            last_used_at: 0.0,
            revoked: false,
        };
        let mut records = self.records.lock().unwrap();
        records.push(rec.clone());
        self.save_locked(&records)?;
        Ok((rec, key))
    }

    pub fn find_by_hash(&self, key_hash: &str) -> Option<ApiKeyRecord> {
        let records = self.records.lock().unwrap();
        records
            .iter()
            .find(|r| !r.revoked && ct_eq_str(&r.key_hash, key_hash))
            .cloned()
    }

    pub fn touch(&self, id: &str, min_interval: f64) {
        let mut records = self.records.lock().unwrap();
        let now = now_secs();
        if let Some(rec) = records.iter_mut().find(|r| r.id == id) {
            if now - rec.last_used_at >= min_interval {
                rec.last_used_at = now;
                let _ = self.save_locked(&records);
            }
        }
    }

    pub fn revoke(&self, key_id: &str) -> std::io::Result<bool> {
        let mut records = self.records.lock().unwrap();
        let Some(rec) = records.iter_mut().find(|r| r.id == key_id) else {
            return Ok(false);
        };
        rec.revoked = true;
        self.save_locked(&records)?;
        Ok(true)
    }

    pub fn rotate(&self, key_id: &str) -> std::io::Result<Option<(ApiKeyRecord, String)>> {
        let mut records = self.records.lock().unwrap();
        let Some(rec) = records.iter_mut().find(|r| r.id == key_id && !r.revoked) else {
            return Ok(None);
        };
        let key = Self::new_key();
        rec.key_hash = sha256_hex(&key);
        rec.last_used_at = 0.0;
        let cloned = rec.clone();
        self.save_locked(&records)?;
        Ok(Some((cloned, key)))
    }
}
