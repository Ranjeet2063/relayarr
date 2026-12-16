//! Persistent deduplication (`radarr.db`, `sonarr.db`); uncertain mutations never retry automatically.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::Value;

use crate::util::now_secs;

#[derive(Debug, Clone, Serialize)]
pub struct StartedOperation {
    pub key: String,
    pub subject: String,
    pub created: f64,
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("Earlier mutation needs outcome verification")]
    OutcomeUnknown,
    #[error("Journal error: {0}")]
    Other(String),
}

pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| JournalError::Other(e.to_string()))?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(JournalError::Other("Journal may not be a symlink".to_string()));
            }
        }
        let db = Self::connect(&path)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS operations (
                key TEXT PRIMARY KEY,
                subject TEXT NOT NULL,
                state TEXT NOT NULL,
                created REAL NOT NULL,
                code INTEGER,
                response TEXT
            );
            CREATE INDEX IF NOT EXISTS subjects ON operations(subject, state);",
        )
        .map_err(|e| JournalError::Other(e.to_string()))?;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn connect(path: &Path) -> Result<Connection, JournalError> {
        let db = Connection::open(path).map_err(|e| JournalError::Other(e.to_string()))?;
        db.busy_timeout(Duration::from_secs(2))
            .map_err(|e| JournalError::Other(e.to_string()))?;
        Ok(db)
    }

    pub fn check_subject(&self, subject: &str) -> Result<(), JournalError> {
        let db = Self::connect(&self.path)?;
        let exists: Option<i64> = db
            .query_row(
                "SELECT 1 FROM operations WHERE subject=?1 AND state='started'",
                params![subject],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| JournalError::Other(e.to_string()))?;
        if exists.is_some() {
            return Err(JournalError::OutcomeUnknown);
        }
        Ok(())
    }

    pub fn check_sonarr_identity(&self, tvdb_id: i64, series_id: Option<i64>) -> Result<(), JournalError> {
        let mut prefixes = vec![format!("sonarr:new:{tvdb_id}:")];
        if let Some(sid) = series_id {
            prefixes.push(format!("sonarr:{sid}:"));
        }
        let db = Self::connect(&self.path)?;

        for prefix in prefixes {
            let started: Option<i64> = db
                .query_row(
                    "SELECT 1 FROM operations WHERE state='started' AND substr(subject,1,?1)=?2 LIMIT 1",
                    params![prefix.len() as i64, prefix],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| JournalError::Other(e.to_string()))?;
            if started.is_some() {
                return Err(JournalError::OutcomeUnknown);
            }
        }
        Ok(())
    }

    pub fn begin(&self, key: &str, subject: &str) -> Result<Option<(u16, Value)>, JournalError> {
        let mut db = Self::connect(&self.path)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| JournalError::Other(e.to_string()))?;
        let started: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM operations WHERE subject=?1 AND state='started'",
                params![subject],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| JournalError::Other(e.to_string()))?;
        if started.is_some() {
            return Err(JournalError::OutcomeUnknown);
        }
        let existing: Option<(String, f64, Option<i64>, Option<String>)> = tx
            .query_row(
                "SELECT state, created, code, response FROM operations WHERE key=?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| JournalError::Other(e.to_string()))?;

        let now = now_secs();
        if let Some((state, created, Some(code), Some(resp))) = existing {
            if (state == "done" || state == "rejected") && (now - created) >= 0.0 && (now - created) <= 60.0 {
                let parsed: Value = serde_json::from_str(&resp)
                    .map_err(|e| JournalError::Other(e.to_string()))?;
                tx.commit().map_err(|e| JournalError::Other(e.to_string()))?;
                return Ok(Some((code as u16, parsed)));
            }
        }
        tx.execute(
            "DELETE FROM operations WHERE state IN ('done', 'rejected') AND created<?1",
            params![now - 86400.0],
        )
        .map_err(|e| JournalError::Other(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO operations(key, subject, state, created) VALUES(?1, ?2, 'started', ?3)",
            params![key, subject, now],
        )
        .map_err(|e| JournalError::Other(e.to_string()))?;
        tx.commit().map_err(|e| JournalError::Other(e.to_string()))?;
        Ok(None)
    }

    pub fn complete(&self, key: &str, code: u16, payload: &Value) -> Result<(), JournalError> {
        let db = Self::connect(&self.path)?;
        let body = serde_json::to_string(payload).map_err(|e| JournalError::Other(e.to_string()))?;
        db.execute(
            "UPDATE operations SET state='done', code=?1, response=?2 WHERE key=?3 AND state='started'",
            params![code as i64, body, key],
        )
        .map_err(|e| JournalError::Other(e.to_string()))?;
        Ok(())
    }

    pub fn reject(&self, key: &str, code: u16, payload: &Value) -> Result<(), JournalError> {
        let db = Self::connect(&self.path)?;
        let body = serde_json::to_string(payload).map_err(|e| JournalError::Other(e.to_string()))?;
        db.execute(
            "UPDATE operations SET state='rejected', code=?1, response=?2 WHERE key=?3 AND state='started'",
            params![code as i64, body, key],
        )
        .map_err(|e| JournalError::Other(e.to_string()))?;
        Ok(())
    }

    /// Remove a `started` row when the mutation is known not to have reached the upstream.
    pub fn abandon(&self, key: &str) -> Result<(), JournalError> {
        let db = Self::connect(&self.path)?;
        db.execute(
            "DELETE FROM operations WHERE key=?1 AND state='started'",
            params![key],
        )
        .map_err(|e| JournalError::Other(e.to_string()))?;
        Ok(())
    }

    pub fn list_started(&self) -> Result<Vec<StartedOperation>, JournalError> {
        let db = Self::connect(&self.path)?;
        let mut stmt = db
            .prepare("SELECT key, subject, created FROM operations WHERE state='started' ORDER BY created ASC")
            .map_err(|e| JournalError::Other(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(StartedOperation {
                    key: r.get(0)?,
                    subject: r.get(1)?,
                    created: r.get(2)?,
                })
            })
            .map_err(|e| JournalError::Other(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| JournalError::Other(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn clear_started(&self, key: &str) -> Result<Option<String>, JournalError> {
        let mut db = Self::connect(&self.path)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| JournalError::Other(e.to_string()))?;
        let subject: Option<String> = tx
            .query_row(
                "SELECT subject FROM operations WHERE key=?1 AND state='started'",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| JournalError::Other(e.to_string()))?;
        if subject.is_some() {
            tx.execute(
                "DELETE FROM operations WHERE key=?1 AND state='started'",
                params![key],
            )
            .map_err(|e| JournalError::Other(e.to_string()))?;
        }
        tx.commit().map_err(|e| JournalError::Other(e.to_string()))?;
        Ok(subject)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn abandon_and_clear_started_unblock_subject() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::open(dir.path().join("test.db")).unwrap();

        assert!(j.begin("k1", "tmdb:100").unwrap().is_none());
        assert!(matches!(j.check_subject("tmdb:100"), Err(JournalError::OutcomeUnknown)));
        assert_eq!(j.list_started().unwrap().len(), 1);

        j.abandon("k1").unwrap();
        assert!(j.check_subject("tmdb:100").is_ok());
        assert!(j.list_started().unwrap().is_empty());

        assert!(j.begin("k2", "sonarr:new:42:abc").unwrap().is_none());
        assert!(matches!(
            j.check_sonarr_identity(42, None),
            Err(JournalError::OutcomeUnknown)
        ));
        assert_eq!(j.clear_started("k2").unwrap().as_deref(), Some("sonarr:new:42:abc"));
        assert!(j.check_sonarr_identity(42, None).is_ok());
    }

    #[test]
    fn completed_and_rejected_rows_replay_within_window() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::open(dir.path().join("test.db")).unwrap();

        assert!(j.begin("k_ok", "tmdb:1").unwrap().is_none());
        j.complete("k_ok", 201, &json!({"id": 7})).unwrap();
        let replayed = j.begin("k_ok", "tmdb:1").unwrap();
        assert_eq!(replayed, Some((201, json!({"id": 7}))));

        assert!(j.begin("k_err", "tmdb:2").unwrap().is_none());
        j.reject("k_err", 400, &json!({"error": "upstream rejected"})).unwrap();
        let replayed_err = j.begin("k_err", "tmdb:2").unwrap();
        assert_eq!(replayed_err, Some((400, json!({"error": "upstream rejected"}))));
    }
}
