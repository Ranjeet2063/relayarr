"""Persistent deduplication; uncertain mutations never retry automatically."""
import json
import os
from pathlib import Path
import sqlite3
import time


class OutcomeUnknown(RuntimeError):
    pass


class Journal:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("Journal may not be a symlink")
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS operations (key TEXT PRIMARY KEY, subject TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL, code INTEGER, response TEXT)")
            db.execute("CREATE INDEX IF NOT EXISTS subjects ON operations(subject,state)")
        os.chmod(self.path, 0o600)

    def _connect(self):
        return sqlite3.connect(self.path, timeout=2)

    def check_subject(self, subject):
        with self._connect() as db:
            if db.execute("SELECT 1 FROM operations WHERE subject=? AND state='started'", (subject,)).fetchone():
                raise OutcomeUnknown("Earlier mutation needs outcome verification")

    def check_sonarr_identity(self, tvdb_id, series_id=None):
        # A new authorization hash (or a different request for the same show)
        # must never conceal a started legacy add/search. Keep old rows intact.
        # A stored add whose follow-up is already blocked is proven, not in flight.
        prefixes = [f'sonarr:new:{tvdb_id}:']
        if series_id is not None:
            prefixes.append(f'sonarr:{series_id}:')
        with self._connect() as db:
            has_jobs = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sonarr_jobs'").fetchone()
            for prefix in prefixes:
                rows = db.execute(
                    "SELECT key, code, response FROM operations WHERE state='started' AND substr(subject,1,?)=?",
                    (len(prefix), prefix))
                for key, code, response in rows:
                    if code == 200 and response and has_jobs:
                        phase = db.execute("SELECT phase FROM sonarr_jobs WHERE key=?", (key,)).fetchone()
                        if phase == ('blocked',):
                            continue
                    raise OutcomeUnknown("Earlier mutation needs outcome verification")

    def begin(self, key, subject):
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM operations WHERE subject=? AND state='started'", (subject,)).fetchone():
                raise OutcomeUnknown("Earlier mutation needs outcome verification")
            row = db.execute("SELECT state,created,code,response FROM operations WHERE key=?", (key,)).fetchone()
            # A recent success (`done`) or a recent terminal reject (`rejected`)
            # is the same dedup window: return the stored code and body so the
            # caller does not dispatch the write again. After 60s the row may
            # be replaced. `started` is never returned here.
            if row and row[0] in ("done", "rejected") and 0 <= time.time() - row[1] <= 60:
                return row[2], json.loads(row[3])
            db.execute("DELETE FROM operations WHERE state IN ('done', 'rejected') AND created<?", (time.time() - 86400,))
            db.execute("INSERT OR REPLACE INTO operations(key,subject,state,created) VALUES(?,?,'started',?)", (key, subject, time.time()))
        return None

    def complete(self, key, code, payload):
        with self._connect() as db:
            db.execute("UPDATE operations SET state='done',code=?,response=? WHERE key=? AND state='started'", (code, json.dumps(payload), key))

    def reject(self, key, code, payload):
        """Terminal upstream 4xx: the write had no effect. Distinct from `done`
        so a reject is not stored as a successful operation, and distinct from
        `started` so it does not wedge later mutations for the subject."""
        with self._connect() as db:
            db.execute("UPDATE operations SET state='rejected',code=?,response=? WHERE key=? AND state='started'", (code, json.dumps(payload), key))
