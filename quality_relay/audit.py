"""Append-only audit log for denied calls and admin actions.

Stores route templates and credential fingerprints (sha256[:16]) only —
never request bodies or key material.
"""
import hashlib
import os
import re
import sqlite3
import time
from pathlib import Path


def fingerprint(value):
    if not value:
        return ""
    return hashlib.sha256(str(value).strip().encode()).hexdigest()[:16]


_ADMIN_REASONS = {
    "password login": "Admin signed in (password)",
    "settings saved": "Admin changed settings",
    "password changed": "Admin changed the admin password",
    "gateway restart requested": "Admin restarted the gateway",
}


def humanize_reason(kind, route, method, caller, reason, status):
    """Plain-English audit reason from the structured event fields."""
    text = (reason or "").strip()
    low = text.lower()
    # Idempotency: already-humanized text passes through unchanged
    # (backfills / replays must not double-wrap).
    if text.startswith(("Checking download queue", "Added new", "Updated series", "Updated movie",
                        "Searched for", "Refreshing series metadata", "Blocked ", "Rejected —",
                        "Admin ", "Ran a command in")):
        return text
    if kind in ("success", "poll", "command"):
        service = {"sonarr": "Sonarr", "radarr": "Radarr", "tautulli": "Tautulli"}.get(caller or "", caller or "Gateway")
        if "refreshmonitoreddownloads" in low:
            return "Checking download queue — refreshing monitored downloads"
        tvdb = re.search(r"tvdb:(\d+)", text)
        tmdb = re.search(r"tmdb:(\d+)", text)
        if caller == "sonarr" and route == "series" and method == "POST":
            return f"Added new series to Sonarr (TVDB {tvdb.group(1)})" if tvdb else "Added new series to Sonarr"
        if caller == "sonarr" and route == "series" and method == "PUT":
            return f"Updated series monitoring in Sonarr (TVDB {tvdb.group(1)})" if tvdb else "Updated series monitoring in Sonarr"
        if "missingepisodesearch" in low or "episodesearch" in low:
            return "Searched for missing episodes in Sonarr"
        if "refreshseries" in low:
            return "Refreshing series metadata in Sonarr"
        if "moviessearch" in low:  # "MoviesSearch".lower() has a double s at the junction
            return f"Searched for a missing movie in Radarr (TMDB {tmdb.group(1)})" if tmdb else "Searched for a missing movie in Radarr"
        if caller == "radarr" and route == "movie" and method == "POST":
            return f"Added new movie to Radarr (TMDB {tmdb.group(1)})" if tmdb else "Added new movie to Radarr"
        if caller == "radarr" and route.startswith("movie") and method == "PUT":
            return f"Updated movie in Radarr (TMDB {tmdb.group(1)})" if tmdb else "Updated movie in Radarr"
        if route == "command":
            return f"Ran a command in {service}" + (f" ({text})" if text else "")
        base = f"{service}: {method} {route} succeeded"
        return f"{base} ({text})" if text else base
    target = re.search(r"\b(movie|series) #(\d+)\b", text)
    target_suffix = f" ({target.group(1)} #{target.group(2)})" if target else ""
    if kind == "auth-failed":
        return f"Rejected — bad or missing API key{target_suffix} ({status})"
    if kind == "denied":
        return f"Blocked {method} {route}{target_suffix} by gateway policy ({status})"
    if kind == "admin-denied":
        return f"Admin API access denied ({status})"
    if text in _ADMIN_REASONS:
        return _ADMIN_REASONS[text]
    if text.startswith("rule ") and text.endswith(" deleted"):
        return "Admin deleted a rule"
    if text.startswith("rule ") and text.endswith(" updated"):
        return "Admin updated a rule"
    if "rules saved" in low:
        return "Admin saved rules"
    return text or kind


class AuditLog:
    POLL_RETENTION_SECONDS = 86400  # keep 24h of routine 30s Seerr queue polls

    def __init__(self, path):
        self.path = Path(path)
        self._poll_writes = 0
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS audit ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL,"
                " route TEXT NOT NULL, method TEXT NOT NULL, caller TEXT NOT NULL,"
                " key_fp TEXT NOT NULL, reason TEXT NOT NULL, status INTEGER NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS audit_kind_ts ON audit(kind, ts)")
            # Activity enrichment & decision columns (added after initial release).
            cols = {r[1] for r in db.execute("PRAGMA table_info(audit)")}
            for col, typ in (
                ("title", "TEXT"), ("tmdb_id", "INTEGER"), ("tvdb_id", "INTEGER"), ("seasons", "TEXT"),
                ("rule_id", "TEXT"), ("rule_name", "TEXT"),
                ("profile_submitted", "TEXT"), ("profile_applied", "TEXT"), ("upgraded", "INTEGER"),
            ):
                if col not in cols:
                    db.execute(f"ALTER TABLE audit ADD COLUMN {col} {typ}")
            # One-time reclassification: Seerr's 30s RefreshMonitoredDownloads
            # polls were recorded as "success" and flood the Activity view.
            # They are system polls, not movie/TV requests: move them to
            # kind="poll" (idempotent; Activity presets exclude it).
            db.execute(
                "UPDATE audit SET kind='poll' WHERE kind='success' AND "
                "(lower(reason) LIKE '%refreshmonitoreddownloads%' "
                "OR reason LIKE 'Checking download queue%')")
            # Background search/helper commands (MissingEpisodeSearch, MoviesSearch,
            # episode/monitor, tag management) are follow-up actions, not standalone
            # movie/TV requests: keep them out of Activity & request totals.
            db.execute(
                "UPDATE audit SET kind='command' WHERE kind='success' AND "
                "(route='command' OR route='episode/monitor' OR route='tag' OR route LIKE 'tag/%')")
            db.execute("DELETE FROM audit WHERE kind='poll' AND ts < ?",
                       (time.time() - self.POLL_RETENTION_SECONDS,))
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def record(self, kind, route, method, caller, presented_key, reason, status,
               title=None, tmdb_id=None, tvdb_id=None, seasons=None,
               rule_id=None, rule_name=None, profile_submitted=None, profile_applied=None, upgraded=None):
        try:
            # System polls and helper commands are not standalone movie/TV requests;
            # keep them out of the Activity "success" stream (still recorded in audit.db).
            if kind == "success":
                _route_s = str(route or "")
                if "refreshmonitoreddownloads" in str(reason or "").lower():
                    kind = "poll"
                elif _route_s in ("command", "episode/monitor", "tag") or _route_s.startswith("tag/"):
                    kind = "command"
            plain = humanize_reason(kind, route, method, caller, reason, status)
            def _pos_int(v):
                return v if type(v) is int and v > 0 else None
            def _clean_str(v, lim=120):
                return str(v).strip()[:lim] if isinstance(v, str) and v.strip() else None
            _seasons = None
            if isinstance(seasons, (list, tuple)):
                _nums = sorted({v for v in seasons if type(v) is int and v >= 0})
                _seasons = ",".join(str(v) for v in _nums) or None
            _upg = None if upgraded is None else (1 if upgraded else 0)
            with self._connect() as db:
                db.execute(
                    "INSERT INTO audit(ts,kind,route,method,caller,key_fp,reason,status,title,tmdb_id,tvdb_id,seasons,"
                    "rule_id,rule_name,profile_submitted,profile_applied,upgraded)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (time.time(), str(kind)[:32], str(route)[:200], str(method)[:10],
                     str(caller)[:32], fingerprint(presented_key), str(plain)[:200], int(status),
                     _clean_str(title, 200), _pos_int(tmdb_id), _pos_int(tvdb_id), _seasons,
                     _clean_str(rule_id, 64), _clean_str(rule_name, 120),
                     _clean_str(profile_submitted, 120), _clean_str(profile_applied, 120), _upg))
                if kind == "poll":
                    self._poll_writes += 1
                    if self._poll_writes >= 100:
                        self._poll_writes = 0
                        db.execute("DELETE FROM audit WHERE kind='poll' AND ts < ?",
                                   (time.time() - self.POLL_RETENTION_SECONDS,))
        except Exception:
            pass  # audit must never break the request path

    def query(self, kind=None, limit=100, method=None, caller=None, q=None, since=None, until=None, offset=0):
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset or 0))
        clauses, params = [], []
        if kind:
            kinds = [k.strip() for k in str(kind).split(",") if k.strip()]
            if len(kinds) == 1:
                clauses.append("kind=?"); params.append(kinds[0])
            elif kinds:
                clauses.append("kind IN (%s)" % ",".join("?" * len(kinds)))
                params += kinds
        if method:
            clauses.append("method=?"); params.append(method.upper())
        if caller:
            callers = [c.strip() for c in str(caller).split(",") if c.strip()]
            if len(callers) == 1:
                clauses.append("caller=?"); params.append(callers[0])
            elif callers:
                clauses.append("caller IN (%s)" % ",".join("?" * len(callers)))
                params += callers
        if q:
            clauses.append("(route LIKE ? OR reason LIKE ? OR caller LIKE ? OR title LIKE ? OR rule_name LIKE ? OR profile_applied LIKE ?)")
            like = f"%{q}%"
            params += [like, like, like, like, like, like]
        if since:
            clauses.append("ts>=?"); params.append(float(since))
        if until:
            clauses.append("ts<=?"); params.append(float(until))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._connect() as db:
            rows = db.execute(
                "SELECT ts,kind,route,method,caller,key_fp,reason,status,title,tmdb_id,tvdb_id,seasons,"
                "rule_id,rule_name,profile_submitted,profile_applied,upgraded FROM audit"
                f"{where} ORDER BY id DESC LIMIT ? OFFSET ?", (*params, limit, offset)).fetchall()
        def _seasons_list(v):
            if not v:
                return []
            return [int(x) for x in str(v).split(",") if x.lstrip("-").isdigit()]
        return [{"ts": r[0], "kind": r[1], "route": r[2], "method": r[3], "caller": r[4],
                 "key_fp": r[5], "reason": r[6], "status": r[7], "title": r[8],
                 "tmdb_id": r[9], "tvdb_id": r[10], "seasons": _seasons_list(r[11]),
                 "rule_id": r[12], "rule_name": r[13],
                 "profile_submitted": r[14], "profile_applied": r[15],
                 "upgraded": None if r[16] is None else bool(r[16])} for r in rows]

    def counts(self):
        with self._connect() as db:
            return {k: c for k, c in db.execute("SELECT kind,count(*) FROM audit GROUP BY kind")}

    def rule_stats(self):
        """Per-rule hit counts and last-matched timestamp from successful audits."""
        with self._connect() as db:
            rows = db.execute(
                "SELECT rule_id, rule_name, count(*), max(ts) FROM audit "
                "WHERE kind='success' AND (rule_id IS NOT NULL OR rule_name IS NOT NULL) "
                "GROUP BY rule_id, rule_name"
            ).fetchall()
        out = {}
        for rid, rname, hits, last_ts in rows:
            entry = {"hits": int(hits), "last_ts": float(last_ts or 0)}
            if rid:
                out[rid] = entry
            if rname and rname not in out:
                out[rname] = entry
        return out

    def summary(self, days=7):
        """Request & upgrade totals over the last `days` days."""
        since = time.time() - max(1, int(days)) * 86400
        with self._connect() as db:
            succ = db.execute(
                "SELECT count(*), sum(CASE WHEN upgraded=1 THEN 1 ELSE 0 END), "
                "sum(CASE WHEN upgraded=1 THEN 0 ELSE 1 END) "
                "FROM audit WHERE kind='success' AND caller IN ('radarr','sonarr') AND ts>=?",
                (since,),
            ).fetchone()
            blocked = db.execute(
                "SELECT count(*) FROM audit WHERE kind IN ('denied','auth-failed') AND ts>=?",
                (since,),
            ).fetchone()[0]
        return {
            "days": int(days),
            "total": int(succ[0] or 0),
            "upgraded": int(succ[1] or 0),
            "kept": int(succ[2] or 0),
            "blocked": int(blocked or 0),
        }
