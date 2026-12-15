"""Per-service Seerr API permissions: live-applied allow/block + notify-on-block controls.

Only documented endpoints used by Seerr (seerr-team/seerr) are listed here.
Any API endpoint or command outside Seerr's documented surface is always
blocked (403/405) with no override. Destructive / optional write permissions
default OFF. Changes persist in settings.json under `actions` and take effect
immediately without a gateway restart.
"""
import re

ACTION_CATALOG = {
    "radarr": [
        {
            "id": "reads",
            "label": "Library & status reads",
            "description": "GET /system/status, /qualityProfile, /rootfolder, /tag, /queue, /movie, /movie/{id}, /movie/lookup",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Turning off reads breaks Seerr connectivity, profiles, and library sync.",
            "warning_when_on": "",
        },
        {
            "id": "add_movie",
            "label": "Add movies",
            "description": "POST /movie — add new movie requests (visual quality rules applied)",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr will not be able to add new movie requests.",
            "warning_when_on": "",
        },
        {
            "id": "update_movie",
            "label": "Update movie monitoring",
            "description": "PUT /movie — re-monitor an existing movie and apply rules",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr will not be able to re-monitor existing movies.",
            "warning_when_on": "",
        },
        {
            "id": "search_movie",
            "label": "Trigger movie search",
            "description": "POST /command (MoviesSearch) — trigger search for a requested movie",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr manual/auto movie searches will be blocked.",
            "warning_when_on": "",
        },
        {
            "id": "refresh_downloads",
            "label": "Refresh download queue",
            "description": "POST /command (RefreshMonitoredDownloads) — polled every 30s by Seerr",
            "default_enabled": True,
            "default_notify": False,
            "danger": "none",
            "warning_when_off": "Disabling breaks Seerr's 30-second download status polling.",
            "warning_when_on": "",
        },
        {
            "id": "manage_tags",
            "label": "Create & rename tags",
            "description": "POST /tag, PUT /tag/{id} — only needed if Seerr \"Tag Requests\" is enabled",
            "default_enabled": False,
            "default_notify": True,
            "danger": "warn",
            "warning_when_off": "",
            "warning_when_on": "Allows Seerr to create and rename Radarr tags (used by Seerr's Tag Requests setting).",
        },
        {
            "id": "delete_movie",
            "label": "Delete movies",
            "description": "DELETE /movie/{id} — permanently remove movies and media files from Radarr",
            "default_enabled": False,
            "default_notify": True,
            "danger": "high",
            "warning_when_off": "",
            "warning_when_on": "Dangerous: allows callers with a Radarr caller key to permanently delete movies and files.",
        },
    ],
    "sonarr": [
        {
            "id": "reads",
            "label": "Library & status reads",
            "description": "GET /system/status, /qualityProfile, /languageprofile, /rootfolder, /tag, /queue, /series, /series/{id}, /series/lookup, /episode",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Turning off reads breaks Seerr connectivity, profiles, and library sync.",
            "warning_when_on": "",
        },
        {
            "id": "add_series",
            "label": "Add series",
            "description": "POST /series — add new series requests (visual quality rules + native Sonarr search)",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr will not be able to add new TV series.",
            "warning_when_on": "",
        },
        {
            "id": "update_series",
            "label": "Update series monitoring",
            "description": "PUT /series — monitor additional seasons on an existing series",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr will not be able to request additional seasons of existing series.",
            "warning_when_on": "",
        },
        {
            "id": "monitor_episodes",
            "label": "Monitor episodes",
            "description": "PUT /episode/monitor — mark requested episodes as monitored on existing series",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr will not be able to monitor episodes when adding seasons to an existing series.",
            "warning_when_on": "",
        },
        {
            "id": "search_episodes",
            "label": "Trigger episode search",
            "description": "POST /command (MissingEpisodeSearch) — search missing monitored episodes",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr episode searches will be blocked.",
            "warning_when_on": "",
        },
        {
            "id": "refresh_downloads",
            "label": "Refresh download queue",
            "description": "POST /command (RefreshMonitoredDownloads) — polled every 30s by Seerr",
            "default_enabled": True,
            "default_notify": False,
            "danger": "none",
            "warning_when_off": "Disabling breaks Seerr's 30-second download status polling.",
            "warning_when_on": "",
        },
        {
            "id": "manage_tags",
            "label": "Create & rename tags",
            "description": "POST /tag, PUT /tag/{id} — only needed if Seerr \"Tag Requests\" is enabled",
            "default_enabled": False,
            "default_notify": True,
            "danger": "warn",
            "warning_when_off": "",
            "warning_when_on": "Allows Seerr to create and rename Sonarr tags (used by Seerr's Tag Requests setting).",
        },
        {
            "id": "delete_series",
            "label": "Delete series",
            "description": "DELETE /series/{id} — permanently remove series and media files from Sonarr",
            "default_enabled": False,
            "default_notify": True,
            "danger": "high",
            "warning_when_off": "",
            "warning_when_on": "Dangerous: allows callers with a Sonarr caller key to permanently delete series and files.",
        },
    ],
    "tautulli": [
        {
            "id": "info",
            "label": "Server info",
            "description": "GET /api/v2?cmd=get_tautulli_info — connection & version check",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Turning off breaks Seerr's Tautulli connection check.",
            "warning_when_on": "",
        },
        {
            "id": "item_watch_stats",
            "label": "Item play stats & watchers",
            "description": "GET /api/v2?cmd=get_item_watch_time_stats, get_item_user_stats — play counts & watchers per title",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr will not show play counts or who watched a title.",
            "warning_when_on": "",
        },
        {
            "id": "user_watch_stats",
            "label": "User watch time stats",
            "description": "GET /api/v2?cmd=get_user_watch_time_stats — watch-time totals on user profiles",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr user profiles will not display Tautulli watch-time stats.",
            "warning_when_on": "",
        },
        {
            "id": "watch_history",
            "label": "Watch history",
            "description": "GET /api/v2?cmd=get_history — recently watched Plex history",
            "default_enabled": True,
            "default_notify": True,
            "danger": "none",
            "warning_when_off": "Seerr will not be able to read Plex watch history from Tautulli.",
            "warning_when_on": "",
        },
    ],
}

ACTION_IDS = {svc: {item["id"]: item for item in items} for svc, items in ACTION_CATALOG.items()}


def validate_actions_patch(raw):
    if not isinstance(raw, dict):
        raise ValueError("actions must be an object")
    for svc, svc_cfg in raw.items():
        if svc not in ACTION_IDS:
            raise ValueError(f"unknown actions service {svc!r}")
        if svc_cfg is None:
            continue
        if not isinstance(svc_cfg, dict):
            raise ValueError(f"actions.{svc} must be an object")
        for action_id, entry in svc_cfg.items():
            if action_id not in ACTION_IDS[svc]:
                raise ValueError(f"unknown action {svc}.{action_id!r}")
            if entry is None:
                continue
            if not isinstance(entry, dict):
                raise ValueError(f"actions.{svc}.{action_id} must be an object")
            for k, v in entry.items():
                if k not in ("enabled", "notify"):
                    raise ValueError(f"unknown field actions.{svc}.{action_id}.{k}")
                if not isinstance(v, bool):
                    raise ValueError(f"actions.{svc}.{action_id}.{k} must be boolean")


class ActionPolicy:
    """Live view over settings_store.data['actions'] merged with secure defaults."""

    def __init__(self, settings_store=None):
        self._store = settings_store

    def _override(self, service, action_id):
        if self._store is None:
            return {}
        return (((self._store.data or {}).get("actions") or {}).get(service) or {}).get(action_id) or {}

    def is_allowed(self, service, action_id) -> bool:
        spec = (ACTION_IDS.get(service) or {}).get(action_id)
        if spec is None:
            return False
        ov = self._override(service, action_id)
        if isinstance(ov.get("enabled"), bool):
            return ov["enabled"]
        return bool(spec["default_enabled"])

    def should_notify(self, service, action_id) -> bool:
        spec = (ACTION_IDS.get(service) or {}).get(action_id)
        if spec is None:
            return True
        ov = self._override(service, action_id)
        if isinstance(ov.get("notify"), bool):
            return ov["notify"]
        return bool(spec["default_notify"])

    def classify_request(self, path: str, method: str, command_name: str = ""):
        """Map an HTTP request path + method to (service, action_id) for notify checks.

        Returns (service, None) for non-Seerr endpoints (always blocked, always alert).
        """
        m = (method or "").upper()
        p = (path or "").strip("/")
        parts = p.split("/")
        if not parts:
            return None, None
        svc = parts[0]
        if svc not in ACTION_IDS:
            return None, None
        rest = "/".join(parts[1:])
        if svc == "radarr":
            route = rest[len("api/v3/"):] if rest.startswith("api/v3/") else rest
            if m == "GET":
                allowed = {"system/status", "qualityProfile", "qualityprofile", "rootfolder", "tag", "movie", "movie/lookup", "queue"}
                if route in allowed or re.fullmatch(r"movie/[1-9][0-9]*", route):
                    return "radarr", "reads"
                return "radarr", None
            if m == "DELETE" and re.fullmatch(r"movie/[1-9][0-9]*", route):
                return "radarr", "delete_movie"
            if m == "POST" and route == "movie":
                return "radarr", "add_movie"
            if m == "PUT" and route == "movie":
                return "radarr", "update_movie"
            if (m == "POST" and route == "tag") or (m == "PUT" and re.fullmatch(r"tag/[1-9][0-9]*", route)):
                return "radarr", "manage_tags"
            if m == "POST" and route == "command":
                if command_name == "RefreshMonitoredDownloads":
                    return "radarr", "refresh_downloads"
                if command_name == "MoviesSearch":
                    return "radarr", "search_movie"
                return "radarr", None
            return "radarr", None
        if svc == "sonarr":
            route = rest[len("api/v3/"):] if rest.startswith("api/v3/") else rest
            if m == "GET":
                allowed = {"system/status", "qualityProfile", "qualityprofile", "languageprofile", "rootfolder", "tag", "queue", "series", "series/lookup", "episode"}
                if route in allowed or re.fullmatch(r"series/[1-9][0-9]{0,9}", route):
                    return "sonarr", "reads"
                return "sonarr", None
            if m == "DELETE" and re.fullmatch(r"series/[1-9][0-9]{0,9}", route):
                return "sonarr", "delete_series"
            if m == "POST" and route == "series":
                return "sonarr", "add_series"
            if m == "PUT" and route == "series":
                return "sonarr", "update_series"
            if m == "PUT" and route == "episode/monitor":
                return "sonarr", "monitor_episodes"
            if (m == "POST" and route == "tag") or (m == "PUT" and re.fullmatch(r"tag/[1-9][0-9]{0,9}", route)):
                return "sonarr", "manage_tags"
            if m == "POST" and route == "command":
                if command_name == "RefreshMonitoredDownloads":
                    return "sonarr", "refresh_downloads"
                if command_name in ("MissingEpisodeSearch", "EpisodeSearch"):
                    return "sonarr", "search_episodes"
                return "sonarr", None
            return "sonarr", None
        if svc == "tautulli":
            if m != "GET":
                return "tautulli", None
            if command_name == "get_tautulli_info":
                return "tautulli", "info"
            if command_name in ("get_item_watch_time_stats", "get_item_user_stats"):
                return "tautulli", "item_watch_stats"
            if command_name == "get_user_watch_time_stats":
                return "tautulli", "user_watch_stats"
            if command_name == "get_history":
                return "tautulli", "watch_history"
            return "tautulli", None
        return None, None

    def should_notify_denied(self, path: str, method: str, command_name: str = "") -> bool:
        svc, action_id = self.classify_request(path, method, command_name)
        if not svc or not action_id:
            return True
        return self.should_notify(svc, action_id)

    def public_view(self, service=None):
        services = [service] if service else list(ACTION_CATALOG.keys())
        out = {}
        for svc in services:
            rows = []
            for spec in ACTION_CATALOG.get(svc, []):
                aid = spec["id"]
                enabled = self.is_allowed(svc, aid)
                notify = self.should_notify(svc, aid)
                rows.append({
                    **spec,
                    "enabled": enabled,
                    "notify": notify,
                    "modified": (enabled != spec["default_enabled"] or notify != spec["default_notify"]),
                })
            out[svc] = rows
        return out[service] if service else out
