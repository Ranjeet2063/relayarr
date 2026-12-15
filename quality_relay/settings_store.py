"""Persisted operator settings edited from the admin UI.

Stored as JSON (0600) in the gateway state directory. Non-empty values
override environment/file configuration at startup; empty means unset
(fall back to env). Secret values are never returned by the public view
(fingerprints / set-flags only). A file that does not exist yet falls back
to env configuration (fresh install); a corrupt file recovers from the
`.bak` copy of the last successful save, and if no valid backup exists the
load fails closed instead of silently dropping secrets that exist only in
this file.

Sections: services (per-service URL + caller/backend keys), smtp,
runtime (timeouts), roots (Radarr/Sonarr root folders), app (public
application/instance URL shown in the UI MCP dialog), gateway (shared
Seerr caller key), seerr (Seerr instance connection for server
status/auto-configure), admin
password hash, admin key, OIDC endpoints - bootstrap secret *files*
stay env-driven).
"""
import copy
import hashlib
import ipaddress
import json
import os
import re
import shutil
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

SERVICE_FIELDS = {
    "radarr": ("url", "backend_key", "caller_key"),
    "sonarr": ("url", "backend_key", "caller_key"),
    "tautulli": ("url", "backend_key", "caller_key"),
    "tmdb": ("base_url", "api_key"),
}
URL_SUFFIX = {"radarr": "/api/v3", "sonarr": "/api/v3", "tautulli": "/api/v2"}
KEY_FIELDS = {"backend_key", "caller_key", "api_key"}
RUNTIME_NUMBERS = {"radarr_timeout", "sonarr_timeout", "tautulli_timeout"}

_DEFAULTS = {
    "version": 2,
    "services": {name: {f: "" for f in fields} for name, fields in SERVICE_FIELDS.items()},
    "smtp": {"host": "", "port": 587, "username": "", "password": "", "from": "", "to": [], "starttls": True},
    "runtime": {},
    "roots": {"radarr": [], "sonarr": []},
    "app": {"url": ""},
    "gateway": {"seerr_key": ""},
    "seerr": {"url": "", "api_key": ""},
    "admin": {},
    "actions": {},
    "notifications": {
        "discord_url": "",
        "ntfy_url": "",
        "ntfy_topic": "",
        "ntfy_token": "",
        "webhook_url": "",
        "events": {"blocked": True, "upgraded": False},
    },
}


def _fp(v):
    return hashlib.sha256(str(v).strip().encode()).hexdigest()[:16] if v else ""


def is_local_http_host(hostname):
    """True for loopback, RFC1918/private IPs, and single-label Docker service names.

    Multi-label domains and public IPs return False so plaintext HTTP never carries
    backend API keys across untrusted networks.
    """
    if not isinstance(hostname, str) or not hostname:
        return False
    if hostname == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(hostname)
        return addr.is_loopback or addr.is_private
    except ValueError:
        return "." not in hostname


def _validate_url(service, raw):
    if service == "tmdb":
        u = urlsplit(raw)
        if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
            raise ValueError("tmdb base_url must be a clean https URL")
        return raw.rstrip("/")
    suffix = URL_SUFFIX[service]
    u = urlsplit(raw)
    if (not u.hostname or u.username is not None or u.password is not None
            or u.path != suffix or any(c in raw for c in "?#%\\")
            or any(c.isspace() or ord(c) < 32 for c in raw)
            or not (u.scheme == "https" or (u.scheme == "http" and is_local_http_host(u.hostname)))
            or u.port == 0):
        raise ValueError(f"invalid {service} url (https, or private-LAN/Docker http; path must be {suffix or '/'})")
    return raw


def _validate_app_url(raw):
    """Public application/instance URL (any absolute http/https URL without
    credentials/query/fragment; an optional path prefix is allowed). The
    UI appends /mcp for the MCP endpoint."""
    u = urlsplit(raw)
    if (u.scheme not in ("http", "https") or not u.hostname or u.username is not None
            or u.password is not None or u.query or u.fragment
            or any(c in raw for c in "?#%\\")
            or any(c.isspace() or ord(c) < 32 for c in raw) or u.port == 0):
        raise ValueError("app.url must be a clean absolute http(s) URL")
    return raw.strip().rstrip("/") or raw.strip()


def _validate_key(field, value):
    minimum = 32 if field in ("backend_key", "caller_key") else 8
    if not isinstance(value, str) or len(value) < minimum:
        raise ValueError(f"{field} must be at least {minimum} characters (or omit/null to keep/clear)")


def _validate_root(p):
    if (not isinstance(p, str) or not p.startswith("/") or p == "/" or str(PurePosixPath(p)) != p
            or ".." in PurePosixPath(p).parts or "\\" in p or "\x00" in p):
        raise ValueError(f"invalid root folder {p!r} (canonical absolute path required)")


def _validate_patch(patch):
    """Validate a partial patch dict, raising ValueError with a UI-friendly message."""
    if not isinstance(patch, dict):
        raise ValueError("patch must be an object")
    services = patch.get("services") or {}
    if not isinstance(services, dict):
        raise ValueError("services must be an object")
    for name, fields in services.items():
        if name not in SERVICE_FIELDS:
            raise ValueError(f"unknown service {name!r}")
        if not isinstance(fields, dict):
            raise ValueError(f"services.{name} must be an object")
        for field, value in fields.items():
            if field not in SERVICE_FIELDS[name]:
                raise ValueError(f"unknown field {name}.{field}")
            if value is None:
                continue
            if not isinstance(value, str):
                raise ValueError(f"{name}.{field} must be a string or null")
            if field in KEY_FIELDS:
                if value != "":
                    _validate_key(field, value)
            elif value.strip():
                _validate_url(name, value)
    smtp = patch.get("smtp") or {}
    if not isinstance(smtp, dict):
        raise ValueError("smtp must be an object")
    for field, value in smtp.items():
        if field not in _DEFAULTS["smtp"]:
            raise ValueError(f"unknown smtp field {field!r}")
        if value is None:
            continue
        if field == "port":
            if type(value) is not int or not 1 <= value <= 65535:
                raise ValueError("smtp.port must be 1..65535")
        elif field == "to":
            if not isinstance(value, list) or not all(isinstance(x, str) and "@" in x for x in value):
                raise ValueError("smtp.to must be a list of email addresses")
        elif field == "starttls":
            if type(value) is not bool:
                raise ValueError("smtp.starttls must be boolean")
        elif field == "password":
            if not isinstance(value, str):
                raise ValueError("smtp.password must be a string")
        elif not isinstance(value, str):
            raise ValueError(f"smtp.{field} must be a string")
    runtime = patch.get("runtime") or {}
    if not isinstance(runtime, dict):
        raise ValueError("runtime must be an object")
    for field, value in runtime.items():
        if value is None:
            continue
        if field in RUNTIME_NUMBERS:
            if type(value) not in (int, float) or isinstance(value, bool) or not (0 < value <= 86400):
                raise ValueError(f"runtime.{field} must be a positive number (max 86400)")
        else:
            raise ValueError(f"unknown runtime field {field!r}")
    roots = patch.get("roots") or {}
    if not isinstance(roots, dict):
        raise ValueError("roots must be an object")
    for name, values in roots.items():
        if name not in ("radarr", "sonarr"):
            raise ValueError(f"unknown roots section {name!r}")
        if values is None:
            continue
        if not isinstance(values, list) or len(values) > 16:
            raise ValueError(f"roots.{name} must be a list (max 16)")
        for p in values:
            _validate_root(p)
        if len(set(values)) != len(values):
            raise ValueError(f"roots.{name} has duplicates")
    admin = patch.get("admin") or {}
    if not isinstance(admin, dict):
        raise ValueError("admin must be an object")
    for field, value in admin.items():
        if value is None:
            continue
        if field == "password_hash":
            if not isinstance(value, str) or not value.startswith("scrypt") or len(value) < 20:
                raise ValueError("admin.password_hash must be a scrypt hash from hash_password()")
        elif field == "admin_key":
            if not isinstance(value, str) or len(value) < 16:
                raise ValueError("admin.admin_key must be at least 16 characters")
        elif field == "oidc_provider":
            if not isinstance(value, str) or value not in ("", "pocket-id", "google", "microsoft", "authentik", "keycloak", "okta", "auth0", "generic"):
                raise ValueError("admin.oidc_provider must be a known provider id")
        elif field == "session_epoch":
            if type(value) is not int or value < 0 or value > 1_000_000:
                raise ValueError("admin.session_epoch must be a non-negative integer")
        elif field in ("oidc_issuer", "oidc_audience", "oidc_client_id", "oidc_allowed_users", "oidc_allowed_groups"):
            if not isinstance(value, str) or len(value) > 2000:
                raise ValueError(f"admin.{field} must be a string")
            if field == "oidc_issuer" and value.strip():
                u = urlsplit(value)
                if u.scheme not in ("https",) or not u.hostname or u.query or u.fragment:
                    raise ValueError("admin.oidc_issuer must be a clean https URL")
        else:
            raise ValueError(f"unknown admin field {field!r}")
    seerr = patch.get("seerr") or {}
    if not isinstance(seerr, dict):
        raise ValueError("seerr must be an object")
    for field, value in seerr.items():
        if field not in _DEFAULTS["seerr"]:
            raise ValueError(f"unknown seerr field {field!r}")
        if value is None:
            continue
        if field == "url":
            if not isinstance(value, str):
                raise ValueError("seerr.url must be a string or null")
            if value.strip():
                _validate_app_url(value)
        elif field == "api_key":
            if not isinstance(value, str) or (value.strip() and len(value.strip()) < 16):
                raise ValueError("seerr.api_key must be at least 16 characters (or blank to clear)")
    gateway = patch.get("gateway") or {}
    if not isinstance(gateway, dict):
        raise ValueError("gateway must be an object")
    for field, value in gateway.items():
        if field != "seerr_key":
            raise ValueError(f"unknown gateway field {field!r}")
        if value is None:
            continue
        if not isinstance(value, str):
            raise ValueError("gateway.seerr_key must be a string or null")
        if value.strip() and len(value.strip()) < 32:
            raise ValueError("gateway.seerr_key must be at least 32 characters (or blank to clear)")
    for _section in ("mcp", "app"):  # "mcp" is the pre-rename alias for "app"
        section = patch.get(_section) or {}
        if not isinstance(section, dict):
            raise ValueError(f"{_section} must be an object")
        for field, value in section.items():
            if field != "url":
                raise ValueError(f"unknown {_section} field {field!r}")
            if value is None:
                continue
            if not isinstance(value, str):
                raise ValueError("app.url must be a string or null")
            if value.strip():
                _validate_app_url(value)
    if "actions" in patch and patch["actions"] is not None:
        from .actions import validate_actions_patch
        validate_actions_patch(patch["actions"])
    notif = patch.get("notifications")
    if notif is not None:
        if not isinstance(notif, dict):
            raise ValueError("notifications must be an object")
        for field, value in notif.items():
            if field not in _DEFAULTS["notifications"]:
                raise ValueError(f"unknown notifications field {field!r}")
            if value is None:
                continue
            if field == "events":
                if not isinstance(value, dict):
                    raise ValueError("notifications.events must be an object")
                for ek, ev in value.items():
                    if ek not in _DEFAULTS["notifications"]["events"]:
                        raise ValueError(f"unknown notifications.events.{ek}")
                    if not isinstance(ev, bool):
                        raise ValueError(f"notifications.events.{ek} must be boolean")
            elif field in ("discord_url", "ntfy_url", "webhook_url"):
                if not isinstance(value, str):
                    raise ValueError(f"notifications.{field} must be a string or null")
                if value.strip():
                    _validate_app_url(value)
            elif field in ("ntfy_topic", "ntfy_token"):
                if not isinstance(value, str) or len(value) > 512:
                    raise ValueError(f"notifications.{field} must be a string")


class ServiceSettings:
    def __init__(self, path):
        self.path = Path(path)
        self.load_error = False
        self.data = self._load()

    def _load(self):
        # Fail closed: a corrupt live file (or a missing live file with a
        # backup present) recovers from .bak if valid, else raises instead
        # of silently reverting to defaults and dropping UI-only secrets.
        # Neither file existing is the legitimate fresh-install state.
        bak = self.path.with_suffix(".json.bak")
        saw_existing = False
        for candidate in (self.path, bak):
            try:
                text = candidate.read_text()
            except FileNotFoundError:
                continue
            except OSError:
                saw_existing = True
                continue
            saw_existing = True
            try:
                raw = json.loads(text)
            except Exception:
                continue
            if not isinstance(raw, dict):
                continue
            if candidate == bak:
                self.load_error = True  # recovered from backup
            return self._merge(raw)
        if saw_existing:
            raise ValueError("settings file corrupt and no valid backup")
        return copy.deepcopy(_DEFAULTS)

    def _merge(self, raw):
        data = copy.deepcopy(_DEFAULTS)
        services = raw.get("services") or {}
        if isinstance(services, dict):
            for name, fields in SERVICE_FIELDS.items():
                saved = services.get(name) or {}
                if isinstance(saved, dict):
                    for f in fields:
                        if isinstance(saved.get(f), str):
                            data["services"][name][f] = saved[f]
        smtp = raw.get("smtp") or {}
        if isinstance(smtp, dict):
            for k in _DEFAULTS["smtp"]:
                if k in smtp:
                    data["smtp"][k] = smtp[k]
        if isinstance(raw.get("runtime"), dict):
            data["runtime"] = {k: v for k, v in raw["runtime"].items() if k in RUNTIME_NUMBERS}
        if isinstance(raw.get("roots"), dict):
            for name in ("radarr", "sonarr"):
                v = raw["roots"].get(name)
                if isinstance(v, list):
                    data["roots"][name] = [p for p in v if isinstance(p, str)]
        if isinstance(raw.get("seerr"), dict):
            saved_seerr = raw["seerr"]
            if isinstance(saved_seerr.get("url"), str) and saved_seerr["url"]:
                data["seerr"]["url"] = saved_seerr["url"]
            elif isinstance(saved_seerr.get("host"), str) and saved_seerr["host"]:
                # Legacy decomposed connection (host/port/use_ssl/url_base): compose once.
                _ssl = saved_seerr.get("use_ssl", True) is not False
                _port = saved_seerr.get("port") if type(saved_seerr.get("port")) is int else (443 if _ssl else 80)
                _netloc = saved_seerr["host"] if _port == (443 if _ssl else 80) else f"{saved_seerr['host']}:{_port}"
                _prefix = "/" + str(saved_seerr.get("url_base") or "").strip().strip("/") if str(saved_seerr.get("url_base") or "").strip().strip("/") else ""
                data["seerr"]["url"] = f"{'https' if _ssl else 'http'}://{_netloc}{_prefix}"
            if isinstance(saved_seerr.get("api_key"), str):
                data["seerr"]["api_key"] = saved_seerr["api_key"]
        if isinstance(raw.get("gateway"), dict) and isinstance(raw["gateway"].get("seerr_key"), str):
            data["gateway"]["seerr_key"] = raw["gateway"]["seerr_key"]
        if isinstance(raw.get("app"), dict) and isinstance(raw["app"].get("url"), str):
            data["app"]["url"] = raw["app"]["url"]
        elif isinstance(raw.get("mcp"), dict) and isinstance(raw["mcp"].get("url"), str):
            data["app"]["url"] = raw["mcp"]["url"]  # legacy pre-rename section
        if isinstance(raw.get("admin"), dict):
            admin = {}
            for k, v in raw["admin"].items():
                if k == "session_epoch" and type(v) is int and 0 <= v <= 1_000_000:
                    admin[k] = v
                elif k in ("password_hash", "admin_key", "oidc_issuer", "oidc_audience", "oidc_client_id",
                           "oidc_provider", "oidc_allowed_users", "oidc_allowed_groups") and isinstance(v, str):
                    admin[k] = v
            data["admin"] = admin
        if isinstance(raw.get("actions"), dict):
            from .actions import ACTION_IDS
            actions = {}
            for svc, svc_cfg in raw["actions"].items():
                if svc not in ACTION_IDS or not isinstance(svc_cfg, dict):
                    continue
                cleaned = {}
                for aid, entry in svc_cfg.items():
                    if aid not in ACTION_IDS[svc] or not isinstance(entry, dict):
                        continue
                    item = {}
                    for k in ("enabled", "notify"):
                        if isinstance(entry.get(k), bool):
                            item[k] = entry[k]
                    if item:
                        cleaned[aid] = item
                if cleaned:
                    actions[svc] = cleaned
            data["actions"] = actions
        if isinstance(raw.get("notifications"), dict):
            rn = raw["notifications"]
            for k in ("discord_url", "ntfy_url", "ntfy_topic", "ntfy_token", "webhook_url"):
                if isinstance(rn.get(k), str):
                    data["notifications"][k] = rn[k]
            if isinstance(rn.get("events"), dict):
                for ek in data["notifications"]["events"]:
                    if isinstance(rn["events"].get(ek), bool):
                        data["notifications"]["events"][ek] = rn["events"][ek]
        return data

    def service(self, name):
        return dict(self.data.get("services", {}).get(name, {}))

    def update(self, patch):
        """Apply a validated partial patch (None clears, omitted keeps,
        empty string keeps secret fields). Returns the new merged data."""
        _validate_patch(patch)
        new = copy.deepcopy(self.data)
        for name, fields in (patch.get("services") or {}).items():
            for field, value in fields.items():
                if value is None:
                    new["services"][name][field] = ""
                elif field in KEY_FIELDS and value == "":
                    continue
                elif field in ("url", "base_url"):
                    new["services"][name][field] = _validate_url(name, value) if value.strip() else ""
                else:
                    new["services"][name][field] = value
        for field, value in (patch.get("smtp") or {}).items():
            if value is None:
                new["smtp"][field] = copy.deepcopy(_DEFAULTS["smtp"][field])
            elif field == "password" and value == "":
                continue
            else:
                new["smtp"][field] = value
        for field, value in (patch.get("runtime") or {}).items():
            if value is None:
                new["runtime"].pop(field, None)
            else:
                new["runtime"][field] = value
        for name, values in (patch.get("roots") or {}).items():
            new["roots"][name] = [] if values is None else list(values)
        for field, value in (patch.get("seerr") or {}).items():
            if field == "api_key" and isinstance(value, str) and not value.strip():
                continue  # blank keeps the saved key, like every other secret field
            if value is None or (isinstance(value, str) and not value.strip()):
                new["seerr"][field] = ""
            elif field == "url":
                new["seerr"][field] = _validate_app_url(value)
            else:
                new["seerr"][field] = value.strip()
        for field, value in (patch.get("gateway") or {}).items():
            new["gateway"][field] = "" if value is None or (isinstance(value, str) and not value.strip()) else value.strip()
        for _section in ("mcp", "app"):
            for field, value in (patch.get(_section) or {}).items():
                if value is None or (isinstance(value, str) and not value.strip()):
                    new["app"][field] = ""
                else:
                    new["app"][field] = _validate_app_url(value)
        for field, value in (patch.get("admin") or {}).items():
            if value is None:
                new["admin"].pop(field, None)
            elif field in ("oidc_issuer",) and isinstance(value, str):
                new["admin"][field] = value.rstrip("/") if value.strip() else ""
                if not new["admin"][field]:
                    new["admin"].pop(field, None)
            else:
                new["admin"][field] = value
        if "actions" in patch:
            if patch["actions"] is None:
                new["actions"] = {}
            else:
                new.setdefault("actions", {})
                for svc, svc_cfg in (patch["actions"] or {}).items():
                    if svc_cfg is None:
                        new["actions"].pop(svc, None)
                        continue
                    cur = new["actions"].setdefault(svc, {})
                    for aid, entry in svc_cfg.items():
                        if entry is None:
                            cur.pop(aid, None)
                        else:
                            cur[aid] = {**(cur.get(aid) or {}), **entry}
                    if not cur:
                        new["actions"].pop(svc, None)
        if "notifications" in patch and isinstance(patch["notifications"], dict):
            nn = new.setdefault("notifications", copy.deepcopy(_DEFAULTS["notifications"]))
            for field, value in patch["notifications"].items():
                if field == "events":
                    if value is None:
                        nn["events"] = copy.deepcopy(_DEFAULTS["notifications"]["events"])
                    else:
                        nn["events"].update(value)
                elif field in ("discord_url", "ntfy_token", "webhook_url"):
                    if value is None:
                        nn[field] = ""
                    elif isinstance(value, str) and not value.strip():
                        continue  # blank keeps saved secret
                    else:
                        nn[field] = _validate_app_url(value) if field != "ntfy_token" else value.strip()
                elif field == "ntfy_url":
                    nn[field] = "" if value is None or not str(value).strip() else _validate_app_url(value)
                elif field == "ntfy_topic":
                    nn[field] = "" if value is None else str(value).strip()
        self._save(new)
        self.data = new
        return new

    def _save(self, data):
        # Atomic replace-in-place (like ApiKeyStore): the live file always
        # exists and is complete; the .bak copy is refreshed afterwards
        # from the just-saved file, never by renaming the live file away.
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)
        try:
            bak = self.path.with_suffix(".json.bak")
            shutil.copyfile(self.path, bak)
            os.chmod(bak, 0o600)
        except OSError:
            pass

    def public_view(self, effective, admin_effective=None):
        services = {}
        for name, fields in SERVICE_FIELDS.items():
            url_field = "base_url" if name == "tmdb" else "url"
            key_field = "api_key" if name == "tmdb" else "backend_key"
            eff = (effective or {}).get(name, {})
            saved = self.data["services"][name]
            entry = {
                url_field: eff.get(url_field, saved.get(url_field, "")),
                "url_override": bool(saved.get(url_field)),
                "key": {"set": bool(eff.get(key_field)), "fp": _fp(eff.get(key_field, "")),
                        "override_set": bool(saved.get(key_field))},
            }
            if name in ("radarr", "sonarr", "tautulli"):
                entry["caller_key"] = {"set": bool(eff.get("caller_key")), "fp": _fp(eff.get("caller_key", "")),
                                       "override_set": bool(saved.get("caller_key"))}
            services[name] = entry
        smtp = self.data["smtp"]
        notif = self.data.get("notifications") or _DEFAULTS["notifications"]
        view = {
            "services": services,
            "smtp": {"host": smtp.get("host", ""), "port": smtp.get("port", 587),
                     "username": smtp.get("username", ""), "from": smtp.get("from", ""),
                     "to": smtp.get("to", []), "starttls": smtp.get("starttls", True),
                     "password_set": bool(smtp.get("password"))},
            "notifications": {
                "discord_url": {"set": bool(notif.get("discord_url")), "fp": _fp(str(notif.get("discord_url") or ""))},
                "ntfy_url": str(notif.get("ntfy_url") or ""),
                "ntfy_topic": str(notif.get("ntfy_topic") or ""),
                "ntfy_token": {"set": bool(notif.get("ntfy_token")), "fp": _fp(str(notif.get("ntfy_token") or ""))},
                "webhook_url": {"set": bool(notif.get("webhook_url")), "fp": _fp(str(notif.get("webhook_url") or ""))},
                "events": dict(notif.get("events") or _DEFAULTS["notifications"]["events"]),
            },
            "runtime": dict(self.data.get("runtime") or {}),
            "roots": {"radarr": list(self.data.get("roots", {}).get("radarr") or []),
                      "sonarr": list(self.data.get("roots", {}).get("sonarr") or [])},
            "app": {"url": str((self.data.get("app") or {}).get("url") or ""),
                    "url_override": bool((self.data.get("app") or {}).get("url"))},
            "seerr": {"url": str((self.data.get("seerr") or {}).get("url") or ""),
                      "configured": bool((self.data.get("seerr") or {}).get("url")) and bool((self.data.get("seerr") or {}).get("api_key")),
                      "api_key": {"set": bool((self.data.get("seerr") or {}).get("api_key")),
                                  "fp": _fp(str((self.data.get("seerr") or {}).get("api_key") or "")),
                                  "override_set": bool((self.data.get("seerr") or {}).get("api_key"))}},
            "gateway": {"seerr_key": {"set": bool((self.data.get("gateway") or {}).get("seerr_key")),
                                      "fp": _fp(str((self.data.get("gateway") or {}).get("seerr_key") or "")),
                                      "override_set": bool((self.data.get("gateway") or {}).get("seerr_key"))}},
            "load_error": self.load_error,
        }
        if admin_effective is not None:
            view["admin"] = admin_effective
        return view
