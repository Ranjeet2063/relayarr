"""Minimal Seerr Admin API client for server status / auto-configuration.

Talks to a Seerr instance with an admin user's API key (`x-api-key`
header). Creates missing server entries and — for the Tautulli singleton
only — repairs an entry that already points at Relayarr's host with a
wrong URL base/key. Callers must not use this to overwrite entries that
point elsewhere, or to delete Seerr configuration.
"""
import re
from datetime import datetime, timezone

import httpx


class SeerrApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def build_base_url(host, port, use_ssl, url_base=""):
    scheme = "https" if use_ssl else "http"
    host = str(host or "").strip()
    default_port = 443 if use_ssl else 80
    netloc = host if int(port or default_port) == default_port else f"{host}:{int(port)}"
    prefix = ("/" + str(url_base or "").strip().strip("/")) if str(url_base or "").strip().strip("/") else ""
    return f"{scheme}://{netloc}{prefix}"


class SeerrAdminClient:
    def __init__(self, base_url, api_key, timeout=10):
        self.base_url = str(base_url or "").rstrip("/")
        self._api_key = api_key or ""
        self.timeout = timeout
        # Seerr sits behind csurf when its CSRF protection is enabled: every
        # response sets an XSRF-TOKEN cookie, and writes must echo it back as
        # the x-xsrf-token header (403 "invalid csrf token" otherwise — even
        # for x-api-key authenticated calls). GETs prime the jar.
        self._cookies = {}

    def _headers(self, extra_token=False):
        headers = {"x-api-key": self._api_key}
        token = self._cookies.get("XSRF-TOKEN")
        if extra_token and token:
            headers["x-xsrf-token"] = token
        if self._cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._cookies.items())
        return headers

    def _store_cookies(self, response):
        try:
            for name, value in response.cookies.items():
                if value:
                    self._cookies[name] = value
        except Exception:
            pass

    async def _raw(self, method, path, body=None, write=False):
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=self.timeout) as client:
            r = await client.request(method, self.base_url + path,
                                     headers=self._headers(extra_token=write),
                                     json=body)
        self._store_cookies(r)
        return r

    async def _prime_csrf(self):
        if "XSRF-TOKEN" in self._cookies:
            return
        try:
            await self._raw("GET", "/api/v1/settings/public")
        except Exception:
            pass  # the write itself will surface any real connectivity error

    async def _request(self, method, path, body=None):
        write = method.upper() != "GET"
        if write:
            await self._prime_csrf()
        r = await self._raw(method, path, body, write=write)
        if r.status_code >= 400:
            detail = ""
            try:
                payload = r.json()
                if isinstance(payload, dict):
                    detail = str(payload.get("message") or payload.get("error") or "")
            except Exception:
                detail = (r.text or "")[:150]
            detail = detail.replace(self._api_key, "***")[:200] if self._api_key else detail[:200]
            suffix = f": {detail}" if detail else ""
            raise SeerrApiError(r.status_code, f"Seerr API {method} {path} failed: HTTP {r.status_code}{suffix}")
        try:
            return r.json()
        except Exception:
            return {}

    async def list_radarr(self):
        return await self._request("GET", "/api/v1/settings/radarr")

    async def list_sonarr(self):
        return await self._request("GET", "/api/v1/settings/sonarr")

    async def get_tautulli(self):
        return await self._request("GET", "/api/v1/settings/tautulli")

    async def list_requests(self, take=100):
        """Recent Seerr requests, newest first (sort=added)."""
        data = await self._request("GET", f"/api/v1/request?take={int(take)}&skip=0&sort=added&filter=all")
        rows = data.get("results") if isinstance(data, dict) else []
        return rows if isinstance(rows, list) else []

    async def test_radarr(self, target):
        return await self._request("POST", "/api/v1/settings/radarr/test", target)

    async def test_sonarr(self, target):
        return await self._request("POST", "/api/v1/settings/sonarr/test", target)

    async def create_radarr(self, body):
        return await self._request("POST", "/api/v1/settings/radarr", body)

    async def update_radarr(self, entry_id, body):
        return await self._request("PUT", f"/api/v1/settings/radarr/{entry_id}", body)

    async def update_sonarr(self, entry_id, body):
        return await self._request("PUT", f"/api/v1/settings/sonarr/{entry_id}", body)

    async def create_sonarr(self, body):
        return await self._request("POST", "/api/v1/settings/sonarr", body)

    async def update_tautulli(self, body):
        return await self._request("POST", "/api/v1/settings/tautulli", body)


def _request_epoch(value):
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def match_seerr_request(event, requests):
    """Best Seerr request for an audit row: same media (tmdb/tvdb id + type)
    with the latest createdAt at or before the gateway add (small skew
    allowed). Pure function; ids fall back to parsing the humanized reason
    for rows recorded before title/id capture existed."""
    caller = event.get("caller")
    media_type = {"radarr": "movie", "sonarr": "tv"}.get(caller or "")
    if not media_type:
        return None
    tmdb_id = event.get("tmdb_id")
    tvdb_id = event.get("tvdb_id")
    reason = str(event.get("reason") or "")
    if not tmdb_id:
        m = re.search(r"TMDB (\d+)", reason)
        tmdb_id = int(m.group(1)) if m else None
    if not tvdb_id:
        m = re.search(r"TVDB (\d+)", reason)
        tvdb_id = int(m.group(1)) if m else None
    if not tmdb_id and not tvdb_id:
        return None
    ts = event.get("ts")
    if not isinstance(ts, (int, float)):
        return None
    best, best_ts = None, None
    for req in requests or []:
        if not isinstance(req, dict):
            continue
        media = req.get("media") if isinstance(req.get("media"), dict) else {}
        if media.get("mediaType") not in (None, media_type):
            continue
        if not ((tmdb_id and media.get("tmdbId") == tmdb_id) or (tvdb_id and media.get("tvdbId") == tvdb_id)):
            continue
        created = _request_epoch(req.get("createdAt"))
        if created is None or created > ts + 300:
            continue
        if best_ts is None or created > best_ts:
            best, best_ts = req, created
    return best
