"""Restricted, read-only Tautulli adapter for native Seerr consumers."""
import asyncio
from dataclasses import dataclass, field
import hmac
import ipaddress
import logging
import math
import re
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


@dataclass(frozen=True)
class TautulliSettings:
    upstream_url: str
    caller_key: str = field(repr=False)
    backend_key: str = field(repr=False)
    # Optional shared Seerr key accepted alongside the per-service caller key.
    shared_caller_key: str = field(default="", repr=False)
    request_timeout: float = 8.0

    def __post_init__(self):
        keys = (self.caller_key, self.backend_key)
        if any(not isinstance(key, str) or len(key) < 32 or not key.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in key) for key in keys) or hmac.compare_digest(*keys):
            raise ValueError("Distinct long ASCII credentials required")
        if self.shared_caller_key and (not isinstance(self.shared_caller_key, str) or len(self.shared_caller_key) < 32 or hmac.compare_digest(self.shared_caller_key, self.backend_key)):
            raise ValueError("Shared caller key must be a long secret distinct from the backend key")
        if type(self.request_timeout) not in (float, int) or not math.isfinite(self.request_timeout) or self.request_timeout <= 0:
            raise ValueError("A positive finite timeout is required")
        try:
            from .settings_store import is_local_http_host
            url = urlsplit(self.upstream_url)
            port = url.port
            valid = (url.scheme == "https" or (url.scheme == "http" and is_local_http_host(url.hostname))) and url.hostname and url.username is None and url.password is None
            valid = valid and (port is None or port > 0) and not any(c in self.upstream_url for c in "?#%\\\\")
            valid = valid and not any(c.isspace() or ord(c) < 32 for c in self.upstream_url)
            valid = valid and url.path.endswith("/api/v2") and not {".", ".."}.intersection(url.path.split("/")) and "//" not in url.path
        except (ValueError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise ValueError("A fixed HTTPS or private-LAN/Docker HTTP API URL is required")


def create_tautulli_app(settings: TautulliSettings, action_policy=None) -> Starlette:
    # httpx INFO includes full query URLs; httpcore DEBUG includes response headers.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    def _act(action_id):
        return True if action_policy is None else action_policy.is_allowed("tautulli", action_id)

    async def handle(request: Request):
        credentials = request.headers.getlist("X-Api-Key") + request.query_params.getlist("apikey")
        if len(credentials) != 1 or not (hmac.compare_digest(credentials[0].encode(), settings.caller_key.encode()) or (settings.shared_caller_key and hmac.compare_digest(credentials[0].encode(), settings.shared_caller_key.encode()))):
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        raw_path = request.scope.get("raw_path", b"")
        root = request.scope.get("root_path", "").encode()
        if raw_path not in (root + b"/api/v2", root + b"/api/v2/"):
            return JSONResponse({"error": "Unsupported path"}, status_code=404)
        if request.method != "GET":
            return JSONResponse({"error": "Read-only endpoint"}, status_code=405)
        async for chunk in request.stream():
            if chunk:
                return JSONResponse({"error": "Bodies are forbidden"}, status_code=400)
        pairs = request.query_params.multi_items()
        params = dict(pairs)
        if len(params) != len(pairs):
            return JSONResponse({"error": "Duplicate query arguments"}, status_code=400)
        params.pop("apikey", None)
        command = params.get("cmd", "")
        if command == "get_tautulli_info":
            if not _act("info"):
                return JSONResponse({"error": "Action disabled by policy"}, status_code=403)
        elif command in ("get_item_watch_time_stats", "get_item_user_stats"):
            if not _act("item_watch_stats"):
                return JSONResponse({"error": "Action disabled by policy"}, status_code=403)
        elif command == "get_user_watch_time_stats":
            if not _act("user_watch_stats"):
                return JSONResponse({"error": "Action disabled by policy"}, status_code=403)
        elif command == "get_history":
            if not _act("watch_history"):
                return JSONResponse({"error": "Action disabled by policy"}, status_code=403)
        expected = {
            "get_tautulli_info": {},
            "get_item_watch_time_stats": {"rating_key": None, "grouping": "1"},
            "get_item_user_stats": {"rating_key": None, "grouping": "1"},
            "get_user_watch_time_stats": {"user_id": None, "query_days": "0", "grouping": "1"},
            "get_history": {"grouping": "1", "order_column": "date", "order_dir": "desc", "user_id": None, "media_type": "movie,episode", "length": "100", "start": None},
        }.get(command)
        valid = expected is not None and set(params) == {"cmd", *expected}
        if valid:
            for key, value in expected.items():
                actual = params[key]
                if value is not None:
                    valid = valid and actual == value
                elif key == "start":
                    valid = valid and bool(re.fullmatch(r"(?:0|[1-9][0-9]*00)", actual))
                else:
                    valid = valid and bool(re.fullmatch(r"[1-9][0-9]*", actual))
        if not valid:
            return JSONResponse({"error": "Unsupported command arguments"}, status_code=403)
        try:
            async with asyncio.timeout(settings.request_timeout), httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=settings.request_timeout) as client:
                response = await client.get(settings.upstream_url, params=params, headers={"X-Api-Key": settings.backend_key})
            if response.status_code != 200:
                raise ValueError("Upstream failure")
            envelope = response.json()["response"]
            if envelope["result"] != "success":
                raise ValueError("Upstream failure")
            data = envelope["data"]
            if command == "get_tautulli_info":
                if not isinstance(data["tautulli_version"], str):
                    raise ValueError("Invalid version")
                clean = {"tautulli_version": data["tautulli_version"]}
            elif command == "get_history":
                fields = ("media_type", "rating_key", "parent_rating_key", "grandparent_rating_key")
                if not isinstance(data["data"], list):
                    raise ValueError("Invalid history")
                clean = {key: data[key] for key in ("recordsTotal", "recordsFiltered", "draw") if key in data}
                if any(type(value) is not int or value < 0 for value in clean.values()):
                    raise ValueError("Invalid counters")
                clean["data"] = [{key: row[key] for key in fields} for row in data["data"]]
                for row in clean["data"]:
                    if row["media_type"] not in ("movie", "episode"):
                        raise ValueError("Invalid media type")
                    for key in fields[1:]:
                        value = row[key]
                        if key != "rating_key" and (value is None or value == ""):
                            continue
                        if not ((type(value) is int and value >= 0) or (isinstance(value, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)", value))):
                            raise ValueError("Invalid metadata identity")
            else:
                if not isinstance(data, list):
                    raise ValueError("Invalid stats")
                fields = {"get_item_watch_time_stats": ("query_days", "total_plays"), "get_item_user_stats": ("user_id",), "get_user_watch_time_stats": ("total_plays",)}[command]
                clean = [{key: row[key] for key in fields} for row in data]
                for row in clean:
                    for value in row.values():
                        if not ((type(value) is int and value >= 0) or (isinstance(value, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)", value))):
                            raise ValueError("Invalid statistic")
            return JSONResponse({"response": {"result": "success", "data": clean}})
        except (httpx.HTTPError, ValueError, KeyError, TypeError, TimeoutError):
            return JSONResponse({"error": "Tautulli unavailable"}, status_code=502)

    return Starlette(routes=[Route("/{path:path}", handle)])
