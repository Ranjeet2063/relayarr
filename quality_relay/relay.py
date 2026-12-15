"""Restricted API handoff. Native Seerr approval is unchanged."""
import asyncio
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import hmac
import hashlib
import json
import re
import sqlite3
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from .journal import Journal, OutcomeUnknown


@dataclass(frozen=True)
class Settings:
    upstream_url: str
    caller_key: str = field(repr=False)
    backend_key: str = field(repr=False)
    state_path: Path
    # Optional shared Seerr key accepted on every mount (dual-accept while
    # migrating from per-service caller keys; "" disables it).
    shared_caller_key: str = field(default="", repr=False)
    upstream_host: str | None = None
    request_timeout: float = 15.0
    max_body_bytes: int = 1024 * 1024

    def __post_init__(self):
        if len(self.caller_key) < 32 or len(self.backend_key) < 32 or hmac.compare_digest(self.caller_key, self.backend_key):
            raise ValueError("Caller and backend credentials must be distinct, long secrets")
        if self.shared_caller_key and (len(self.shared_caller_key) < 32 or hmac.compare_digest(self.shared_caller_key, self.backend_key)):
            raise ValueError("Shared caller key must be a long secret distinct from the backend key")
        url = urlsplit(self.upstream_url)
        if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password or url.query or url.fragment or not url.path.endswith("/api/v3") or ".." in url.path:
            raise ValueError("A fixed Radarr API URL without embedded credentials is required")


def create_app(settings: Settings, classifier, security_policy=None):
    mutation_lock = asyncio.Lock()
    journal = Journal(settings.state_path)

    async def handle(request: Request):
        credentials = request.headers.getlist("X-Api-Key") + [v for k, v in request.query_params.multi_items() if k.lower() == "apikey"]
        supplied = credentials[0] if len(credentials) == 1 else ""
        if not (hmac.compare_digest(supplied.encode(), settings.caller_key.encode())
                or (settings.shared_caller_key and hmac.compare_digest(supplied.encode(), settings.shared_caller_key.encode()))):
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        raw_path = request.scope.get("raw_path", b"")
        if b"%" in raw_path or b"//" in raw_path or b"\\" in raw_path:
            return JSONResponse({"error": "Noncanonical path"}, status_code=400)
        route = request.path_params["path"]
        allowed_get = re.fullmatch(r"(?:system/status|quality[Pp]rofile|rootfolder|tag|queue|movie(?:/lookup|/[1-9][0-9]*)?|command/[1-9][0-9]*)", route)
        if not ((request.method == "GET" and allowed_get) or (request.method in ("POST", "PUT") and route == "movie") or (request.method == "POST" and route == "command")):
            return JSONResponse({"error": "Unsupported operation"}, status_code=403)
        if request.method != "GET" and any(k.lower() != "apikey" for k, _ in request.query_params.multi_items()):
            return JSONResponse({"error": "Mutation query options are forbidden"}, status_code=400)
        body = None
        if request.method in ("POST", "PUT"):
            raw = bytearray()
            async for chunk in request.stream():
                raw.extend(chunk)
                if len(raw) > settings.max_body_bytes:
                    return JSONResponse({"error": "Request body too large"}, status_code=413)
            try:
                body = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": "JSON object required"}, status_code=400)
            if route == "movie" and (type(body.get("tmdbId")) is not int or body["tmdbId"] <= 0):
                return JSONResponse({"error": "A positive numeric TMDB identity is required"}, status_code=400)
            if request.method == "PUT" and (type(body.get("id")) is not int or body["id"] <= 0):
                return JSONResponse({"error": "A positive numeric Radarr identity is required"}, status_code=400)
        refresh_only = route == "command" and body == {"name": "RefreshMonitoredDownloads"}
        if route == "command" and not refresh_only:
            ids = body.get("movieIds") if isinstance(body, dict) else None
            if body.get("name") != "MoviesSearch" or not isinstance(ids, list) or len(ids) != 1 or type(ids[0]) is not int or ids[0] <= 0:
                return JSONResponse({"error": "Only single-movie searches are supported"}, status_code=403)
        headers = {"X-Api-Key": settings.backend_key}
        if settings.upstream_host:
            headers["Host"] = settings.upstream_host
        params = [(k, v) for k, v in request.query_params.multi_items() if k.lower() != "apikey"]

        loop = asyncio.get_running_loop()
        deadline = loop.time() + settings.request_timeout

        def check_deadline():
            # Cancellation is cooperative; synchronous work can delay its
            # callback. Never begin a write with an already-expired budget.
            if loop.time() >= deadline:
                raise TimeoutError()

        async def perform():
            nonlocal body
            async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=settings.request_timeout) as client:
                if request.method != "GET" and not refresh_only:
                    if route == "command":
                        current = await client.get(f"{settings.upstream_url}/movie/{body['movieIds'][0]}", headers=headers)
                        if current.status_code != 200:
                            return JSONResponse({"error": "Movie identity unavailable"}, status_code=503)
                        movie = current.json()
                        tmdb_id = movie["tmdbId"]
                    else:
                        tmdb_id = body["tmdbId"]
                        if request.method == "PUT":
                            current = await client.get(f"{settings.upstream_url}/movie/{body.get('id')}", headers=headers)
                            if current.status_code != 200 or current.json().get("tmdbId") != tmdb_id:
                                return JSONResponse({"error": "Existing movie identity mismatch"}, status_code=409)
                            if "path" in body and body["path"] != current.json().get("path"):
                                return JSONResponse({"error": "Existing movie path changes are forbidden"}, status_code=409)
                            movie = current.json()
                    if security_policy is not None and (route == "command" or request.method == "PUT"):
                        expected = request.scope.get("_radarr_expected_target")
                        if (not isinstance(expected, dict) or type(movie.get("id")) is not int
                                or type(movie.get("tmdbId")) is not int
                                or movie["id"] != expected["id"] or movie["tmdbId"] != expected["tmdbId"]):
                            return JSONResponse({"error": "Fresh movie identity mismatch"}, status_code=409)
                        path = movie.get("path")
                        if (not isinstance(path, str) or not path.startswith("/")
                                or str(PurePosixPath(path)) != path or ".." in PurePosixPath(path).parts
                                or "\\" in path or "\x00" in path or path != expected["path"]):
                            return JSONResponse({"error": "Fresh movie path mismatch"}, status_code=409)
                        root_folder = movie.get("rootFolderPath") or str(PurePosixPath(path).parent)
                        if (root_folder not in security_policy.allowed_root_folders
                                or root_folder != expected["rootFolderPath"]
                                or str(PurePosixPath(path).parent) != root_folder):
                            return JSONResponse({"error": "Fresh movie root mismatch"}, status_code=409)
                        if movie.get("hasFile") or movie.get("movieFileId") or movie.get("movieFile"):
                            return JSONResponse({"error": "Movie already has a file; no changes made"}, status_code=409)
                        if request.method == "PUT":
                            fresh_tags = movie.get("tags", [])
                            additions = request.scope.get("_radarr_tag_additions", [])
                            body = {**movie, "monitored": True,
                                    "minimumAvailability": security_policy.minimum_availability,
                                    "tags": list(dict.fromkeys(fresh_tags + [t for t in additions if t in security_policy.allowed_tag_ids])),
                                    "addOptions": body["addOptions"]}
                    try:
                        journal.check_subject(f"tmdb:{tmdb_id}")
                    except OutcomeUnknown:
                        return JSONResponse({"error": "Earlier acquisition outcome is uncertain; automatic retry blocked"}, status_code=409)
                    try:
                        decision = await asyncio.wait_for(classifier(tmdb_id), timeout=settings.request_timeout)
                    except Exception:
                        return JSONResponse({"error": "Rule evaluation unavailable; acquisition not forwarded"}, status_code=503)
                    # Default is the Seerr-submitted profile (POST) or the existing
                    # movie's profile (PUT/command). Only a matching rule changes
                    # it, to the profile set on that rule (id + name verified
                    # against Radarr's profile list below).
                    decision_profile = getattr(decision, "profile_id", None)
                    baseline_profile = (movie.get("qualityProfileId") if route == "command"
                                        else request.scope.get("_radarr_submitted_profile", body.get("qualityProfileId")))
                    if decision_profile is None:
                        if type(baseline_profile) is not int or baseline_profile <= 0:
                            return JSONResponse({"error": "A positive submitted profile is required"}, status_code=400)
                        target_profile = baseline_profile
                        expected_name = None
                    elif type(decision_profile) is int and decision_profile > 0:
                        target_profile = decision_profile
                        expected_name = getattr(decision, "profile_name", None)
                    else:
                        return JSONResponse({"error": "Rule evaluation unavailable; acquisition not forwarded"}, status_code=503)
                    profiles = await client.get(f"{settings.upstream_url}/qualityprofile", headers=headers)
                    profile_rows = profiles.json() if profiles.status_code == 200 else []
                    if profiles.status_code != 200 or not any(type(p.get("id")) is int and p["id"] == target_profile and (expected_name is None or p.get("name") == expected_name) for p in profile_rows):
                        return JSONResponse({"error": "Target profile identity changed; acquisition not forwarded"}, status_code=503)
                    _pmap = {p["id"]: str(p.get("name") or f"#{p['id']}") for p in profile_rows if isinstance(p, dict) and type(p.get("id")) is int}
                    _rule_id = getattr(decision, "rule_id", None)
                    _rule_name = getattr(decision, "rule_name", None)
                    _sub_name = _pmap.get(baseline_profile, f"#{baseline_profile}") if type(baseline_profile) is int and baseline_profile > 0 else None
                    _app_name = _pmap.get(target_profile, expected_name or f"#{target_profile}")
                    request.scope["_radarr_decision_meta"] = {
                        "rule_id": _rule_id,
                        "rule_name": _rule_name,
                        "profile_submitted": _sub_name,
                        "profile_applied": _app_name,
                        "upgraded": bool(decision_profile is not None),
                    }
                    _rule_root = getattr(decision, "root_folder", None)
                    if _rule_root and request.method == "POST" and route == "movie":
                        if security_policy is not None and _rule_root not in security_policy.allowed_root_folders:
                            return JSONResponse({"error": "Rule root folder not in allowed roots; acquisition not forwarded"}, status_code=503)
                        body = {**body, "rootFolderPath": _rule_root}
                    if route == "command" or request.method == "PUT":
                        target_id = movie["id"] if route == "command" else body["id"]
                        queue = await client.get(f"{settings.upstream_url}/queue", params={"page": 1, "pageSize": 1000}, headers=headers)
                        if queue.status_code != 200 or queue.json().get("totalRecords", 0) > 1000:
                            return JSONResponse({"error": "Cannot verify acquisition queue"}, status_code=503)
                        if any(item.get("movieId") == target_id for item in queue.json().get("records", [])):
                            return JSONResponse({"error": "Movie already has an active acquisition; no changes made"}, status_code=409)
                    if route != "command":
                        body = {**body, "qualityProfileId": target_profile, "profileId": target_profile}
                check_deadline()
                operation_key = None
                if request.method != "GET" and not refresh_only:
                    operation_key = hashlib.sha256(json.dumps([request.method, route, body], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                    try:
                        cached = journal.begin(operation_key, f"tmdb:{tmdb_id}")
                    except OutcomeUnknown:
                        return JSONResponse({"error": "Earlier acquisition outcome is uncertain; automatic retry blocked"}, status_code=409)
                    if cached:
                        return JSONResponse(cached[1], status_code=cached[0])
                    if route == "command":
                        if movie["qualityProfileId"] != target_profile:
                            changed = {**movie, "qualityProfileId": target_profile, "profileId": target_profile}
                            check_deadline()
                            updated = await client.put(f"{settings.upstream_url}/movie", headers=headers, json=changed)
                            if updated.status_code not in (200, 202):
                                return JSONResponse({"error": "Profile update failed; search not forwarded"}, status_code=503)
                            verified = await client.get(f"{settings.upstream_url}/movie/{movie['id']}", headers=headers)
                            if verified.status_code != 200 or verified.json().get("qualityProfileId") != target_profile:
                                return JSONResponse({"error": "Profile verification failed; search not forwarded"}, status_code=503)
                check_deadline()
                # Stream the upstream response with a hard cap (Sonarr-style):
                # movie/queue list reads 32MiB, everything else 4MiB. The
                # gateway shares a 256MiB container with Sonarr/Tautulli, so
                # an unbounded upstream body must never be buffered whole.
                limit = 32*1024*1024 if (request.method == "GET" and route in ("movie", "queue")) else 4*1024*1024
                raw = bytearray()
                oversized = False
                async with client.stream(request.method, f"{settings.upstream_url}/{route}", headers=headers, json=body, params=params) as upstream:
                    status_code = upstream.status_code
                    if 200 <= status_code < 300:
                        async for chunk in upstream.aiter_bytes():
                            if len(raw) + len(chunk) > limit:
                                oversized = True
                                break
                            raw.extend(chunk)
                if oversized:
                    # A 2xx we refuse to buffer: for mutations the write may
                    # have landed, so any journal row stays started (uncertain).
                    return JSONResponse({"error": "Upstream response too large"}, status_code=503)
                content = bytes(raw)
                if not 200 <= status_code < 300:
                    safe = {"error": "Upstream rejected handoff or is unavailable"}
                    if operation_key and 400 <= status_code < 500:
                        journal.reject(operation_key, status_code, safe)
                    return JSONResponse(safe, status_code=503)
                if operation_key:
                    journal.complete(operation_key, status_code, json.loads(content))
            if request.method == "GET" and route == "system/status":
                payload = json.loads(content)
                if "urlBase" in payload:
                    payload["urlBase"] = ""
                return JSONResponse(payload, status_code=status_code)
            return Response(content, status_code=status_code, media_type="application/json")

        try:
            async with asyncio.timeout_at(deadline):
                if request.method == "GET":
                    return await perform()
                async with mutation_lock:
                    return await perform()
        except (httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError, sqlite3.Error):
            return JSONResponse({"error": "Handoff failed or outcome uncertain; no automatic retry"}, status_code=503)

    async def health(request):
        return JSONResponse({"status": "ok", "instantApproval": "unchanged"})

    return Starlette(routes=[Route("/healthz", health, methods=["GET"]), Route("/api/v3/{path:path}", handle, methods=["GET", "POST", "PUT", "DELETE", "PATCH"])])
