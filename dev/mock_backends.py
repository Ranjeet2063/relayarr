"""Local mock upstream services (Radarr, Sonarr, Tautulli, Seerr) for isolated dev.

Runs four canonical-path loopback servers inside a single asyncio process so
every Relayarr URL-validation rule (exact /api/v3, /api/v2, /api/v1 paths) passes
identically to production:
  - 127.0.0.1:18781  Radarr   (/api/v3/...)
  - 127.0.0.1:18782  Sonarr   (/api/v3/...)
  - 127.0.0.1:18783  Tautulli (/api/v2)
  - 127.0.0.1:18784  Seerr    (/api/v1/...)
"""
import asyncio
import os
import uvicorn
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

RADARR_KEY = os.environ.get("DEV_RADARR_BACKEND_KEY", "dev-radarr-backend-key-0000000000000000")
SONARR_KEY = os.environ.get("DEV_SONARR_BACKEND_KEY", "dev-sonarr-backend-key-0000000000000000")
TAUTULLI_KEY = os.environ.get("DEV_TAUTULLI_BACKEND_KEY", "dev-tautulli-backend-key-000000000000")
SEERR_KEY = os.environ.get("DEV_SEERR_API_KEY", "dev-seerr-api-key-000000000000000000000")

RADARR_CALLER = os.environ.get("DEV_RADARR_CALLER_KEY", "dev-radarr-caller-key-00000000000000000")
SONARR_CALLER = os.environ.get("DEV_SONARR_CALLER_KEY", "dev-sonarr-caller-key-00000000000000000")
TAUTULLI_CALLER = os.environ.get("DEV_TAUTULLI_CALLER_KEY", "dev-tautulli-caller-key-0000000000000")

DEV_HOST = os.environ.get("DEV_PUBLIC_HOST", "localhost")
DEV_PORT = int(os.environ.get("DEV_PUBLIC_PORT", "5173"))
DEV_SSL = os.environ.get("DEV_PUBLIC_SSL", "false").lower() in ("1", "true", "yes")

RADARR_PROFILES = [
    {"id": 1, "name": "Any"},
    {"id": 9, "name": "1080p Efficient"},
    {"id": 14, "name": "2160p Efficient"},
    {"id": 15, "name": "2160p Quality"},
]

SONARR_PROFILES = [
    {"id": 4, "name": "HD-1080p"},
    {"id": 9, "name": "1080p Efficient"},
    {"id": 14, "name": "2160p Efficient"},
]

MOVIES = {
    27205: {
        "id": 27205, "tmdbId": 27205, "title": "Inception", "year": 2010,
        "ratings": {"imdb": {"value": 8.8, "votes": 2580000}, "tmdb": {"value": 8.4, "votes": 36500}},
    },
    157336: {
        "id": 157336, "tmdbId": 157336, "title": "Interstellar", "year": 2014,
        "ratings": {"imdb": {"value": 8.7, "votes": 2150000}, "tmdb": {"value": 8.4, "votes": 35200}},
    },
    550: {
        "id": 550, "tmdbId": 550, "title": "Fight Club", "year": 1999,
        "ratings": {"imdb": {"value": 8.8, "votes": 2350000}, "tmdb": {"value": 8.4, "votes": 29100}},
    },
    680: {
        "id": 680, "tmdbId": 680, "title": "Pulp Fiction", "year": 1994,
        "ratings": {"imdb": {"value": 8.9, "votes": 2250000}, "tmdb": {"value": 8.5, "votes": 27600}},
    },
}

SERIES = {
    81189: {
        "tvdbId": 81189, "tmdbId": 1396, "title": "Breaking Bad", "year": 2008,
        "network": "AMC", "genres": ["Crime", "Drama", "Thriller"],
        "seasons": [{"seasonNumber": i, "monitored": True} for i in range(1, 6)],
    },
    361753: {
        "tvdbId": 361753, "tmdbId": 94997, "title": "House of the Dragon", "year": 2022,
        "network": "HBO", "genres": ["Drama", "Fantasy", "Action"],
        "seasons": [{"seasonNumber": 1, "monitored": True}, {"seasonNumber": 2, "monitored": True}],
    },
}

SEERR_STATE = {
    "radarr": [{
        "id": 1, "name": "Relayarr (Dev)", "hostname": DEV_HOST, "port": DEV_PORT,
        "useSsl": DEV_SSL, "urlBase": "/radarr", "apiKey": RADARR_CALLER,
        "isDefault": True, "activeProfileId": 9, "activeProfileName": "1080p Efficient",
        "activeDirectory": "/media/movies",
    }],
    "sonarr": [{
        "id": 1, "name": "Relayarr (Dev)", "hostname": DEV_HOST, "port": DEV_PORT,
        "useSsl": DEV_SSL, "urlBase": "/sonarr", "apiKey": SONARR_CALLER,
        "isDefault": True, "activeProfileId": 4, "activeProfileName": "HD-1080p",
        "activeDirectory": "/media/tv",
    }],
    "tautulli": {
        "hostname": DEV_HOST, "port": DEV_PORT, "useSsl": DEV_SSL,
        "urlBase": "/tautulli", "apiKey": TAUTULLI_CALLER,
    },
}

CSRF_TOKEN = "dev-xsrf-token"


def _check_key(request, expected, header="x-api-key", query=None):
    got = request.query_params.get(query) if query else request.headers.get(header)
    return bool(got and got == expected)


# ---- Radarr ----

async def radarr_status(request):
    if not _check_key(request, RADARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return JSONResponse({"appName": "Radarr", "version": "5.22.4-dev"})


async def radarr_profiles(request):
    if not _check_key(request, RADARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return JSONResponse(RADARR_PROFILES)


async def radarr_roots(request):
    if not _check_key(request, RADARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return JSONResponse([{"id": 1, "path": "/media/movies", "accessible": True, "freeSpace": 12_400_000_000_000}])


async def radarr_lookup(request):
    if not _check_key(request, RADARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    term = (request.query_params.get("term") or "").strip().lower()
    if term.startswith("tmdb:"):
        try:
            mid = int(term.split(":", 1)[1])
            return JSONResponse([MOVIES[mid]] if mid in MOVIES else [])
        except ValueError:
            return JSONResponse([])
    return JSONResponse([m for m in MOVIES.values() if not term or term in m["title"].lower()])


RADARR_BY_ID = {
    1: {**MOVIES[550], "id": 1},
    2: {**MOVIES[27205], "id": 2},
    3: {**MOVIES[157336], "id": 3},
    4: {**MOVIES[680], "id": 4},
}


async def radarr_movie_item(request):
    if not _check_key(request, RADARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    mid = int(request.path_params["mid"])
    row = RADARR_BY_ID.get(mid) or MOVIES.get(mid)
    if not row:
        return JSONResponse({"message": "NotFound"}, status_code=404)
    return JSONResponse(row)


radarr_app = Starlette(routes=[
    Route("/api/v3/system/status", radarr_status, methods=["GET"]),
    Route("/api/v3/qualityProfile", radarr_profiles, methods=["GET"]),
    Route("/api/v3/rootfolder", radarr_roots, methods=["GET"]),
    Route("/api/v3/movie/lookup", radarr_lookup, methods=["GET"]),
    Route("/api/v3/movie/{mid:int}", radarr_movie_item, methods=["GET"]),
])


# ---- Sonarr ----

async def sonarr_status(request):
    if not _check_key(request, SONARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return JSONResponse({"appName": "Sonarr", "version": "4.0.14-dev"})


async def sonarr_profiles(request):
    if not _check_key(request, SONARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return JSONResponse(SONARR_PROFILES)


async def sonarr_roots(request):
    if not _check_key(request, SONARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return JSONResponse([{"id": 1, "path": "/media/tv", "accessible": True, "freeSpace": 12_400_000_000_000}])


async def sonarr_lookup(request):
    if not _check_key(request, SONARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    term = (request.query_params.get("term") or "").strip().lower()
    if term.startswith("tvdb:"):
        try:
            tid = int(term.split(":", 1)[1])
            return JSONResponse([SERIES[tid]] if tid in SERIES else [])
        except ValueError:
            return JSONResponse([])
    return JSONResponse([s for s in SERIES.values() if not term or term in s["title"].lower()])


SONARR_BY_ID = {
    1: {**SERIES[81189], "id": 1},
    2: {**SERIES[361753], "id": 2},
}


async def sonarr_series_item(request):
    if not _check_key(request, SONARR_KEY):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    sid = int(request.path_params["sid"])
    row = SONARR_BY_ID.get(sid) or SERIES.get(sid)
    if not row:
        return JSONResponse({"message": "NotFound"}, status_code=404)
    return JSONResponse(row)


sonarr_app = Starlette(routes=[
    Route("/api/v3/system/status", sonarr_status, methods=["GET"]),
    Route("/api/v3/qualityProfile", sonarr_profiles, methods=["GET"]),
    Route("/api/v3/rootfolder", sonarr_roots, methods=["GET"]),
    Route("/api/v3/series/lookup", sonarr_lookup, methods=["GET"]),
    Route("/api/v3/series/{sid:int}", sonarr_series_item, methods=["GET"]),
])


# ---- Tautulli ----

async def tautulli_api(request):
    if not _check_key(request, TAUTULLI_KEY, query="apikey"):
        return JSONResponse({"response": {"result": "error", "message": "Invalid apikey"}}, status_code=401)
    return JSONResponse({"response": {"result": "success", "data": {"tautulli_version": "v2.19.2-dev"}}})


tautulli_app = Starlette(routes=[
    Route("/api/v2", tautulli_api, methods=["GET"]),
])


# ---- Seerr ----

def _seerr_resp(data, status_code=200):
    r = JSONResponse(data, status_code=status_code)
    r.set_cookie("XSRF-TOKEN", CSRF_TOKEN)
    return r


def _seerr_csrf_ok(request):
    return request.headers.get("x-xsrf-token") == CSRF_TOKEN


async def seerr_status(request):
    return _seerr_resp({"version": "3.5.2-dev", "updateAvailable": False, "commitsBehind": 0, "restartRequired": False})


async def seerr_public(request):
    return _seerr_resp({"initialized": True, "applicationTitle": "Seerr Dev"})


async def seerr_requests(request):
    if not _check_key(request, SEERR_KEY):
        return _seerr_resp({"message": "Unauthorized"}, 401)
    return _seerr_resp({"results": [
        {"id": 101, "createdAt": "2026-12-13T20:00:00Z", "requestedBy": {"id": 1, "displayName": "tyler"},
         "media": {"mediaType": "movie", "tmdbId": 27205}},
        {"id": 102, "createdAt": "2026-12-13T19:30:00Z", "requestedBy": {"id": 2, "displayName": "alex"},
         "media": {"mediaType": "movie", "tmdbId": 157336}},
        {"id": 103, "createdAt": "2026-12-13T18:00:00Z", "requestedBy": {"id": 1, "displayName": "tyler"},
         "media": {"mediaType": "tv", "tmdbId": 1396, "tvdbId": 81189},
         "seasons": [{"seasonNumber": 1}, {"seasonNumber": 2}]},
    ]})


async def seerr_radarr(request):
    if not _check_key(request, SEERR_KEY):
        return _seerr_resp({"message": "Unauthorized"}, 401)
    if request.method == "GET":
        return _seerr_resp(SEERR_STATE["radarr"])
    if not _seerr_csrf_ok(request):
        return _seerr_resp({"message": "invalid csrf token"}, 403)
    body = await request.json()
    new_id = max([e["id"] for e in SEERR_STATE["radarr"]] or [0]) + 1
    entry = {**body, "id": new_id}
    SEERR_STATE["radarr"].append(entry)
    return _seerr_resp(entry, 201)


async def seerr_radarr_item(request):
    if not _check_key(request, SEERR_KEY):
        return _seerr_resp({"message": "Unauthorized"}, 401)
    if not _seerr_csrf_ok(request):
        return _seerr_resp({"message": "invalid csrf token"}, 403)
    eid = int(request.path_params["eid"])
    body = await request.json()
    for i, e in enumerate(SEERR_STATE["radarr"]):
        if e["id"] == eid:
            SEERR_STATE["radarr"][i] = {**e, **body, "id": eid}
            return _seerr_resp(SEERR_STATE["radarr"][i])
    return _seerr_resp({"message": "Not found"}, 404)


async def seerr_sonarr(request):
    if not _check_key(request, SEERR_KEY):
        return _seerr_resp({"message": "Unauthorized"}, 401)
    if request.method == "GET":
        return _seerr_resp(SEERR_STATE["sonarr"])
    if not _seerr_csrf_ok(request):
        return _seerr_resp({"message": "invalid csrf token"}, 403)
    body = await request.json()
    new_id = max([e["id"] for e in SEERR_STATE["sonarr"]] or [0]) + 1
    entry = {**body, "id": new_id}
    SEERR_STATE["sonarr"].append(entry)
    return _seerr_resp(entry, 201)


async def seerr_sonarr_item(request):
    if not _check_key(request, SEERR_KEY):
        return _seerr_resp({"message": "Unauthorized"}, 401)
    if not _seerr_csrf_ok(request):
        return _seerr_resp({"message": "invalid csrf token"}, 403)
    eid = int(request.path_params["eid"])
    body = await request.json()
    for i, e in enumerate(SEERR_STATE["sonarr"]):
        if e["id"] == eid:
            SEERR_STATE["sonarr"][i] = {**e, **body, "id": eid}
            return _seerr_resp(SEERR_STATE["sonarr"][i])
    return _seerr_resp({"message": "Not found"}, 404)


async def seerr_test(request):
    if not _check_key(request, SEERR_KEY):
        return _seerr_resp({"message": "Unauthorized"}, 401)
    if not _seerr_csrf_ok(request):
        return _seerr_resp({"message": "invalid csrf token"}, 403)
    svc = request.path_params["svc"]
    if svc == "radarr":
        return _seerr_resp({"profiles": RADARR_PROFILES, "rootFolders": [{"id": 1, "path": "/media/movies"}]})
    return _seerr_resp({"profiles": SONARR_PROFILES, "rootFolders": [{"id": 1, "path": "/media/tv"}]})


async def seerr_tautulli(request):
    if not _check_key(request, SEERR_KEY):
        return _seerr_resp({"message": "Unauthorized"}, 401)
    if request.method == "GET":
        return _seerr_resp(SEERR_STATE["tautulli"])
    if not _seerr_csrf_ok(request):
        return _seerr_resp({"message": "invalid csrf token"}, 403)
    body = await request.json()
    SEERR_STATE["tautulli"].update(body)
    return _seerr_resp(SEERR_STATE["tautulli"])


seerr_app = Starlette(routes=[
    Route("/api/v1/status", seerr_status, methods=["GET"]),
    Route("/api/v1/settings/public", seerr_public, methods=["GET"]),
    Route("/api/v1/request", seerr_requests, methods=["GET"]),
    Route("/api/v1/settings/{svc:str}/test", seerr_test, methods=["POST"]),
    Route("/api/v1/settings/radarr", seerr_radarr, methods=["GET", "POST"]),
    Route("/api/v1/settings/radarr/{eid:int}", seerr_radarr_item, methods=["PUT"]),
    Route("/api/v1/settings/sonarr", seerr_sonarr, methods=["GET", "POST"]),
    Route("/api/v1/settings/sonarr/{eid:int}", seerr_sonarr_item, methods=["PUT"]),
    Route("/api/v1/settings/tautulli", seerr_tautulli, methods=["GET", "POST"]),
])


async def _serve_all():
    base = int(os.environ.get("DEV_MOCK_BASE_PORT", "18781"))
    specs = [
        (radarr_app, base),
        (sonarr_app, base + 1),
        (tautulli_app, base + 2),
        (seerr_app, base + 3),
    ]
    servers = [
        uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, access_log=False, log_level="warning"))
        for app, port in specs
    ]
    await asyncio.gather(*(s.serve() for s in servers))


if __name__ == "__main__":
    asyncio.run(_serve_all())
