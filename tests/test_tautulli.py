"""Read-only Tautulli contract against a real loopback HTTP backend."""
import importlib.util
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

CALLER = "tautulli-caller-" + "a" * 32
BACKEND = "tautulli-backend-" + "b" * 32


@pytest.fixture
def backend():
    class Backend:
        calls = None
        status = 200
        payload = {"response": {"result": "success", "data": {
            "tautulli_version": "v2.18.2", "api_key": BACKEND,
            "tautulli_platform_device_name": "private-host"}}}
        headers = {}
        drip_delay = 0

    state = Backend()
    state.calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            state.calls.append((self.command, self.path, dict(self.headers)))
            payload = state.payload(self.path) if callable(state.payload) else state.payload
            data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            self.send_response(state.status)
            for name, value in state.headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            try:
                if state.drip_delay:
                    size = (len(data) + 3) // 4
                    for offset in range(0, len(data), size):
                        threading.Event().wait(state.drip_delay)
                        self.wfile.write(data[offset:offset + size])
                        self.wfile.flush()
                else:
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    state.url = f"http://127.0.0.1:{server.server_port}/api/v2"
    yield state
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def module():
    assert importlib.util.find_spec("quality_relay.tautulli") is not None, "Tautulli adapter missing"
    from quality_relay import tautulli
    return tautulli


def app_for(backend, **kwargs):
    adapter = module()
    return adapter.create_tautulli_app(adapter.TautulliSettings(backend.url, CALLER, BACKEND, **kwargs))


async def request(app, path="/api/v2", *, params=None, headers=None, method="GET", content=None):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://adapter", follow_redirects=False) as client:
        return await client.request(method, path, params=params, headers=headers, content=content)


@pytest.mark.parametrize("overrides", [
    {"upstream_url": "https://@host/api/v2"},
    {"upstream_url": "https://host/./api/v2"},
    {"caller_key": "x" * 31 + "\n"},
    {"caller_key": "short"}, {"backend_key": "short"}, {"backend_key": CALLER},
    {"upstream_url": "http://tautulli.internal/api/v2"},
    {"upstream_url": "http://8.8.8.8:8181/api/v2"},
    {"upstream_url": "https://user:password@host/api/v2"},
    {"upstream_url": "https://host/api/v2?apikey=secret"},
    {"upstream_url": "https://host/api/v2#fragment"},
    {"upstream_url": "https://host/api/v2/"},
    {"upstream_url": "https://host/../api/v2"},
    {"upstream_url": "https://host/%61pi/v2"},
    {"upstream_url": "https://host:invalid/api/v2"},
    {"upstream_url": "https://host/api/v2?"},
    {"request_timeout": 0}, {"request_timeout": float("nan")},
    {"request_timeout": float("inf")}, {"request_timeout": True},
])
def test_invalid_configuration_fails_closed(overrides):
    options = dict(upstream_url="https://tautulli.example/api/v2", caller_key=CALLER, backend_key=BACKEND)
    options.update(overrides)
    with pytest.raises(ValueError):
        module().TautulliSettings(**options)


@pytest.mark.parametrize("url", [
    "https://tautulli.example/api/v2",
    "http://127.0.0.1:8181/api/v2",
    "http://192.168.1.50:8181/api/v2",
    "http://10.0.0.20:8181/api/v2",
    "http://tautulli:8181/api/v2",
])
def test_accepts_https_and_private_lan_or_docker_http(url):
    cfg = module().TautulliSettings(upstream_url=url, caller_key=CALLER, backend_key=BACKEND)
    assert cfg.upstream_url == url


@pytest.mark.parametrize("headers,query", [
    ({}, ""), ({"X-Api-Key": BACKEND}, ""), ({"X-Api-Key": "radarr-" + "c" * 32}, ""),
    ({}, "&apikey=wrong"), ({}, f"&apikey={CALLER}&apikey={CALLER}"),
    ({"X-Api-Key": CALLER}, f"&apikey={CALLER}"),
    ([("X-Api-Key", CALLER), ("X-Api-Key", CALLER)], ""),
    ({}, f"&APIKEY={CALLER}"),
])
async def test_rejects_ambiguous_or_wrong_credentials_without_backend(backend, headers, query):
    response = await request(app_for(backend), f"/api/v2?cmd=get_tautulli_info{query}", headers=headers)
    assert response.status_code == 401
    assert not backend.calls


@pytest.mark.parametrize("path,method,content", [
    ("/api/v2", "POST", None), ("/api/v2", "HEAD", None),
    ("/api/v2", "PUT", None), ("/api/v2", "DELETE", None),
    ("/api/v2", "PATCH", None), ("/api/v2", "OPTIONS", None),
    ("/api/v2", "GET", b"cmd=delete_all_history"),
    ("/api/%762", "GET", None), ("/api//v2", "GET", None),
    ("/api/v2/other", "GET", None), ("/api/v2%2f", "GET", None),
    ("/api/v2;anything", "GET", None),
    ("/api/v2/../v2", "GET", None),
])
async def test_rejects_noncanonical_operation_without_backend(backend, path, method, content):
    # httpx normalizes literal dot segments: encoded paths retain their original bytes.
    if path == "/api/v2/../v2":
        path = "/api/v2/%2e%2e/v2"
    response = await request(app_for(backend), path, params={"cmd": "get_tautulli_info"},
                             headers={"X-Api-Key": CALLER}, method=method, content=content)
    assert response.status_code in (400, 403, 404, 405)
    assert not backend.calls


@pytest.mark.parametrize("query", [
    "cmd=delete_all_history", "cmd=restart", "cmd=terminate_session", "cmd=set_notifier_config",
    "cmd=get_tautulli_info&callback=evil", "cmd=get_tautulli_info&debug=1",
    "cmd=get_tautulli_info&profileme=1", "cmd=get_tautulli_info&out_type=xml",
    "cmd=get_tautulli_info&app=1", "cmd=get_tautulli_info&cmd=restart",
    "cmd=get_tautulli_info&unknown=1", "cmd=get_tautulli_info&APIKEY=other",
    "cmd=get_item_watch_time_stats&rating_key=01&grouping=1",
    "cmd=get_item_watch_time_stats&rating_key=0&grouping=1",
    "cmd=get_item_watch_time_stats&rating_key=1&grouping=0",
    "cmd=get_item_watch_time_stats&rating_key=1&grouping=1&grouping=1",
    "cmd=get_item_user_stats&rating_key=-1&grouping=1",
    "cmd=get_user_watch_time_stats&user_id=1&query_days=7&grouping=1",
    "cmd=get_history&grouping=1&order_column=date&order_dir=asc&user_id=1&media_type=movie,episode&length=100&start=0",
    "cmd=get_history&grouping=1&order_column=date&order_dir=desc&user_id=1&media_type=movie,episode&length=100&start=1",
    "cmd=get_history&grouping=1&order_column=date&order_dir=desc&user_id=1&media_type=movie,episode&length=101&start=0",
    "cmd=get_item_user_stats&rating_key=1", "", "cmd=", "cmd=get_tautulli_info&x",
])
async def test_allowlist_blocks_valid_key_malicious_queries_without_backend(backend, query):
    response = await request(app_for(backend), "/api/v2?" + query, headers={"X-Api-Key": CALLER})
    assert response.status_code in (400, 403)
    assert not backend.calls


@pytest.mark.parametrize("params,data,expected", [
    ({"cmd": "get_item_watch_time_stats", "rating_key": "42", "grouping": "1"},
     [{"query_days": 0, "total_plays": 7, "total_time": 999, "private": "secret"}],
     [{"query_days": 0, "total_plays": 7}]),
    ({"cmd": "get_item_user_stats", "rating_key": "42", "grouping": "1"},
     [{"user_id": 15, "username": "private", "user_thumb": "secret"}], [{"user_id": 15}]),
    ({"cmd": "get_user_watch_time_stats", "user_id": "15", "query_days": "0", "grouping": "1"},
     [{"query_days": 0, "total_plays": 7, "total_time": 999}], [{"total_plays": 7}]),
])
async def test_stats_preserve_consumer_fields_only(backend, params, data, expected):
    backend.payload = {"response": {"result": "success", "message": "private", "data": data}, "private": "secret"}
    response = await request(app_for(backend), "/api/v2/", params=params, headers={"X-Api-Key": CALLER})
    assert response.status_code == 200
    assert response.json() == {"response": {"result": "success", "data": expected}}
    assert parse_qs(urlsplit(backend.calls[0][1]).query) == {k: [v] for k, v in params.items()}


async def test_history_preserves_native_multipage_twenty_distinct_titles(backend):
    def page(path):
        start = int(parse_qs(urlsplit(path).query)["start"][0])
        # First page: 100 plays of one series; second: 19 different movies.
        rows = ([{"media_type": "episode", "rating_key": i + 1, "parent_rating_key": 500,
                  "grandparent_rating_key": 900, "ip_address": "private", "user": "private"}
                 for i in range(100)] if start == 0 else
                [{"media_type": "movie", "rating_key": 1000 + i, "parent_rating_key": "",
                  "grandparent_rating_key": "", "machine_id": "private"} for i in range(19)])
        return {"response": {"result": "success", "data": {"data": rows, "recordsTotal": 119,
                 "recordsFiltered": 119, "draw": 0, "total_duration": "private"}}}
    backend.payload = page
    app = app_for(backend)
    results = []
    for start in (0, 100):
        response = await request(app, params={"cmd": "get_history", "grouping": "1", "order_column": "date",
             "order_dir": "desc", "user_id": "15", "media_type": "movie,episode", "length": "100", "start": str(start)},
             headers={"X-Api-Key": CALLER})
        assert response.status_code == 200
        data = response.json()["response"]["data"]
        assert set(data) == {"data", "recordsTotal", "recordsFiltered", "draw"}
        assert data["recordsFiltered"] == 119
        for row in data["data"]:
            assert set(row) == {"media_type", "rating_key", "parent_rating_key", "grandparent_rating_key"}
            identity = row["grandparent_rating_key"] or row["parent_rating_key"] or row["rating_key"]
            if identity not in results:
                results.append(identity)
    assert len(results) == 20
    assert len(backend.calls) == 2


@pytest.mark.parametrize("status,payload,params", [
    (500, {"response": {"result": "success", "data": {"tautulli_version": "private"}}}, {"cmd": "get_tautulli_info"}),
    (302, {"response": {"result": "success", "data": {"tautulli_version": "private"}}}, {"cmd": "get_tautulli_info"}),
    (200, {"response": {"result": "error", "message": BACKEND, "data": {"tautulli_version": "private"}}}, {"cmd": "get_tautulli_info"}),
    (200, b"not-json-private", {"cmd": "get_tautulli_info"}),
    (200, {"response": {"result": "success"}}, {"cmd": "get_tautulli_info"}),
    (200, {"response": {"result": "success", "data": {"tautulli_version": {"secret": BACKEND}}}}, {"cmd": "get_tautulli_info"}),
    (200, {"response": {"result": "success", "data": {}}}, {"cmd": "get_item_user_stats", "rating_key": "1", "grouping": "1"}),
    (200, {"response": {"result": "success", "data": [{"total_plays": -1}]}}, {"cmd": "get_user_watch_time_stats", "user_id": "1", "query_days": "0", "grouping": "1"}),
])
async def test_upstream_failures_are_sanitized_not_empty_success(backend, status, payload, params):
    backend.status, backend.payload = status, payload
    backend.headers = {"Location": backend.url + "?apikey=" + BACKEND, "Set-Cookie": "private=value"}
    response = await request(app_for(backend), params=params, headers={"X-Api-Key": CALLER})
    assert response.status_code == 502
    assert response.json() == {"error": "Tautulli unavailable"}
    assert "location" not in response.headers and "set-cookie" not in response.headers
    assert len(backend.calls) == 1  # In particular, no redirect is followed.


@pytest.mark.parametrize("mutation", [
    {"recordsTotal": {"private": BACKEND}},
    {"data": {}},
    {"data": [{"media_type": "movie", "rating_key": {"private": BACKEND}, "parent_rating_key": "", "grandparent_rating_key": ""}]},
    {"data": [{"media_type": {"private": BACKEND}, "rating_key": 1, "parent_rating_key": "", "grandparent_rating_key": ""}]},
    {"data": [{"media_type": "movie", "rating_key": 1, "parent_rating_key": [BACKEND], "grandparent_rating_key": ""}]},
])
async def test_history_rejects_nested_sensitive_values_in_allowed_fields(backend, mutation):
    data = {"recordsTotal": 0, "recordsFiltered": 0, "draw": 0, "data": []}
    data.update(mutation)
    backend.payload = {"response": {"result": "success", "data": data}}
    response = await request(app_for(backend), params={"cmd": "get_history", "grouping": "1", "order_column": "date",
        "order_dir": "desc", "user_id": "15", "media_type": "movie,episode", "length": "100", "start": "0"},
        headers={"X-Api-Key": CALLER})
    assert response.status_code == 502
    assert BACKEND not in response.text


async def test_http_client_info_logs_do_not_expose_query_credentials(backend, caplog):
    with caplog.at_level(logging.DEBUG):
        caplog.set_level(logging.DEBUG, logger="httpx")
        caplog.set_level(logging.DEBUG, logger="httpcore")
        response = await request(app_for(backend), params={"cmd": "get_tautulli_info", "apikey": CALLER})
    assert response.status_code == 200
    assert CALLER not in caplog.text and BACKEND not in caplog.text
    assert not [r for r in caplog.records if r.name.startswith(("httpx", "httpcore")) and r.levelno < logging.WARNING]


async def test_request_timeout_is_total_not_reset_by_dripping_backend(backend):
    backend.drip_delay = 0.06
    response = await request(app_for(backend, request_timeout=0.1), params={"cmd": "get_tautulli_info"},
                             headers={"X-Api-Key": CALLER})
    assert response.status_code == 502
    assert response.json() == {"error": "Tautulli unavailable"}
    assert len(backend.calls) == 1


async def test_app_mount_preserves_native_path_and_rejects_encoded_prefix(backend):
    from starlette.applications import Starlette
    from starlette.routing import Mount

    app = Starlette(routes=[Mount("/tautulli", app=app_for(backend))])
    response = await request(app, "/tautulli/api/v2", params={"cmd": "get_tautulli_info", "apikey": CALLER})
    assert response.status_code == 200
    assert urlsplit(backend.calls[0][1]).path == "/api/v2"
    backend.calls.clear()
    response = await request(app, "/tautulli/api/%762", params={"cmd": "get_tautulli_info", "apikey": CALLER})
    assert response.status_code == 404
    assert not backend.calls


async def test_info_uses_backend_header_and_minimizes_response(backend):
    response = await request(app_for(backend), params={"cmd": "get_tautulli_info", "apikey": CALLER},
                             headers={"Authorization": "Bearer private", "Cookie": "private=value"})
    assert response.status_code == 200
    assert response.json() == {"response": {"result": "success", "data": {"tautulli_version": "v2.18.2"}}}
    assert len(backend.calls) == 1
    method, path, headers = backend.calls[0]
    assert method == "GET"
    assert parse_qs(urlsplit(path).query) == {"cmd": ["get_tautulli_info"]}
    assert {k.lower(): v for k, v in headers.items()}["x-api-key"] == BACKEND
    assert CALLER not in repr(backend.calls)
    assert not {"authorization", "cookie"} & {k.lower() for k in headers}
