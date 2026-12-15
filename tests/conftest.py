"""Real loopback HTTP fixtures. No production network is allowed in tests."""
import ipaddress
import json
import socket
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


@pytest.fixture(autouse=True)
def prohibit_external_network(monkeypatch):
    original = socket.socket.connect

    def guarded(sock, address):
        if isinstance(address, tuple):
            host = address[0]
            if host != "localhost":
                try:
                    assert ipaddress.ip_address(host).is_loopback
                except (ValueError, AssertionError) as exc:
                    raise AssertionError("Tests cannot connect to a non-loopback host") from exc
        return original(sock, address)

    monkeypatch.setattr(socket.socket, "connect", guarded)


@dataclass
class Verdict:
    profile_id: int | None
    reasons: tuple[str, ...] = ("test fixture",)
    version: str = "fixture-policy-v1"
    profile_name: str | None = None


class LoopbackRadarr:
    """Explicit test fixture, not a substitute for a production verification."""

    def __init__(self):
        self.calls = []
        self.movies = {}
        self.queue = []
        self.next_command = 1
        self.failure = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def handle_request(self):
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw) if raw else None
                outer.calls.append((self.command, self.path, dict(self.headers), body))
                code, data = outer.respond(self.command, self.path, body)
                encoded = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                try:
                    self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            do_GET = handle_request
            do_POST = handle_request
            do_PUT = handle_request
            do_DELETE = handle_request

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/api/v3"

    def respond(self, method, path, body):
        from urllib.parse import urlsplit, parse_qs
        parsed = urlsplit(path)
        route = parsed.path.removeprefix("/radarr").removeprefix("/api/v3/")
        if self.failure:
            failure = self.failure(method, route, body)
            if failure is not None:
                return failure
        if method == "GET" and route == "system/status":
            return 200, {"version": "fixture-version"}
        if method == "GET" and route == "movie/lookup":
            term = parse_qs(parsed.query).get("term", [""])[0]
            tmdb = int(term.removeprefix("tmdb:"))
            return 200, [next((m for m in self.movies.values() if m["tmdbId"] == tmdb), {"tmdbId": tmdb, "title": "Lookup fixture", "monitored": False})]
        if method == "GET" and route == "movie":
            movies = list(self.movies.values())
            ids = parse_qs(parsed.query).get("tmdbId")
            if ids:
                movies = [m for m in movies if m["tmdbId"] == int(ids[0])]
            return 200, movies
        if method == "GET" and route.startswith("movie/"):
            movie = self.movies.get(int(route.split("/")[1]))
            return (200, movie) if movie else (404, {"message": "not found"})
        if method == "GET" and route == "queue":
            return 200, {"records": self.queue, "totalRecords": len(self.queue)}
        if method == "GET" and route in ("qualityprofile", "qualityProfile"):
            return 200, [{"id": 9, "name": "1080p Efficient"}, {"id": 14, "name": "2160p Efficient"}]
        if method == "POST" and route == "movie":
            movie = {**body, "id": len(self.movies) + 1, "hasFile": False}
            self.movies[movie["id"]] = movie
            return 201, movie
        if method == "PUT" and route in ("movie", f"movie/{(body or {}).get('id')}"):
            self.movies[body["id"]] = body
            return 202, body
        if method == "POST" and route == "command":
            result = {**body, "id": self.next_command, "status": "queued"}
            self.next_command += 1
            return 201, result
        return 404, {"message": "unsupported fixture route"}

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


@pytest.fixture
def radarr():
    server = LoopbackRadarr()
    yield server
    server.close()
