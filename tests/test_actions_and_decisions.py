"""Tests for live per-service API action policy and Activity decision tracking."""
import httpx
import pytest

from quality_relay.actions import ActionPolicy
from quality_relay.audit import AuditLog
from quality_relay.settings_store import ServiceSettings
from quality_relay import admin as admin_mod
from quality_relay.notify import Notifier, SmtpSettings
from quality_relay.rules import RulesStore


def test_action_policy_defaults_and_overrides(tmp_path):
    store = ServiceSettings(tmp_path / "settings.json")
    pol = ActionPolicy(store)
    # Secure defaults
    assert pol.is_allowed("radarr", "reads") is True
    assert pol.is_allowed("radarr", "manage_tags") is False
    assert pol.is_allowed("radarr", "delete_movie") is False
    assert pol.is_allowed("sonarr", "monitor_episodes") is True
    assert pol.is_allowed("sonarr", "manage_tags") is False
    assert pol.is_allowed("sonarr", "delete_series") is False
    assert pol.is_allowed("tautulli", "info") is True
    assert pol.is_allowed("tautulli", "item_watch_stats") is True
    assert pol.is_allowed("tautulli", "user_watch_stats") is True
    assert pol.is_allowed("tautulli", "watch_history") is True
    # Non-Seerr catch-all overrides do not exist
    assert pol.is_allowed("radarr", "other_commands") is False
    assert pol.is_allowed("sonarr", "other_commands") is False
    assert pol.is_allowed("tautulli", "other_reads") is False
    assert pol.is_allowed("tautulli", "writes") is False
    assert pol.should_notify("radarr", "refresh_downloads") is False
    assert pol.should_notify("radarr", "delete_movie") is True

    # Live override via settings_store (no restart needed)
    store.update({"actions": {"radarr": {"delete_movie": {"enabled": True, "notify": False}}}})
    assert pol.is_allowed("radarr", "delete_movie") is True
    assert pol.should_notify("radarr", "delete_movie") is False
    assert pol.should_notify_denied("/radarr/api/v3/movie/12", "DELETE") is False

    # Reset service back to defaults
    store.update({"actions": {"radarr": None}})
    assert pol.is_allowed("radarr", "delete_movie") is False
    assert pol.should_notify("radarr", "delete_movie") is True


def test_action_policy_validation(tmp_path):
    store = ServiceSettings(tmp_path / "settings.json")
    for bad in [
        {"actions": {"bogus": {}}},
        {"actions": {"radarr": {"unknown_action": {"enabled": True}}}},
        {"actions": {"radarr": {"other_commands": {"enabled": True}}}},
        {"actions": {"sonarr": {"other_commands": {"enabled": True}}}},
        {"actions": {"tautulli": {"writes": {"enabled": True}}}},
        {"actions": {"tautulli": {"other_reads": {"enabled": True}}}},
        {"actions": {"radarr": {"reads": {"enabled": "yes"}}}},
        {"actions": {"radarr": {"reads": {"extra": True}}}},
    ]:
        with pytest.raises(ValueError):
            store.update(bad)


async def test_radarr_live_action_policy_enforcement(radarr, tmp_path):
    from quality_relay.radarr_security import RadarrSecurityPolicy, create_radarr_gateway
    from quality_relay.relay import Settings
    from conftest import Verdict
    from test_radarr_security import CALLER, BACKEND

    store = ServiceSettings(tmp_path / "settings.json")
    pol = ActionPolicy(store)
    settings = Settings(radarr.url, CALLER, BACKEND, tmp_path / "radarr.db")

    async def classify(_tmdb):
        return Verdict(14)

    app = create_radarr_gateway(settings, classify, RadarrSecurityPolicy(("/media/movies",)), action_policy=pol)
    h = {"X-Api-Key": CALLER}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gw") as client:
        # Default: GET status allowed, DELETE movie blocked
        assert (await client.get("/api/v3/system/status", headers=h)).status_code == 200
        assert (await client.delete("/api/v3/movie/42", headers=h)).status_code == 403

        # Live disable reads -> immediate 403
        store.update({"actions": {"radarr": {"reads": {"enabled": False}}}})
        assert (await client.get("/api/v3/system/status", headers=h)).status_code == 403

        # Live enable delete_movie -> forwards DELETE to backend (with Seerr query params)
        radarr.failure = lambda method, route, body: (
            (200, {"deleted": True}) if method == "DELETE" and route == "movie/42"
            else (201, {"id": 9, "label": "1 - tyler"}) if method == "POST" and route == "tag"
            else None
        )
        store.update({"actions": {"radarr": {"reads": {"enabled": True}, "delete_movie": {"enabled": True}}}})
        assert (await client.get("/api/v3/system/status", headers=h)).status_code == 200
        r = await client.delete("/api/v3/movie/42?deleteFiles=true&addImportExclusion=false", headers=h)
        assert r.status_code == 200 and r.json() == {"deleted": True}
        # Non-Seerr endpoints are ALWAYS blocked with no override
        assert (await client.get("/api/v3/config/host", headers=h)).status_code == 403
        assert (await client.post("/api/v3/command", headers=h, json={"name": "RescanMovie"})).status_code == 403
        # manage_tags defaults OFF, works when enabled
        assert (await client.post("/api/v3/tag", headers=h, json={"label": "1 - tyler"})).status_code == 403
        store.update({"actions": {"radarr": {"manage_tags": {"enabled": True}}}})
        r_tag = await client.post("/api/v3/tag", headers=h, json={"label": "1 - tyler"})
        assert r_tag.status_code == 201 and r_tag.json()["label"] == "1 - tyler"


async def test_admin_actions_endpoints_and_audit_decisions(tmp_path):
    from test_admin import _stub_runtime

    store = ServiceSettings(tmp_path / "settings.json")
    audit = AuditLog(tmp_path / "audit.db")
    audit.record("success", "movie", "POST", "radarr", "k", "tmdb:27205", 201,
                 title="Inception", tmdb_id=27205, rule_id="r1", rule_name="Good Director",
                 profile_submitted="1080p", profile_applied="2160p Quality", upgraded=True)
    audit.record("success", "series", "POST", "sonarr", "k", "tvdb:81189", 200,
                 title="Breaking Bad", tvdb_id=81189,
                 profile_submitted="HD-1080p", profile_applied="HD-1080p", upgraded=False)
    audit.record("success", "movie", "POST", "radarr", "k", "tmdb:603", 201,
                 title="The Matrix", tmdb_id=603)
    audit.record("denied", "/api/v3/movie/1", "DELETE", "radarr", "k", "DELETE blocked", 403)

    cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
    app = admin_mod.create_admin_app(_stub_runtime(tmp_path), cfg, audit, Notifier(SmtpSettings()),
                                     RulesStore(tmp_path / "rules.json"), settings_store=store)
    h = {"X-Relayarr-Admin-Key": "k" * 48}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        st = (await client.get("/api/status", headers=h)).json()
        assert st["activity_7d"]["total"] == 3
        assert st["activity_7d"]["upgraded"] == 1
        assert st["activity_7d"]["kept"] == 2
        assert st["activity_7d"]["blocked"] == 1

        rules = (await client.get("/api/rules?service=radarr", headers=h)).json()
        assert rules["stats"]["r1"]["hits"] == 1

        ev = (await client.get("/api/audit?kind=success&limit=5", headers=h)).json()["events"]
        by_title = {e["title"]: e for e in ev}
        assert by_title["Inception"]["upgraded"] is True
        assert by_title["Inception"]["rule_name"] == "Good Director"
        assert by_title["Inception"]["profile_applied"] == "2160p Quality"
        assert by_title["Breaking Bad"]["upgraded"] is False

        # Actions API
        r = await client.get("/api/actions?service=radarr", headers=h)
        assert r.status_code == 200
        del_row = next(x for x in r.json()["actions"] if x["id"] == "delete_movie")
        assert del_row["enabled"] is False

        r = await client.put("/api/actions/radarr", headers=h, json={"actions": {"delete_movie": {"enabled": True}}})
        assert r.status_code == 200 and r.json()["restart_required"] is False
        assert next(x for x in r.json()["actions"] if x["id"] == "delete_movie")["enabled"] is True

        # Reset
        r = await client.put("/api/actions/radarr", headers=h, json={"reset": True})
        assert r.status_code == 200
        assert next(x for x in r.json()["actions"] if x["id"] == "delete_movie")["enabled"] is False


async def test_audit_middleware_captures_arr_item_id_and_skips_allowed_delete(tmp_path):
    from starlette.responses import JSONResponse
    from quality_relay.audit import fingerprint

    audit = AuditLog(tmp_path / "audit.db")
    status_to_return = [403]

    async def inner(scope, receive, send):
        await JSONResponse({"ok": status_to_return[0] == 200}, status_code=status_to_return[0])(scope, receive, send)

    app = admin_mod.AuditMiddleware(inner, audit, None, {fingerprint("caller-1"): "radarr"})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.delete("/radarr/api/v3/movie/42", headers={"X-Api-Key": "caller-1"})
        assert r1.status_code == 403
        # Allowed DELETE (200) must NOT be logged as denied by middleware
        status_to_return[0] = 200
        r2 = await client.delete("/radarr/api/v3/movie/42", headers={"X-Api-Key": "caller-1"})
        assert r2.status_code == 200

    rows = audit.query(kind="denied")
    assert len(rows) == 1
    assert rows[0]["route"] == "/api/v3/movie/{id}"
    assert "movie #42" in rows[0]["reason"]


async def test_audit_list_enriches_blocked_delete_with_movie_title_and_poster(tmp_path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import dataclasses
    import json
    import threading
    from test_admin import _stub_runtime

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/api/v3/movie/42":
                body = json.dumps({"id": 42, "tmdbId": 550, "title": "Fight Club", "year": 1999}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/movie/550"):
                body = json.dumps({"id": 550, "title": "Fight Club", "poster_path": "/fight.jpg"}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404); self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        runtime = _stub_runtime(tmp_path)
        runtime = dataclasses.replace(
            runtime,
            radarr=dataclasses.replace(runtime.radarr, upstream_url=f"{base}/api/v3"),
            tmdb_base_url=base,
        )
        audit = AuditLog(tmp_path / "audit.db")
        # Both route-embedded ID and middleware reason-embedded ID should resolve (without Seerr configured)
        audit.record("denied", "/api/v3/movie/42", "DELETE", "radarr", "k", "DELETE blocked", 403)
        audit.record("denied", "/api/v3/movie/{id}", "DELETE", "radarr", "k", "DELETE blocked on movie #42 (status 403)", 403)

        cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
        app = admin_mod.create_admin_app(runtime, cfg, audit, Notifier(SmtpSettings()),
                                         RulesStore(tmp_path / "rules.json"))
        h = {"X-Relayarr-Admin-Key": "k" * 48}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            ev = (await client.get("/api/audit?kind=denied&limit=10", headers=h)).json()["events"]
        assert len(ev) == 2
        for row in ev:
            assert row["title"] == "Fight Club"
            assert row["tmdb_id"] == 550
            assert row["year"] == 1999
            assert row["arr_id"] == 42
            assert row["poster_url"] == "https://image.tmdb.org/t/p/w185/fight.jpg"
    finally:
        srv.shutdown()
