"""Tests for Wave 2 rules engine: keep_default, match=any, release_age_days, root_folder, draft preview."""
import datetime as dt
import httpx
import pytest

from quality_relay.rules import evaluate, radarr_context, sonarr_context, validate_rule


def test_keep_default_stops_lower_upgrade_rules():
    rules = [
        validate_rule({
            "name": "Exclude docs & shorts",
            "priority": 10,
            "match": "any",
            "conditions": [
                {"field": "genre", "op": "contains", "value": "Documentary"},
                {"field": "runtime", "op": "lt", "value": 60},
            ],
            "action": {"type": "keep_default"},
        }, "radarr"),
        validate_rule({
            "name": "Top IMDb",
            "priority": 20,
            "conditions": [{"field": "imdb_rating", "op": "gte", "value": 7.5}],
            "action": {"profile_id": 14, "profile_name": "2160p Efficient"},
        }, "radarr"),
    ]
    # Short film with 8.5 IMDb matches exclusion rule via OR and stops before Top IMDb
    ctx = radarr_context({
        "id": 1, "title": "Short Film", "release_date": "2024-01-01",
        "genres": [{"name": "Drama"}], "runtime": 35, "imdb_rating": 8.5,
    }, {"approved_4k_tmdb_ids": []})
    hit, trace = evaluate(ctx, rules, "radarr")
    assert hit is not None and hit["name"] == "Exclude docs & shorts"
    assert hit["action"]["type"] == "keep_default"
    assert len(trace) == 1 and trace[0]["match"] == "any"

    # Full-length drama with 8.5 IMDb misses exclusion and hits Top IMDb
    ctx2 = radarr_context({
        "id": 2, "title": "Feature", "release_date": "2024-01-01",
        "genres": [{"name": "Drama"}], "runtime": 120, "imdb_rating": 8.5,
    }, {"approved_4k_tmdb_ids": []})
    hit2, _ = evaluate(ctx2, rules, "radarr")
    assert hit2 is not None and hit2["name"] == "Top IMDb"


def test_relative_release_age_and_current_year():
    today = dt.datetime.now(dt.timezone.utc).date()
    recent = (today - dt.timedelta(days=30)).isoformat()
    old = (today - dt.timedelta(days=800)).isoformat()

    ctx_recent = radarr_context({"id": 10, "title": "New", "release_date": recent}, {"approved_4k_tmdb_ids": []})
    ctx_old = radarr_context({"id": 11, "title": "Old", "release_date": old}, {"approved_4k_tmdb_ids": []})
    assert 29 <= ctx_recent["release_age_days"] <= 31
    assert ctx_old["release_age_days"] >= 799
    assert ctx_old["is_current_year"] is False

    rule = validate_rule({
        "name": "Recent",
        "conditions": [{"field": "release_age_days", "op": "lte", "value": 180}],
        "action": {"profile_id": 14, "profile_name": "2160p Efficient"},
    }, "radarr")
    assert evaluate(ctx_recent, [rule], "radarr")[0] is not None
    assert evaluate(ctx_old, [rule], "radarr")[0] is None

    s_ctx = sonarr_context({"tvdbId": 1, "title": "Fresh Show", "year": today.year, "seasons": []}, (), 4)
    assert s_ctx["is_current_year"] is True


def test_root_folder_action_validation():
    ok = validate_rule({
        "name": "Anime root",
        "conditions": [{"field": "genre", "op": "contains", "value": "Animation"}],
        "action": {"type": "keep_default", "root_folder": "/media/anime"},
    }, "radarr")
    assert ok["action"]["root_folder"] == "/media/anime"

    with pytest.raises(ValueError):
        validate_rule({
            "name": "Bad root",
            "conditions": [{"field": "adult", "op": "is_true"}],
            "action": {"type": "keep_default", "root_folder": "../escape"},
        }, "radarr")


async def test_draft_rule_preview_endpoint(tmp_path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import dataclasses, json, threading
    from quality_relay import admin as admin_mod
    from quality_relay.audit import AuditLog
    from quality_relay.notify import Notifier, SmtpSettings
    from quality_relay.rules import RulesStore
    from test_admin import _stub_runtime

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/api/v3/series/lookup"):
                body = json.dumps([{"tvdbId": 81189, "title": "Breaking Bad", "year": 2008, "network": "AMC",
                                    "genres": ["Crime", "Drama"], "seasons": [{"seasonNumber": 1}]}]).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404); self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        runtime = _stub_runtime(tmp_path)
        sonarr_cfg = dataclasses.replace(runtime.sonarr, upstream_url=f"http://127.0.0.1:{srv.server_port}/api/v3")
        runtime = dataclasses.replace(runtime, sonarr=sonarr_cfg)
        cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
        app = admin_mod.create_admin_app(runtime, cfg, AuditLog(tmp_path / "audit.db"),
                                         Notifier(SmtpSettings()), RulesStore(tmp_path / "rules.json"))
        h = {"X-Relayarr-Admin-Key": "k" * 48}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post("/api/rules/preview", headers=h, json={
                "service": "sonarr",
                "tvdb_id": 81189,
                "draft_rule": {
                    "name": "Draft AMC Exclude",
                    "match": "any",
                    "conditions": [
                        {"field": "network", "op": "contains", "value": "AMC"},
                        {"field": "genre", "op": "contains", "value": "Documentary"},
                    ],
                    "action": {"type": "keep_default"},
                },
            })
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["rule_applied"] == "Draft AMC Exclude"
            assert body["final_profile"]["type"] == "keep_default"
            assert body["rules_trace"][0]["matched"] is True
            assert body["rules_trace"][0]["match"] == "any"
    finally:
        srv.shutdown()
