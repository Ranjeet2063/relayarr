"""Service settings store, runtime overrides, admin settings/search endpoints."""
import asyncio
import json
import os
import time

import httpx
import pytest

from quality_relay.settings_store import ServiceSettings
from test_admin import _stub_runtime
from test_gateway_runtime import configuration


def test_store_defaults_update_mask_and_clear(tmp_path):
    store = ServiceSettings(tmp_path / "settings.json")
    view = store.public_view({})
    assert view["services"]["radarr"]["key"]["set"] is False
    assert view["smtp"]["password_set"] is False
    assert not (tmp_path / "settings.json").exists()  # load never writes

    out = store.update({"services": {"radarr": {"url": "http://127.0.0.1:7777/api/v3",
                                                 "backend_key": "z" * 40}},
                        "smtp": {"host": "smtp.example.test", "port": 587, "from": "relayarr@example.test",
                                 "to": ["ops@example.test"], "password": "smtp-secret-pw"}})
    assert out["services"]["radarr"]["url"] == "http://127.0.0.1:7777/api/v3"
    masked = json.dumps(store.public_view({}))
    assert "z" * 40 not in masked and "smtp-secret-pw" not in masked  # public view never echoes secrets
    assert (tmp_path / "settings.json").exists()
    assert (tmp_path / "settings.json").stat().st_mode & 0o777 == 0o600

    # empty secret value keeps existing; null clears
    store.update({"services": {"radarr": {"backend_key": ""}}})
    assert store.data["services"]["radarr"]["backend_key"] == "z" * 40
    store.update({"services": {"radarr": {"backend_key": None, "url": None}}})
    assert store.data["services"]["radarr"]["backend_key"] == ""
    assert store.data["services"]["radarr"]["url"] == ""

    with pytest.raises(ValueError):
        store.update({"services": {"radarr": {"url": "http://example.com/api/v3"}}})
    with pytest.raises(ValueError):
        store.update({"services": {"nope": {"url": "http://127.0.0.1/api/v3"}}})
    with pytest.raises(ValueError):
        store.update({"smtp": {"port": 99999}})


def test_store_malformed_file_fails_closed(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text("{not json")
    with pytest.raises(ValueError, match="no valid backup"):
        ServiceSettings(p)


def test_store_corrupt_recovers_from_backup(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text("{not json")
    (tmp_path / "settings.json.bak").write_text(json.dumps(
        {"services": {"radarr": {"backend_key": "z" * 40}}}))
    store = ServiceSettings(p)
    assert store.load_error is True
    assert store.data["services"]["radarr"]["backend_key"] == "z" * 40


def test_store_missing_live_recovers_from_backup(tmp_path):
    p = tmp_path / "settings.json"
    (tmp_path / "settings.json.bak").write_text(json.dumps(
        {"services": {"radarr": {"backend_key": "z" * 40}}}))
    store = ServiceSettings(p)
    assert store.load_error is True
    assert store.data["services"]["radarr"]["backend_key"] == "z" * 40


def test_store_fresh_install_defaults(tmp_path):
    store = ServiceSettings(tmp_path / "settings.json")
    assert store.load_error is False
    assert store.data["services"]["radarr"]["backend_key"] == ""


def test_store_save_refreshes_backup(tmp_path):
    p = tmp_path / "settings.json"
    store = ServiceSettings(p)
    store.update({"smtp": {"host": "smtp.example.test"}})
    bak = json.loads((tmp_path / "settings.json.bak").read_text())
    assert bak["smtp"]["host"] == "smtp.example.test"
    assert json.loads(p.read_text()) == bak


def test_rules_store_recovers_backup_and_fails_closed(tmp_path):
    from quality_relay.rules import RulesStore
    p = tmp_path / "rules.json"
    store = RulesStore(p)
    assert store.all() == []  # never created: legitimate fresh-install empty set
    rule = {"id": "a", "service": "radarr", "name": "x", "enabled": True, "priority": 1,
            "conditions": [], "action": {"profile_id": 1, "profile_name": "HD"}}
    store.save([rule])
    assert json.loads((tmp_path / "rules.json.bak").read_text()) == [rule]
    p.write_text("{corrupt")
    recovered = RulesStore(p)
    assert recovered.get("radarr") == [rule]
    assert recovered.load_error is True
    (tmp_path / "rules.json.bak").unlink()
    p.write_text("{corrupt again")  # new mtime busts the recovered cache
    st = p.stat()
    os.utime(p, (st.st_atime, st.st_mtime + 10))
    with pytest.raises(ValueError, match="no valid backup"):
        recovered.get("radarr")
    p.unlink()
    assert RulesStore(p).all() == []  # both gone: back to fresh-install semantics


def test_session_epoch_is_applied_at_startup(tmp_path):
    import hashlib
    from quality_relay.admin import derive_session_secret
    from quality_relay.gateway_runtime import load_gateway_runtime

    env = configuration(tmp_path)
    key_path = tmp_path / "admin-key"
    key_path.write_text("k" * 48)
    key_path.chmod(0o600)
    env["RELAYARR_ADMIN_KEY_FILE"] = str(key_path)
    (tmp_path / "settings.json").write_text(json.dumps({"admin": {"session_epoch": 2}}))
    config = load_gateway_runtime(env)
    base = hashlib.sha256(("k" * 48).encode()).digest()
    assert config.admin.session_epoch == 2
    assert config.admin.session_secret_base == base
    assert config.admin.session_secret == derive_session_secret(base, 2)
    assert derive_session_secret(base, 0) == base


def test_runtime_settings_override_env(tmp_path):
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    (tmp_path / "settings.json").write_text(json.dumps({"services": {
        "radarr": {"url": "http://127.0.0.1:7777/api/v3", "backend_key": "z" * 40},
        "tmdb": {"api_key": "y" * 40, "base_url": "https://example.test/3"},
    }}))
    config = load_gateway_runtime(env)
    assert config.radarr.upstream_url == "http://127.0.0.1:7777/api/v3"
    assert config.radarr.backend_key == "z" * 40
    assert config.tmdb_key == "y" * 40
    assert config.tmdb_base_url == "https://example.test/3"
    assert config.service_settings is not None


def test_runtime_malformed_settings_fails_closed(tmp_path):
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    (tmp_path / "settings.json").write_text("{broken")
    with pytest.raises(ValueError, match="Invalid combined gateway configuration"):
        load_gateway_runtime(env)


def _settings_client(tmp_path, monkeypatch, cfg=None):
    from quality_relay import admin as admin_mod
    from quality_relay.audit import AuditLog
    from quality_relay.notify import Notifier, SmtpSettings
    from quality_relay.rules import RulesStore

    runtime = _stub_runtime(tmp_path)
    cfg = cfg or admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
    store = ServiceSettings(tmp_path / "settings.json")
    app = admin_mod.create_admin_app(runtime, cfg, AuditLog(tmp_path / "audit.db"),
                                     Notifier(SmtpSettings()), RulesStore(tmp_path / "rules.json"),
                                     settings_store=store)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test"), store


async def test_admin_settings_endpoints(tmp_path, monkeypatch):
    client, store = _settings_client(tmp_path, monkeypatch)
    h = {"X-Relayarr-Admin-Key": "k" * 48}
    async with client:
        r = await client.get("/api/settings")
        assert r.status_code == 401
        r = await client.get("/api/settings", headers=h)
        assert r.status_code == 200
        body = r.text
        assert "b" * 32 not in body and "d" * 32 not in body  # stub backend keys never echoed
        assert r.json()["services"]["radarr"]["key"]["set"] is True
        assert r.json()["restart_pending"] is False
        r = await client.get("/api/root-folders?service=radarr", headers=h)
        assert r.status_code == 200 and r.json() == {"folders": [], "partial": True}  # stub backend unreachable
        r = await client.get("/api/root-folders?service=tmdb", headers=h)
        assert r.status_code == 400

        r = await client.put("/api/settings", headers=h, json={
            "services": {"radarr": {"url": "http://127.0.0.1:7777/api/v3", "backend_key": "z" * 40}},
            "smtp": {"host": "smtp.example.test", "from": "relayarr@example.test",
                     "to": ["ops@example.test"], "password": "smtp-secret-pw"}})
        assert r.status_code == 200, r.text
        assert r.json()["restart_required"] is True
        assert "smtp-secret-pw" not in r.text
        assert store.data["services"]["radarr"]["backend_key"] == "z" * 40

        r = await client.put("/api/settings", headers=h, json={
            "services": {"radarr": {"url": "http://example.com/api/v3"}}})
        assert r.status_code == 400

        r = await client.post("/api/settings/test", headers=h, json={"service": "radarr"})
        assert r.status_code == 200 and r.json()["ok"] is False  # 127.0.0.1:1 unreachable

        r = await client.post("/api/settings/test", headers=h, json={"service": "nope"})
        assert r.status_code == 400

        # v2 sections surface in the masked view
        r = await client.get("/api/settings", headers=h)
        view = r.json()
        assert view["runtime_effective"]["sonarr_timeout"] == 15
        assert view["roots_effective"]["sonarr"] == ["/tv"]
        assert "sonarr_approved_profiles_effective" not in view and "seerr" not in view["services"]
        assert view["app"] == {"url": "", "url_override": False,
                               "detected_url": "http://test", "effective_url": "http://test"}
        r = await client.put("/api/settings", headers=h, json={"app": {"url": "https://relayarr.example.com/"}})
        assert r.status_code == 200, r.text
        app_view = r.json()["settings"]["app"]
        assert app_view["url_override"] is True
        assert app_view["effective_url"] == "https://relayarr.example.com"
        assert app_view["detected_url"] == "http://test"
        assert view["admin"]["password_set"] is False
        assert view["services"]["sonarr"]["caller_key"]["set"] is True
        r = await client.put("/api/settings", headers=h, json={"runtime": {"sonarr_timeout": 0}})
        assert r.status_code == 400
        r = await client.put("/api/settings", headers=h, json={"runtime": {"sonarr_timeout": 42}})
        assert r.status_code == 200, r.text
        assert store.data["runtime"] == {"sonarr_timeout": 42}
        # saved runtime overrides diverge from the running stub config -> restart pending
        assert r.json()["settings"]["restart_pending"] is True


async def test_admin_change_password(tmp_path, monkeypatch):
    from quality_relay import admin as admin_mod

    cfg = admin_mod.AdminConfig(admin_key="k" * 48, password_hash=admin_mod.hash_password("old-password"),
                                session_secret=b"s" * 32)
    client, store = _settings_client(tmp_path, monkeypatch, cfg=cfg)
    h = {"X-Relayarr-Admin-Key": "k" * 48}
    async with client:
        r = await client.post("/api/settings/password", headers=h,
                              json={"current_password": "wrong", "new_password": "new-password-123"})
        assert r.status_code == 401
        r = await client.post("/api/settings/password", headers=h,
                              json={"current_password": "old-password", "new_password": "short"})
        assert r.status_code == 400
        old_token = admin_mod.make_session_token(cfg.session_secret, "admin")
        r = await client.post("/api/settings/password", headers=h,
                              json={"current_password": "old-password", "new_password": "new-password-123"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["restart_required"] is False and body["sessions_reset"] is True
        stored = store.data["admin"]["password_hash"]
        assert admin_mod.verify_password("new-password-123", stored)
        assert stored not in r.text
        assert store.data["admin"]["session_epoch"] == 1
        assert cfg.session_secret == admin_mod.derive_session_secret(b"s" * 32, 1)
        assert admin_mod.verify_session_token(cfg.session_secret, old_token) is None
        assert admin_mod.verify_session_token(b"s" * 32, old_token) == "admin"
        # The response cookie is the new session, so this browser stays signed in.
        r = await client.get("/api/status")
        assert r.status_code == 200 and r.json()["principal"] == "admin"
        client.cookies.clear()
        r = await client.post("/api/auth/login", json={"password": "old-password"})
        assert r.status_code == 401
        r = await client.post("/api/auth/login", json={"password": "new-password-123"})
        assert r.status_code == 200
        reloaded = ServiceSettings(tmp_path / "settings.json")
        assert reloaded.data["admin"]["session_epoch"] == 1


def test_store_v2_validation(tmp_path):
    store = ServiceSettings(tmp_path / "settings.json")
    with pytest.raises(ValueError):
        store.update({"runtime": {"sonarr_timeout": 0}})
    with pytest.raises(ValueError):
        store.update({"runtime": {"sonarr_is4k": "yes"}})
    with pytest.raises(ValueError):
        store.update({"roots": {"radarr": ["relative/path"]}})
    with pytest.raises(ValueError):
        store.update({"services": {"seerr": {"url": "https://seerr.example.test"}}})
    with pytest.raises(ValueError):
        store.update({"admin": {"oidc_issuer": "http://auth.example.test"}})
    with pytest.raises(ValueError):
        store.update({"services": {"radarr": {"caller_key": "short"}}})
    store.update({"runtime": {"sonarr_timeout": 42}, "roots": {"radarr": ["/media/movies"]},
                  "admin": {"oidc_issuer": "https://auth.example.test/"}})
    assert store.data["runtime"]["sonarr_timeout"] == 42
    assert store.data["roots"]["radarr"] == ["/media/movies"]
    assert store.data["admin"]["oidc_issuer"] == "https://auth.example.test"


def test_seerr_settings_section(tmp_path):
    store = ServiceSettings(tmp_path / "settings.json")
    assert store.data["seerr"] == {"url": "", "api_key": ""}
    view = store.public_view({})["seerr"]
    assert view["configured"] is False and view["api_key"]["set"] is False
    out = store.update({"seerr": {"url": "https://seerr.lan:5055/seerr/",
                                  "api_key": "seerr-secret-key-0123456789"}})
    assert out["seerr"] == {"url": "https://seerr.lan:5055/seerr", "api_key": "seerr-secret-key-0123456789"}
    view = store.public_view({})["seerr"]
    assert view["configured"] is True and view["api_key"]["fp"]
    assert "seerr-secret-key" not in json.dumps(view)
    # LAN/IP endpoints are legitimate for a self-hosted Seerr
    out = store.update({"seerr": {"url": "http://192.168.1.50:5055"}})
    assert out["seerr"]["url"] == "http://192.168.1.50:5055"
    for bad in [{"url": "ftp://seerr.lan"}, {"url": "seerr.lan"}, {"url": "https://x y.lan"},
                {"url": "https://x.lan/?q=1"}, {"url": 42}, {"api_key": "short"}, {"bogus": 1},
                {"host": "seerr.lan"}, {"port": 5055}]:
        with pytest.raises(ValueError):
            store.update({"seerr": bad})
    # blank api_key keeps the saved key (write-only field UX); null clears it
    out = store.update({"seerr": {"api_key": ""}})
    assert out["seerr"]["api_key"] == "seerr-secret-key-0123456789"
    out = store.update({"seerr": {"url": None, "api_key": None}})
    assert out["seerr"] == {"url": "", "api_key": ""}
    assert store.public_view({})["seerr"]["configured"] is False
    # legacy decomposed connection (host/port/use_ssl/url_base) composes on load
    (tmp_path / "settings.json").write_text(json.dumps(
        {"seerr": {"host": "seerr.lan", "port": 5055, "use_ssl": False, "url_base": "/s", "api_key": "k" * 20}}))
    migrated = ServiceSettings(tmp_path / "settings.json")
    assert migrated.data["seerr"]["url"] == "http://seerr.lan:5055/s"
    assert migrated.data["seerr"]["api_key"] == "k" * 20


def test_oidc_provider_setting_validation(tmp_path):
    store = ServiceSettings(tmp_path / "settings.json")
    out = store.update({"admin": {"oidc_provider": "google", "oidc_issuer": "https://accounts.google.com"}})
    assert out["admin"]["oidc_provider"] == "google"
    with pytest.raises(ValueError):
        store.update({"admin": {"oidc_provider": "bogus-provider"}})
    out = store.update({"admin": {"oidc_provider": None}})
    assert "oidc_provider" not in out["admin"]


def test_app_url_setting(tmp_path):
    store = ServiceSettings(tmp_path / "settings.json")
    assert store.data["app"] == {"url": ""}
    assert store.public_view({})["app"] == {"url": "", "url_override": False}
    out = store.update({"app": {"url": "https://relayarr.example.com/"}})
    assert out["app"]["url"] == "https://relayarr.example.com"
    assert store.public_view({})["app"] == {"url": "https://relayarr.example.com", "url_override": True}
    # LAN/IP endpoints are legitimate self-host setups; plain http allowed here
    out = store.update({"app": {"url": "http://192.168.1.50:8788"}})
    assert out["app"]["url"] == "http://192.168.1.50:8788"
    # legacy "mcp" patch alias still works and writes the same app.url
    out = store.update({"mcp": {"url": "https://legacy.example.com"}})
    assert out["app"]["url"] == "https://legacy.example.com"
    for bad in ["ftp://example.com", "https://example.com?x=1", "https://user:pw@example.com",
                "example.com", "https://exa mple.com", 42]:
        with pytest.raises(ValueError):
            store.update({"app": {"url": bad}})
    with pytest.raises(ValueError):
        store.update({"app": {"bogus": "https://example.com"}})
    # empty/null clears back to auto-detect
    out = store.update({"app": {"url": ""}})
    assert out["app"]["url"] == ""
    store.update({"app": {"url": "https://relayarr.example.com"}})
    out = store.update({"app": {"url": None}})
    assert out["app"]["url"] == ""


def test_runtime_v2_overrides(tmp_path):
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    (tmp_path / "settings.json").write_text(json.dumps({
        "runtime": {"sonarr_timeout": 42, "sonarr_is4k": True},
        "roots": {"radarr": ["/media/movies-v2"]},
        "sonarr_approved_profiles": {"7": "HDv2"},
        "services": {"sonarr": {"caller_key": "z" * 40}},
    }))
    config = load_gateway_runtime(env)
    assert config.sonarr.request_timeout == 42
    assert not hasattr(config.sonarr, "is4k")  # legacy runtime keys in the file are ignored
    assert config.sonarr.caller_key == "z" * 40
    assert not hasattr(config.sonarr, "approved_profiles")
    assert config.radarr_policy.allowed_root_folders == ("/media/movies-v2",)
    assert not hasattr(config.radarr, "upgrade_profile_id")


async def test_admin_search_and_restart(tmp_path, monkeypatch):
    from quality_relay import admin as admin_mod
    client, store = _settings_client(tmp_path, monkeypatch)
    h = {"X-Relayarr-Admin-Key": "k" * 48}

    async def fake_person(runtime, q):
        return [{"id": 123, "name": "Jane Director", "detail": "Directing"}]

    monkeypatch.setattr(admin_mod, "search_person", fake_person)
    restarted = []
    monkeypatch.setattr(admin_mod, "_exec_restart", lambda: restarted.append(True))
    async with client:
        r = await client.get("/api/search/person?q=jan")
        assert r.status_code == 401
        r = await client.get("/api/search/person?q=jan", headers=h)
        assert r.status_code == 200
        assert r.json()["results"][0]["name"] == "Jane Director"
        r = await client.get("/api/search/person?q=j", headers=h)
        assert r.json()["results"] == []
        r = await client.post("/api/system/restart", headers=h)
        assert r.status_code == 200 and r.json()["restarting"] is True
        for _ in range(30):
            if restarted:
                break
            await asyncio.sleep(0.1)
        assert restarted == [True]


async def test_settings_put_blocks_session_epoch_and_tracks_oidc_provider_restart(tmp_path, monkeypatch):
    client, _store = _settings_client(tmp_path, monkeypatch)
    h = {"X-Relayarr-Admin-Key": "k" * 48}
    async with client:
        r = await client.put("/api/settings", headers=h, json={"admin": {"session_epoch": 5}})
        assert r.status_code == 400
        # Live-applied app URL does not require restart
        r = await client.put("/api/settings", headers=h, json={"app": {"url": "https://relayarr.example.com"}})
        assert r.status_code == 200 and r.json()["restart_required"] is False
        # Changing OIDC provider does require restart
        r = await client.put("/api/settings", headers=h, json={"admin": {"oidc_provider": "authentik"}})
        assert r.status_code == 200
        assert r.json()["restart_required"] is True
        assert r.json()["settings"]["restart_pending"] is True
