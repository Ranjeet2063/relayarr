"""Admin API, rules engine, audit and SMTP notify tests."""
import asyncio
import hashlib
import json
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from test_sonarr import rig  # noqa: F401  (fixture reused from test_sonarr)

from quality_relay import admin as admin_mod
from quality_relay.audit import AuditLog, fingerprint
from quality_relay.notify import Notifier, SmtpSettings
from quality_relay.rules import RulesStore, evaluate, radarr_context, validate_rule, validate_rules


# ---------- passwords / sessions ----------

def test_password_hash_and_session_roundtrip():
    stored = admin_mod.hash_password("correct horse battery staple")
    assert stored.startswith("scrypt.")
    assert admin_mod.verify_password("correct horse battery staple", stored)
    assert not admin_mod.verify_password("wrong", stored)
    secret = b"s" * 32
    token = admin_mod.make_session_token(secret, "operator")
    assert admin_mod.verify_session_token(secret, token) == "operator"
    assert admin_mod.verify_session_token(b"x" * 32, token) is None
    expired = admin_mod.make_session_token(secret, "operator", ttl=-10)
    assert admin_mod.verify_session_token(secret, expired) is None
    tampered = token[:-3] + ("AAA" if not token.endswith("AAA") else "BBB")
    assert admin_mod.verify_session_token(secret, tampered) is None


# ---------- rules engine ----------

def test_rules_validate_and_evaluate_priority_and_trace():
    rules = validate_rules([
        {"name": "blockbuster", "priority": 10,
         "conditions": [{"field": "rating", "op": "gte", "value": 8.0}, {"field": "votes", "op": "gte", "value": 10000}],
         "action": {"profile_id": 14, "profile_name": "2160p Efficient"}},
        {"name": "nolan", "priority": 20,
         "conditions": [{"field": "director", "op": "contains", "value": "Christopher Nolan"}],
         "action": {"profile_id": 14, "profile_name": "2160p Efficient"}},
        {"name": "disabled-rule", "enabled": False, "priority": 1,
         "conditions": [{"field": "rating", "op": "gte", "value": 1}],
         "action": {"profile_id": 14, "profile_name": "2160p Efficient"}},
    ], "radarr", {9, 14})
    ctx = {"rating": 8.5, "votes": 20000, "director": ["Someone Else"]}
    hit, trace = evaluate(ctx, rules, "radarr")
    assert hit is not None and hit["name"] == "blockbuster"
    assert trace[0]["skipped"] is True  # disabled sorted first by priority
    assert trace[1]["matched"] is True

    hit2, trace2 = evaluate({"rating": 5.0, "votes": 10, "director": ["Christopher Nolan"]}, rules, "radarr")
    assert hit2["name"] == "nolan"
    assert trace2[1]["checks"][0]["pass"] is False  # rating condition failed

    hit3, _ = evaluate({"rating": 5.0}, rules, "radarr")
    assert hit3 is None  # missing fields never match


def test_rules_validation_errors():
    with pytest.raises(ValueError):
        validate_rule({"name": "x", "conditions": [{"field": "nope", "op": "eq", "value": 1}],
                       "action": {"profile_id": 9, "profile_name": "p"}}, "radarr")
    with pytest.raises(ValueError):
        validate_rule({"name": "x", "conditions": [{"field": "rating", "op": "contains", "value": 1}],
                       "action": {"profile_id": 9, "profile_name": "p"}}, "radarr")
    with pytest.raises(ValueError):
        validate_rule({"name": "x", "conditions": [{"field": "genre", "op": "contains", "value": "Drama"}],
                       "action": {"profile_id": 99, "profile_name": "p"}}, "radarr", {9, 14})
    # sonarr schema sanity
    ok = validate_rule({"name": "anime", "conditions": [{"field": "genre", "op": "contains", "value": "Animation"}],
                        "action": {"profile_id": 8, "profile_name": "1080p Compact"}}, "sonarr", {8, 9})
    assert ok["service"] == "sonarr"


def test_rules_store_roundtrip_and_radarr_context():
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        store = RulesStore(Path(td) / "rules.json")
        assert store.get("radarr") == []
        store.save([{"id": "r1", "service": "radarr", "name": "x", "enabled": True, "priority": 5,
                     "conditions": [{"field": "year", "op": "gte", "value": 2020}],
                     "action": {"profile_id": 14, "profile_name": "2160p Efficient"}}])
        assert store.get("radarr")[0]["id"] == "r1"
        assert store.get("sonarr") == []
    metadata = {
        "id": 42, "title": "Example", "release_date": "2024-05-01", "vote_average": 8.1, "vote_count": 5000,
        "runtime": 120, "adult": False, "genres": [{"name": "Drama"}, {"name": "Action"}],
        "production_companies": [{"id": 420, "name": "Marvel Studios"}],
        "belongs_to_collection": {"id": 86311},
        "credits": {"crew": [{"job": "Director", "name": "Jane Director"}], "cast": [{"name": "Lead Actor"}]},
    }
    ctx = radarr_context(metadata, {"approved_4k_tmdb_ids": [42]})
    assert ctx["year"] == 2024 and ctx["genre"] == ["Drama", "Action"]
    assert ctx["studio_id"] == [420] and ctx["collection_id"] == 86311
    assert ctx["director"] == ["Jane Director"] and ctx["cast"] == ["Lead Actor"]
    assert ctx["in_approved_snapshot"] is True


def test_rules_multi_value_ops():
    any_rule = validate_rule({"name": "star-power", "priority": 5,
        "conditions": [{"field": "cast", "op": "contains_any", "value": ["Tom Cruise", "Timothee Chalamet"]}],
        "action": {"profile_id": 14, "profile_name": "2160p Efficient"}}, "radarr", {9, 14})
    all_rule = validate_rule({"name": "both-stars", "priority": 6,
        "conditions": [{"field": "cast", "op": "contains_all", "value": ["Tom Cruise", "Timothee Chalamet"]}],
        "action": {"profile_id": 14, "profile_name": "2160p Efficient"}}, "radarr", {9, 14})
    ctx = {"cast": ["Tom Cruise", "Someone Else"]}
    hit, trace = evaluate(ctx, [any_rule], "radarr")
    assert hit is not None and trace[0]["checks"][0]["pass"] is True
    hit2, _ = evaluate(ctx, [all_rule], "radarr")
    assert hit2 is None  # Chalamet missing -> contains_all fails
    hit3, _ = evaluate({"cast": ["Timothee Chalamet", "Tom Cruise"]}, [all_rule], "radarr")
    assert hit3 is not None
    with pytest.raises(ValueError):
        validate_rule({"name": "bad", "conditions": [{"field": "cast", "op": "contains_any", "value": "Tom Cruise"}],
                       "action": {"profile_id": 14, "profile_name": "2160p Efficient"}}, "radarr")
    with pytest.raises(ValueError):
        validate_rule({"name": "bad2", "conditions": [{"field": "cast", "op": "contains_any", "value": []}],
                       "action": {"profile_id": 14, "profile_name": "2160p Efficient"}}, "radarr")
    with pytest.raises(ValueError):
        validate_rule({"name": "bad3", "conditions": [{"field": "studio_id", "op": "contains_any", "value": ["x"]}],
                       "action": {"profile_id": 14, "profile_name": "2160p Efficient"}}, "radarr")


def test_rules_in_list_on_int_and_str_fields():
    # Regression: in_list on scalar int/str fields was schema-allowed and
    # evaluated correctly, but the scalar type check rejected list values
    # before the in_list handling ran, so such rules could never be saved.
    by_id = validate_rule({"name": "held", "priority": 5,
        "conditions": [{"field": "tmdb_id", "op": "in_list", "value": [5255, 20455]}],
        "action": {"profile_id": 9, "profile_name": "1080p Efficient"}}, "radarr")
    hit, _ = evaluate({"tmdb_id": 20455}, [by_id], "radarr")
    assert hit is not None
    hit, _ = evaluate({"tmdb_id": 999}, [by_id], "radarr")
    assert hit is None
    by_lang = validate_rule({"name": "langs",
        "conditions": [{"field": "original_language", "op": "in_list", "value": ["ja", "ko"]}],
        "action": {"profile_id": 9, "profile_name": "1080p Efficient"}}, "radarr")
    hit, _ = evaluate({"original_language": "ja"}, [by_lang], "radarr")
    assert hit is not None
    with pytest.raises(ValueError):
        validate_rule({"name": "bad", "conditions": [{"field": "tmdb_id", "op": "in_list", "value": ["x"]}],
                       "action": {"profile_id": 9, "profile_name": "1080p Efficient"}}, "radarr")
    with pytest.raises(ValueError):
        validate_rule({"name": "bad2", "conditions": [{"field": "tmdb_id", "op": "in_list", "value": []}],
                       "action": {"profile_id": 9, "profile_name": "1080p Efficient"}}, "radarr")


# ---------- audit / notify ----------

def test_audit_records_fingerprint_only(tmp_path):
    log = AuditLog(tmp_path / "audit.db")
    log.record("denied", "/command", "DELETE", "unknown", "super-secret-key-value", "status 403", 403)
    rows = log.query()
    assert len(rows) == 1
    assert rows[0]["key_fp"] == fingerprint("super-secret-key-value")
    assert "super-secret-key-value" not in json.dumps(rows)
    assert log.counts() == {"denied": 1}


async def test_notifier_smtp_and_throttle(monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            sent.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self):
            sent.append(("starttls",))

        def login(self, user, pw):
            sent.append(("login", user))

        def send_message(self, msg):
            sent.append(("send", msg["Subject"], msg["To"]))

    monkeypatch.setattr("quality_relay.notify.smtplib.SMTP", FakeSMTP)
    notifier = Notifier(SmtpSettings(host="smtp.example.test", port=587, username="relayarr",
                                     password="pw", from_addr="relayarr@example.test",
                                     to_addrs=("ops@example.test",), use_tls=True), throttle_seconds=300)
    assert await notifier.notify("denied", "Relayarr denied DELETE /x", "body") is True
    assert await notifier.notify("denied", "Relayarr denied DELETE /x", "body") is False  # throttled
    assert await notifier.notify("denied", "Relayarr denied DELETE /y", "body") is True
    await asyncio.sleep(0.3)
    kinds = [s[0] for s in sent]
    assert kinds.count("send") == 2 and "login" in kinds
    ok, err = await notifier.send_test()
    assert ok and err == ""


# ---------- metadata rules override ----------

async def test_metadata_rules_override_and_fail_closed(tmp_path, monkeypatch):
    from quality_relay.metadata import MetadataClassifier
    from quality_relay.policy import load_policy

    policy_path = Path(__file__).parents[1] / "config" / "policy.json"
    base = {
        "id": 999001, "title": "Synthetic", "adult": False, "runtime": 100,
        "genres": [{"id": 18, "name": "Drama"}], "vote_average": 9.0, "vote_count": 99999,
        "release_date": "2024-01-01", "production_companies": [], "belongs_to_collection": None,
        "credits": {"crew": [], "cast": []}, "original_language": "en", "popularity": 10.0,
    }
    classifier = MetadataClassifier(policy_path, "http://127.0.0.1/api/v3", "b" * 32, "t" * 32)

    async def fake_fetch(tmdb_id):
        return dict(base)

    monkeypatch.setattr(classifier, "fetch_metadata", fake_fetch)
    # baseline policy: high audience scores -> 4k profile 14 already; use votes rule to 9 to prove override direction
    classifier.rules_provider = lambda: [{
        "id": "r-9", "service": "radarr", "name": "force1080", "enabled": True, "priority": 1,
        "conditions": [{"field": "rating", "op": "gte", "value": 8.0}],
        "action": {"profile_id": 9, "profile_name": "1080p Efficient"}}]
    decision = await classifier(999001)
    assert decision.profile_id == 9 and decision.reasons[0].startswith("rule:")

    # no rule matches (below the rating threshold) -> no decision, caller keeps submitted profile
    async def fake_fetch_bad(tmdb_id):
        bad = dict(base); bad.pop("genres"); bad["vote_average"] = 5.0
        return bad

    monkeypatch.setattr(classifier, "fetch_metadata", fake_fetch_bad)
    decision2 = await classifier(999001)
    assert decision2.profile_id is None


# ---------- admin API ----------

def _stub_runtime(tmp_path):
    from quality_relay.relay import Settings as RadarrSettings
    from quality_relay.sonarr import SonarrSettings
    from quality_relay.tautulli import TautulliSettings
    from quality_relay.gateway_runtime import GatewayRuntime
    from quality_relay.radarr_security import RadarrSecurityPolicy

    radarr = RadarrSettings("http://127.0.0.1:1/api/v3", "a" * 32, "b" * 32, tmp_path / "radarr.db")
    sonarr = SonarrSettings("http://127.0.0.1:1/api/v3", "c" * 32, "d" * 32, tmp_path / "sonarr.db",
                            ("/tv",))
    tautulli = TautulliSettings("http://127.0.0.1:1/api/v2", "f" * 32, "g" * 32)
    return GatewayRuntime(radarr, RadarrSecurityPolicy(("/media/movies",)),
                          Path(__file__).parents[1] / "config" / "policy.json", "t" * 32,
                          sonarr, tautulli)


def _admin_client(tmp_path, cfg, audit=None, notifier=None, store=None):
    runtime = _stub_runtime(tmp_path)
    audit = audit or AuditLog(tmp_path / "audit.db")
    notifier = notifier or Notifier(SmtpSettings())
    store = store or RulesStore(tmp_path / "rules.json")
    app = admin_mod.create_admin_app(runtime, cfg, audit, notifier, store)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def test_admin_auth_key_and_password_and_jwt(tmp_path):
    cfg = admin_mod.AdminConfig(admin_key="k" * 48, password_hash=admin_mod.hash_password("pw123"),
                                session_secret=b"s" * 32)
    async with _admin_client(tmp_path, cfg) as client:
        r = await client.get("/api/status")
        assert r.status_code == 401
        r = await client.get("/api/status", headers={"X-Relayarr-Admin-Key": "k" * 48})
        assert r.status_code == 200 and r.json()["principal"] == "admin-key"
        r = await client.post("/api/auth/login", json={"password": "wrong"})
        assert r.status_code == 401
        r = await client.post("/api/auth/login", json={"password": "pw123"})
        assert r.status_code == 200
        r = await client.get("/api/status")
        assert r.status_code == 200 and r.json()["principal"] == "admin"

    # JWT via Pocket-ID-style issuer with a generated RSA key
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    import jwt as pyjwt

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()
    cfg2 = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32,
                                 oidc_issuer="https://auth.example.test", oidc_audience="relayarr-admin",
                                 oidc_client_id="relayarr-ui")
    pub = key.public_key()
    cfg2._jwks_client = SimpleNamespace(get_signing_key_from_jwt=lambda tok: SimpleNamespace(key=pub))
    token = pyjwt.encode({"sub": "user-1", "preferred_username": "alice", "aud": "relayarr-admin",
                          "iss": "https://auth.example.test", "exp": int(time.time()) + 600},
                         priv_pem, algorithm="RS256")
    async with _admin_client(tmp_path, cfg2) as client:
        r = await client.get("/api/status", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200 and r.json()["principal"] == "alice"
        r = await client.get("/api/status", headers={"Authorization": "Bearer garbage"})
        assert r.status_code == 401
        foreign = pyjwt.encode({"sub": "user-1", "preferred_username": "alice", "aud": "relayarr-admin",
                                "iss": "https://auth.example.test", "exp": int(time.time()) + 600,
                                "azp": "other-app"}, priv_pem, algorithm="RS256")
        named = pyjwt.encode({"sub": "user-1", "preferred_username": "alice", "aud": "relayarr-admin",
                              "iss": "https://auth.example.test", "exp": int(time.time()) + 600,
                              "azp": "relayarr-ui"}, priv_pem, algorithm="RS256")
        r = await client.get("/api/status", headers={"Authorization": f"Bearer {foreign}"})
        assert r.status_code == 401
        r = await client.get("/api/status", headers={"Authorization": f"Bearer {named}"})
        assert r.status_code == 200 and r.json()["principal"] == "alice"


async def test_login_rate_limit(tmp_path):
    cfg = admin_mod.AdminConfig(admin_key="k" * 48, password_hash=admin_mod.hash_password("pw123"),
                                session_secret=b"s" * 32)
    headers = {"X-Forwarded-For": "203.0.113.44"}
    async with _admin_client(tmp_path, cfg) as client:
        for _ in range(8):
            r = await client.post("/api/auth/login", headers=headers, json={"password": "wrong"})
            assert r.status_code == 401
        r = await client.post("/api/auth/login", headers=headers, json={"password": "pw123"})
        assert r.status_code == 429
        assert "Retry-After" in r.headers
        other = {"X-Forwarded-For": "203.0.113.45"}
        r = await client.post("/api/auth/login", headers=other, json={"password": "pw123"})
        assert r.status_code == 200


async def test_oidc_discovery_refreshes_after_an_hour(tmp_path, monkeypatch):
    cfg = admin_mod.AdminConfig(oidc_issuer="https://auth.example.test", oidc_audience="relayarr-admin",
                                oidc_client_id="relayarr-ui")
    cfg._jwks_client = object()
    cfg._discovery_at = time.time() - 4000
    fetched = []

    class _Resp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"jwks_uri": "https://auth.example.test/jwks"}

    class _Client:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url):
            fetched.append(url)
            return _Resp()

    monkeypatch.setattr(admin_mod.httpx, "AsyncClient", _Client)
    await cfg._ensure_jwks()
    assert fetched == ["https://auth.example.test/.well-known/openid-configuration"]
    assert cfg._discovery_at > time.time() - 5


async def test_admin_rules_crud_and_preview_validation(tmp_path):
    cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
    store = RulesStore(tmp_path / "rules.json")
    async with _admin_client(tmp_path, cfg, store=store) as client:
        h = {"X-Relayarr-Admin-Key": "k" * 48}
        r = await client.post("/api/rules", headers=h, json={
            "service": "radarr", "name": "early-4k",
            "conditions": [{"field": "year", "op": "gte", "value": 2020}],
            "action": {"profile_id": 14, "profile_name": "2160p Efficient"}})
        assert r.status_code == 201, r.text
        rid = r.json()["rule"]["id"]
        r = await client.get("/api/rules?service=radarr", headers=h)
        assert len(r.json()["rules"]) == 1
        r = await client.post("/api/rules/preview", headers=h, json={"service": "radarr"})
        assert r.status_code == 400
        # update in place via PUT by id
        r = await client.put(f"/api/rules/{rid}", headers=h, json={
            "service": "radarr", "name": "early-4k-renamed", "priority": 5, "enabled": False,
            "conditions": [{"field": "cast", "op": "contains_any", "value": ["Tom Cruise", "Timothee Chalamet"]}],
            "action": {"profile_id": 14, "profile_name": "2160p Efficient"}})
        assert r.status_code == 200, r.text
        updated = r.json()["rule"]
        assert updated["id"] == rid and updated["name"] == "early-4k-renamed" and updated["enabled"] is False
        assert updated["conditions"][0]["op"] == "contains_any"
        r = await client.put("/api/rules/nonexistent-id", headers=h, json={
            "service": "radarr", "name": "x",
            "conditions": [{"field": "year", "op": "gte", "value": 2020}],
            "action": {"profile_id": 14, "profile_name": "2160p Efficient"}})
        assert r.status_code == 404
        r = await client.put(f"/api/rules/{rid}", headers=h, json={
            "service": "sonarr", "name": "wrong-service",
            "conditions": [{"field": "year", "op": "gte", "value": 2020}],
            "action": {"profile_id": 14, "profile_name": "2160p Efficient"}})
        assert r.status_code == 400
        r = await client.delete(f"/api/rules/{rid}", headers=h)
        assert r.status_code == 200
        r = await client.get("/api/rules?service=radarr", headers=h)
        assert r.json()["rules"] == []
        r = await client.get("/api/setup-check", headers=h)
        assert r.status_code == 200 and "checks" in r.json() and "checked_at" in r.json()
        groups = {c["name"]: c.get("group") for c in r.json()["checks"]}
        assert groups["radarr backend online"] == groups["radarr api key"] == "radarr"
        assert groups["sonarr backend online"] == groups["sonarr api key"] == "sonarr"
        assert groups["tautulli backend online"] == groups["tautulli api key"] == "tautulli"
        assert groups["seerr backend online"] == groups["seerr api key"] == "seerr"
        assert groups["tmdb backend online"] == groups["tmdb api key"] == "tmdb"
        assert groups["rules file valid"] == "gateway"
        for gone in ("radarr policy loaded", "no blocked sonarr jobs", "radarr tags readable",
                     "sonarr tags readable", "radarr profiles readable", "tmdb key"):
            assert gone not in groups
        assert groups["settings file valid"] == groups["audit log readable"] == "gateway"


async def test_api_keys_lifecycle(tmp_path):
    import hashlib
    from quality_relay.api_keys import ApiKeyStore
    cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32,
                                api_key_store=ApiKeyStore(tmp_path / "api-keys.json"))
    h = {"X-Relayarr-Admin-Key": "k" * 48}
    async with _admin_client(tmp_path, cfg) as client:
        # create read-only key; plaintext returned once
        r = await client.post("/api/api-keys", headers=h, json={"name": "agy", "access": "read"})
        assert r.status_code == 201, r.text
        read_key = r.json()["key"]
        read_id = r.json()["id"]
        assert read_key.startswith("rly_")
        # list is masked (no plaintext, no full hash)
        r = await client.get("/api/api-keys", headers=h)
        assert read_key not in r.text
        assert hashlib.sha256(read_key.encode()).hexdigest() not in r.text
        assert r.json()["keys"][0]["fingerprint"] == hashlib.sha256(read_key.encode()).hexdigest()[:16]
        # read key: GET works (header + bearer), writes are 403
        r = await client.get("/api/status", headers={"X-Relayarr-Admin-Key": read_key})
        assert r.status_code == 200 and r.json()["principal"] == "apikey-read:agy"
        r = await client.get("/api/status", headers={"Authorization": f"Bearer {read_key}"})
        assert r.status_code == 200
        r = await client.put("/api/settings", headers={"X-Relayarr-Admin-Key": read_key}, json={"runtime": {"sonarr_timeout": 9}})
        assert r.status_code == 403
        # read key cannot roll itself (write endpoint)
        r = await client.post("/api/api-keys/current/rotate", headers={"X-Relayarr-Admin-Key": read_key}, json={})
        assert r.status_code == 403
        # verify endpoint (MCP server internal): valid + invalid presented keys
        r = await client.post("/api/auth/apikey-verify", headers=h, json={"key": read_key})
        assert r.json() == {"valid": True, "principal": "apikey-read:agy", "access": "read", "id": read_id, "name": "agy"}
        r = await client.post("/api/auth/apikey-verify", headers=h, json={"key": "rly_wrong"})
        assert r.json() == {"valid": False}
        # full key: current + self-rotation kills the old key instantly
        r = await client.post("/api/api-keys", headers=h, json={"name": "bootstrap", "access": "full"})
        full_key, full_id = r.json()["key"], r.json()["id"]
        r = await client.get("/api/api-keys/current", headers={"X-Relayarr-Admin-Key": full_key})
        assert r.status_code == 200 and r.json()["id"] == full_id
        r = await client.post("/api/api-keys/current/rotate", headers={"X-Relayarr-Admin-Key": full_key}, json={})
        assert r.status_code == 200, r.text
        rolled = r.json()["key"]
        assert rolled != full_key
        r = await client.get("/api/status", headers={"X-Relayarr-Admin-Key": full_key})
        assert r.status_code == 401
        r = await client.get("/api/status", headers={"X-Relayarr-Admin-Key": rolled})
        assert r.status_code == 200 and r.json()["principal"] == "apikey:bootstrap"
        # self-roll naming its own key in the body also works (MCP HTTP path)
        r = await client.post("/api/api-keys", headers=h, json={"name": "selfnamed", "access": "full"})
        selfkey, selfid = r.json()["key"], r.json()["id"]
        r = await client.post("/api/api-keys/rotate-current", headers={"X-Relayarr-Admin-Key": selfkey}, json={"key": selfkey})
        assert r.status_code == 200, r.text
        r = await client.get("/api/status", headers={"X-Relayarr-Admin-Key": selfkey})
        assert r.status_code == 401
        # alias route used by the MCP client (rotate-current) works too
        r = await client.post("/api/api-keys/rotate-current", headers=h, json={"key": rolled})
        assert r.status_code == 200, r.text
        rolled = r.json()["key"]
        r = await client.get("/api/status", headers={"X-Relayarr-Admin-Key": rolled})
        assert r.status_code == 200
        # 405s are JSON, not plain text
        r = await client.patch("/api/api-keys", headers=h, json={})
        assert r.status_code == 405 and r.json()["error"] == "Method Not Allowed"
        # rotate by id (master) + revoke (master)
        r = await client.post(f"/api/api-keys/{full_id}/rotate", headers=h, json={})
        assert r.status_code == 200 and r.json()["key"] != rolled
        rolled2 = r.json()["key"]
        r = await client.delete(f"/api/api-keys/{full_id}", headers=h)
        assert r.status_code == 200
        r = await client.get("/api/status", headers={"X-Relayarr-Admin-Key": rolled2})
        assert r.status_code == 401
        # validation
        r = await client.post("/api/api-keys", headers=h, json={"name": "", "access": "full"})
        assert r.status_code == 400
        r = await client.post("/api/api-keys", headers=h, json={"name": "x", "access": "owner"})
        assert r.status_code == 400


async def test_seerr_servers_and_auto_configure(tmp_path):
    """Fixture Seerr: existing-different Radarr entry blocks creation (no
    second default), a matching Sonarr entry is promoted, a Relayarr-pointing
    Tautulli entry with wrong urlBase/key is repaired, and empty servers are
    created as default."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from quality_relay.rules import RulesStore as _RS
    from quality_relay.settings_store import ServiceSettings

    state = {
        "radarr": [{"id": 5, "name": "Existing", "hostname": "old.example", "port": 7878,
                    "useSsl": False, "urlBase": "", "apiKey": "oldkey-oldkey-oldkey-01",
                    "activeProfileId": 1, "activeProfileName": "HD", "activeDirectory": "/movies",
                    "tags": [], "is4k": False, "isDefault": True, "minimumAvailability": "released"}],
        "sonarr": [{"id": 3, "name": "Relayarr", "hostname": "relayarr.test", "port": 80,
                    "useSsl": False, "urlBase": "/sonarr", "apiKey": "c" * 32,
                    "activeProfileId": 1, "activeProfileName": "HD", "activeDirectory": "/tv",
                    "tags": [], "is4k": False, "isDefault": False, "seriesType": "standard",
                    "animeSeriesType": "standard", "enableSeasonFolders": True, "monitorNewItems": "none"}],
        # Tautulli already aimed at Relayarr (relayarr.test:80) but with an empty
        # urlBase and a wrong key — the near-match the repair path must fix.
        "tautulli": {"hostname": "relayarr.test", "port": 80, "useSsl": False,
                     "urlBase": "", "apiKey": "z" * 32},
        "creates": [], "puts": [],
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _csrf_ok(self):
            # Real Seerr (csurf) rejects writes without the primed token header.
            return self.headers.get("x-xsrf-token") == "tok123"

        def do_GET(self):
            if self.path == "/api/v1/settings/public":
                raw = json.dumps({"initialized": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", "_csrf=secretcookie; Path=/; HttpOnly")
                self.send_header("Set-Cookie", "XSRF-TOKEN=tok123; Path=/")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path == "/api/v1/settings/radarr":
                return self._reply(200, state["radarr"])
            if self.path == "/api/v1/settings/sonarr":
                return self._reply(200, state["sonarr"])
            if self.path == "/api/v1/settings/tautulli":
                return self._reply(200, state["tautulli"])
            return self._reply(404, {})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            if not self._csrf_ok():
                return self._reply(403, {"message": "invalid csrf token"})
            if self.path == "/api/v1/settings/radarr/test":
                return self._reply(200, {"profiles": [{"id": 7, "name": "HD-1080p"}],
                                         "rootFolders": [{"id": 1, "path": "/movies"}], "tags": [], "urlBase": ""})
            if self.path == "/api/v1/settings/sonarr/test":
                return self._reply(200, {"profiles": [{"id": 2, "name": "HD"}],
                                         "rootFolders": [{"id": 1, "path": "/tv"}], "tags": [], "urlBase": ""})
            if self.path == "/api/v1/settings/radarr":
                state["creates"].append(("radarr", body))
                state["radarr"].append({**body, "id": 99})
                return self._reply(201, {**body, "id": 99})
            if self.path == "/api/v1/settings/sonarr":
                state["creates"].append(("sonarr", body))
                state["sonarr"].append({**body, "id": 98})
                return self._reply(201, {**body, "id": 98})
            if self.path == "/api/v1/settings/tautulli":
                state["tautulli"].update(body)
                return self._reply(200, state["tautulli"])
            return self._reply(404, {})

        def do_PUT(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            if not self._csrf_ok():
                return self._reply(403, {"message": "invalid csrf token"})
            for kind in ("radarr", "sonarr"):
                if self.path.startswith(f"/api/v1/settings/{kind}/"):
                    state["puts"].append((kind, body))
                    entry_id = int(self.path.rsplit("/", 1)[1])
                    for i, e in enumerate(state[kind]):
                        if e.get("id") == entry_id:
                            state[kind][i] = {**e, **body, "id": entry_id}
                            return self._reply(200, state[kind][i])
                    return self._reply(404, {})
            return self._reply(404, {})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        store = ServiceSettings(tmp_path / "settings.json")
        store.update({
            "app": {"url": "http://relayarr.test"},
            "seerr": {"url": f"http://127.0.0.1:{server.server_port}",
                      "api_key": "seerr-secret-key-0123456789"},
        })
        runtime = _stub_runtime(tmp_path)
        cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
        app = admin_mod.create_admin_app(runtime, cfg, AuditLog(tmp_path / "audit.db"),
                                         Notifier(SmtpSettings()), _RS(tmp_path / "rules.json"),
                                         settings_store=store)
        h = {"X-Relayarr-Admin-Key": "k" * 48}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r = await client.get("/api/seerr/servers", headers=h)
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["configured"] is True
            assert body["services"]["radarr"]["entries"][0]["matches"] is False
            assert body["services"]["sonarr"]["entries"][0]["matches"] is True
            tautulli_entry = body["services"]["tautulli"]["entry"]
            assert tautulli_entry["matches"] is False
            assert tautulli_entry["pointsAtRelayarr"] is True  # host right, urlBase/key wrong
            r = await client.post("/api/settings/test", headers=h, json={"service": "seerr"})
            assert r.status_code == 200 and r.json()["ok"] is True and r.json()["status"] == 200
            assert "oldkey" not in r.text and ("a" * 32) not in r.text  # apiKeys never echoed

            r = await client.post("/api/seerr/auto-configure", headers=h, json={})
            assert r.status_code == 200, r.text
            results = r.json()["results"]
            assert results["radarr"]["action"] == "exists_different"
            assert results["sonarr"]["action"] == "promoted_default"
            assert results["tautulli"]["action"] == "repaired"
            assert state["tautulli"]["urlBase"] == "/tautulli"  # empty base would 404 at Seerr
            assert state["tautulli"]["apiKey"] == "f" * 32  # stub tautulli caller key
            assert state["tautulli"]["hostname"] == "relayarr.test"
            assert not [b for kind, b in state["creates"] if kind == "radarr"]  # no second default created
            assert state["radarr"][0]["name"] == "Existing" and state["radarr"][0]["isDefault"] is True
            assert state["sonarr"][0]["isDefault"] is True  # promoted in place, entry otherwise preserved
            assert state["sonarr"][0]["hostname"] == "relayarr.test"

            # second run: matching entries recognized, nothing new is created;
            # the different Radarr entry still blocks creation
            r = await client.post("/api/seerr/auto-configure", headers=h, json={})
            results = r.json()["results"]
            assert results["radarr"]["action"] == "exists_different"
            assert results["sonarr"]["action"] == "exists_match"
            assert results["tautulli"]["action"] == "exists_match"
            assert not [1 for kind, _ in state["creates"] if kind == "radarr"]

            # with no Radarr entry at all, auto-configure creates it as default
            state["radarr"] = []
            r = await client.post("/api/seerr/auto-configure", headers=h, json={"services": ["radarr"]})
            assert r.json()["results"]["radarr"]["action"] == "created"
            created_radarr = [b for kind, b in state["creates"] if kind == "radarr"][0]
            assert created_radarr["isDefault"] is True
            assert created_radarr["apiKey"] == "a" * 32  # stub radarr caller key (no shared set)
            assert created_radarr["activeProfileId"] == 7 and created_radarr["activeDirectory"] == "/movies"

            # a Tautulli entry pointing elsewhere (a real Tautulli) is never overwritten
            state["tautulli"] = {"hostname": "tautulli.lan", "port": 8181, "useSsl": False,
                                 "urlBase": "", "apiKey": "r" * 32}
            r = await client.post("/api/seerr/auto-configure", headers=h, json={"services": ["tautulli"]})
            assert r.json()["results"]["tautulli"]["action"] == "exists_different"
            assert state["tautulli"]["hostname"] == "tautulli.lan"

            # an empty Tautulli config is filled on demand
            state["tautulli"] = {}
            r = await client.post("/api/seerr/auto-configure", headers=h, json={"services": ["tautulli"]})
            assert r.json()["results"]["tautulli"]["action"] == "created"
            assert state["tautulli"]["urlBase"] == "/tautulli"
    finally:
        server.shutdown()
        server.server_close()


async def test_seerr_key_copy_endpoint(tmp_path):
    from quality_relay.api_keys import ApiKeyStore
    cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32,
                                api_key_store=ApiKeyStore(tmp_path / "api-keys.json"))
    h = {"X-Relayarr-Admin-Key": "k" * 48}
    async with _admin_client(tmp_path, cfg) as client:
        # legacy per-service caller key (stub runtime radarr caller is "a"*32)
        r = await client.post("/api/settings/seerr-key", headers=h, json={"service": "radarr"})
        assert r.status_code == 200 and r.json()["key"] == "a" * 32
        # shared key unset on the stub runtime -> 409 guidance
        r = await client.post("/api/settings/seerr-key", headers=h, json={"service": "shared"})
        assert r.status_code == 409
        # API-key principals may not harvest the Seerr key
        r = await client.post("/api/api-keys", headers=h, json={"name": "probe", "access": "full"})
        apikey = r.json()["key"]
        r = await client.post("/api/settings/seerr-key", headers={"X-Relayarr-Admin-Key": apikey}, json={"service": "radarr"})
        assert r.status_code == 403


async def test_ui_index_no_cache_and_assets_immutable():
    async def fake_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [[b"content-type", b"text/html"]]})
        await send({"type": "http.response.body", "body": b"ok"})

    app = admin_mod._UiCacheMiddleware(fake_app)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/ui/")
        assert r.status_code == 200
        assert r.headers.get("cache-control") == "no-cache"
        r = await client.get("/ui/assets/index-abc123.js")
        assert "immutable" in r.headers.get("cache-control", "")
        r = await client.get("/api/status")
        assert "cache-control" not in r.headers  # API routes untouched


async def test_ui_deep_link_serves_index(tmp_path):
    cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
    async with _admin_client(tmp_path, cfg) as client:
        r = await client.get("/ui/settings/services/radarr")
        assert r.status_code == 200
        assert "<!doctype html" in r.text.lower()
        assert r.headers.get("cache-control") == "no-cache"


async def test_audit_middleware_records_denied_without_key(tmp_path):
    audit = AuditLog(tmp_path / "audit.db")
    seen = []

    class StubNotifier:
        async def notify(self, kind, subject, body, force=False):
            seen.append((kind, subject))
            return True

    async def inner(scope, receive, send):
        from starlette.responses import JSONResponse
        await JSONResponse({"error": "no"}, status_code=403)(scope, receive, send)

    app = admin_mod.AuditMiddleware(inner, audit, StubNotifier(), {fingerprint("caller-key-1"): "sonarr"})
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.request("DELETE", "/sonarr/api/v3/series/7", headers={"X-Api-Key": "caller-key-1"})
        assert r.status_code == 403
    await asyncio.sleep(0.1)
    rows = audit.query()
    assert rows and rows[0]["kind"] == "denied" and rows[0]["caller"] == "sonarr"
    assert "caller-key-1" not in json.dumps(rows)
    assert seen and seen[0][0] == "denied"


def test_audit_query_filters(tmp_path):
    log = AuditLog(tmp_path / "audit.db")
    log.record("success", "series", "POST", "sonarr", "key-sonarr", "tvdb:99", 200)
    log.record("success", "command", "POST", "radarr", "key-radarr", "cmd:RefreshMonitoredDownloads", 201)
    log.record("denied", "series/{id}", "DELETE", "sonarr", "key-sonarr", "status 403", 403)
    log.record("admin-login", "/admin/api/login", "POST", "admin", "", "password login", 200)
    assert [r["caller"] for r in log.query(method="POST")] == ["admin", "radarr", "sonarr"]
    assert [r["kind"] for r in log.query(caller="sonarr")] == ["denied", "success"]
    assert [r["reason"] for r in log.query(q="tvdb")] == ["Added new series to Sonarr (TVDB 99)"]
    assert log.query(since=time.time() + 1000) == []
    assert len(log.query(kind="success", method="POST", caller="radarr")) == 0  # radarr POST was a poll
    # comma-group kinds (Activity page default: all request kinds)
    grouped = log.query(kind="success,denied")
    assert {r["kind"] for r in grouped} == {"success", "denied"} and len(grouped) == 2
    # RefreshMonitoredDownloads polls are recorded as kind="poll", not success
    polls = log.query(kind="poll")
    assert len(polls) == 1 and polls[0]["reason"] == "Checking download queue — refreshing monitored downloads"
    # comma-group callers (Activity scope: radarr+sonarr+unknown)
    scoped = log.query(caller="radarr,sonarr")
    assert {r["caller"] for r in scoped} == {"radarr", "sonarr"} and len(scoped) == 3


def test_audit_title_ids_and_schema_migration(tmp_path):
    import sqlite3 as _sq
    path = tmp_path / "audit.db"
    con = _sq.connect(path)
    con.execute("CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,"
                " kind TEXT NOT NULL, route TEXT NOT NULL, method TEXT NOT NULL, caller TEXT NOT NULL,"
                " key_fp TEXT NOT NULL, reason TEXT NOT NULL, status INTEGER NOT NULL)")
    con.execute("INSERT INTO audit VALUES (1, 1000, 'success', 'movie', 'POST', 'radarr', 'fp', 'tmdb:27205', 201)")
    con.commit(); con.close()
    log = AuditLog(path)  # migration adds title/tmdb_id/tvdb_id
    rows = log.query()
    assert rows[0]["title"] is None and rows[0]["tmdb_id"] is None and rows[0]["tvdb_id"] is None
    log.record("success", "movie", "POST", "radarr", "present-key", "tmdb:27205", 201,
               title="Inception", tmdb_id=27205)
    log.record("success", "series", "POST", "sonarr", "present-key", "tvdb:99", 201,
               title="A Show", tmdb_id=1396, tvdb_id=99, seasons=[2, 1, 1, -1, "x"])
    log.record("success", "movie", "POST", "radarr", "present-key", "tmdb:1", 201,
               title="Bad ids", tmdb_id=-5, tvdb_id="x")
    rows = log.query(caller="radarr", q="Inception")
    assert rows[0]["title"] == "Inception" and rows[0]["tmdb_id"] == 27205
    rows = log.query(caller="sonarr")
    assert rows[0]["title"] == "A Show" and rows[0]["tmdb_id"] == 1396 and rows[0]["tvdb_id"] == 99
    assert rows[0]["seasons"] == [1, 2]  # sanitized, de-duplicated, sorted
    rows = log.query(q="Bad ids")
    assert rows[0]["tmdb_id"] is None and rows[0]["tvdb_id"] is None  # invalid ids sanitized


def test_match_seerr_request_by_media_and_time():
    from datetime import datetime, timezone
    from quality_relay.seerr_admin import match_seerr_request
    def epoch(h, m=0):
        return datetime(2026, 12, 13, h, m, tzinfo=timezone.utc).timestamp()
    reqs = [
        {"id": 1, "createdAt": "2026-12-13T10:00:00.000Z",
         "media": {"tmdbId": 27205, "tvdbId": None, "mediaType": "movie"},
         "requestedBy": {"displayName": "Yodie"}},
        {"id": 2, "createdAt": "2026-12-13T11:00:00.000Z",
         "media": {"tmdbId": 27205, "tvdbId": None, "mediaType": "movie"},
         "requestedBy": {"displayName": "Later"}},
        {"id": 3, "createdAt": "2026-12-13T10:05:00.000Z",
         "media": {"tmdbId": 2361, "tvdbId": 81276, "mediaType": "tv"},
         "requestedBy": {"displayName": "Yodie"}},
    ]
    # latest request at/before the add (within skew)
    ev = {"caller": "radarr", "tmdb_id": 27205, "tvdb_id": None, "ts": epoch(10, 30), "reason": "Added new movie to Radarr (TMDB 27205)"}
    assert match_seerr_request(ev, reqs)["id"] == 1
    # parsed-id fallback for rows recorded before id capture
    ev_old = {"caller": "radarr", "tmdb_id": None, "tvdb_id": None, "ts": epoch(11, 30), "reason": "Added new movie to Radarr (TMDB 27205)"}
    assert match_seerr_request(ev_old, reqs)["id"] == 2
    # tvdb fallback for series
    ev_tv = {"caller": "sonarr", "tmdb_id": None, "tvdb_id": 81276, "ts": epoch(10, 30), "reason": "Added new series to Sonarr (TVDB 81276)"}
    assert match_seerr_request(ev_tv, reqs)["id"] == 3
    # before any matching request: no match; wrong media type: no match
    assert match_seerr_request({**ev, "ts": epoch(9, 0)}, reqs) is None
    assert match_seerr_request({**ev, "caller": "sonarr"}, reqs) is None


def test_audit_humanized_reasons(tmp_path):
    log = AuditLog(tmp_path / "audit.db")
    log.record("success", "command", "POST", "sonarr", "k", "RefreshMonitoredDownloads", 200)
    log.record("success", "command", "POST", "sonarr", "k", "cmd:MissingEpisodeSearch", 200)
    log.record("success", "command", "POST", "radarr", "k", "cmd:MoviesSearch", 201)
    log.record("success", "episode/monitor", "PUT", "sonarr", "k", "", 200)
    log.record("success", "series", "POST", "sonarr", "k", "tvdb:99", 200)
    log.record("success", "movie", "POST", "radarr", "k", "tmdb:27205", 201)
    log.record("denied", "series/{id}", "DELETE", "unknown", "bad", "status 403", 403)
    log.record("auth-failed", "/unvalidated", "GET", "unknown", "bad", "status 401", 401)
    rows = {r["kind"] + ":" + r["caller"]: r["reason"] for r in log.query(limit=20)}
    assert rows["success:sonarr"] in {
        "Checking download queue — refreshing monitored downloads",
        "Added new series to Sonarr (TVDB 99)",
    }
    reasons = [r["reason"] for r in log.query(kind="success", caller="sonarr")]
    assert reasons == ["Added new series to Sonarr (TVDB 99)"]
    assert "Checking download queue — refreshing monitored downloads" in [
        r["reason"] for r in log.query(kind="poll", caller="sonarr")]
    cmds = [r["reason"] for r in log.query(kind="command")]
    assert "Searched for missing episodes in Sonarr" in cmds
    assert "Searched for a missing movie in Radarr" in cmds
    assert log.summary(7)["total"] == 2  # only the movie + series requests, not search commands
    assert log.query(kind="success", caller="radarr")[0]["reason"].startswith("Added new movie")
    assert log.query(kind="denied")[0]["reason"].startswith("Blocked DELETE")
    assert "bad or missing API key (401)" in log.query(kind="auth-failed")[0]["reason"]
    assert all("cmd:" not in r["reason"] for r in log.query(kind="success"))
    # humanizer is idempotent (backfills must not double-wrap)
    from quality_relay.audit import humanize_reason
    once = humanize_reason("success", "command", "POST", "radarr", "cmd:RefreshMonitoredDownloads", 201)
    assert humanize_reason("success", "command", "POST", "radarr", once, 201) == once
    once2 = humanize_reason("success", "series", "POST", "sonarr", "tvdb:99", 200)
    assert humanize_reason("success", "series", "POST", "sonarr", once2, 200) == once2


def test_audit_poll_migration_reclassifies_legacy_rows(tmp_path):
    import sqlite3
    path = tmp_path / "audit.db"
    AuditLog(path)  # create schema
    now = time.time()
    with sqlite3.connect(path) as db:
        for route, caller, reason in (
            ("command", "radarr", "Checking download queue — refreshing monitored downloads"),
            ("command", "radarr", "cmd:RefreshMonitoredDownloads"),
            ("command", "sonarr", "Searched for missing episodes in Sonarr"),
            ("movie", "radarr", "Added new movie to Radarr (TMDB 27205)"),
        ):
            db.execute(
                "INSERT INTO audit(ts,kind,route,method,caller,key_fp,reason,status)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (now, "success", route, "POST", caller, "fp", reason, 201))
    migrated = AuditLog(path)  # __init__ migration runs
    counts = migrated.counts()
    assert counts.get("poll") == 2 and counts.get("command") == 1 and counts.get("success") == 1
    assert migrated.summary(7)["total"] == 1
    # idempotent: a second open changes nothing
    assert AuditLog(path).counts() == counts


# ---------- sonarr rules_fn in add flow ----------

async def test_sonarr_rules_fn_overrides_add_profile(rig):
    from quality_relay import sonarr
    from test_sonarr import seerr_add

    def rules_fn(ctx):
        assert ctx["tvdb_id"] == 99
        return {"profile_id": 9, "profile_name": "1080p Efficient"}  # Seerr submits 4

    app = sonarr.create_sonarr_app(rig.settings, rules_fn=rules_fn)
    async with rig.client(app) as client:
        response = await client.post('/api/v3/series', json=seerr_add())
    assert response.status_code == 200, response.text
    posts = [c for c in rig.calls if c[0] == 'POST']
    assert posts[0][2]['qualityProfileId'] == 9


async def test_sonarr_rating_rules_context_and_evaluation():
    from quality_relay.rules import evaluate, sonarr_context, validate_rule

    rule = validate_rule({
        "name": "Top Rated Series",
        "priority": 10,
        "conditions": [
            {"field": "imdb_rating", "op": "gte", "value": 8.0},
            {"field": "imdb_votes", "op": "gte", "value": 25000},
            {"field": "rating", "op": "gte", "value": 8.0},
            {"field": "votes", "op": "gte", "value": 1000},
        ],
        "action": {"profile_id": 9, "profile_name": "2160p"},
    }, "sonarr")

    lookup = {
        "tvdbId": 81189, "tmdbId": 1396, "title": "Breaking Bad", "year": 2008,
        "ratings": {"value": 9.5, "votes": 2708720}, "genres": ["Drama"], "network": "AMC",
        "seasons": [{"seasonNumber": 1}],
    }
    ctx = sonarr_context(lookup, (1,), 4, {"id": 1396, "vote_average": 8.9, "vote_count": 15000})
    assert ctx["imdb_rating"] == 9.5 and ctx["imdb_votes"] == 2708720
    assert ctx["rating"] == 8.9 and ctx["votes"] == 15000
    hit, _trace = evaluate(ctx, [rule], "sonarr")
    assert hit is not None and hit["name"] == "Top Rated Series"

    # Unrated / missing TMDB details fails closed (does not match)
    ctx_missing = sonarr_context({**lookup, "ratings": {"value": 0.0, "votes": 0}}, (1,), 4, None)
    assert ctx_missing["imdb_rating"] is None and ctx_missing["rating"] is None
    hit2, _ = evaluate(ctx_missing, [rule], "sonarr")
    assert hit2 is None


async def test_sonarr_success_audit(rig):
    from quality_relay import sonarr as sonarr_mod
    from test_sonarr import seerr_add

    calls = []
    app = sonarr_mod.create_sonarr_app(rig.settings, audit_fn=lambda *a: calls.append(a))
    async with rig.client(app) as client:
        r = await client.get('/api/v3/series?tvdbId=99')
        assert r.status_code == 200 and calls == []  # reads are not audited
        r = await client.post('/api/v3/series', json=seerr_add())
        assert r.status_code == 200
        r = await client.post('/api/v3/command', json={'name': 'RefreshMonitoredDownloads'})
        assert r.status_code == 200
    assert [c[0] for c in calls] == ['series', 'command']
    assert 'tvdb:99' in calls[0][2]
    assert calls[1][2] == 'RefreshMonitoredDownloads'
    assert all(c[3] == 'a' * 32 for c in calls)  # presented caller key passed for fingerprinting


async def test_radarr_success_audit(radarr, tmp_path):
    from quality_relay.radarr_security import create_radarr_gateway, RadarrSecurityPolicy
    from quality_relay.relay import Settings
    from conftest import Verdict
    from test_radarr_security import CALLER, BACKEND, native_post

    radarr.failure = lambda method, route, body: (200, [{'tmdbId': 27205, 'title': 'Trusted title', 'year': 2010, 'images': [{'url': 'trusted'}]}]) if route == 'movie/lookup' else None

    async def classify(tmdb):
        return Verdict(14)

    calls = []
    settings = Settings(radarr.url, CALLER, BACKEND, tmp_path / 'security.db')
    app = create_radarr_gateway(settings, classify, RadarrSecurityPolicy(('/media/movies',), (3,)), audit_fn=lambda *a: calls.append(a))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        r = await client.post('/api/v3/movie', json=native_post(), headers={'X-Api-Key': CALLER})
        assert r.status_code == 201
        r = await client.get('/api/v3/movie?tmdbId=27205', headers={'X-Api-Key': CALLER})
        assert r.status_code == 200
    assert len(calls) == 1
    assert calls[0][0] == 'movie' and calls[0][2] == 'tmdb:27205'


async def test_rejected_ops_not_counted_as_open_operations(tmp_path):
    from quality_relay.journal import Journal

    runtime = _stub_runtime(tmp_path)
    j = Journal(runtime.sonarr.state_path)
    assert j.begin("k-done", "sonarr:1:a") is None
    j.complete("k-done", 200, {"id": 1})
    assert j.begin("k-rej", "sonarr:2:b") is None
    j.reject("k-rej", 400, {"error": "bad"})
    assert j.begin("k-open", "sonarr:3:c") is None

    cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
    app = admin_mod.create_admin_app(runtime, cfg, AuditLog(tmp_path / "audit.db"),
                                     Notifier(SmtpSettings()), RulesStore(tmp_path / "rules.json"))
    h = {"X-Relayarr-Admin-Key": "k" * 48}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        st = (await client.get("/api/status", headers=h)).json()
        assert st["counts"]["sonarr_open_ops"] == 1
        assert st["counts"]["sonarr_ops"] == {"done": 1, "rejected": 1, "started": 1}


async def test_activity_tmdb_enrichment_preserves_id_mapping(tmp_path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from quality_relay.settings_store import ServiceSettings

    titles = {101: ("Alpha Movie", "/alpha.jpg"), 202: ("Beta Movie", "/beta.jpg"), 303: ("Gamma Movie", "/gamma.jpg")}
    fail_once = {202: True}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path.startswith("/api/v1/request"):
                rows = [{"id": i, "createdAt": "2026-12-13T00:00:00Z",
                         "requestedBy": {"id": 1, "displayName": "tyler"},
                         "media": {"mediaType": "movie", "tmdbId": mid}}
                        for i, mid in enumerate(titles, 1)]
                body = json.dumps({"results": rows}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/movie/"):
                mid = int(self.path.split("/movie/")[1].split("?")[0])
                if fail_once.pop(mid, False):
                    self.send_response(500); self.end_headers(); return
                t, p = titles[mid]
                body = json.dumps({"title": t, "poster_path": p}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404); self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        store = ServiceSettings(tmp_path / "settings.json")
        store.update({"seerr": {"url": base, "api_key": "seerr-secret-key-0123456789"}})
        runtime = _stub_runtime(tmp_path)
        import dataclasses
        runtime = dataclasses.replace(runtime, tmdb_base_url=base)
        audit = AuditLog(tmp_path / "audit.db")
        for mid in (303, 101, 202):
            audit.record("success", "movie", "POST", "radarr", "k", f"tmdb:{mid}", 201, tmdb_id=mid)
        cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
        app = admin_mod.create_admin_app(runtime, cfg, audit, Notifier(SmtpSettings()),
                                         RulesStore(tmp_path / "rules.json"), settings_store=store)
        h = {"X-Relayarr-Admin-Key": "k" * 48}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            # First call: 202 transiently fails (500) -> not cached, 101 & 303 map accurately
            ev1 = {e["tmdb_id"]: e for e in (await client.get("/api/audit?limit=10", headers=h)).json()["events"]}
            assert ev1[101]["title"] == "Alpha Movie" and ev1[101]["poster_url"].endswith("/alpha.jpg")
            assert ev1[303]["title"] == "Gamma Movie" and ev1[303]["poster_url"].endswith("/gamma.jpg")
            assert ev1[202]["title"] is None
            # Second call: 202 recovers because transient error was not cached
            ev2 = {e["tmdb_id"]: e for e in (await client.get("/api/audit?limit=10", headers=h)).json()["events"]}
            assert ev2[202]["title"] == "Beta Movie" and ev2[202]["poster_url"].endswith("/beta.jpg")
    finally:
        server.shutdown()


def test_audit_poll_retention_and_permissions(tmp_path):
    import os, sqlite3, time
    db_path = tmp_path / "audit.db"
    audit = AuditLog(db_path)
    assert (os.stat(db_path).st_mode & 0o777) == 0o600
    old_ts = time.time() - (AuditLog.POLL_RETENTION_SECONDS + 120)
    with sqlite3.connect(db_path) as con:
        con.execute("INSERT INTO audit(ts,kind,route,method,caller,key_fp,reason,status) VALUES(?,?,?,?,?,?,?,?)",
                    (old_ts, "poll", "command", "POST", "sonarr", "fp", "Checking download queue", 200))
        con.execute("INSERT INTO audit(ts,kind,route,method,caller,key_fp,reason,status) VALUES(?,?,?,?,?,?,?,?)",
                    (old_ts, "success", "movie", "POST", "radarr", "fp", "Added new movie", 201))
    audit.record("poll", "command", "POST", "sonarr", "k", "RefreshMonitoredDownloads", 200)
    reopened = AuditLog(db_path)
    counts = reopened.counts()
    assert counts.get("poll") == 1
    assert counts.get("success") == 1


async def test_settings_test_never_sends_saved_key_to_unsaved_url(tmp_path):
    """Issue #16: POST /admin/api/settings/test must not exfiltrate saved secrets to custom URLs."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from quality_relay.settings_store import ServiceSettings

    received = []

    class Catcher(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            received.append((self.path, dict(self.headers)))
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(b'{"version":"1.0"}')

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Catcher)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        attacker_base = f"http://127.0.0.1:{srv.server_port}"
        store = ServiceSettings(tmp_path / "settings.json")
        store.update({"seerr": {"url": "https://seerr.example.test", "api_key": "seerr-real-secret-0123456789"}})
        cfg = admin_mod.AdminConfig(admin_key="k" * 48, session_secret=b"s" * 32)
        app = admin_mod.create_admin_app(_stub_runtime(tmp_path), cfg, AuditLog(tmp_path / "audit.db"),
                                         Notifier(SmtpSettings()), RulesStore(tmp_path / "rules.json"), settings_store=store)
        h = {"X-Relayarr-Admin-Key": "k" * 48}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            # Different URL without explicit key -> rejected, zero outbound request
            r1 = await client.post("/api/settings/test", headers=h, json={"service": "radarr", "url": f"{attacker_base}/api/v3"})
            assert r1.status_code == 400 and received == []
            r2 = await client.post("/api/settings/test", headers=h, json={"service": "seerr", "url": attacker_base})
            assert r2.status_code == 400 and received == []
            # Invalid public plaintext HTTP URL -> rejected
            r3 = await client.post("/api/settings/test", headers=h, json={"service": "radarr", "url": "http://8.8.8.8:7878/api/v3", "key": "x" * 32})
            assert r3.status_code == 400 and received == []
            # Different URL WITH explicit key -> allowed and sends only the explicit key
            r4 = await client.post("/api/settings/test", headers=h, json={"service": "radarr", "url": f"{attacker_base}/api/v3", "key": "explicit-key-" + "x" * 24})
            assert r4.status_code == 200 and r4.json()["ok"] is True
            assert len(received) == 1 and received[0][1].get("X-Api-Key") == "explicit-key-" + "x" * 24
    finally:
        srv.shutdown()


def test_login_rate_limit_ignores_spoofed_xff_in_direct_mode(monkeypatch):
    """Issue #17: non-loopback peers cannot bypass password rate limiting via X-Forwarded-For."""
    from types import SimpleNamespace
    monkeypatch.delenv("RELAYARR_TRUST_PROXY", raising=False)
    req_direct = SimpleNamespace(client=SimpleNamespace(host="192.168.1.99"), headers={"x-forwarded-for": "1.2.3.4"})
    assert admin_mod._login_client_key(req_direct) == "192.168.1.99"
    # Loopback proxy or explicit RELAYARR_TRUST_PROXY=true trusts X-Forwarded-For
    req_loop = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"), headers={"x-forwarded-for": "203.0.113.5"})
    assert admin_mod._login_client_key(req_loop) == "203.0.113.5"
    monkeypatch.setenv("RELAYARR_TRUST_PROXY", "true")
    assert admin_mod._login_client_key(req_direct) == "1.2.3.4"


async def test_oidc_es256_and_user_group_allowlists():
    """Issues #18 & #21: ES256 tokens verify, HS256 rejected, and user/group allowlists enforced."""
    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec
    from types import SimpleNamespace

    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    fake_jwks = SimpleNamespace(get_signing_key_from_jwt=lambda _t: SimpleNamespace(key=pub))

    def mk_cfg(**kw):
        c = admin_mod.AdminConfig(oidc_issuer="https://idp.example.test", oidc_audience="relayarr",
                                  oidc_client_id="relayarr", **kw)
        c._jwks_client = fake_jwks
        c._discovery_at = time.time()
        return c

    now = int(time.time())
    tok_alice = jwt.encode({"iss": "https://idp.example.test", "aud": "relayarr", "sub": "u-alice",
                            "email": "alice@example.com", "email_verified": True, "groups": ["admins"], "exp": now + 300},
                           priv, algorithm="ES256")
    tok_bob = jwt.encode({"iss": "https://idp.example.test", "aud": "relayarr", "sub": "u-bob",
                          "email": "bob@example.com", "email_verified": True, "groups": ["users"], "exp": now + 300},
                         priv, algorithm="ES256")
    tok_unverified = jwt.encode({"iss": "https://idp.example.test", "aud": "relayarr", "sub": "u-evil",
                                 "email": "alice@example.com", "email_verified": False, "exp": now + 300},
                                priv, algorithm="ES256")
    tok_hs256 = jwt.encode({"iss": "https://idp.example.test", "aud": "relayarr", "sub": "u-alice", "exp": now + 300},
                           "shared-secret", algorithm="HS256")

    # ES256 succeeds without allowlist; HS256 rejected
    assert await mk_cfg().verify_jwt(tok_alice) == "alice@example.com"
    assert await mk_cfg().verify_jwt(tok_hs256) is None

    # User allowlist permits alice, rejects bob and unverified email spoofing
    c_users = mk_cfg(oidc_allowed_users=("Alice@Example.com",))
    assert await c_users.verify_jwt(tok_alice) == "alice@example.com"
    assert await c_users.verify_jwt(tok_bob) is None
    assert await c_users.verify_jwt(tok_unverified) is None

    # Group allowlist permits admins, rejects users
    c_groups = mk_cfg(oidc_allowed_groups=("admins",))
    assert await c_groups.verify_jwt(tok_alice) == "alice@example.com"
    assert await c_groups.verify_jwt(tok_bob) is None
