"""MCP server client + tool registration tests (mocked admin API transport)."""
import asyncio
import json

import httpx
import pytest

from quality_relay.mcp_server import ApiKeyTokenVerifier, RelayarrClient, StaticTokenVerifier, build_mcp


def _mock_client(handler):
    return RelayarrClient("http://gateway.test", "test-admin-key", transport=httpx.MockTransport(handler))


async def test_client_sends_admin_key_and_parses_json():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("x-relayarr-admin-key")
        seen["path"] = request.url.path
        seen["params"] = dict(request.url.params)
        return httpx.Response(200, json={"counts": {"sonarr_ops": {"done": 3}}})

    out = await _mock_client(handler).status()
    assert out["counts"]["sonarr_ops"]["done"] == 3
    assert seen["auth"] == "test-admin-key"
    assert seen["path"] == "/admin/api/status"


async def test_client_error_surface_includes_status_not_key():
    def handler(request):
        return httpx.Response(400, json={"error": "bad things"})

    with pytest.raises(RuntimeError) as exc:
        await _mock_client(handler).save_settings({"services": {}})
    msg = str(exc.value)
    assert "400" in msg and "bad things" in msg
    assert "test-admin-key" not in msg


async def test_settings_and_restart_passthrough():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, request.content.decode()))
        if request.url.path == "/admin/api/settings":
            return httpx.Response(200, json={"ok": True, "restart_required": True})
        return httpx.Response(200, json={"ok": True, "restarting": True})

    client = _mock_client(handler)
    out = await client.save_settings({"runtime": {"sonarr_timeout": 45}})
    assert out["restart_required"] is True
    body = json.loads(calls[0][2])
    assert body == {"runtime": {"sonarr_timeout": 45}}
    assert (await client.restart_gateway())["restarting"] is True
    assert calls[1][0] == "POST" and calls[1][1] == "/admin/api/system/restart"


async def test_client_forwards_presented_token():
    from quality_relay.mcp_server import _presented_token
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("x-relayarr-admin-key")
        return httpx.Response(200, json={"principal": "apikey:agy"})

    client = _mock_client(handler)
    out = await client.status()
    assert seen["auth"] == "test-admin-key" and out["principal"] == "apikey:agy"
    reset = _presented_token.set("rly_presented")
    try:
        await client.status()
        assert seen["auth"] == "rly_presented"
        # explicit override (verify-endpoint path) always wins over context
        await client.verify_api_key("rly_presented")
        assert seen["auth"] == "test-admin-key"
    finally:
        _presented_token.reset(reset)


async def test_api_key_token_verifier():
    class StubClient:
        _key = "master-key"
        async def verify_api_key(self, key):
            return {"valid": key == "rly_good", "principal": "apikey:agy", "access": "read"}
    verifier = ApiKeyTokenVerifier(StubClient())
    ok = await verifier.verify_token("rly_good")
    assert ok is not None and ok.subject == "apikey:agy" and ok.scopes == ["read"]
    master = await verifier.verify_token("master-key")
    assert master is not None and master.subject == "mcp-admin"
    assert await verifier.verify_token("nope") is None
    assert await verifier.verify_token("") is None


async def test_static_token_verifier():
    verifier = StaticTokenVerifier("s3cret-token")
    ok = await verifier.verify_token("s3cret-token")
    assert ok is not None and ok.subject == "mcp-admin" and ok.client_id == "relayarr-mcp"
    assert await verifier.verify_token("wrong") is None
    assert await verifier.verify_token("") is None


async def test_mcp_tools_registered():
    def handler(request):  # pragma: no cover - registration only
        return httpx.Response(200, json={})

    mcp = build_mcp(_mock_client(handler))
    tools = await mcp.list_tools()
    names = {t.name for t in tools}
    expected = {
        "relayarr_status", "relayarr_setup_check", "relayarr_audit",
        "relayarr_settings_get", "relayarr_settings_save", "relayarr_settings_test",
        "relayarr_restart_gateway", "relayarr_rules_list", "relayarr_rule_create",
        "relayarr_rule_update", "relayarr_rule_delete", "relayarr_rules_replace", "relayarr_preview",
        "relayarr_profiles", "relayarr_search_person", "relayarr_search_company",
        "relayarr_search_series", "relayarr_search_movie", "relayarr_notify_test",
        "relayarr_change_password",
        "relayarr_api_key_list", "relayarr_api_key_create", "relayarr_api_key_revoke",
        "relayarr_api_key_rotate", "relayarr_api_key_current", "relayarr_api_key_rotate_current",
    }
    assert expected <= names
    by_name = {t.name: t for t in tools}
    assert by_name["relayarr_status"].annotations.readOnlyHint is True
    assert by_name["relayarr_restart_gateway"].annotations.destructiveHint is True
    assert by_name["relayarr_rule_delete"].annotations.destructiveHint is True
