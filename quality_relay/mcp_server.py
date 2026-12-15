"""Relayarr MCP server: audit, configure and operate the gateway from any AI client.

Transport: stdio (default, for local MCP clients like Claude Desktop/Cursor)
or Streamable HTTP (`MCP_TRANSPORT=streamable-http`, Bearer admin/API-key auth)
for remote clients. Talks to the gateway Admin HTTP API only — no direct
database access. Credentials grant full control: keep them secret, keep
the endpoint on a trusted network, and rotate it from Settings -> Admin -> API
if it ever leaks. All calls are recorded in the gateway audit log.

Environment:
  RELAYARR_ADMIN_BASE_URL   gateway base URL (default https://relayarr.example.com)
  RELAYARR_ADMIN_KEY        admin API key (or RELAYARR_ADMIN_KEY_FILE)
  MCP_TRANSPORT             stdio (default) | streamable-http
  MCP_HOST / MCP_PORT       HTTP bind (default 0.0.0.0:8788)
  RELAYARR_PUBLIC_BASE_URL  public base used in OAuth metadata for HTTP mode
"""
import contextvars
import hmac
import os
from pathlib import Path

import httpx
from mcp.server.auth.provider import AccessToken, TokenVerifier

try:
    from mcp.server.auth.middleware.auth_context import get_access_token
except Exception:  # older/newer SDK layouts: no auth context available
    def get_access_token():  # type: ignore[no-redef]
        return None
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl


# The bearer token the connected MCP client presented (HTTP mode), set by
# ApiKeyTokenVerifier per request. Downstream Admin API calls forward it so
# the gateway sees the caller's actual principal (named API key vs master
# admin key) instead of this server's own credential.
_presented_token: contextvars.ContextVar = contextvars.ContextVar("relayarr_presented_token", default=None)


class RelayarrClient:
    """Thin async client for the gateway Admin API."""

    def __init__(self, base_url, admin_key, transport=None, timeout=30):
        self.base_url = base_url.rstrip("/")
        self._key = admin_key
        self._transport = transport
        self.timeout = timeout

    async def _request(self, method, path, json_body=None, params=None, key_override=None):
        header_key = key_override or _presented_token.get() or self._key
        async with httpx.AsyncClient(transport=self._transport, timeout=self.timeout,
                                     follow_redirects=False) as client:
            r = await client.request(method, self.base_url + path,
                                     headers={"X-Relayarr-Admin-Key": header_key},
                                     json=json_body, params=params)
        if r.status_code >= 400:
            raise RuntimeError(f"Relayarr API {method} {path} failed: HTTP {r.status_code}: {r.text[:300]}")
        try:
            return r.json()
        except Exception:
            return {"status": r.status_code}

    async def status(self):
        return await self._request("GET", "/admin/api/status")

    async def setup_check(self):
        return await self._request("GET", "/admin/api/setup-check")

    async def audit(self, kind="", method="", caller="", q="", limit=100):
        params = {"limit": limit}
        if kind:
            params["kind"] = kind
        if method:
            params["method"] = method
        if caller:
            params["caller"] = caller
        if q:
            params["q"] = q
        return await self._request("GET", "/admin/api/audit", params=params)

    async def settings(self):
        return await self._request("GET", "/admin/api/settings")

    async def save_settings(self, patch):
        return await self._request("PUT", "/admin/api/settings", json_body=patch)

    async def test_service(self, service, url="", key=""):
        body = {"service": service}
        if url:
            body["url"] = url
        if key:
            body["key"] = key
        return await self._request("POST", "/admin/api/settings/test", json_body=body)

    async def restart_gateway(self):
        return await self._request("POST", "/admin/api/system/restart", json_body={})

    async def rules_list(self, service):
        return await self._request("GET", "/admin/api/rules", params={"service": service})

    async def rule_create(self, rule):
        return await self._request("POST", "/admin/api/rules", json_body=rule)

    async def rule_update(self, rule_id, rule):
        return await self._request("PUT", f"/admin/api/rules/{rule_id}", json_body=rule)

    async def rule_delete(self, rule_id):
        return await self._request("DELETE", f"/admin/api/rules/{rule_id}")

    async def rules_replace(self, service, rules):
        return await self._request("PUT", f"/admin/api/rules?service={service}", json_body={"rules": rules})

    async def preview(self, service, tmdb_id=0, tvdb_id=0):
        body = {"service": service}
        if tmdb_id:
            body["tmdb_id"] = tmdb_id
        if tvdb_id:
            body["tvdb_id"] = tvdb_id
        return await self._request("POST", "/admin/api/rules/preview", json_body=body)

    async def profiles(self, service):
        return await self._request("GET", "/admin/api/profiles", params={"service": service})

    async def search_person(self, q):
        return await self._request("GET", "/admin/api/search/person", params={"q": q})

    async def search_company(self, q):
        return await self._request("GET", "/admin/api/search/company", params={"q": q})

    async def search_series(self, q):
        return await self._request("GET", "/admin/api/search/series", params={"q": q})

    async def search_movie(self, q):
        return await self._request("GET", "/admin/api/search/movie", params={"q": q})

    async def notify_test(self):
        return await self._request("POST", "/admin/api/notifications/test", json_body={})

    async def change_password(self, current_password, new_password):
        return await self._request("POST", "/admin/api/settings/password",
                                    json_body={"current_password": current_password,
                                               "new_password": new_password})

    async def api_keys_list(self):
        return await self._request("GET", "/admin/api/api-keys")

    async def api_key_create(self, name, access="full"):
        return await self._request("POST", "/admin/api/api-keys",
                                    json_body={"name": name, "access": access})

    async def api_key_revoke(self, key_id):
        return await self._request("DELETE", f"/admin/api/api-keys/{key_id}")

    async def api_key_rotate(self, key_id):
        return await self._request("POST", f"/admin/api/api-keys/{key_id}/rotate", json_body={})

    async def api_key_current(self):
        return await self._request("GET", "/admin/api/api-keys/current")

    async def api_key_rotate_current(self, presented_key=None):
        body = {"key": presented_key} if presented_key else {}
        return await self._request("POST", "/admin/api/api-keys/rotate-current", json_body=body)

    async def verify_api_key(self, key):
        # Always authenticate verification calls with this server's own
        # credential, never with the (still untrusted) presented token.
        return await self._request("POST", "/admin/api/auth/apikey-verify", json_body={"key": key}, key_override=self._key)


class StaticTokenVerifier(TokenVerifier):
    """Single static bearer token (the admin key) for HTTP transport."""

    def __init__(self, expected):
        self._expected = expected or ""

    async def verify_token(self, token: str):
        if token and self._expected and hmac.compare_digest(token, self._expected):
            return AccessToken(token=token, client_id="relayarr-mcp", scopes=[], subject="mcp-admin")
        return None


class ApiKeyTokenVerifier(TokenVerifier):
    """Master admin key (fast path) or a named gateway API key, verified
    against the gateway Admin API with this server's own credential."""

    def __init__(self, client):
        self._client = client

    async def verify_token(self, token: str):
        if not token:
            return None
        expected = getattr(self._client, "_key", "") or ""
        if expected and hmac.compare_digest(token, expected):
            _presented_token.set(token)
            return AccessToken(token=token, client_id="relayarr-mcp", scopes=[], subject="mcp-admin")
        try:
            res = await self._client.verify_api_key(token)
        except Exception:
            return None
        if res.get("valid"):
            _presented_token.set(token)
            principal = res.get("principal") or "apikey"
            return AccessToken(token=token, client_id=principal,
                               scopes=[res.get("access") or "full"], subject=principal)
        return None


READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False)
DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True)


def build_mcp(client, public_base_url=None, host="127.0.0.1", port=8000, stateless_http=False):
    auth = None
    verifier = None
    if public_base_url:
        verifier = ApiKeyTokenVerifier(client)
        auth = AuthSettings(
            issuer_url=AnyHttpUrl(public_base_url),
            resource_server_url=AnyHttpUrl(public_base_url),
            required_scopes=[],
            validate_token_resource=False,
        )
    mcp = FastMCP(
        "relayarr",
        instructions=(
            "Operate the Relayarr gateway (Seerr → Radarr/Sonarr/Tautulli quality relay). "
            "Use relayarr_status/relayarr_setup_check to audit health, relayarr_audit to inspect "
            "successful and denied Seerr calls, relayarr_settings_* to view/change service "
            "connections, keys, timeouts and SMTP (changes apply after relayarr_restart_gateway), "
            "relayarr_rules_* plus relayarr_preview to manage visual upgrade rules, and "
            "relayarr_api_key_* to create/list/rotate/revoke named API keys for MCP clients."
        ),
        auth=auth,
        token_verifier=verifier,
        host=host,
        port=port,
        stateless_http=stateless_http,
        json_response=stateless_http,
    )

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_status() -> dict:
        """Gateway status: operation counts, 7d activity summary, rules count, notification config."""
        return await client.status()

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_setup_check() -> dict:
        """Run the setup checklist: backend connectivity/auth, profiles, roots, baseline, policy, rules validity."""
        return await client.setup_check()

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_audit(kind: str = "", method: str = "", caller: str = "", q: str = "", limit: int = 100) -> dict:
        """Query the audit log. kind: success|denied|auth-failed|admin-*; caller: radarr|sonarr|tautulli|admin|unknown; q: text search over route/reason/caller."""
        return await client.audit(kind=kind, method=method, caller=caller, q=q, limit=limit)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_settings_get() -> dict:
        """Get masked effective settings: service URLs/keys (fingerprints only), SMTP, runtime, roots, profiles, admin/OIDC summary."""
        return await client.settings()

    @mcp.tool(annotations=WRITE)
    async def relayarr_settings_save(patch: dict) -> dict:
        """Save a settings patch ({services:{radarr:{url,backend_key,caller_key},...}, smtp:{...}, runtime:{...}, roots:{...}, admin:{...}}). Null clears a field, omitted keeps it, empty string keeps secrets. Returns restart_required=true — call relayarr_restart_gateway to apply."""
        return await client.save_settings(patch)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_settings_test(service: str, url: str = "", key: str = "") -> dict:
        """Test a service connection (radarr|sonarr|tautulli|seerr|tmdb) without saving. Pass url/key to test unsaved values."""
        return await client.test_service(service, url=url, key=key)

    @mcp.tool(annotations=DESTRUCTIVE)
    async def relayarr_restart_gateway() -> dict:
        """Restart the gateway process in place (~1-2s) so saved settings take effect. State persists; Seerr requests pause briefly."""
        return await client.restart_gateway()

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_rules_list(service: str) -> dict:
        """List visual upgrade rules for a service (radarr|sonarr)."""
        return await client.rules_list(service)

    @mcp.tool(annotations=WRITE)
    async def relayarr_rule_create(rule: dict) -> dict:
        """Create one visual rule. Shape: {service, name, priority, enabled, conditions:[{field,op,value}], action:{profile_id,profile_name}}. Fields/ops per service are validated server-side."""
        return await client.rule_create(rule)

    @mcp.tool(annotations=WRITE)
    async def relayarr_rule_update(rule_id: str, rule: dict) -> dict:
        """Update one visual rule in place by id (service cannot change). Shape: {name, priority, enabled, conditions:[{field,op,value}], action:{profile_id,profile_name}}."""
        return await client.rule_update(rule_id, rule)

    @mcp.tool(annotations=DESTRUCTIVE)
    async def relayarr_rule_delete(rule_id: str) -> dict:
        """Delete a visual rule by id."""
        return await client.rule_delete(rule_id)

    @mcp.tool(annotations=WRITE)
    async def relayarr_rules_replace(service: str, rules: list) -> dict:
        """Replace all rules for a service (radarr|sonarr) with the given validated list."""
        return await client.rules_replace(service, rules)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_preview(service: str, tmdb_id: int = 0, tvdb_id: int = 0) -> dict:
        """Read-only decision trace: for radarr pass tmdb_id, for sonarr pass tvdb_id. Returns policy decision, per-rule checks and final profile."""
        return await client.preview(service, tmdb_id=tmdb_id, tvdb_id=tvdb_id)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_profiles(service: str) -> dict:
        """List valid quality profiles for radarr|sonarr (for rule actions)."""
        return await client.profiles(service)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_search_person(q: str) -> dict:
        """Search TMDB people (cast/directors) by name for rule conditions."""
        return await client.search_person(q)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_search_company(q: str) -> dict:
        """Search TMDB companies (studios) by name for rule conditions."""
        return await client.search_company(q)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_search_series(q: str) -> dict:
        """Search series by title via Sonarr lookup (returns TVDB ids) for previews."""
        return await client.search_series(q)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_search_movie(q: str) -> dict:
        """Search movies by title via Radarr lookup (returns TMDB ids) for previews."""
        return await client.search_movie(q)

    @mcp.tool(annotations=WRITE)
    async def relayarr_notify_test() -> dict:
        """Send a test SMTP notification email using the currently running configuration."""
        return await client.notify_test()

    @mcp.tool(annotations=DESTRUCTIVE)
    async def relayarr_change_password(current_password: str, new_password: str) -> dict:
        """Change the admin password (verified against the current one, stored as scrypt hash, applies after restart)."""
        return await client.change_password(current_password, new_password)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_api_key_list() -> dict:
        """List named API keys (masked fingerprints, access level, last used; plaintext is never returned)."""
        return await client.api_keys_list()

    @mcp.tool(annotations=WRITE)
    async def relayarr_api_key_create(name: str = "MCP key", access: str = "full") -> dict:
        """Create a named API key (access: full|read). Returns the plaintext key ONCE — store it in the client's env/secret store; it cannot be recovered later."""
        return await client.api_key_create(name, access)

    @mcp.tool(annotations=WRITE)
    async def relayarr_api_key_rotate(key_id: str) -> dict:
        """Roll an API key by id: the old key stops working immediately and the new plaintext key is returned once."""
        return await client.api_key_rotate(key_id)

    @mcp.tool(annotations=DESTRUCTIVE)
    async def relayarr_api_key_revoke(key_id: str) -> dict:
        """Revoke an API key by id (takes effect immediately)."""
        return await client.api_key_revoke(key_id)

    @mcp.tool(annotations=READ_ONLY)
    async def relayarr_api_key_current() -> dict:
        """Show the masked record of the API key this MCP client authenticated with (HTTP mode; 403 for the master admin key)."""
        return await client.api_key_current()

    @mcp.tool(annotations=WRITE)
    async def relayarr_api_key_rotate_current() -> dict:
        """Roll the API key THIS client authenticated with (e.g. a bootstrap key embedded in a setup prompt, once verified). Returns the new plaintext key once; the old key stops working immediately, so update your client config/env with the new key."""
        presented = None
        try:
            tok = get_access_token()
            if tok is not None and tok.token and not hmac.compare_digest(tok.token, client._key or ""):
                presented = tok.token
        except Exception:
            pass
        return await client.api_key_rotate_current(presented)

    return mcp


def _admin_key_from_env():
    key = os.environ.get("RELAYARR_ADMIN_KEY", "")
    if key:
        return key
    key_file = os.environ.get("RELAYARR_ADMIN_KEY_FILE", "")
    if key_file:
        return Path(key_file).read_text().strip()
    return ""


def main():
    base_url = os.environ.get("RELAYARR_ADMIN_BASE_URL", "https://relayarr.example.com")
    admin_key = _admin_key_from_env()
    if not admin_key:
        raise SystemExit("RELAYARR_ADMIN_KEY or RELAYARR_ADMIN_KEY_FILE is required")
    client = RelayarrClient(base_url, admin_key)
    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "streamable-http":
        public_base = os.environ.get("RELAYARR_PUBLIC_BASE_URL", "https://relayarr.example.com")
        mcp = build_mcp(client, public_base_url=public_base,
                        host=os.environ.get("MCP_HOST", "0.0.0.0"),
                        port=int(os.environ.get("MCP_PORT", "8788")),
                        stateless_http=True)
        mcp.run(transport="streamable-http")
    else:
        mcp = build_mcp(client)
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
