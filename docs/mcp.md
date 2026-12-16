# Relayarr MCP server

Let any MCP-capable AI client audit and configure Relayarr on the
operator's behalf. The MCP server is a thin client over the gateway
Admin API (no direct DB access); every call is audit-logged with the
authenticated principal (`admin-key`, password session, OIDC user, or the presented
named API key `apikey:<name>` / `apikey-read:<name>` for HTTP bearer —
the MCP server forwards the caller's credential to the Admin API).

## Connecting from the web UI

Open the account menu (bottom of the sidebar) → **MCP server**. The dialog
shows this instance's MCP URL, the Bearer-admin-key auth requirement, and
copyable config snippets for OpenCode, generic HTTP clients, and local
stdio. The admin key itself is never displayed there.

The gateway (`:8787`) does **not** serve `/mcp` directly. For HTTP MCP clients, run the optional `relayarr mcp --transport http` sidecar on port **8788** (included under `profiles: ["mcp"]` in [`examples/docker-compose.hardened.yml`](../examples/docker-compose.hardened.yml); not started by the quickstart `examples/docker-compose.yml`), or route `/mcp` to `:8788` through a reverse proxy.

The URL shown in the dialog is derived from the **application URL** configured under **Settings → Admin → Network** (persisted server-side in `settings.json`): when that URL uses `:8787` (or is blank), the UI points HTTP clients at `:8788/mcp`; otherwise it appends `/mcp` for reverse-proxied deployments. Alternatively, use local stdio (`relayarr mcp` with `RELAYARR_ADMIN_BASE_URL` pointing at the admin listener: `:8787` on a single-port install, or `:8790` when `RELAY_ADMIN_PORT` is set). That talks directly to the gateway Admin API without the HTTP sidecar.

### The copy-paste prompt

The dialog's **Copy prompt** button produces this (URL filled in from the
configured application URL). Paste it into any MCP-capable agent — it
knows its own config format:

```text
Connect to my Relayarr gateway MCP server and use it as your admin
interface for Relayarr.

Server URL: <mcp-sidecar-or-proxy-url>/mcp
Authentication: send header `Authorization: Bearer <ADMIN_KEY>` on every
request. This is a static bearer token (a Relayarr API key), not an
OAuth flow — in OpenCode set `"oauth": false` and that header with the
key from my RELAYARR_ADMIN_KEY environment variable; in generic
mcpServers configs use the same header; for local stdio run
`relayarr mcp` (or `docker run --rm -i ghcr.io/yodie98/relayarr:latest mcp`) with RELAYARR_ADMIN_BASE_URL and
RELAYARR_ADMIN_KEY set.

Add it to your MCP configuration in whatever format your client uses,
then verify it works by calling relayarr_status and relayarr_setup_check
and telling me the result and how many tools you can see.

You have full control: inspect status, setup, audit log, settings,
profiles and search TMDB/library; change settings (applied live
automatically), create/update/replace/delete rules and preview them,
change the admin password, and send test notifications. Ask me before
destructive changes (password change, rule deletes, runtime reloads).
```

### OpenCode

```jsonc
{
  "mcp": {
    "servers": {
      "relayarr": {
        "type": "remote",
        "url": "https://your-host.example.com/mcp",
        "oauth": false,
        "headers": {
          "Authorization": "Bearer {env:RELAYARR_ADMIN_KEY}"
        }
      }
    }
  }
}
```

Relayarr's HTTP MCP uses a static Bearer token (the admin key), not an
OAuth flow, so `oauth: false` + the header is the right shape. Keep
`RELAYARR_ADMIN_KEY` in the environment, then `/reload` in OpenCode.

## Transports

### Stdio (local clients — Claude Desktop, Cursor, CLI agents)

Run it next to your MCP client using the compiled `relayarr` binary or the published container image:

```json
{
  "mcpServers": {
    "relayarr": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "-e", "RELAYARR_ADMIN_BASE_URL", "-e", "RELAYARR_ADMIN_KEY", "ghcr.io/yodie98/relayarr:latest", "mcp"],
      "env": {
        "RELAYARR_ADMIN_BASE_URL": "https://relayarr.example.com",
        "RELAYARR_ADMIN_KEY": "<admin-key>"
      }
    }
  }
}
```

### Streamable HTTP (remote clients)

The compose stack ships an `mcp` service (`MCP_TRANSPORT=streamable-http`,
stateless, JSON responses) on port 8788 of the Docker network. Point your
reverse proxy at it (e.g. Traefik `PathPrefix(/mcp)` → `http://mcp:8788`)
and authenticate with the admin key as a Bearer token:

```bash
curl -X POST https://your-host.example.com/mcp \
  -H "Authorization: Bearer $RELAYARR_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-03-26","capabilities":{},
        "clientInfo":{"name":"my-client","version":"1.0"}}}'
```

Env for the HTTP service: `RELAYARR_ADMIN_BASE_URL` (gateway URL from
inside the network), `RELAYARR_ADMIN_KEY_FILE` (or `RELAYARR_ADMIN_KEY`;
the file is read with the same owner, mode, and symlink checks as the
gateway), `MCP_HOST`, `MCP_PORT`. HTTP MCP does not publish OAuth
discovery metadata. Clients authenticate with the static Bearer token.

The Streamable HTTP transport binds to `127.0.0.1` by default. Set `MCP_HOST=0.0.0.0` when a separate container or trusted network client must reach it, and limit published ports to the intended clients. The bundled Compose examples set this explicitly for their private container network.

### API keys (recommended over the master admin key)

Besides the master admin key, the gateway accepts named API keys
(`rly_…`, shown once at creation, stored only as hashes in
`state/api-keys.json`). Create them in **Settings → Admin → API**, or from the MCP dialog's *Create key* button (the key is then
embedded in the copied agent prompt), or via `relayarr_api_key_create`.
Each key has an access level: `full` (any admin operation) or `read`
(GET endpoints only — enforced by the Admin API). Keys work anywhere the
admin key does: `X-Relayarr-Admin-Key` header, `Authorization: Bearer`
on the Admin API, and as the Bearer token for this MCP server's HTTP
transport. Rotate with `relayarr_api_key_rotate` (by id) or
`relayarr_api_key_rotate_current` (the calling client's own key — the
setup prompt tells agents to roll their bootstrap key this way after
verifying); revoke with `relayarr_api_key_revoke`. The master admin key
keeps working unchanged for break-glass and the web UI.

## Tools

Read-only: `relayarr_status`, `relayarr_setup_check`, `relayarr_audit`,
`relayarr_api_key_list`, `relayarr_api_key_current`
(kind/method/caller/text filters),
`relayarr_settings_get`, `relayarr_settings_test`, `relayarr_rules_list`,
`relayarr_preview`, `relayarr_profiles`, `relayarr_search_*` (TMDB
person/company, Sonarr series, Radarr movie).

Changes: `relayarr_settings_save` (validated patch; hot-reloads live
automatically), `relayarr_rule_create`, `relayarr_rule_update`,
`relayarr_rules_replace`, `relayarr_notify_test` (sends a test
notification), `relayarr_change_password`,
`relayarr_api_key_create` (returns the plaintext key once),
`relayarr_api_key_rotate` (by id; old key dies immediately),
`relayarr_api_key_rotate_current` (rolls the calling client's own key).

Destructive: `relayarr_rule_delete`, `relayarr_restart_gateway`
(hot-reloads the live runtime in place), `relayarr_change_password`.

Settings/routing/rules semantics are identical to the web UI — see
`docs/admin.md`. There is no direct database access and no bulk-apply
endpoint: rule *previews* are read-only by design.

## Security

Named API keys are the recommended MCP credential (full or read-only,
revocable in **Settings → Admin → API**; the master admin key
also works as break-glass). Treat MCP clients like operators: keep keys
in env/secret stores, expose the HTTP endpoint only on trusted networks,
and rotate/revoke keys from **Settings → Admin → API** if one leaks. MCP calls appear
in the audit log with the authenticated principal.
