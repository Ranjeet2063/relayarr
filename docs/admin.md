# Relayarr Admin UI

Relayarr ships with a built-in React Admin UI at `/admin/ui/` and Admin API at `/admin/api/*`.

## Enabling the Admin UI

- **Setup Mode (recommended for fresh installs):** Set `RELAYARR_STATE_DIR`, `RELAYARR_ADMIN_PASSWORD` (or `RELAYARR_ADMIN_PASSWORD_HASH`), and `RELAYARR_SEERR_KEY` — see [`examples/docker-compose.yml`](../examples/docker-compose.yml). You can connect Radarr, Sonarr, TMDB, Tautulli, and Seerr directly inside the UI.
- **Hardened file-backed mode:** Provide `RELAYARR_ADMIN_KEY_FILE`, `RELAYARR_ADMIN_SECRET_FILE`, and `RELAYARR_ADMIN_PASSWORD_HASH` — see [`examples/docker-compose.hardened.yml`](../examples/docker-compose.hardened.yml).

## Features

- **Dashboard & Activity:** Live service health strip, 7-day request/upgrade KPIs, TMDB posters, requester attribution via Seerr, and blocked-call detection with movie/series resolution and detail popups.
- **Upgrade Rules (Radarr & Sonarr):** Drag-and-drop priority rules with AND/OR conditions, IMDb & TMDB ratings/votes, cast/director/studio/genre/network filters, release age, `keep_default` exclusions, optional root-folder overrides, starter templates, and live dry-run previews. Rules live in `state/rules.json` (atomic writes with `.bak`) and apply immediately without restarting.
- **API Permissions:** Per-service toggles strictly scoped to Seerr's documented API surface, with destructive actions (`DELETE /movie/{id}`, `DELETE /series/{id}`) and tag management off by default. Unlisted endpoints are always blocked (`403`/`405`).
- **Notifications:** Live-configured Discord, Ntfy, generic JSON webhooks, and SMTP email alerts.
- **Auth & API Keys:** Local password login (scrypt hash, rate-limited), OIDC PKCE Single Sign-On (`RS256`, `PS256`, `ES256`, `ES384`, `EdDSA`) with optional `Allowed users` and `Allowed groups` allowlists, reverse-proxy forward-auth (`RELAYARR_FORWARDAUTH_SECRET_FILE`), and scoped revocable API keys (`full` or `read`).

## OIDC Single Sign-On

1. Create a public PKCE OIDC client in your IdP (Pocket ID, Authentik, Keycloak, Google, Microsoft, Okta, Auth0, or generic OIDC) with redirect URI `<your-relayarr-url>/admin/ui/`.
2. Open **Settings → Admin → Auth & OIDC**, pick your provider preset, enter the **Issuer URL**, **Client ID**, and **Audience** (usually identical to Client ID).
3. **Important:** Set **Allowed users** (`RELAYARR_OIDC_ALLOWED_USERS`) and/or **Allowed groups** (`RELAYARR_OIDC_ALLOWED_GROUPS`) unless your IdP itself restricts which users can authenticate to this client. See [`SECURITY.md`](../SECURITY.md#oidc-access-control-trust-model).
4. Save and click **Restart gateway**.

## Settings Persistence & Restart

Settings edited in the UI are saved to `state/settings.json` (`0600`, masked to fingerprints in API responses) and override env defaults at startup. Leaving a key field blank keeps the saved key; saving a service URL/key or OIDC change surfaces a **Restart gateway** prompt in the header (or restart the container manually).
