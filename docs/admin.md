# Relayarr Admin UI

Relayarr ships with a built-in React Admin UI at `/admin/ui/` and Admin API at `/admin/api/*`.

## Enabling the Admin UI

- **First run:** Start with [`compose.yaml`](../compose.yaml). `docker compose up -d` creates the `relayarr_data` volume and starts the gateway and MCP with no password or key env vars. Open `http://127.0.0.1:8790/admin/ui/` on the Docker host. Relayarr auto-generates the Seerr caller key and asks for the initial admin password.
- **File-backed secrets:** To pre-seed credentials, mount the files and set `RELAYARR_ADMIN_KEY_FILE`, `RELAYARR_ADMIN_SECRET_FILE`, `RELAYARR_SEERR_KEY_FILE`, and `RELAYARR_ADMIN_PASSWORD_HASH` on that same Compose file. Each key file must be absolute, not a symlink, mode `0600`, owned by uid `10001`, and a single link.

## Features

- **Dashboard & Activity:** Live service health strip, 7-day request/upgrade KPIs, TMDB posters, requester attribution via Seerr, and blocked-call detection with movie/series resolution and detail popups.
- **Upgrade Rules (Radarr & Sonarr):** Drag-and-drop priority rules with AND/OR conditions. Movie rules use Radarr’s IMDb id and its IMDb, TMDB, Trakt, Metacritic, and Rotten Tomatoes scores, plus studio, genre, language, collection, and release age. Series rules use Sonarr’s TVDB, TVmaze, IMDb, TMDB, and TVRage ids plus the one series rating, network, and season counts. `keep_default` exclusions, optional root-folder overrides, starter templates, and live dry-run previews are included. Rules live in `$RELAYARR_STATE_DIR/rules.json` (default `/var/lib/relayarr/rules.json`, override with an absolute `RELAYARR_RULES_FILE`, atomic writes with `.bak`) and apply immediately without restarting. The optional `In approved snapshot` condition checks the TMDB ID allowlist in `RADARR_POLICY_FILE` (`/app/config/policy.json` by default, which ships with a 3-title example snapshot).
- **API Permissions:** Per-service toggles strictly scoped to Seerr's documented API surface, with destructive actions (`DELETE /movie/{id}`, `DELETE /series/{id}`) and tag management off by default. Unlisted endpoints are always blocked (`403`/`405`).
- **Notifications:** Live-configured Discord, Ntfy, generic JSON webhooks, and SMTP email alerts.
- **Auth & API Keys:** Local password login (scrypt hash, rate-limited), OIDC PKCE Single Sign-On (`RS256`, `PS256`, `ES256`, `ES384`, `EdDSA`) with optional `Allowed users` and `Allowed groups` allowlists, reverse-proxy forward-auth (`RELAYARR_FORWARDAUTH_SECRET_FILE`), and scoped revocable API keys (`full` or `read`). Changing an existing local password requires the current one. When no local password is set, any signed-in full admin may set the first one; the first-run setup screen is the path used before any admin auth exists.

## OIDC Single Sign-On

1. Create a public PKCE OIDC client in your IdP (Pocket ID, Authentik, Keycloak, Google, Microsoft, Okta, Auth0, or generic OIDC) with redirect URI `<your-relayarr-url>/admin/ui/`.
2. Open **Settings → Admin → Auth & OIDC**, pick your provider preset, enter the **Issuer URL**, **Client ID**, and **Audience** (usually identical to Client ID).
3. **Important:** Set **Allowed users** (`RELAYARR_OIDC_ALLOWED_USERS`) and/or **Allowed groups** (`RELAYARR_OIDC_ALLOWED_GROUPS`) unless your IdP itself restricts which users can authenticate to this client. See [`SECURITY.md`](../SECURITY.md#oidc-access-control-trust-model).
4. Click **Save** — OIDC settings hot-reload live immediately.

## Settings Persistence & Live Reload

Settings edited in the UI are saved to `$RELAYARR_STATE_DIR/settings.json` (`0600`, or `RELAYARR_SETTINGS_FILE`; masked to fingerprints in API responses) and override env defaults at startup. Null clears a secret or notification URL. An empty string keeps the saved value. Saving any service URL/key, root folder, SMTP, or OIDC change hot-reloads the live gateway immediately with no restart required.
