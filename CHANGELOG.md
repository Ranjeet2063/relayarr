# Changelog

## v0.2.10

- **Root-folder setup.** Warn when Radarr or Sonarr has no allowed root folder selected, and prevent saving an empty selection after folders load. Connection testing remains available when usable credentials are present. Healthy setup cards keep the green check without redundant “Connected” or “Default at …” text.
- **Listener ports and Compose defaults.** Seerr data now defaults to port `8791`; admin UI and MCP remain on `8790`. The Compose anchor is removed and both ports publish on all host interfaces by default, with notes for localhost and container reverse-proxy setups.

## v0.2.9

- **Seerr movie requests.** Translate Seerr's `searchNow` option into Radarr's `addOptions.searchForMovie`, so movie requests pass Relayarr validation and preserve Seerr's search choice.
- **Clippy.** Fix a boolean assertion lint that blocked CI.

## v0.2.8

- **Service URLs.** Radarr, Sonarr, and Tautulli show a hostname and an IP example. A host or IP without `/api/v3` or `/api/v2` gets that path on save and on Test connection.
- **Seerr auto-configure.** Updating a Radarr or Sonarr server no longer sends `id`. Seerr rejects that field as read-only (`HTTP 400`). Auto-configure all configures every ready service.
- **Seerr status.** When Radarr, Sonarr, or Tautulli is configured in Relayarr, the Seerr system check requires that same service in Seerr to point at Relayarr. Radarr and Sonarr must also be the default server.

## v0.2.7

- **No TMDB API key.** Relayarr does not call `api.themoviedb.org`. Movie ids and scores come from Radarr. Series ids and the one series rating come from Sonarr.
- **Movie rules** can match the IMDb id and the IMDb, TMDB, Trakt, Metacritic, and Rotten Tomatoes scores Radarr stores. A missing or zero score does not match a minimum.
- **Series rules** can match TVDB, TVmaze, IMDb, and TMDB ids, plus TVRage when Sonarr sends one. The rating Sonarr stores is the series rating. Sonarr does not provide a second score.
- **Seerr connection info.** The host, URL base, key fingerprint, and default flag stay inside Connection info. Auto-configure is available again when a saved Seerr server uses the Relayarr host and port but the URL base or key does not match, and that click updates the existing server.
- **MCP is part of Relayarr.** `POST /mcp` is on the admin UI port. It stays off until **Settings → Admin → API** enables it, and it is not on the Seerr port. The separate MCP container is gone. Clients use an API key. `RELAYARR_ADMIN_KEY` is not required for the gateway to serve MCP.

## v0.2.6

- **Saved service settings stay on screen.** A Radarr, Sonarr, or Tautulli URL and API key remain after save, including before a root folder is selected. The key field still clears the typed secret and shows that a key is saved.
- **Seerr auto-configure waits for backends.** Radarr, Sonarr, and Tautulli that have no URL and API key are marked “Not set” and are not enrolled.

## v0.2.5

- **No Seerr service URL.** Auto-configure uses the Application URL. When admin and Seerr listen on different ports, it keeps that hostname and uses the data port (`RELAY_PORT`, default `8787`). The separate field and the “set the Seerr service URL” warning are gone.

## v0.2.4

- **One Compose file:** [`compose.yaml`](compose.yaml) starts the gateway (Seerr on `8787`, admin UI on `8790`) and the MCP sidecar on `8788`. The gateway calls Radarr, Sonarr, and Tautulli directly. Host loopback, LAN publish, and a Docker-network reverse proxy are documented on that file. The separate quickstart, hardened, and operator Compose examples are removed.
- **No health URL:** `8787` serves only `/radarr`, `/sonarr`, and `/tautulli`. `8790` serves the admin UI and API. `relayarr --healthcheck` checks that the data port accepts a connection.
- **Service URLs stay in the admin UI.** The Compose file does not set Radarr, Sonarr, or Tautulli endpoints.

## v0.2.3

- **Separate admin listener:** Optional `RELAY_ADMIN_PORT`. When it is set and different from the service port, that socket serves `/healthz` and the Seerr mounts only, and the admin socket serves the UI and `/admin/api`. Leaving it unset keeps a single listener.
- **Seerr service URL:** `app.service_url` is the base used when enrolling Seerr on a split install, so auto-configure does not reuse the admin Application URL.
- **Fixes since v0.2.2:** Private DNS pinning for backend calls, loopback MCP by default, secrets and rules-path checks, OIDC ID-token nonce, session revoke on logout, and the journal and rules fail-closed work in `#55`–`#66`.

## v0.2.2

- **OIDC JWT verification fix:** Enabled `jsonwebtoken`'s `rust_crypto` feature (required in `jsonwebtoken` 12) so OIDC token verification initializes a crypto provider cleanly instead of panicking at runtime, and added a regression test exercising JWT crypto verification.
- **Direct LAN HTTP auto-detection fix:** Default auto-detected Instance URL and Connect Seerr scheme to `http://` when no `X-Forwarded-Proto: https` header is present (fixing fresh LAN IP installs showing `https://`).
- **Unconfigured Tautulli status:** Show a neutral icon on Settings → Status and hide Tautulli from the Dashboard services strip when optional Tautulli is not configured.

## v0.2.1

- **Pure Rust + React repository:** Removed the legacy Python codebase, tests, and tooling (`-16,000+` lines) and promoted the Rust crate (`Cargo.toml`, `Cargo.lock`, `src/`) to the repository root.
- **Native Rust dev mode (`relayarr dev`):** Replaced the Python dev runner and mock upstreams with a built-in `relayarr dev [--reset]` subcommand running loopback Radarr, Sonarr, Tautulli, and Seerr mocks alongside the live gateway in a single binary.
- **Dependency upgrades:** Upgraded `base64` (`0.23`), `hmac` (`0.13`), `jsonwebtoken` (`12`), `rand` (`0.10`), `rusqlite` (`0.44` with newer bundled SQLite), `scrypt` (`0.12`), and `sha2` (`0.11`); removed unused `tower-http`; and configured grouped weekly Dependabot updates.

## v0.2.0 — Rust Backend Rewrite

- **Full drop-in Rust rewrite (`relayarr` binary):** Rewrote the entire gateway, Radarr/Sonarr/Tautulli security adapters, visual rules engine, SQLite audit & deduplication journals, scrypt/session/OIDC auth, notifications (SMTP/Discord/Ntfy/Webhook), Seerr auto-configuration, Admin API, SPA static server, and 26-tool MCP server (`stdio` + Streamable HTTP) in memory-safe Rust (`axum`, `tokio`, `reqwest`/`rustls`, bundled `rusqlite`, `arc-swap`).
- **Zero migration required:** 100% compatible with existing `v0.1.x` `settings.json`, `rules.json`, `api-keys.json`, `audit.db`, `radarr.db`, `sonarr.db`, `config/policy.json`, environment variables, secret files, and `scrypt` password hashes.
- **Distroless container & ~10× smaller footprint:** Switched `Dockerfile.gateway` to `gcr.io/distroless/cc-debian12:nonroot` (no shell, no Python, no curl inside the container) with a single `~7.7 MB` binary running at `~8 MiB` RSS and built-in `--check`, `--healthcheck`, `--tcp-check`, `--hash-password`, and `mcp` subcommands.
- **Lock-free live hot-reload:** Saving settings atomically swaps the live runtime via `ArcSwap` with zero request interruption.

## v0.1.5

- **New adaptive transparent padlock logo & banner:** Replaced the Relayarr icon across the UI, browser favicons (`prefers-color-scheme`), and README hero banner with the new minimalist padlock logo in clean transparent-background light (`relayarr-icon-light.png`) and dark (`relayarr-icon-dark.png`) variants.
- **12-color Accent Picker (defaults to Blue):** Added a live 12-color accent swatch picker right below **Theme** in the user menu (`Blue`, `Sky`, `Indigo`, `Violet`, `Purple`, `Pink`, `Rose`, `Red`, `Orange`, `Amber`, `Emerald`, `Teal`), persisted to `localStorage` with zero-flash startup and full light/dark OKLCH tuning.
- **Theme-safe service pills:** Switched active Radarr/Sonarr/Seerr/Tautulli/TMDB service buttons in Settings to soft accent-tinted outlines so service icons stay crisp across all themes and accent colors.

## v0.1.4

- **Upgrade Rules & Preview redesign:** Replaced the bottom Preview card with a focused **Test rules** modal right next to **New rule** (single smart search bar supporting title lookup or raw TMDB/TVDB IDs with automatic evaluation), overhauled the **New / Edit Rule** modal into clean `When` / `Then` cards with a collapsible draft tester and pinned summary footer, added Radarr/Sonarr icons to service tabs, and unified profile pills to green (upgraded) / blue (default).
- **Compact desktop sidebar:** Tightened default desktop sidebar width from `16rem` (`272px`) to `13rem` (`221px`), tuned drag-resize bounds (`180–360px`), and fixed double-click reset.
- **Relayarr branding in Service Health & Status:** Renamed **Gateway** / **Rules & Gateway** to **Relayarr** with the Relayarr icon and live version badge on Dashboard and Settings → Status.

## v0.1.3

- **Mobile dialog & viewport fixes:** Switched all modals to dynamic viewport height (`100dvh`) with internal scrolling so mobile browser toolbars and keyboards never push dialogs off-screen; pinned the **Cancel / Save rule** footer with iOS safe-area padding on the New/Edit Rule dialog; made condition inputs, search boxes, and popovers responsive on narrow mobile screens; added `viewport-fit=cover` and `overflow-x: clip` to prevent horizontal drift.

## v0.1.2

- **Live hot-reload on settings save:** Saving service URLs/keys, allowed root folders, SMTP, or OIDC settings now atomically hot-reloads the live gateway in-process — no more "Restart required" banner or "Restart gateway" button.
- **Dashboard & Activity polish:** Upgraded profile pills are now green, unchanged requests display the requested profile name in a blue pill (including automatic profile backfill for existing Radarr/Sonarr requests), removed inline Test buttons from Recent requests and Activity rows, and reformatted the Dashboard service health strip into a clean 2-column grid on mobile.
- **Root redirect & build speed:** Visiting `/` now redirects straight to `/admin/ui/` when the Admin UI is enabled, and the multi-arch container build compiles the UI natively via `--platform=$BUILDPLATFORM`.
- **Documentation & DMZ hardening:** Simplified Mermaid architecture diagram for clean GitHub rendering, added explicit default-deny RFC1918 DMZ firewall guidance for Seerr, and added Plex read-only (`:ro`) media mount hardening guidance.

## v0.1.1

- **Zero-config first-run setup:** Relayarr now auto-detects a fresh install, automatically generates and persists the Seerr caller key, and prompts you to create your admin password right in the browser (`POST /admin/api/auth/setup`, permanently locked once completed) — zero required password or key env vars.
- **Named Docker volume quickstart:** The Compose file uses a named `relayarr_data` volume that automatically inherits `uid 10001` ownership from the image (no `mkdir` or `chown` step needed).
- **Clearer DMZ isolation guidance:** Clarified in `README.md` and Compose examples that Seerr should live on its own separate host/VM/DMZ VLAN (never on the `*arr` Docker network).
- **AI-guided setup prompt:** Added [`docs/ai-setup-prompt.md`](docs/ai-setup-prompt.md) so AI assistants (Claude Code, Cursor, OpenCode, Codex) can interview you about your existing homelab and generate tailored Compose, firewall, and verification steps.

## v0.1.0 — Initial Public Release

### Highlights
- **Selective quality-upgrade rules** for Radarr and Sonarr with priority drag-and-drop ordering, AND/OR condition groups, relative release-age filters (`release_age_days`, `is_current_year`), `keep_default` exclusion actions, optional root-folder overrides, starter templates, and inline draft testing.
- **Strict Seerr-only API firewall** covering every documented Seerr endpoint for Radarr, Sonarr, and Tautulli — destructive deletes and optional tag writes default off, and all unlisted endpoints are permanently blocked with no override.
- **Native Radarr & Sonarr add behavior**: forwards Seerr's `addOptions` natively with zero background worker queues.
- **Admin UI**:
  - Live service health strip, 7-day KPIs, Recent requests, and Recently blocked requests with movie/series posters and click-any-row detail popups.
  - Full Activity and Security Log with pagination, TMDB poster/title backfill, and Seerr requester attribution.
  - Redesigned Seerr Server Routing, Notifications (Discord, Ntfy, Generic Webhook, SMTP), API Keys, and OIDC / Local Auth settings pages.
  - `⌘K` / `Ctrl+K` Command Palette with live Radarr/Sonarr title search directly into Rules Preview.
- **Setup Mode & Optional Services**: Boot straight into the Admin UI with just `RELAYARR_STATE_DIR` and `RELAYARR_ADMIN_PASSWORD`; Tautulli (and Radarr/Sonarr during initial setup) are optional.
- **MCP Server**: Built-in Model Context Protocol server (`relayarr mcp`) supporting stdio and Streamable HTTP with scoped API keys.
