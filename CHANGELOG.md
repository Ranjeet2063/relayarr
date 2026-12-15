# Changelog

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
- **MCP Server**: Built-in Model Context Protocol server (`quality_relay.mcp_server`) supporting stdio and Streamable HTTP with scoped API keys.
