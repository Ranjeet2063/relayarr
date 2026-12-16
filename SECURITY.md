# Security Policy

## Security Model

Relayarr is designed as a narrow, fail-closed API firewall and quality-upgrade gateway between **Seerr** and **Radarr / Sonarr / Tautulli**:

- **Credential isolation**: Caller keys presented by Seerr are validated at startup to be distinct from all upstream Radarr, Sonarr, Tautulli, and TMDB keys. Real upstream credentials never leave Relayarr, and connection tests (`POST /admin/api/settings/test`) never forward stored keys to unsaved URLs.
- **Strict Seerr-only API firewall**: Only documented endpoints used by Seerr are permitted. Any endpoint or command outside Seerr's documented surface is unconditionally rejected (`403`/`405`) with no override. Destructive actions (`DELETE /movie/{id}`, `DELETE /series/{id}`) and optional tag writes default **off**.
- **Root-folder allowlist**: Add and update requests are validated against explicit canonical root folders.
- **Fail-closed writes & journaling**: Mutations are journaled in SQLite so uncertain outcomes are never blindly replayed.
- **Secret redaction**: API keys and tokens are never logged; audit logs store only `sha256[:16]` fingerprints.
- **Hardened container defaults**: Non-root (`uid 10001`), read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`.

## OIDC Access Control Trust Model

Relayarr supports PKCE Single Sign-On against standard OIDC providers (`RS256`, `PS256`, `ES256`, `ES384`, `EdDSA`). **Read this before enabling OIDC:**

- If **both** `Allowed users` (`RELAYARR_OIDC_ALLOWED_USERS`) and `Allowed groups` (`RELAYARR_OIDC_ALLOWED_GROUPS`) are left empty, **any account authorized by your OIDC issuer for that client/audience receives full Relayarr admin access**.
- When `RELAYARR_OIDC_CLIENT_ID` is configured, tokens must also carry a matching `azp` or `client_id` claim; tokens with neither claim fail closed.
- That is only safe on a private/dedicated IdP where the IdP itself restricts which users can access the Relayarr client (for example, Pocket ID or Authentik with per-client user/group bindings).
- **Never** point a shared or public identity provider (Google, Microsoft, Auth0, Okta, etc.) at an exposed Admin UI without setting `Allowed users` or `Allowed groups` in **Settings → Admin → Auth & OIDC** (or via env vars).

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for suspected security vulnerabilities.

Report vulnerabilities privately using [GitHub Private Vulnerability Reporting](https://github.com/yodie98/relayarr/security/advisories/new) on `yodie98/relayarr`. Include reproduction steps, affected version/commit, and estimated impact. Never include live API keys, passwords, or private hostnames in reports.
