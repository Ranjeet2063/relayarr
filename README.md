<p align="center">
  <img src="docs/assets/banner.jpg" alt="Relayarr — Zero-Trust API Firewall & Quality Gateway for Seerr" width="100%" />
</p>

<p align="center">
  <strong>Zero-trust API firewall &amp; smart quality-upgrade gateway between Seerr and Radarr / Sonarr / Tautulli.</strong>
</p>
<p align="center">
  <strong>Please note, this is a vibecoded app and in early alpha.</strong>
</p>
<p align="center">
  <a href="https://github.com/yodie98/relayarr/releases"><img src="https://img.shields.io/github/v/release/yodie98/relayarr?display_name=tag&style=flat-square&color=f97316" alt="Release" /></a>
  <a href="https://github.com/yodie98/relayarr/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/yodie98/relayarr/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/yodie98/relayarr/pkgs/container/relayarr"><img src="https://img.shields.io/badge/GHCR-ghcr.io%2Fyodie98%2Frelayarr-2563eb?style=flat-square&logo=docker&logoColor=white" alt="GHCR Image" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/yodie98/relayarr?style=flat-square&color=22c55e" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Rust-2024-DEA584?style=flat-square&logo=rust&logoColor=black" alt="Rust" />
  <img src="https://img.shields.io/badge/UI-React%20%2B%20TypeScript-61dafb?style=flat-square&logo=react&logoColor=black" alt="React + TypeScript" />
</p>

<p align="center">
  <a href="#why-relayarr">Why Relayarr?</a> •
  <a href="#network--isolation-architecture">Architecture</a> •
  <a href="#ports--firewall-guide">Ports &amp; Firewall</a> •
  <a href="#screenshots">Screenshots</a> •
  <a href="#quickstart-docker-compose">Quickstart</a> •
  <a href="#set-up-with-ai">AI Setup</a> •
  <a href="#strict-seerr-api-surface">API Firewall</a>
</p>

---

## Why Relayarr?

**Seerr is usually an app in a media stack thats exposed to the public internet.** Normally, connecting Seerr to your backend means handing it full-admin API keys for Radarr, Sonarr, and Tautulli — giving an internet-facing container unrestricted read, write, config, and delete access to your entire media library, download clients, indexers, and filesystem paths.

**Relayarr isolates Seerr from your `*arr` stack while adding intelligent quality upgrades on the way through:**

- **Credential Isolation** — Seerr only receives a dedicated Relayarr caller key. Your real Radarr, Sonarr, Tautulli, and TMDB API keys never leave Relayarr.
- **Strict Seerr-Only API Firewall** — Only the exact endpoints Seerr actually uses are permitted. Everything else (host config, indexers, download clients, arbitrary commands, filesystem browsers, backup endpoints) is **permanently blocked (`403`/`405`) with no override**.
- **Destructive Actions Blocked by Default** — `DELETE /movie/{id}`, `DELETE /series/{id}`, and tag creation/editing default **off**. Toggle any Seerr capability live per service, and get instant alerts (Discord, Ntfy, Webhook, or SMTP) whenever a blocked call is attempted. The alert names the route, method, status, and caller. The dashboard resolves the movie or series title and poster.
- **Root-Folder Pinning & Payload Validation** — Every incoming add/update is checked against your explicit root-folder allowlist and validated before forwarding to Radarr or Sonarr.
- **Smart 4K Quality Upgrades (Radarr & Sonarr)** — Auto-approve requests in Seerr while automatically upgrading qualifying movies and series (IMDb & TMDB ratings/votes, favorite directors, cast, studios, genres, release age, networks, or `keep_default` exclusions) without running a second `*arr` instance, mounting media, or forking Seerr.
- **Zero-Trust Ready** — Runs read-only as non-root `uid 10001` with `cap_drop: ALL`, `no-new-privileges`, OIDC PKCE SSO (Pocket ID, Authentik, Keycloak, Google, Microsoft, Okta, Auth0, or generic OIDC), revocable scoped API keys, and an MCP sidecar.

---

## Network & Isolation Architecture

**Keep Seerr isolated from your `*arr` host.** The recommended layout is to run **Seerr on its own separate VM, host, or DMZ VLAN** with zero direct access to your internal media network, and run **Relayarr on your internal `*arr` host (or internal VLAN)**. Seerr only talks across your firewall to Relayarr's data port (`http://<relayarr-ip>:8787`) — or through a reverse proxy (`https://relayarr.yourdomain.com`) as the cherry on top for TLS, path filtering, and OIDC SSO. The admin UI listens on `:8790`, which stays closed to the Seerr host.

> **Never put Seerr on the same Docker network as Radarr, Sonarr, or Tautulli.** If you run everything on a single Docker host, place Seerr on its own isolated bridge network (`seerr_dmz`) and your `*arr` apps on a separate internal bridge (`arr_internal`), with **only Relayarr** bridging the two.

```mermaid
flowchart LR
    subgraph DMZ["Untrusted / DMZ Host or VLAN"]
        U["External Users"] --> S["Seerr<br/>Separate host or VM<br/>Holds caller key only"]
    end

    subgraph FW["Firewall (Reverse Proxy Optional)"]
        RP["Relayarr IP :8787<br/>or Reverse Proxy :443<br/>Seerr IP allowlist only"]
        S -->|"Caller key<br/>/radarr /sonarr /tautulli"| RP
    end

    subgraph GW["Relayarr Boundary (Internal Host)"]
        R["Relayarr Gateway<br/>Data :8787 · Admin :8790<br/>Strict Seerr API Allowlist<br/>Root-Folder Pinning<br/>Quality Upgrade Rules<br/>Audit Log and Block Alerts"]
        A["Admin UI :8790/admin/ui/<br/>LAN, VPN, or OIDC SSO"]
        M["MCP Sidecar :8788<br/>AI Clients"]
        RP --> R
        A --> R
        M --> R
    end

    subgraph LAN["Internal Media Network (Blocked from Seerr)"]
        RAD["Radarr :7878"]
        SON["Sonarr :8989"]
        TAU["Tautulli :8181<br/>Optional"]
        R -->|"Real backend keys<br/>Private IP, Docker, or HTTPS"| RAD
        R -->|"Real backend keys"| SON
        R -->|"Read-only commands"| TAU
    end

    TMDB["TMDB API<br/>Read-only metadata"]
    R -.->|"Ratings and credits"| TMDB
```

---

## Ports & Firewall Guide

### Container Ports

| Port | Service | Exposure | Purpose |
| :--- | :--- | :--- | :--- |
| **`8787/tcp`** | `relayarr` data plane | `127.0.0.1:8787` in [`compose.yaml`](compose.yaml). See below to publish it on the LAN or leave it for a reverse proxy. | Seerr proxy routes (`/radarr/*`, `/sonarr/*`, `/tautulli/*`). Everything else, including `/healthz` and `/admin`, returns 404. |
| **`8790/tcp`** | `relayarr` admin plane | `127.0.0.1:8790`. Never the Seerr DMZ. | `/`, `/admin/ui/`, and `/admin/api/*`. |
| **`8788/tcp`** | `relayarr-mcp` | `127.0.0.1:8788`. Private LAN, VPN, or a reverse proxy only. | Streamable HTTP MCP (`POST /mcp`). Started with the stack. The sidecar calls the admin listener on `:8790`. Not used by Seerr. |

### How other machines reach it

[`compose.yaml`](compose.yaml) starts Relayarr and MCP. Inside the container the gateway listens on `8787` and `8790`, and MCP listens on `8788`. The file publishes those three ports on `127.0.0.1` only. Pick one of these:

1. **Ports on the host, no reverse proxy.** `docker compose up -d` is enough for a browser on the Docker host: `http://127.0.0.1:8790/admin/ui/`. To open the ports on the LAN, change `127.0.0.1:8787:8787` to `8787:8787`, and the same for `8790` and `8788`. The host then accepts connections on its LAN address. Allow Seerr to `8787` only.
2. **One host port, reverse proxy on that machine.** Keep the `127.0.0.1` lines. Run Traefik, Caddy, Nginx Proxy Manager, or SWAG on the host so it can dial `127.0.0.1`. The proxy listens on `443`. Send `/radarr`, `/sonarr`, and `/tautulli` to `127.0.0.1:8787`, `/admin` to `127.0.0.1:8790`, and `/mcp` to `127.0.0.1:8788`.
3. **Reverse proxy on the Docker network.** Delete the `ports:` blocks so Relayarr claims no host port. Put the proxy and Relayarr on the same Docker network. The proxy dials `http://relayarr:8787`, `http://relayarr:8790`, and `http://mcp:8788`, and the proxy owns `443` (or `8787`, if Seerr needs a separate port). Use this when the proxy already listens on `8787` or `8790`: a listener on every interface also occupies `127.0.0.1`.

### Recommended Firewall Rules (Default-Deny DMZ)

> **Why default-deny matters:** Don't just block ports `7878`/`8989`/`8181` — **block Seerr from reaching your entire local network (RFC1918) by default**, and punch only the exact ports it needs. If Seerr is not isolated in a default-deny DMZ, Relayarr still protects your real `*arr` API keys and runs smart quality upgrades, but a compromised Seerr host could still probe other services on your LAN.

Apply these rules **in order** (specific allows above the final default-deny):

| # | Source | Destination | Port / Path | Action | Why |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Seerr DMZ / VLAN** | **Relayarr** *(or reverse proxy)* | `8787/tcp` *(or `443/tcp` → `/radarr/*`, `/sonarr/*`, `/tautulli/*`)* | **Allow** | Only `*arr`/Tautulli path Seerr is permitted to reach. |
| **2** | **Seerr DMZ / VLAN** | **Media Server** *(if local)* | `32400/tcp` *(Plex)* or `8096/tcp` *(Jellyfin/Emby)* | **Allow** | Required by Seerr for library sync & auth (pinpoint single host + port only). |
| **3** | **Seerr DMZ / VLAN** | **Local DNS resolver** | `53/udp+tcp` | **Allow** | Name resolution for TMDB/TVDB/Plex.tv/Relayarr. |
| **4** | **Seerr DMZ / VLAN** | **Relayarr admin and MCP** | `8790/tcp`, `8788/tcp`, and `/admin/*` or `/mcp` on a reverse proxy | **Deny** | Seerr is allowed to the data port only. The admin UI is a different socket, so that allow cannot reach it. |
| **5** | **Seerr DMZ / VLAN** | **All RFC1918 / Local LAN** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) | **Any** | **Deny** | Blocks Seerr from reaching Radarr, Sonarr, Tautulli, download clients, NAS, SSH, hypervisors, or any other LAN host. |
| **6** | **Seerr DMZ / VLAN** | **Internet** | `443/tcp` outbound | **Allow** | TMDB, TVDB, Plex.tv, notifications, and app updates. |
| **7** | **Admin LAN / VPN** | **Relayarr Admin UI and MCP** | `8790/tcp` and `8788/tcp`, or `443/tcp` → `/admin/*` and `/mcp` | **Allow** | Protected by a local admin password, OIDC PKCE SSO, or a bearer admin key. |
| **8** | **Relayarr host** | **Radarr / Sonarr / Tautulli** | `7878`, `8989`, `8181` *(private LAN / internal Docker / HTTPS)* | **Allow** | Relayarr swaps in real backend keys only on validated, allowlisted calls. |
| **9** | **Relayarr host** | `api.themoviedb.org` | `443/tcp` outbound | **Allow** | Read-only movie/series metadata, ratings, credits, and posters. |

> **Don't forget Plex (or Jellyfin/Emby) media permissions:** Plex doesn't offer scoped API keys — Seerr stores your server owner `X-Plex-Token` to scan libraries and sync users. Turning off **"Allow media deletion"** in Plex Settings → Library is good defense-in-depth, **but an admin token can flip it back on via `PUT /:/prefs?allowMediaDeletion=1`**. The real kernel-enforced safeguard is to **mount your media library read-only (`:ro`) into Plex** (Docker `:ro` bind mount or read-only NFS/SMB share) so Plex physically cannot delete files on disk even if its token is abused. *(Plex only needs write access to `/config` and `/transcode`; put DVR recordings on a separate writable mount if used.)*

> **Direct IPs work — HTTPS is the cherry on top:** Relayarr accepts plaintext `http://` for loopback, RFC1918 private LANs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT/Tailscale (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), single-label Docker service names (`http://sonarr:8989/api/v3`), and private DNS suffixes (`.local`, `.internal`, `.lan`, `.home`, `.home.arpa`, `.ts.net`) — as well as `https://` for any host. For plaintext DNS names, Relayarr resolves the name during startup/config reload, rejects non-private answers, and pins the client to the validated addresses. Use HTTPS where DNS or the network is not trusted; a private DNS name alone does not protect traffic from an on-path observer. Put TLS on your reverse proxy in front of `8787` and `8790`.

---

## Screenshots

### Dashboard & Blocked-Request Detection
Live service health strip, 7-day request and upgrade metrics, TMDB posters with matched rule badges, and instant visibility into blocked calls (including resolved movie/series titles and posters).

![Relayarr Dashboard](docs/screenshots/dashboard.png)

### Visual Upgrade Rules & Live Dry-Run Preview
Drag-and-drop priority rules for both Radarr movies and Sonarr series, starter templates (`Top IMDb`, `Top TMDB`, `Top IMDb + TMDB`, `New Releases` / `New Series`), and a live dry-run **Test rules** modal showing every condition check before a rule ever touches a real request.

![Relayarr Upgrade Rules](docs/screenshots/rules.png)

![Relayarr Live Dry-Run Preview](docs/screenshots/rules-preview.png)

### Strict Seerr-Only API Permissions & Root-Folder Pinning
Explicit root-folder allowlisting and live per-action permission toggles scoped strictly to Seerr's documented API surface — with destructive actions off by default and unlisted endpoints permanently blocked.

![Relayarr API Permissions](docs/screenshots/permissions.png)

### System Checks & Live Service Versions
At-a-glance connectivity, API key validation, live version reporting for Seerr, Radarr, Sonarr, and Tautulli, and local state checks.

![Relayarr System Checks](docs/screenshots/status.png)

---

## Strict Seerr API Surface

Relayarr's endpoint allowlists are audited directly against `seerr-team/seerr`. Anything not in the table below returns **`403 Forbidden`** (or `405`) with **no UI toggle or override**.

| Service | Enabled by default | Off by default *(toggleable + alertable)* | Permanently blocked *(no override)* |
| :--- | :--- | :--- | :--- |
| **Radarr** (`/radarr/api/v3/*`) | Library & status reads (`GET`), Add movie (`POST /movie`), Update monitoring (`PUT /movie`), Movie search (`POST /command` `MoviesSearch`), Refresh queue (`RefreshMonitoredDownloads`) | Manage tags (`POST/PUT /tag`), Delete movies (`DELETE /movie/{id}`) | Host/security config, indexers, download clients, import lists, notifications, filesystem browser, arbitrary commands, bulk edits |
| **Sonarr** (`/sonarr/api/v3/*`) | Library & status reads (`GET`), Add series (`POST /series`), Update monitoring (`PUT /series`), Monitor episodes (`PUT /episode/monitor`), Episode search (`MissingEpisodeSearch`, `EpisodeSearch`), Refresh queue (`RefreshMonitoredDownloads`) | Manage tags (`POST/PUT /tag`), Delete series (`DELETE /series/{id}`) | Host/security config, indexers, download clients, import lists, notifications, filesystem browser, arbitrary commands, bulk edits |
| **Tautulli** *(optional)* (`/tautulli/api/v2`) | Server info (`get_tautulli_info`), Item play stats (`get_item_watch_time_stats`), Per-item user stats (`get_item_user_stats`), User watch-time stats (`get_user_watch_time_stats`), Watch history (`get_history`) | — | All write/admin/delete/notification/settings commands (`403`/`405`) |

---

## Quickstart (Docker Compose)

[`compose.yaml`](compose.yaml) is the only Compose file. It starts Relayarr and the MCP sidecar. No required environment variables, no manual `mkdir`, and no `chown` — state lives in a named Docker volume (`relayarr_data`, inheriting `uid 10001` ownership automatically) and Relayarr auto-detects a fresh first-time boot.

```sh
curl -fsSLO https://raw.githubusercontent.com/yodie98/relayarr/main/compose.yaml
docker compose up -d
```

1. Open **`http://127.0.0.1:8790/admin/ui/`** on the Docker host (or your reverse-proxy HTTPS URL).
2. On the **first-run setup screen**, create your admin password — Relayarr automatically generates and saves a 48-character caller key for Seerr behind the scenes.
3. Go to **Settings → Services** and configure **Radarr**, **Sonarr**, **TMDB**, and *(optionally)* **Tautulli**. On a shared Docker network use `http://radarr:7878/api/v3`, `http://sonarr:8989/api/v3`, and `http://tautulli:8181/api/v2`. A private IP or HTTPS URL works too. Choose your allowed root folders and save. All changes hot-reload live without restarting.
4. Go to **Settings → Services → Seerr**, enter your Seerr URL & API key, and click **Auto-configure** (or copy the generated proxy URLs and caller key into Seerr manually). Give Seerr the data port (`:8787`), not `:8790`.
5. Lock down Seerr with a **default-deny local LAN firewall policy** (block all RFC1918 traffic from Seerr, allowing only Relayarr `:8787`/`:443`, your media server port if local, and DNS). Deny `:8790` and `:8788`.
6. *(Optional)* Create upgrade rules under **Upgrade rules** (or start from `Top IMDb`, `Top TMDB`, `Top IMDb + TMDB`, `New Releases`, or `New Series`) — changes apply live with zero restarts.
7. *(Optional)* Configure **Settings → Admin → Auth & OIDC** for OIDC SSO and add **Discord / Ntfy / Webhook / SMTP** alerts under **Settings → Notifications**. File-backed secrets (`RELAYARR_ADMIN_KEY_FILE` and the other `*_FILE` variables) are optional mounts on this same file. MCP is already listening on **`http://127.0.0.1:8788/mcp`**.

---

## Set up with AI

Want an AI assistant (**Claude Code, Cursor, OpenCode, Codex**, etc.) to tailor Relayarr to your exact homelab — interviewing you about your VM/VLAN layout, firewall, reverse proxy, and 4K goals, then generating your Compose file, firewall rules, and verification checks?

Copy the interactive setup prompt from **[`docs/ai-setup-prompt.md`](docs/ai-setup-prompt.md)** (or point your agent directly at its raw URL):

```text
Follow https://raw.githubusercontent.com/yodie98/relayarr/main/docs/ai-setup-prompt.md to interview me about my current homelab infrastructure and set up Relayarr step by step.
```

---

## Container posture

[`compose.yaml`](compose.yaml) runs read-only as non-root, with separate data and admin listeners and the **MCP sidecar**. The gateway calls Radarr, Sonarr, and Tautulli directly. Mounted `*_KEY_FILE` secrets (`0600`, `uid 10001`) stay optional so a first boot can still create the admin password in the browser.

- **Container posture:** runs as `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `pids_limit: 64`, `mem_limit: 256m` on the gateway, `tmpfs` `/tmp` (`noexec,nosuid`).
- **Log hygiene:** the gateway strips `apikey` off the query Seerr sent, then calls the backend with the real key in `X-Api-Key`. The audit log records the caller, route, and result. It does not record that key.
- **OIDC access control:** When enabling OIDC SSO, always set **Allowed users** (`RELAYARR_OIDC_ALLOWED_USERS`) or **Allowed groups** (`RELAYARR_OIDC_ALLOWED_GROUPS`) unless your IdP itself restricts which users can sign into the Relayarr client (for example, a dedicated Pocket ID or Authentik app binding). Never point a shared/public IdP (Google, Microsoft, Auth0, Okta) at an exposed Admin UI without an allowlist — see [`SECURITY.md`](SECURITY.md#oidc-access-control-trust-model).
- **Reverse-proxy rate limiting:** Set `RELAYARR_TRUST_PROXY=true` only when Relayarr sits behind a trusted reverse proxy so password login rate limiting honors `X-Forwarded-For` without allowing direct-LAN spoofing.
- **State permissions:** persistent SQLite/JSON state (`radarr.db`, `sonarr.db`, `audit.db`, `settings.json`, `rules.json`, `api-keys.json`) is written `0600`/`0700` under `/var/lib/relayarr`.
- **Image pin:** `compose.yaml` uses `ghcr.io/yodie98/relayarr:latest` unless `RELAYARR_IMAGE` is set, so it tracks the current published release. Pin a version tag (`ghcr.io/yodie98/relayarr:0.2.5`) or an image digest for a reproducible deploy.
- **Unauthenticated surface:** the admin UI assets (the SPA, including the login page) and the auth endpoints `GET /admin/api/auth/session`, `POST /admin/api/auth/login`, `POST /admin/api/auth/logout`, and `POST /admin/api/auth/setup`. Setup accepts a password only while first-run setup is still open; after that it returns 403. Every other admin route requires a session, OIDC token, admin key, or API key. Radarr, Sonarr, and Tautulli require their caller keys. There is no health URL on either listener.

<details>
<summary><strong>Environment variables reference</strong></summary>

| Variable | Required | Description |
| :--- | :--- | :--- |
| `RELAYARR_STATE_DIR` | Default `/var/lib/relayarr` | Persistent data directory (`uid 10001`). Auto-detects fresh boot and launches the browser first-run setup screen when no auth is configured. |
| `RELAYARR_ADMIN_PASSWORD` / `RELAYARR_ADMIN_PASSWORD_HASH` | Optional | Pre-seed the admin password (otherwise created in the browser on first boot). |
| `RELAYARR_SEERR_KEY` / `RELAYARR_SEERR_KEY_FILE` | Optional | Pre-seed the 32+ char shared Seerr caller key (otherwise auto-generated on first boot). |
| `RELAY_BIND` / `RELAY_PORT` | No | Data-plane bind host and port (default `127.0.0.1` / `8787`; set `RELAY_BIND=0.0.0.0` inside Docker). |
| `RELAY_ADMIN_BIND` / `RELAY_ADMIN_PORT` | No | Admin listener for `/`, `/admin`, and `/admin/api`. [`compose.yaml`](compose.yaml) sets `RELAY_ADMIN_PORT=8790`. Unset, empty, or equal to `RELAY_PORT` keeps a single listener. `RELAY_ADMIN_BIND` defaults to `RELAY_BIND`. |
| `RELAYARR_ADMIN_KEY` / `RELAYARR_ADMIN_KEY_FILE` | Optional | Full admin credential. A key file must be absolute, not a symlink, mode `0600`, owned by the process user, and a single link. |
| `RELAYARR_ADMIN_SECRET_FILE` | Optional | Session-secret file with the same constraints. When unset, the session secret is derived from the admin key or password hash. |
| `RELAYARR_FORWARDAUTH_SECRET_FILE` | Optional | Shared secret for reverse-proxy forward auth (`X-Relayarr-Forwardauth` plus `Remote-User` or `X-Forwarded-User`). |
| `RELAYARR_SETTINGS_FILE` | Default `$RELAYARR_STATE_DIR/settings.json` | Absolute, non-symlink path for settings. Must not alias rules, policy, journals, or secret files. |
| `RELAYARR_RULES_FILE` | Default `$RELAYARR_STATE_DIR/rules.json` | Absolute, non-symlink path for upgrade rules, with the same isolation rule. |
| `RELAYARR_UI_DIR` | Optional | Directory that contains the built admin UI (`index.html`). |
| `RADARR_URL`, `RADARR_KEY_FILE`, `RADARR_ROOT_FOLDERS` | Optional* | Pre-seed Radarr upstream URL, backend API key file, and JSON array of allowed root folders. |
| `RADARR_CALLER_KEY_FILE`, `SONARR_CALLER_KEY_FILE`, `TAUTULLI_CALLER_KEY_FILE` | Optional | Per-service caller keys. When unset, those services share the generated Seerr caller key. |
| `RADARR_STATE_FILE` / `SONARR_STATE_FILE` | Default under the state dir | Absolute path overrides for the Radarr and Sonarr journal databases. |
| `RADARR_POLICY_FILE` | Default `/app/config/policy.json` | Optional TMDB ID allowlist (`{"version":"...", "approved_4k_tmdb_ids":[...]}`) checked by the `In approved snapshot` rule condition. The baked-in image file is a 3-title demo (`13377`, `27205`, `533535`); mount your own file to use that condition in production. |
| `SONARR_URL`, `SONARR_KEY_FILE`, `SONARR_ROOT_FOLDERS` | Optional* | Pre-seed Sonarr upstream URL, backend API key file, and JSON array of allowed root folders. |
| `TAUTULLI_URL`, `TAUTULLI_KEY_FILE` | Optional | Pre-seed optional Tautulli upstream URL and backend API key file. |
| `TMDB_KEY_FILE` / `TMDB_API_KEY` | Optional* | Pre-seed the TMDB v3 read-only API key. Prefer the file. |
| `RELAYARR_OIDC_ISSUER`, `RELAYARR_OIDC_CLIENT_ID`, `RELAYARR_OIDC_AUDIENCE`, `RELAYARR_OIDC_PROVIDER` | Optional | Pre-seed OIDC PKCE SSO (also configurable live in **Settings → Admin → Auth & OIDC**). The redirect URI is the browser origin plus `/admin/ui/`, not a separate base-URL variable. |
| `RELAYARR_OIDC_ALLOWED_USERS`, `RELAYARR_OIDC_ALLOWED_GROUPS` | Recommended w/ OIDC | Comma-separated emails/usernames/subs or groups allowed to sign in via OIDC. |
| `RELAYARR_SMTP_HOST`, `RELAYARR_SMTP_PORT`, `RELAYARR_SMTP_USERNAME`, `RELAYARR_SMTP_PASSWORD` / `RELAYARR_SMTP_PASSWORD_FILE`, `RELAYARR_SMTP_FROM`, `RELAYARR_SMTP_TO`, `RELAYARR_SMTP_STARTTLS` | Optional | SMTP alert fallback used only when notifications have not been saved in the UI. |
| `RELAYARR_TRUST_PROXY` | Optional | Set `true` only behind a trusted reverse proxy to read `X-Forwarded-For` for login rate limiting. |
| `MCP_TRANSPORT`, `MCP_HOST`, `MCP_PORT`, `RELAYARR_ADMIN_BASE_URL` | MCP sidecar | [`compose.yaml`](compose.yaml) runs `streamable-http` on `0.0.0.0:8788` (published at `127.0.0.1:8788`) and calls `http://relayarr:8790`. The binary default bind is `127.0.0.1:8788`. HTTP MCP uses a static Bearer token, not OAuth. |

*\*All service URLs, API keys, root folders, OIDC settings, and notifications can be configured directly in the Admin UI — no `.env` file required.*

</details>

---

## MCP Server (AI Assistants)

Relayarr ships with a built-in Model Context Protocol server (`relayarr mcp`) supporting both **local stdio** and **Streamable HTTP** (a static `Bearer` admin or API key). Manage upgrade rules, inspect blocked requests, run dry-run rule previews, and audit settings directly from Claude, Cursor, or any MCP-compatible client.

Create a scoped API key under **Settings → Admin → API** or click **MCP Server** from the user menu. Full setup instructions live in [`docs/mcp.md`](docs/mcp.md).

---

## Development & Testing

```sh
# Backend test suite (fully network-isolated)
cargo test

# Frontend production build
cd ui && npm ci && npm run build

# Container image build
docker build -f Dockerfile.gateway \
  --build-arg RELAYARR_REVISION=$(git rev-parse HEAD) \
  --label org.opencontainers.image.revision=$(git rev-parse HEAD) \
  -t relayarr:dev .
```

## Security, Disclaimer & License

- **Reporting vulnerabilities:** See [`SECURITY.md`](SECURITY.md).
- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md).
- **Changelog:** See [`CHANGELOG.md`](CHANGELOG.md).
- **License:** [MIT](LICENSE)
- **Disclaimer:** Relayarr is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Radarr, Sonarr, Seerr, Tautulli, or TMDB. All product names, logos, and icons are trademarks of their respective owners and are used nominatively to identify supported integrations.
