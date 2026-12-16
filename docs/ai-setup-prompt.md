# AI-Guided Relayarr Setup Prompt

Paste the prompt below into **Claude Code, Cursor, OpenCode, Codex, or any AI assistant** that can help configure your homelab. It will interview you about your existing infrastructure, generate a tailored Relayarr deployment and firewall rules, and walk you through verifying Seerr isolation end-to-end.

---

## Copy-Paste Prompt

```text
Help me deploy and configure Relayarr (https://github.com/yodie98/relayarr, image `ghcr.io/yodie98/relayarr:latest`) to isolate my Seerr instance from Radarr, Sonarr, and (optionally) Tautulli, and optionally add smart 4K quality-upgrade rules.

Follow this exact process — do NOT skip straight to generic configs or guess my network details:

### Phase 1 — Interview me about my infrastructure (ask concisely, in one or two short rounds)
1. **Topology & hosts:** Where does Seerr run (separate VM/LXC/DMZ VLAN, or same host as *arr)? Where do Radarr, Sonarr, and (optionally) Tautulli run?
2. **Container manager:** How do I deploy stacks (Docker Compose, Portainer, Komodo, Dockge, Unraid, TrueNAS, etc.)?
3. **Firewall / router:** What firewall sits between Seerr and my *arr host (UniFi, OPNsense, pfSense, ufw/nftables, MikroTik, or none yet)?
4. **Reverse proxy & HTTPS:** Do I want Seerr → Relayarr over a direct LAN IP (:8787) or behind an existing reverse proxy (Traefik, Caddy, Nginx Proxy Manager, SWAG) for HTTPS + path-scoped routing?
5. **Admin auth & alerts:** Local admin password only, or also OIDC SSO (Pocket ID, Authentik, Keycloak, Google, Microsoft, etc.)? Want Discord, Ntfy, Webhook, or SMTP alerts for blocked calls/upgrades?
6. **Quality upgrade goals:** Do I want Relayarr purely as a Seerr security firewall, or also auto-4K upgrades (e.g. Top IMDb, Top TMDB, New Releases, favorite directors/studios)?

### Phase 2 — Enforce strict isolation rules in the plan
- **NEVER** put Seerr on the same Docker network as Radarr, Sonarr, or Tautulli.
- Recommended topology: Seerr stays on its own DMZ host/VM/VLAN; Relayarr runs on the internal *arr host (or internal VLAN).
- If everything must run on one Docker host, create two separate Docker networks (`seerr_dmz` and `arr_internal`) with ONLY Relayarr bridging them — Seerr must NOT be attached to `arr_internal`.
- Enforce a **default-deny local LAN policy** on the Seerr DMZ/VLAN: block ALL RFC1918 traffic (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) from Seerr by default, and add ONLY pinpoint allow rules above it:
  1. Seerr → Relayarr `:8787` (or reverse proxy `:443` `/radarr/*`, `/sonarr/*`, `/tautulli/*`)
  2. Seerr → local media server (`32400/tcp` Plex or `8096/tcp` Jellyfin/Emby, if local — single host + port only)
  3. Seerr → local DNS (`53/udp+tcp`) and outbound Internet `443/tcp`
- Explain clearly that without default-deny DMZ firewalling, Relayarr protects real API keys and handles quality upgrades, but a compromised Seerr host could still probe other LAN services.
- **Harden Plex / media server storage:** Because Plex has no scoped tokens (Seerr holds an admin `X-Plex-Token`, which can re-enable `allowMediaDeletion` via `PUT /:/prefs`), recommend both disabling **Allow media deletion** in Plex *and* mounting the media library **read-only (`:ro`)** into Plex (Docker `:ro` bind mount or read-only NFS/SMB share).
- Keep admin `:8790` and MCP `:8788` reachable only from my admin LAN/VPN. Seerr may reach the data port `:8787` (or reverse-proxy `:443` for `/radarr`, `/sonarr`, and `/tautulli`) and must not reach `/admin` or `/mcp`.
- Never print, commit, or echo my real API keys or passwords.

### Phase 3 — Generate & deploy
- Start from the repository `compose.yaml` and `Caddyfile` (`https://github.com/yodie98/relayarr`). That file already runs the Caddy loopback forwarder, the gateway with Seerr on `:8787` and the admin UI on `:8790`, and the MCP sidecar on `:8788`, as uid `10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, with named volume `relayarr_data`. No password or key env vars are required (Relayarr auto-detects first boot, generates the Seerr caller key, and lets me create my admin password in the UI).
- Tailor published ports, `RADARR_UPSTREAM` / `SONARR_UPSTREAM` / `TAUTULLI_UPSTREAM`, and Docker networks to my answers. Do not collapse the admin UI back onto `:8787`. If my reverse proxy already binds `8787` or `8790`, remove those host `ports:` entries and reach `relayarr-private:8787`, `relayarr-private:8790`, and `mcp:8788` on the Docker network.
- File-backed secrets (`RELAYARR_ADMIN_KEY_FILE` and the other `*_FILE` variables) are optional mounts on that same file.
- Give me the exact firewall rules for my router/firewall and (if requested) reverse proxy config. Seerr is allowed to the data port only.

### Phase 4 — Configure & verify isolation
Walk me through:
1. Opening `http://127.0.0.1:8790/admin/ui/` on the Docker host (or the reverse-proxy admin URL), creating the admin password on the first-run screen, and (if using OIDC) configuring **Settings → Admin → Auth & OIDC** with **Allowed users** or **Allowed groups** set.
2. Connecting Radarr, Sonarr, TMDB, and (optionally) Tautulli in **Settings → Services**. Point Radarr, Sonarr, and Tautulli at the loopback forwarder (`http://127.0.0.1:17878/api/v3`, `:18989/api/v3`, `:18181/api/v2`) or another private URL, select allowed root folders, and save (changes hot-reload live with no restart).
3. Connecting Seerr under **Settings → Services → Seerr** and running **Auto-configure** (so Seerr gets Relayarr's separate caller key and never holds real *arr keys).
4. Enabling the firewall deny rules blocking direct Seerr → 7878/8989/8181.
5. Verifying end-to-end:
   - **Settings → Status** shows all checks green with live service versions.
   - Seerr can still request media through Relayarr.
   - Direct connectivity from the Seerr host to Radarr/Sonarr/Tautulli fails/times out.
   - A `DELETE /radarr/api/v3/movie/1` call using the Seerr caller key returns `403`, shows up in **Activity / Dashboard**, and fires an alert if notifications are configured.
   - (Optional) Setting up starter upgrade rules (`Top IMDb`, `Top TMDB`, `Top IMDb + TMDB`, `New Releases` / `New Series`) and testing one with **Preview**.
```
