# Local Dev Environment (Isolated Backend + Vite HMR)

Rapid UI + backend iteration loop with zero image rebuilds and zero production writes:

- **`dev/run_dev_backend.py`** — runs local mock upstreams (Radarr, Sonarr, Tautulli,
  Seerr on `127.0.0.1:18781–18784`, canonical `/api/v3`, `/api/v2`, `/api/v1` paths)
  plus the real Relayarr gateway on `127.0.0.1:8789`
  backed by an isolated state/secrets directory (`~/.local/share/relayarr-dev/`).
  Any edit under `quality_relay/*.py` restarts the gateway automatically in ~1s.
  Pass `--reset` to wipe and re-seed dev state.
- **`dev/local-vite.sh`** — runs Vite HMR on `:5173`, proxying `/admin/api` to
  `VITE_DEV_PROXY_TARGET` (default `http://127.0.0.1:8789`). Any edit under
  `ui/src/` updates the browser instantaneously.

## Quick Start

```sh
# Terminal 1: isolated dev backend + mock upstreams (auto-reloads on .py edits)
python3 dev/run_dev_backend.py

# Terminal 2: Vite dev server (HMR on UI edits)
./dev/local-vite.sh
```

Open `http://localhost:5173/admin/ui/` (or your reverse-proxied dev hostname).
Default dev password is `dev-password-123` (override via `DEV_ADMIN_PASSWORD`).
Optional OIDC env vars: `DEV_OIDC_ISSUER`, `DEV_OIDC_AUDIENCE`, `DEV_OIDC_CLIENT_ID`,
`DEV_OIDC_PROVIDER`, and `DEV_APP_URL`.
