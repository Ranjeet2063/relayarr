# Contributing to Relayarr

Thank you for helping improve Relayarr!

## Local Development

### Prerequisites

- Python 3.12+ (production container runs **Python 3.14**)
- Node.js 22+ (for the React + TypeScript Admin UI)

### Running Tests

The backend test suite is fully network-isolated (uses local loopback fixtures only):

```sh
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.lock
pip install -e ".[test]"
python -m pytest -q
```

### Building the Admin UI

```sh
cd ui
npm ci
npm run build
```

### Live-Reload Dev Environment

To run the isolated dev backend (mock Radarr/Sonarr/Tautulli/Seerr + auto-reloading gateway) alongside Vite HMR, see [`dev/README.md`](dev/README.md):

```sh
python dev/run_dev_backend.py
# In a second terminal:
cd ui && npm run dev
```

### Building the Container Image

```sh
docker build -f Dockerfile.gateway \
  --build-arg RELAYARR_REVISION=$(git rev-parse HEAD) \
  --label org.opencontainers.image.revision=$(git rev-parse HEAD) \
  -t relayarr:dev .
```

## Security & Hygiene Guidelines

- **Never commit or paste secrets, API keys, passwords, or private hostnames** into commits, issues, PRs, or log excerpts.
- Any change touching authentication, API allowlists, credential handling, or upstream validation (`quality_relay/admin.py`, `gateway_runtime.py`, `radarr_security.py`, `sonarr.py`, `tautulli.py`, `actions.py`, `settings_store.py`) must include regression tests.
- Keep Relayarr's strict Seerr-only API firewall intact: endpoints outside Seerr's documented API surface remain blocked (`403`/`405`) with no override.

## Pull Requests

1. Open an issue or keep PRs focused on a single bug fix or feature.
2. Run `python -m pytest -q` and `cd ui && npm run build` and include the results in your PR description.
3. Update relevant documentation (`README.md`, `docs/`, `CHANGELOG.md`) when behavior changes.
