# Contributing to Relayarr

Thank you for helping improve Relayarr!

## Local Development

### Prerequisites

- Rust stable toolchain (edition 2024, with `clippy`)
- Node.js 22+ (for the React + TypeScript Admin UI)

### Running Tests

The backend test suite is fully network-isolated (uses local loopback fixtures only):

```sh
cargo clippy --all-targets -- -D warnings
cargo test
```

### Building the Admin UI

```sh
cd ui
npm ci
npm run build
```

### Live-Reload Dev Environment

To run the isolated dev backend (mock Radarr/Sonarr/Tautulli/Seerr + local Relayarr gateway) alongside Vite HMR, see [`dev/README.md`](dev/README.md):

```sh
cargo run -- dev
# In a second terminal:
./dev/local-vite.sh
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
- Any change touching authentication, API allowlists, credential handling, or upstream validation (`src/admin.rs`, `src/runtime.rs`, `src/radarr.rs`, `src/sonarr.rs`, `src/tautulli.rs`, `src/actions.rs`, `src/settings_store.rs`) must include regression tests.
- Keep Relayarr's strict Seerr-only API firewall intact: endpoints outside Seerr's documented API surface remain blocked (`403`/`405`) with no override.

## Pull Requests

1. Open an issue or keep PRs focused on a single bug fix or feature.
2. Run `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `cd ui && npm run build`, and include the results in your PR description.
3. Update relevant documentation (`README.md`, `docs/`, `CHANGELOG.md`) when behavior changes.
