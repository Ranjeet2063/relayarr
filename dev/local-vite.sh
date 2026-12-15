#!/usr/bin/env bash
# Instant local UI dev with Vite HMR + isolated local dev backend.
#
# By default proxies /admin/api to http://127.0.0.1:8789 (run via
# `dev/run_dev_backend.py`), so saves, rule edits, and restarts stay 100%
# isolated from production. Override VITE_DEV_PROXY_TARGET explicitly if needed.
#
#   ./dev/local-vite.sh        # http://localhost:5173/admin/ui/
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NODE_DIR="$HOME/.local/node-v22.14.0-linux-x64"
NODE_VER="v22.14.0"

if [ -x "$NODE_DIR/bin/node" ]; then
  export PATH="$NODE_DIR/bin:$PATH"
elif ! command -v node >/dev/null 2>&1; then
  mkdir -p "$HOME/.local"
  curl -sL --max-time 600 -o /tmp/node22.tar.xz \
    "https://nodejs.org/dist/${NODE_VER}/node-${NODE_VER}-linux-x64.tar.xz"
  tar xf /tmp/node22.tar.xz -C "$HOME/.local"
  rm -f /tmp/node22.tar.xz
  export PATH="$NODE_DIR/bin:$PATH"
fi

cd "$ROOT/ui"
[ -d node_modules/vite ] || npm ci --no-audit --no-fund
export VITE_DEV_PROXY_TARGET="${VITE_DEV_PROXY_TARGET:-http://127.0.0.1:8789}"
exec npm run dev -- --host "${VITE_HOST:-0.0.0.0}" --port "${VITE_PORT:-5173}"
