#!/usr/bin/env python3
"""Isolated local dev backend supervisor with auto-reload on .py changes.

Starts:
  1. Local mock upstream services (Radarr, Sonarr, Tautulli, TMDB, Seerr) on 127.0.0.1:18788
  2. Relayarr gateway on 127.0.0.1:8789 backed by an isolated state/secrets dir
     under $RELAYARR_DEV_HOME (default ~/.local/share/relayarr-dev).

Zero production credentials or databases are touched. Any edit under
quality_relay/*.py restarts the gateway automatically within ~1s.
"""
import argparse
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _write_secret(path: Path, value: str):
    if not path.exists():
        path.write_text(value + "\n")
    os.chmod(path, 0o600)


def _seed_state(state_dir: Path, seerr_url: str, seerr_key: str, app_url: str, oidc_provider: str):
    from quality_relay.audit import AuditLog
    from quality_relay.journal import Journal
    from quality_relay.rules import RulesStore
    from quality_relay.settings_store import ServiceSettings

    rules_file = state_dir / "rules.json"
    if not rules_file.exists():
        RulesStore(rules_file).save([
            {"id": "dev-imdb", "name": "Audience IMDb", "service": "radarr", "enabled": True, "priority": 10,
             "conditions": [{"field": "imdb_rating", "op": "gte", "value": 7.5},
                            {"field": "imdb_votes", "op": "gte", "value": 50000}],
             "action": {"profile_id": 14, "profile_name": "2160p Efficient"}},
            {"id": "dev-dir", "name": "Good Director", "service": "radarr", "enabled": True, "priority": 20,
             "conditions": [{"field": "director", "op": "contains_any", "value": ["Christopher Nolan", "Quentin Tarantino"]}],
             "action": {"profile_id": 15, "profile_name": "2160p Quality"}},
            {"id": "dev-new", "name": "New Release", "service": "radarr", "enabled": True, "priority": 30,
             "conditions": [{"field": "year", "op": "gte", "value": 2026}],
             "action": {"profile_id": 14, "profile_name": "2160p Efficient"}},
        ])

    settings_file = state_dir / "settings.json"
    if not settings_file.exists():
        patch = {
            "seerr": {"url": seerr_url, "api_key": seerr_key},
        }
        if app_url:
            patch["app"] = {"url": app_url}
        if oidc_provider:
            patch["admin"] = {"oidc_provider": oidc_provider}
        ServiceSettings(settings_file).update(patch)

    radarr_db = state_dir / "radarr.db"
    if not radarr_db.exists():
        rj = Journal(radarr_db)
        rj.begin("dev-r-1", "radarr:27205")
        rj.complete("dev-r-1", 201, {"id": 1, "tmdbId": 27205})

    sonarr_db = state_dir / "sonarr.db"
    if not sonarr_db.exists():
        sj = Journal(sonarr_db)
        sj.begin("dev-s-1", "sonarr:new:81189:1")
        sj.complete("dev-s-1", 200, {"id": 1, "tvdbId": 81189})

    audit_db = state_dir / "audit.db"
    if not audit_db.exists():
        al = AuditLog(audit_db)
        al.record("success", "movie", "POST", "radarr", "dev", "tmdb:27205", 201,
                  title="Inception", tmdb_id=27205,
                  rule_id="dev-dir", rule_name="Good Director",
                  profile_submitted="1080p Efficient", profile_applied="2160p Quality", upgraded=True)
        al.record("success", "movie", "POST", "radarr", "dev", "tmdb:157336", 201,
                  title="Interstellar", tmdb_id=157336,
                  rule_id="dev-imdb", rule_name="Audience IMDb",
                  profile_submitted="1080p Efficient", profile_applied="2160p Efficient", upgraded=True)
        al.record("success", "series", "POST", "sonarr", "dev", "tvdb:81189", 200,
                  title="Breaking Bad", tmdb_id=1396, tvdb_id=81189, seasons=[1, 2],
                  profile_submitted="HD-1080p", profile_applied="HD-1080p", upgraded=False)
        al.record("denied", "/api/v3/movie/1", "DELETE", "radarr", "dev", "DELETE blocked", 403)


def _src_snapshot(use_rust: bool):
    snap = {}
    if use_rust:
        paths = list((ROOT / "rust/src").rglob("*.rs")) + [ROOT / "rust/Cargo.toml"]
    else:
        paths = list((ROOT / "quality_relay").rglob("*.py"))
    for p in paths:
        try:
            st = p.stat()
            snap[str(p)] = (st.st_mtime_ns, st.st_size)
        except OSError:
            pass
    return snap


def _rust_binary():
    rel = ROOT / "rust/target/release/relayarr"
    dbg = ROOT / "rust/target/debug/relayarr"
    if rel.is_file():
        return rel
    if dbg.is_file():
        return dbg
    subprocess.run(["cargo", "build"], cwd=str(ROOT / "rust"), check=True)
    return dbg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true", help="Wipe and re-seed isolated dev state")
    args = ap.parse_args()

    dev_home = Path(os.environ.get("RELAYARR_DEV_HOME", Path.home() / ".local/share/relayarr-dev"))
    state_dir = dev_home / "state"
    secrets_dir = dev_home / "secrets"
    if args.reset and state_dir.exists():
        import shutil
        shutil.rmtree(state_dir)
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    secrets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    os.chmod(secrets_dir, 0o700)

    mock_base_port = int(os.environ.get("DEV_MOCK_BASE_PORT", "18781"))
    gateway_port = int(os.environ.get("DEV_GATEWAY_PORT", "8789"))
    radarr_url = f"http://127.0.0.1:{mock_base_port}/api/v3"
    sonarr_url = f"http://127.0.0.1:{mock_base_port + 1}/api/v3"
    tautulli_url = f"http://127.0.0.1:{mock_base_port + 2}/api/v2"
    seerr_url = f"http://127.0.0.1:{mock_base_port + 3}"

    radarr_backend = "dev-radarr-backend-key-0000000000000000"
    sonarr_backend = "dev-sonarr-backend-key-0000000000000000"
    tautulli_backend = "dev-tautulli-backend-key-000000000000"
    tmdb_key = os.environ.get("DEV_TMDB_KEY") or "dev-tmdb-key-00000000000000000000000000"
    seerr_key = "dev-seerr-api-key-000000000000000000000"
    radarr_caller = "dev-radarr-caller-key-00000000000000000"
    sonarr_caller = "dev-sonarr-caller-key-00000000000000000"
    tautulli_caller = "dev-tautulli-caller-key-0000000000000"

    _write_secret(secrets_dir / "radarr-backend", radarr_backend)
    _write_secret(secrets_dir / "sonarr-backend", sonarr_backend)
    _write_secret(secrets_dir / "tautulli-backend", tautulli_backend)
    (secrets_dir / "tmdb").write_text(tmdb_key + "\n")
    os.chmod(secrets_dir / "tmdb", 0o600)
    _write_secret(secrets_dir / "radarr-caller", radarr_caller)
    _write_secret(secrets_dir / "sonarr-caller", sonarr_caller)
    _write_secret(secrets_dir / "tautulli-caller", tautulli_caller)
    _write_secret(secrets_dir / "admin-key", os.environ.get("DEV_ADMIN_KEY") or f"dev-admin-{secrets.token_hex(24)}")
    _write_secret(secrets_dir / "admin-secret", secrets.token_hex(32))

    from quality_relay.admin import hash_password
    dev_password = os.environ.get("DEV_ADMIN_PASSWORD", "dev-password-123")
    pw_hash_file = secrets_dir / "admin-password-hash"
    if not pw_hash_file.exists() or os.environ.get("DEV_ADMIN_PASSWORD"):
        pw_hash_file.write_text(hash_password(dev_password) + "\n")
        os.chmod(pw_hash_file, 0o600)
    pw_hash = pw_hash_file.read_text().strip()

    app_url = os.environ.get("DEV_APP_URL", "").strip()
    oidc_provider = os.environ.get("DEV_OIDC_PROVIDER", "").strip()
    _seed_state(state_dir, seerr_url, seerr_key, app_url, oidc_provider)

    mock_env = {
        **os.environ,
        "DEV_MOCK_BASE_PORT": str(mock_base_port),
        "DEV_RADARR_BACKEND_KEY": radarr_backend,
        "DEV_SONARR_BACKEND_KEY": sonarr_backend,
        "DEV_TAUTULLI_BACKEND_KEY": tautulli_backend,
        "DEV_SEERR_API_KEY": seerr_key,
        "DEV_RADARR_CALLER_KEY": radarr_caller,
        "DEV_SONARR_CALLER_KEY": sonarr_caller,
        "DEV_TAUTULLI_CALLER_KEY": tautulli_caller,
    }
    if app_url:
        from urllib.parse import urlsplit
        u = urlsplit(app_url)
        mock_env["DEV_PUBLIC_HOST"] = u.hostname or "localhost"
        mock_env["DEV_PUBLIC_PORT"] = str(u.port or (443 if u.scheme == "https" else 80))
        mock_env["DEV_PUBLIC_SSL"] = "true" if u.scheme == "https" else "false"

    gw_env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "RELAY_BIND": "127.0.0.1",
        "RELAY_PORT": str(gateway_port),
        "RADARR_URL": radarr_url,
        "SONARR_URL": sonarr_url,
        "TAUTULLI_URL": tautulli_url,
        "RADARR_CALLER_KEY_FILE": str(secrets_dir / "radarr-caller"),
        "SONARR_CALLER_KEY_FILE": str(secrets_dir / "sonarr-caller"),
        "TAUTULLI_CALLER_KEY_FILE": str(secrets_dir / "tautulli-caller"),
        "RADARR_KEY_FILE": str(secrets_dir / "radarr-backend"),
        "SONARR_KEY_FILE": str(secrets_dir / "sonarr-backend"),
        "TAUTULLI_KEY_FILE": str(secrets_dir / "tautulli-backend"),
        "TMDB_KEY_FILE": str(secrets_dir / "tmdb"),
        "RADARR_POLICY_FILE": str(ROOT / "config/policy.json"),
        "RADARR_STATE_FILE": str(state_dir / "radarr.db"),
        "SONARR_STATE_FILE": str(state_dir / "sonarr.db"),
        "RADARR_ROOT_FOLDERS": json.dumps(["/media/movies"]),
        "SONARR_ROOT_FOLDERS": json.dumps(["/media/tv"]),
        "RELAYARR_ADMIN_KEY_FILE": str(secrets_dir / "admin-key"),
        "RELAYARR_ADMIN_SECRET_FILE": str(secrets_dir / "admin-secret"),
        "RELAYARR_ADMIN_PASSWORD_HASH": pw_hash,
        "RELAYARR_RULES_FILE": str(state_dir / "rules.json"),
        "RELAYARR_SETTINGS_FILE": str(state_dir / "settings.json"),
        "RELAYARR_OIDC_ISSUER": os.environ.get("DEV_OIDC_ISSUER", ""),
        "RELAYARR_OIDC_AUDIENCE": os.environ.get("DEV_OIDC_AUDIENCE", ""),
        "RELAYARR_OIDC_CLIENT_ID": os.environ.get("DEV_OIDC_CLIENT_ID", ""),
    }

    mock_proc = subprocess.Popen([sys.executable, str(ROOT / "dev/mock_backends.py")], env=mock_env, cwd=str(ROOT))
    gw_proc = None
    stopping = False

    def _stop(*_):
        nonlocal stopping
        stopping = True
        for p in (gw_proc, mock_proc):
            if p and p.poll() is None:
                p.terminate()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    use_rust = os.environ.get("DEV_BACKEND", "rust").strip().lower() != "python"

    def _start_gw():
        if use_rust:
            bin_path = _rust_binary()
            return subprocess.Popen([str(bin_path)], env=gw_env, cwd=str(ROOT))
        return subprocess.Popen([sys.executable, "-m", "quality_relay.gateway_main"], env=gw_env, cwd=str(ROOT))

    time.sleep(0.5)
    gw_proc = _start_gw()
    snap = _src_snapshot(use_rust)
    backend_label = "rust" if use_rust else "python"
    print(f"[relayarr-dev] backend={backend_label} mocks=127.0.0.1:{mock_base_port}-{mock_base_port+3} gateway=127.0.0.1:{gateway_port} state={state_dir}", flush=True)

    try:
        while not stopping:
            time.sleep(0.5)
            if mock_proc.poll() is not None:
                print("[relayarr-dev] mock backend exited; restarting", flush=True)
                mock_proc = subprocess.Popen([sys.executable, str(ROOT / "dev/mock_backends.py")], env=mock_env, cwd=str(ROOT))
            cur = _src_snapshot(use_rust)
            if cur != snap:
                snap = cur
                if use_rust:
                    print("[relayarr-dev] Rust change detected; rebuilding...", flush=True)
                    res = subprocess.run(["cargo", "build", "--release"], cwd=str(ROOT / "rust"))
                    if res.returncode != 0:
                        print("[relayarr-dev] Rust build failed; keeping previous gateway running", flush=True)
                        continue
                else:
                    print("[relayarr-dev] Python change detected; restarting gateway", flush=True)
                if gw_proc and gw_proc.poll() is None:
                    gw_proc.terminate()
                    try:
                        gw_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        gw_proc.kill()
                gw_proc = _start_gw()
            elif gw_proc and gw_proc.poll() is not None:
                print(f"[relayarr-dev] gateway exited ({gw_proc.returncode}); restarting", flush=True)
                time.sleep(1.0)
                gw_proc = _start_gw()
    finally:
        for p in (gw_proc, mock_proc):
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()


if __name__ == "__main__":
    main()
