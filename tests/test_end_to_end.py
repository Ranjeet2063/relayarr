"""Real HTTP process smoke and replay of observed metadata; never live writes."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import httpx
import pytest

from quality_relay.metadata import MetadataClassifier
from quality_relay.relay import Settings, create_app

ROOT = Path(__file__).parents[1]
SAMPLES = json.loads((ROOT / "tests/fixtures/live_policy_projection.json").read_text())["samples"]
CALLER = "fixture-caller-" + "a" * 40
BACKEND = "fixture-backend-" + "b" * 40


# Rules are the only determiner of quality. These recreate the former
# snapshot lanes that the fixture expectations were based on, as explicit
# operator rules: approved-snapshot titles, and Hugh Jackman cast titles,
# upgrade to profile 14. Everything else keeps the Seerr-submitted default (9).
RULES = [
    {"id": "approved-snapshot", "service": "radarr", "name": "Approved snapshot", "enabled": True, "priority": 1,
     "conditions": [{"field": "in_approved_snapshot", "op": "is_true", "value": None}],
     "action": {"profile_id": 14, "profile_name": "2160p Efficient"}},
    {"id": "jackman", "service": "radarr", "name": "Hugh Jackman", "enabled": True, "priority": 2,
     "conditions": [{"field": "cast", "op": "contains_any", "value": ["Hugh Jackman"]}],
     "action": {"profile_id": 14, "profile_name": "2160p Efficient"}},
]


@pytest.mark.asyncio
@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s["metadata"]["title"])
async def test_observed_metadata_replayed_through_real_classifier_and_loopback_handoff(radarr, tmp_path, sample, monkeypatch):
    # Freeze only the replay's evaluation clock to the captured source epoch.
    # Production load_policy still uses real UTC and enforces its freshness gate.
    from quality_relay.policy import load_policy
    def captured_clock(path):
        policy = load_policy(path)
        policy["evaluation_utc"] = policy["source_snapshot_utc"]
        return policy
    monkeypatch.setattr("quality_relay.metadata.load_policy", captured_clock)
    tid = sample["metadata"]["id"]
    def fixture(method, route, body):
        if route == f"tmdb/movie/{tid}":
            return 200, sample["metadata"]
        if route == "movie/lookup":
            return 200, [sample["lookup"]]
    radarr.failure = fixture
    classifier = MetadataClassifier(ROOT / "config/policy.json", radarr.url, BACKEND, "fixture-tmdb-key", tmdb_base_url=radarr.url + "/tmdb", rules_provider=lambda: RULES)
    app = create_app(Settings(radarr.url, CALLER, BACKEND, state_path=tmp_path / "journal.db"), classifier)
    # Seerr submits its default profile (9); only a matching rule upgrades it.
    body = {"tmdbId": tid, "title": sample["metadata"]["title"], "qualityProfileId": 9, "profileId": 9, "tags": [6], "rootFolderPath": "/media/movies", "monitored": True, "addOptions": {"searchForMovie": True}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", json=body, params={"apikey": CALLER})
    assert response.status_code == 201
    assert response.json()["qualityProfileId"] == sample["expected_profile_id"]
    forwarded = next(c[3] for c in radarr.calls if c[0] == "POST")
    assert forwarded == {**body, "qualityProfileId": sample["expected_profile_id"], "profileId": sample["expected_profile_id"]}
    assert CALLER not in repr(radarr.calls)


def child_owns_listener(pid, port):
    """Do not accept another process's healthy endpoint as our readiness proof."""
    try:
        owned = {os.readlink(p)[8:-1] for p in Path(f"/proc/{pid}/fd").iterdir() if os.readlink(p).startswith("socket:[")}
        for path in ["/proc/net/tcp", "/proc/net/tcp6"]:
            for line in Path(path).read_text().splitlines()[1:]:
                fields = line.split()
                if fields[3] == "0A" and int(fields[1].rsplit(":", 1)[1], 16) == port and fields[9] in owned:
                    return True
    except (FileNotFoundError, PermissionError):
        return False
    return False


def test_actual_cli_server_owns_port_serves_native_reads_and_exits_cleanly(radarr, tmp_path):
    env = dict(os.environ)
    for variable, value in [("RELAY_CALLER_KEY_FILE", CALLER), ("RADARR_KEY_FILE", BACKEND), ("TMDB_KEY_FILE", "c" * 32)]:
        path = tmp_path / variable
        path.write_text(value)
        path.chmod(0o600)
        env[variable] = str(path)
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    env.update(RADARR_URL=radarr.url, POLICY_FILE=str(ROOT / "config/policy.json"), STATE_FILE=str(tmp_path / "state/journal.db"), RELAY_BIND="127.0.0.1", RELAY_PORT=str(port))
    proc = subprocess.Popen([sys.executable, "-m", "quality_relay"], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 5
        while not child_owns_listener(proc.pid, port):
            assert proc.poll() is None, "Relay process exited before owning its listener"
            assert time.monotonic() < deadline, "Relay did not acquire its listener"
            time.sleep(0.02)
        with httpx.Client(trust_env=False, base_url=f"http://127.0.0.1:{port}", timeout=2) as client:
            assert client.get("/healthz").status_code == 200
            result = client.get("/api/v3/system/status", params={"apikey": CALLER})
            assert result.status_code == 200
            assert result.json()["version"] == "fixture-version"
            denied = client.delete("/api/v3/movie/1", params={"apikey": CALLER, "deleteFiles": "true"})
            assert denied.status_code == 403
        assert proc.poll() is None
    finally:
        proc.terminate()
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate(timeout=2)
            pytest.fail("Relay ignored graceful termination")
    # Uvicorn 0.54 restores and re-raises SIGTERM after graceful shutdown.
    assert proc.returncode in (0, -15), stderr
    assert CALLER not in stdout + stderr
    assert BACKEND not in stdout + stderr
    assert not child_owns_listener(proc.pid, port)
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))
