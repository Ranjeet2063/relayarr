"""Configuration safety: fixture secrets only, no production credentials."""
import importlib.util
from pathlib import Path


def make_env(tmp_path):
    env = {"RADARR_URL": "http://127.0.0.1:9999/api/v3", "POLICY_FILE": str(Path(__file__).parents[1] / "config/policy.json"), "STATE_FILE": str(tmp_path / "state/journal.db")}
    for variable, value in [("RELAY_CALLER_KEY_FILE", "a" * 40), ("RADARR_KEY_FILE", "b" * 40), ("TMDB_KEY_FILE", "c" * 32)]:
        path = tmp_path / variable
        path.write_text(value)
        path.chmod(0o600)
        env[variable] = str(path)
    return env


def test_runtime_configuration_loads_secrets_from_private_files(tmp_path):
    assert importlib.util.find_spec("quality_relay.runtime") is not None, "Runtime configuration is not implemented"
    from quality_relay.runtime import load_runtime
    paths = {}
    for kind, value in [("CALLER", "a" * 40), ("BACKEND", "b" * 40), ("TMDB", "c" * 32)]:
        path = tmp_path / kind
        path.write_text(value)
        path.chmod(0o600)
        paths[kind] = str(path)
    env = {"RELAY_CALLER_KEY_FILE": paths["CALLER"], "RADARR_KEY_FILE": paths["BACKEND"], "TMDB_KEY_FILE": paths["TMDB"], "RADARR_URL": "http://127.0.0.1:9999/api/v3", "POLICY_FILE": str(Path(__file__).parents[1] / "config/policy.json"), "STATE_FILE": str(tmp_path / "state/journal.db")}
    settings, classifier = load_runtime(env)
    assert settings.caller_key == "a" * 40
    assert settings.backend_key == "b" * 40
    assert callable(classifier)
    assert "a" * 40 not in repr(settings)

def test_world_readable_secret_file_is_refused(tmp_path):
    import pytest
    from quality_relay.runtime import load_runtime
    env = make_env(tmp_path)
    Path(env["RADARR_KEY_FILE"]).chmod(0o644)
    with pytest.raises(ValueError, match="private"):
        load_runtime(env)

def test_cli_configuration_check_runs_without_opening_a_listener(tmp_path):
    import os
    import subprocess
    import sys
    env = {**os.environ, **make_env(tmp_path)}
    result = subprocess.run([sys.executable, "-m", "quality_relay", "--check"], cwd=Path(__file__).parents[1], env=env, text=True, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert "configured" in result.stdout
    assert "a" * 40 not in result.stdout + result.stderr

def test_runtime_requires_distinct_caller_and_backend_keys(tmp_path):
    import pytest
    from quality_relay.runtime import load_runtime
    env = make_env(tmp_path)
    Path(env["RELAY_CALLER_KEY_FILE"]).write_text("b" * 40)
    with pytest.raises(ValueError, match="distinct"):
        load_runtime(env)


def test_backend_url_cannot_contain_embedded_credentials_or_query(tmp_path):
    import pytest
    from quality_relay.runtime import load_runtime
    env = make_env(tmp_path)
    env["RADARR_URL"] = "http://user:password@127.0.0.1/api/v3?apikey=bad"
    with pytest.raises(ValueError, match="fixed"):
        load_runtime(env)
