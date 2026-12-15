import importlib
import os
import stat
from pathlib import Path
import pytest


@pytest.fixture
def bootstrap(monkeypatch):
    if os.geteuid() != 0:
        monkeypatch.setattr(os, 'chown', lambda *a, **k: None)
        monkeypatch.setattr(os, 'fchown', lambda *a, **k: None)
    return importlib.import_module('quality_relay.bootstrap')


@pytest.fixture
def env():
    return {'RELAY_BOOTSTRAP_CALLER_KEY': 'c' * 32,
            'RELAY_BOOTSTRAP_RADARR_KEY': 'r' * 32,
            'RELAY_BOOTSTRAP_TMDB_KEY': 't' * 32}


@pytest.mark.parametrize('bad', [None, '', 'x' * 31, 'r' * 32])
def test_invalid_input_makes_no_writes(tmp_path, bootstrap, env, bad):
    if bad is None:
        del env['RELAY_BOOTSTRAP_CALLER_KEY']
    else:
        env['RELAY_BOOTSTRAP_CALLER_KEY'] = bad
    with pytest.raises(ValueError):
        bootstrap.provision(env, secrets_dir=tmp_path / 'secrets', state_dir=tmp_path / 'state')
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize('key', ['CALLER', 'RADARR', 'TMDB'])
@pytest.mark.parametrize('bad', [' ' * 32, 'x' * 31 + ' ', ' ' + 'r' * 32])
def test_whitespace_credentials_refused(tmp_path, bootstrap, env, key, bad):
    env['RELAY_BOOTSTRAP_' + key + '_KEY'] = bad
    with pytest.raises(ValueError):
        bootstrap.provision(env, secrets_dir=tmp_path / 'secrets', state_dir=tmp_path / 'state')
    assert list(tmp_path.iterdir()) == []


def test_rerun_preserves_secrets_and_journal(tmp_path, bootstrap, env):
    secrets, state = tmp_path / 'secrets', tmp_path / 'state'
    bootstrap.provision(env, secrets_dir=secrets, state_dir=state)
    journal = state / 'journal.db'
    journal.write_bytes(b'existing journal')
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in secrets.iterdir()}
    bootstrap.provision(env, secrets_dir=secrets, state_dir=state)
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in secrets.iterdir()} == before
    assert journal.read_bytes() == b'existing journal'


@pytest.mark.parametrize('kind', ['different', 'symlink', 'directory', 'state_symlink', 'parent_symlink', 'journal_symlink'])
def test_unsafe_existing_target_refuses_before_writes(tmp_path, bootstrap, env, kind):
    secrets, state = tmp_path / 'secrets', tmp_path / 'state'
    secrets.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    if kind == 'different':
        (secrets / 'tmdb').write_text('different')
    elif kind == 'symlink':
        (secrets / 'tmdb').symlink_to(outside / 'missing')
    elif kind == 'directory':
        (secrets / 'tmdb').mkdir()
    elif kind == 'state_symlink':
        state.symlink_to(outside, target_is_directory=True)
    elif kind == 'parent_symlink':
        (tmp_path / 'linked').symlink_to(outside, target_is_directory=True)
        secrets = tmp_path / 'linked' / 'secrets'
    else:
        state.mkdir()
        (state / 'journal.db').symlink_to(outside / 'missing')
    with pytest.raises(ValueError):
        bootstrap.provision(env, secrets_dir=secrets, state_dir=state)
    assert not (secrets / 'caller').exists()
    assert list(outside.iterdir()) == []


def test_main_has_generic_output_and_no_cli_secrets(bootstrap, tmp_path, capsys, env):
    paths = {'secrets_dir': tmp_path / 'secrets', 'state_dir': tmp_path / 'state'}
    assert bootstrap.main([], env=env, **paths) == 0
    assert capsys.readouterr().out == 'Bootstrap complete\n'
    env['RELAY_BOOTSTRAP_CALLER_KEY'] = 'changed-' + 'c' * 32
    assert bootstrap.main([], env=env, **paths) == 1
    output = capsys.readouterr()
    assert output.out == ''
    assert output.err == 'Bootstrap failed\n'
    assert bootstrap.main(['--caller-key', env['RELAY_BOOTSTRAP_CALLER_KEY']], env=env, **paths) == 1
    assert capsys.readouterr().err == 'Bootstrap failed\n'


def test_production_compose_contract():
    text = (Path(__file__).parents[1] / 'examples' / 'docker-compose.hardened.yml').read_text()
    for fragment in ['ghcr.io/yodie98/relayarr:latest', 'user: "10001:10001"',
                     'read_only: true', 'cap_drop: [ALL]', 'no-new-privileges:true',
                     'pids_limit: 64', 'mem_limit: 256m', 'restart: unless-stopped',
                     './secrets:/run/secrets:ro', './state:/var/lib/relayarr:rw',
                     'RELAYARR_ADMIN_KEY_FILE: "/run/secrets/admin-key"',
                     'RELAYARR_SEERR_KEY_FILE: "/run/secrets/seerr-key"']:
        assert fragment in text
    assert 'docker.sock' not in text
    assert 'pull_policy: never' not in text
    assert 'external: true' not in text


def test_provisions_private_files_and_state(tmp_path, monkeypatch):
    bootstrap = importlib.import_module('quality_relay.bootstrap')
    if os.geteuid() != 0:
        monkeypatch.setattr(os, 'chown', lambda *a, **k: None)
        monkeypatch.setattr(os, 'fchown', lambda *a, **k: None)
    secrets = tmp_path / 'secrets'
    state = tmp_path / 'state'
    env = {'RELAY_BOOTSTRAP_CALLER_KEY': 'c' * 32,
           'RELAY_BOOTSTRAP_RADARR_KEY': 'r' * 32,
           'RELAY_BOOTSTRAP_TMDB_KEY': 't' * 32}
    bootstrap.provision(env, secrets_dir=secrets, state_dir=state)
    for name, key in [('caller', 'CALLER'), ('backend', 'RADARR'), ('tmdb', 'TMDB')]:
        path = secrets / name
        assert path.read_text() == env['RELAY_BOOTSTRAP_' + key + '_KEY']
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        if os.geteuid() == 0:
            assert (path.stat().st_uid, path.stat().st_gid) == (10001, 10001)
    for path in (secrets, state):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
        if os.geteuid() == 0:
            assert (path.stat().st_uid, path.stat().st_gid) == (10001, 10001)
    assert list(state.iterdir()) == []
