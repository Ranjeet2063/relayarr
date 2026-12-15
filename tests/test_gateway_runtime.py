"""Combined runtime tests use disposable secrets and loopback dependencies only."""
import importlib.util
from pathlib import Path

import pytest


def configuration(tmp_path):
    env = {
        'RADARR_URL': 'http://127.0.0.1:9999/api/v3',
        'RADARR_STATE_FILE': str(tmp_path / 'radarr.db'),
        'RADARR_ROOT_FOLDERS': '["/movies"]',
        'RADARR_POLICY_FILE': str(Path(__file__).parents[1] / 'config/policy.json'),
        'SONARR_URL': 'http://127.0.0.1:9998/api/v3',
        'SONARR_STATE_FILE': str(tmp_path / 'sonarr.db'),
        'SONARR_ROOT_FOLDERS': '["/tv"]',
        'TAUTULLI_URL': 'http://127.0.0.1:9996/api/v2',
    }
    for index, name in enumerate(('RADARR_CALLER_KEY_FILE', 'RADARR_KEY_FILE', 'TMDB_KEY_FILE',
                                  'SONARR_CALLER_KEY_FILE', 'SONARR_KEY_FILE',
                                  'TAUTULLI_CALLER_KEY_FILE', 'TAUTULLI_KEY_FILE')):
        path = tmp_path / name
        path.write_text(chr(65 + index) * 40)
        path.chmod(0o600)
        env[name] = str(path)
    return env


def test_explicit_service_configuration_without_network_or_state_writes(tmp_path, monkeypatch):
    assert importlib.util.find_spec('quality_relay.gateway_runtime'), 'Combined runtime is missing'
    import socket
    monkeypatch.setattr(socket.socket, 'connect', lambda *a: pytest.fail('Unexpected network'))
    from quality_relay.gateway_runtime import load_gateway_runtime
    config = load_gateway_runtime(configuration(tmp_path))
    assert config.radarr.upstream_url.endswith('/api/v3')
    assert not hasattr(config.sonarr, 'approved_profiles')
    assert not hasattr(config.sonarr, 'is4k')
    assert not hasattr(config, 'scope')
    assert config.tautulli.caller_key != config.sonarr.caller_key
    assert 'A' * 40 not in repr(config)
    assert not list(tmp_path.rglob('*.db'))


def test_legacy_quality_and_scope_envs_are_inert(tmp_path):
    # Quality is rule-driven and Sonarr has no scope layer: every legacy
    # upgrade/approved-profile/scope env var is simply ignored if present.
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    env.update({'RADARR_UPGRADE_PROFILE_ID': '27', 'RADARR_UPGRADE_PROFILE_NAME': 'Custom UHD',
                'SONARR_APPROVED_PROFILES': '{"7":"HD"}', 'SONARR_SERVICE_ID': '0',
                'SONARR_IS4K': 'false', 'SEERR_DEFAULT_SERVICE': 'true',
                'SEERR_URL': 'http://127.0.0.1:9997',
                'SEERR_SCOPE_STATE_FILE': str(tmp_path / 'scope.db')})
    config = load_gateway_runtime(env)
    assert not hasattr(config.radarr, 'upgrade_profile_id')
    assert not hasattr(config.radarr, 'preserve_submitted_profile')
    assert not hasattr(config.sonarr, 'approved_profiles')
    assert not hasattr(config, 'scope')
    assert config.radarr.request_timeout == 15


# (invalid upgrade-target env validation removed with the pure rules model)


def test_empty_optional_key_file_envs_are_ignored(tmp_path):
    # Optional *_KEY_FILE vars default to empty in compose; the loader must
    # not path-validate (or secret-read) empty values. Regression: an empty
    # RELAYARR_SEERR_KEY_FILE crashed the whole gateway config at startup.
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    env.update({'RELAYARR_SEERR_KEY_FILE': '', 'RELAYARR_ADMIN_KEY_FILE': '',
                'RELAYARR_FORWARDAUTH_SECRET_FILE': '', 'RELAYARR_ADMIN_SECRET_FILE': ''})
    config = load_gateway_runtime(env)
    assert config.seerr_key == ""


def test_factory_builds_without_network_or_baseline(tmp_path):
    from quality_relay import gateway_runtime as runtime
    assert hasattr(runtime, 'create_gateway_app'), 'Combined factory missing'
    assert not hasattr(runtime, 'initialize_scope_baseline'), 'Scope baseline operation should be gone'
    config = runtime.load_gateway_runtime(configuration(tmp_path))
    app = runtime.create_gateway_app(config)  # construction only; no lifespan/network
    assert app is not None


async def test_real_loopback_mounted_adapters(tmp_path):
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import httpx
    from quality_relay import gateway_runtime as runtime
    calls = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            calls.append((self.path, self.headers.get('X-Api-Key')))
            if self.path.startswith('/api/v2'):
                data = {'response': {'result': 'success', 'data': {'tautulli_version': 'test', 'secret': 'hidden'}}}
            else:
                data = {'version': 'test'}
            raw = json.dumps(data).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = configuration(tmp_path)
        base = f'http://127.0.0.1:{server.server_port}'
        for name, suffix in [('RADARR_URL', '/api/v3'), ('SONARR_URL', '/api/v3'), ('TAUTULLI_URL', '/api/v2')]:
            env[name] = base + suffix
        config = runtime.load_gateway_runtime(env)
        app = runtime.create_gateway_app(config)
        assert calls == []  # construction performs no network I/O
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gateway') as client:
            for mount, settings, route in [('radarr', config.radarr, '/api/v3/system/status'), ('sonarr', config.sonarr, '/api/v3/system/status'), ('tautulli', config.tautulli, '/api/v2?cmd=get_tautulli_info')]:
                response = await client.get('/' + mount + route, headers={'X-Api-Key': settings.caller_key})
                assert response.status_code == 200, response.text
                assert calls[-1][1] == settings.backend_key
                assert 'hidden' not in response.text
                rejected = await client.get('/' + mount + route, headers={'X-Api-Key': 'Z' * 40})
                assert rejected.status_code == 401
            assert (await client.get('/api/v3/system/status')).status_code == 404
        assert len(calls) == 3
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize('name,value', [
    ('SONARR_ROOT_FOLDERS', '"/tv"'),
    ('SONARR_ROOT_FOLDERS', '["/tv/../private"]'), ('RADARR_ROOT_FOLDERS', '[]'),
    ('RADARR_URL', 'http://remote.invalid/api/v3'),
    ('SONARR_URL', 'https://example.invalid/api/v3?apikey=secret'),
    ('TAUTULLI_URL', 'https://example.invalid/api/v3'),
    ('RADARR_STATE_FILE', 'relative.db'), ('RADARR_TIMEOUT', 'NaN'),
    ('SONARR_TIMEOUT', '0'),
    ('SONARR_URL', 'https://example.invalid:0/api/v3'),
])
def test_rejects_malformed_configuration(tmp_path, name, value):
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    env[name] = value
    with pytest.raises(ValueError):
        load_gateway_runtime(env)


@pytest.mark.parametrize('target', ['RADARR_STATE_FILE', 'SONARR_KEY_FILE'])
def test_rejects_shared_state_or_secret_paths(tmp_path, target):
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    env['SONARR_STATE_FILE'] = env[target]
    with pytest.raises(ValueError):
        load_gateway_runtime(env)


@pytest.mark.parametrize('name', ['RADARR_STATE_FILE', 'SONARR_STATE_FILE', 'RADARR_POLICY_FILE'])
def test_rejects_hardlinked_state_or_policy_files(tmp_path, name):
    import os
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    path = tmp_path / 'isolated-file'
    if name == 'RADARR_POLICY_FILE':
        path.write_bytes(Path(env[name]).read_bytes())
    else:
        path.write_bytes(b'')
    path.chmod(0o600)
    os.link(path, tmp_path / 'external-alias')
    env[name] = str(path)
    with pytest.raises(ValueError, match='Invalid combined gateway configuration'):
        load_gateway_runtime(env)
    assert path.stat().st_nlink == 2  # Loading must not unlink or replace aliases.


@pytest.mark.parametrize('other', ['SONARR_STATE_FILE', 'RADARR_POLICY_FILE'])
def test_rejects_existing_state_inode_aliases(tmp_path, other):
    import os
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    state = Path(env['RADARR_STATE_FILE'])
    state.write_bytes(Path(env['RADARR_POLICY_FILE']).read_bytes())
    alias = tmp_path / 'alias'
    os.link(state, alias)
    env[other] = str(alias)
    with pytest.raises(ValueError, match='Invalid combined gateway configuration'):
        load_gateway_runtime(env)


@pytest.mark.parametrize('name', ['RADARR_STATE_FILE', 'SONARR_STATE_FILE'])
def test_accepts_existing_unaliased_state_files_without_writes(tmp_path, name):
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    path = Path(env[name])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b'existing-state')
    path.chmod(0o600)
    before = path.stat()
    load_gateway_runtime(env)
    assert path.read_bytes() == b'existing-state'
    assert path.stat().st_mtime_ns == before.st_mtime_ns


@pytest.mark.parametrize('caller', ['RADARR_CALLER_KEY_FILE', 'SONARR_CALLER_KEY_FILE', 'TAUTULLI_CALLER_KEY_FILE'])
def test_rejects_caller_credentials_reused_by_tmdb(tmp_path, caller):
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    Path(env['TMDB_KEY_FILE']).write_text(Path(env[caller]).read_text())
    with pytest.raises(ValueError, match='Invalid combined gateway configuration'):
        load_gateway_runtime(env)


@pytest.mark.parametrize('kind', ['public', 'symlink', 'short', 'same', 'missing'])
def test_rejects_unsafe_secret_configuration(tmp_path, kind):
    from quality_relay.gateway_runtime import load_gateway_runtime
    env = configuration(tmp_path)
    path = Path(env['SONARR_KEY_FILE'])
    if kind == 'public': path.chmod(0o644)
    elif kind == 'symlink':
        path.unlink()
        path.symlink_to(env['RADARR_KEY_FILE'])
    elif kind == 'short': path.write_text('short')
    elif kind == 'same': env['SONARR_CALLER_KEY_FILE'] = env['SONARR_KEY_FILE']
    elif kind == 'shared-caller': env['SONARR_CALLER_KEY_FILE'] = env['RADARR_CALLER_KEY_FILE']
    else: del env['SONARR_KEY_FILE']
    with pytest.raises(ValueError):
        load_gateway_runtime(env)


async def test_tautulli_is_optional(tmp_path):
    import httpx
    from quality_relay.gateway_runtime import create_gateway_app, load_gateway_runtime
    env = configuration(tmp_path)
    for k in ('TAUTULLI_URL', 'TAUTULLI_CALLER_KEY_FILE', 'TAUTULLI_KEY_FILE'):
        env.pop(k, None)
    cfg = load_gateway_runtime(env)
    assert cfg.tautulli is None
    app = create_gateway_app(cfg)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gw') as client:
        r = await client.get('/tautulli/api/v2?cmd=get_tautulli_info')
        assert r.status_code == 503
        hz = await client.get('/healthz')
        assert hz.status_code == 200 and hz.json() == {'status': 'ready'}


async def test_setup_mode_boots_with_only_state_dir_and_admin_password(tmp_path):
    import httpx
    from quality_relay.gateway_runtime import create_gateway_app, load_gateway_runtime
    env = {
        'RELAYARR_STATE_DIR': str(tmp_path / 'state'),
        'RELAYARR_ADMIN_PASSWORD': 'initial-setup-password-123',
        'RELAYARR_SEERR_KEY': 's' * 40,
    }
    cfg = load_gateway_runtime(env)
    assert cfg.radarr is None and cfg.sonarr is None and cfg.tautulli is None
    assert cfg.admin is not None and cfg.admin.password_enabled
    app = create_gateway_app(cfg)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gw') as client:
        assert (await client.get('/healthz')).status_code == 200
        assert (await client.get('/radarr/api/v3/system/status')).status_code == 503
        login = await client.post('/admin/api/auth/login', json={'password': 'initial-setup-password-123'})
        assert login.status_code == 200
        st = await client.get('/admin/api/status')
        assert st.status_code == 200
        body = st.json()
        assert body['version'] == '0.1.5'
        assert body['configured_services'] == {'radarr': False, 'sonarr': False, 'tautulli': False, 'tmdb': False}
        chk = await client.get('/admin/api/setup-check')
        assert chk.status_code == 200
        checks = {c['name']: c for c in chk.json()['checks']}
        assert checks['tautulli optional']['ok'] is True
        assert checks['radarr configured']['ok'] is False


async def test_setup_mode_incremental_save_and_stable_session_secret(tmp_path):
    """Issues #11 & #13: private-LAN/Docker URLs work; incomplete saves don't crash; session persists."""
    from quality_relay.gateway_runtime import load_gateway_runtime
    from quality_relay.settings_store import ServiceSettings

    state = tmp_path / 'state'
    store = ServiceSettings(state / 'settings.json')
    # Private LAN IP and single-label Docker service URLs are accepted
    store.update({
        'services': {
            'radarr': {'url': 'http://192.168.1.50:7878/api/v3', 'backend_key': 'r' * 40},
            'sonarr': {'url': 'http://sonarr:8989/api/v3', 'backend_key': 's' * 40},
        }
    })
    # Public plaintext HTTP is still rejected
    with pytest.raises(ValueError):
        store.update({'services': {'radarr': {'url': 'http://8.8.8.8:7878/api/v3'}}})

    env = {
        'RELAYARR_STATE_DIR': str(state),
        'RELAYARR_ADMIN_PASSWORD': 'initial-setup-password-123',
        'RELAYARR_SEERR_KEY': 'k' * 40,
    }
    # Boot 1: Radarr/Sonarr saved WITHOUT root folders or TMDB -> must NOT crash
    cfg1 = load_gateway_runtime(env)
    assert cfg1.admin is not None
    assert cfg1.radarr is None and cfg1.sonarr is None  # safely unmounted until roots selected

    # Boot 2: session secret persisted in state dir so restarts don't sign out the admin
    cfg2 = load_gateway_runtime(env)
    assert cfg2.admin.session_secret == cfg1.admin.session_secret

    # Adding roots + TMDB mounts both Radarr and Sonarr with their private-LAN/Docker URLs
    store.update({
        'roots': {'radarr': ['/media/movies'], 'sonarr': ['/media/tv']},
        'services': {'tmdb': {'api_key': 't' * 32}},
    })
    cfg3 = load_gateway_runtime(env)
    assert cfg3.radarr is not None and cfg3.radarr.upstream_url == 'http://192.168.1.50:7878/api/v3'
    assert cfg3.sonarr is not None and cfg3.sonarr.upstream_url == 'http://sonarr:8989/api/v3'


async def test_zero_env_first_run_auto_setup(tmp_path):
    """First-time boot with only RELAYARR_STATE_DIR auto-detects setup and generates Seerr key."""
    import httpx
    from quality_relay.gateway_runtime import create_gateway_app, load_gateway_runtime

    env = {'RELAYARR_STATE_DIR': str(tmp_path / 'data')}
    cfg = load_gateway_runtime(env)
    assert cfg.admin is not None and cfg.admin.setup_required is True
    assert len(cfg.seerr_key) >= 32  # auto-generated and persisted
    app = create_gateway_app(cfg)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gw') as client:
        sess = (await client.get('/admin/api/auth/session')).json()
        assert sess['authenticated'] is False and sess['setup_required'] is True
        # Still fail-closed before password is set
        assert (await client.get('/admin/api/status')).status_code == 401
        # Short password rejected
        assert (await client.post('/admin/api/auth/setup', json={'password': 'short'})).status_code == 400
        # Valid password completes one-time setup and logs admin in immediately
        r = await client.post('/admin/api/auth/setup', json={'password': 'my-first-run-password'})
        assert r.status_code == 200 and r.json()['ok'] is True
        assert (await client.get('/admin/api/status')).status_code == 200
        # Second attempt permanently blocked
        assert (await client.post('/admin/api/auth/setup', json={'password': 'another-password'})).status_code == 403
    # Rebooting reads the saved password hash and auto-generated seerr_key (setup_required is now False)
    cfg2 = load_gateway_runtime(env)
    assert cfg2.admin.setup_required is False and cfg2.admin.password_enabled is True
    assert cfg2.seerr_key == cfg.seerr_key


async def test_settings_save_hot_reloads_adapters_without_restart(tmp_path):
    """Saving service URLs/keys/roots hot-swaps the live gateway immediately (no restart required)."""
    import httpx
    from quality_relay.gateway_runtime import create_gateway_app, load_gateway_runtime

    env = {'RELAYARR_STATE_DIR': str(tmp_path / 'data')}
    cfg = load_gateway_runtime(env)
    app = create_gateway_app(cfg)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://gw') as client:
        assert (await client.post('/admin/api/auth/setup', json={'password': 'hot-reload-password'})).status_code == 200
        # Before configuring Sonarr, /sonarr returns 503 (unmounted)
        assert (await client.get('/sonarr/api/v3/system/status')).status_code == 503
        # Save Sonarr config via PUT /admin/api/settings -> hot-reloads immediately!
        r = await client.put('/admin/api/settings', json={
            'services': {'sonarr': {'url': 'http://sonarr:8989/api/v3', 'backend_key': 'b' * 40}},
            'roots': {'sonarr': ['/media/tv']},
        })
        assert r.status_code == 200
        data = r.json()
        assert data['reloaded'] is True
        assert data['restart_required'] is False
        assert data['settings']['restart_pending'] is False
        # Without restarting the app, /sonarr is now mounted (returns 401 for missing caller key instead of 503!)
        assert (await client.get('/sonarr/api/v3/system/status')).status_code == 401
        st = (await client.get('/admin/api/status')).json()
        assert st['configured_services']['sonarr'] is True
