"""Combined CLI lifecycle against disposable loopback fixtures, never live services."""
import json
import os
from pathlib import Path
import subprocess
import sys
import socket
import time
import httpx
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from test_gateway_runtime import configuration
from test_end_to_end import child_owns_listener

ROOT = Path(__file__).parents[1]
# The parent pytest socket guard does not cross process boundaries.
BOOTSTRAP = '''
import ipaddress, logging, runpy, socket, sys
logging.basicConfig(level=logging.INFO)
original = socket.socket.connect
def guarded(sock, address):
    assert '--check' not in sys.argv, 'Check must not connect any socket'
    if isinstance(address, tuple):
        assert address[0] == 'localhost' or ipaddress.ip_address(address[0]).is_loopback, 'Non-loopback connection forbidden'
    return original(sock, address)
socket.socket.connect = guarded
runpy.run_module('quality_relay.gateway_main', run_name='__main__')
'''


def command():
    return [sys.executable, '-c', BOOTSTRAP]


def environment(config):
    return {'PATH': os.environ.get('PATH', ''), **config}


def run(config, *args):
    return subprocess.run(command() + list(args), cwd=ROOT, env=environment(config),
                          capture_output=True, text=True, timeout=10)


@pytest.fixture
def backend(tmp_path):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            calls.append((self.command, self.path, self.headers.get('X-Api-Key')))
            if self.path.startswith('/api/v1/request'):
                data = {'pageInfo': {'results': 1}, 'results': [{'id': 42}]}
            elif self.path.startswith('/api/v2'):
                data = {'response': {'result': 'success', 'data': {'tautulli_version': 'fixture'}}}
            else:
                data = {'version': 'fixture'}
            raw = json.dumps(data).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    config = configuration(tmp_path)
    base = f'http://127.0.0.1:{server.server_port}'
    for name, suffix in [('RADARR_URL', '/api/v3'), ('SONARR_URL', '/api/v3'),
                         ('TAUTULLI_URL', '/api/v2')]:
        config[name] = base + suffix
    try:
        yield config, calls
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_foreground_server_owns_loopback_listener_routes_and_shuts_down(backend):
    config, calls = backend
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        port = reserved.getsockname()[1]
    config['RELAY_PORT'] = str(port)
    # No RELAY_BIND override: the default must be loopback.
    proc = subprocess.Popen(command(), cwd=ROOT, env=environment(config),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 5
        while not child_owns_listener(proc.pid, port):
            assert proc.poll() is None, 'Gateway exited before acquiring listener'
            assert time.monotonic() < deadline, 'Gateway did not acquire listener'
            time.sleep(0.02)
        rows = [line.split() for line in Path('/proc/net/tcp').read_text().splitlines()[1:]]
        assert any(row[1] == f'0100007F:{port:04X}' and row[3] == '0A' for row in rows)
        assert calls == []  # Startup performs no network I/O.
        with httpx.Client(base_url=f'http://127.0.0.1:{port}', trust_env=False, timeout=2) as client:
            response = client.get('/healthz')
            assert response.status_code == 200
            assert response.json() == {'status': 'ready'}
            for path in ['/api/v3/system/status', '/api/v3/healthz', '/api/v2', '/healthz/extra']:
                assert client.get(path).status_code == 404
            for prefix, path, key in [('radarr', '/api/v3/system/status', 'A'),
                                      ('sonarr', '/api/v3/system/status', 'D'),
                                      ('tautulli', '/api/v2?cmd=get_tautulli_info', 'F')]:
                response = client.get('/' + prefix + path, params={'apikey': key * 40} if '?' not in path else {'cmd': 'get_tautulli_info', 'apikey': key * 40})
                assert response.status_code == 200, response.text
            assert client.get('/radarr/api/v3/system/status?apikey=' + 'Z' * 40).status_code == 401
        assert [call[2] for call in calls] == ['B' * 40, 'E' * 40, 'G' * 40]
    finally:
        proc.terminate()
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=2)
            pytest.fail('Gateway ignored graceful termination')
    assert proc.returncode in (0, -15), stderr
    assert 'Traceback' not in stderr
    for key in 'ABCDEFGHZ':
        assert key * 40 not in stdout + stderr
    assert not child_owns_listener(proc.pid, port)
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(('127.0.0.1', port))


@pytest.mark.parametrize('port', ['', '0', '65536', '-1', '+8787', '08787', ' 8787', '8787 ', '8.0', 'secret-port'])
def test_check_rejects_noncanonical_port_without_leaking_values(tmp_path, port):
    config = configuration(tmp_path)
    config['RELAY_PORT'] = port
    result = run(config, '--check')
    assert result.returncode == 2
    assert result.stdout == ''
    assert result.stderr == 'Combined gateway configuration invalid.\n'
    assert not list(tmp_path.rglob('*.db'))


@pytest.mark.parametrize('bind', ['', 'secret.invalid', '127.0.0.1:8787', 'http://127.0.0.1', '\n127.0.0.1'])
def test_check_rejects_invalid_bind_sanitized(tmp_path, bind):
    config = configuration(tmp_path)
    config['RELAY_BIND'] = bind
    result = run(config, '--check')
    assert result.returncode == 2
    assert result.stderr == 'Combined gateway configuration invalid.\n'


@pytest.mark.parametrize('variable', ['RADARR_URL', 'SONARR_URL', 'RADARR_KEY_FILE'])
def test_bad_configuration_never_prints_values_or_traceback(tmp_path, variable):
    config = configuration(tmp_path)
    config[variable] = 'private-secret-do-not-log-' + 'Z' * 40
    result = run(config, '--check')
    assert result.returncode == 2
    assert result.stderr == 'Combined gateway configuration invalid.\n'
    assert result.stdout == ''


def test_check_validates_without_network_or_state(tmp_path):
    config = configuration(tmp_path)
    before = {p: p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
    result = run(config, '--check')
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {'status': 'configured'}
    assert {p: p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()} == before
