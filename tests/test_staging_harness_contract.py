"""Contract for the standalone packaged HTTPS protocol-fixture harness."""
import ast
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest


HARNESS = Path(__file__).parents[1] / 'tools' / 'stage_gateway.py'


def test_harness_exposes_bounded_protocol_fixture_cli():
    result = subprocess.run([sys.executable, str(HARNESS), '--help'], capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    assert 'HTTPS protocol fixtures' in result.stdout
    assert '--timeout' in result.stdout


def start_namespace(command, port):
    """Execute the actual nested start unchanged, without packaged main setup."""
    spec = importlib.util.spec_from_file_location('staging_contract', HARNESS)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    tree = ast.parse(HARNESS.read_text())
    main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
    start = next(node for node in ast.walk(main) if isinstance(node, ast.FunctionDef) and node.name == 'start')
    namespace = vars(module).copy()
    namespace.update(command=command, port=port, env=None, deadline=time.monotonic() + 0.8, output=[])

    def request(path):
        try:
            with urllib.request.urlopen(f'http://127.0.0.1:{port}' + path, timeout=0.2) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()

    namespace['request'] = request
    exec(compile(ast.Module(body=[start], type_ignores=[]), str(HARNESS), 'exec'), namespace)
    return namespace


@contextlib.contextmanager
def foreign_listener(healthy):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200 if healthy and self.path == '/healthz' else 404)
            self.end_headers()
            self.wfile.write(b'{"status":"ready"}' if healthy else b'{}')

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


@pytest.mark.parametrize('healthy', [False, True])
def test_readiness_rejects_foreign_listener_and_sleeping_child(healthy):
    with foreign_listener(healthy) as port:
        command = [sys.executable, '-u', '-c',
                   "print('INFO: Uvicorn running on http://127.0.0.1:%d'); import time; time.sleep(10)" % port]
        namespace = start_namespace(command, port)
        accepted = None
        try:
            with pytest.raises(namespace['Failure'], match='readiness deadline'):
                accepted = namespace['start']()
        finally:
            if accepted:
                accepted[0].kill()
                accepted[0].wait(timeout=3)
                accepted[1].close()


def owned_namespace(announcement=True, health='ready'):
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    script = '''
from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        self.send_response(200 if self.path == '/healthz' else 404)
        self.end_headers()
        self.wfile.write(HEALTH)
server = HTTPServer(('127.0.0.1', PORT), Handler)
if ANNOUNCEMENT: print('INFO: Uvicorn running on http://127.0.0.1:PORT', flush=True)
server.serve_forever()
'''.replace('HEALTH', repr(json.dumps({'status': health}).encode())).replace('PORT', str(port)).replace('ANNOUNCEMENT', repr(announcement))
    return start_namespace([sys.executable, '-u', '-c', script], port)


def test_readiness_accepts_owned_listener_with_health_and_startup_announcement():
    namespace = owned_namespace()
    proc, log = namespace['start']()
    try:
        assert proc.poll() is None
    finally:
        proc.terminate()
        proc.wait(timeout=3)
        log.close()


@pytest.mark.parametrize('announcement,health', [(False, 'ready'), (True, 'not-ready')])
def test_readiness_rejects_missing_announcement_or_wrong_health(announcement, health):
    namespace = owned_namespace(announcement, health)
    accepted = None
    try:
        with pytest.raises(namespace['Failure'], match='readiness deadline'):
            accepted = namespace['start']()
    finally:
        if accepted:
            accepted[0].kill()
            accepted[0].wait(timeout=3)
            accepted[1].close()


def test_readiness_rejects_child_exiting_during_final_health_check():
    namespace = owned_namespace()
    request = namespace['request']
    popen = namespace['subprocess'].Popen
    children = []

    def spawn(*args, **kwargs):
        child = popen(*args, **kwargs)
        children.append(child)
        return child

    def exiting_request(path):
        result = request(path)
        if path == '/healthz':
            children[0].kill()
            children[0].wait(timeout=3)
        return result

    from unittest.mock import patch
    namespace['request'] = exiting_request
    try:
        with patch.object(namespace['subprocess'], 'Popen', spawn):
            with pytest.raises(namespace['Failure'], match='gateway exited'):
                namespace['start']()
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
