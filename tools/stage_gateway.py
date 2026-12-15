#!/usr/bin/env python3
"""Bounded HTTPS protocol fixtures, not native Seerr interoperability.

Run INSIDE the packaged image with --network none --user 10001:10001.
Mount this script read-only and supply strict-valid disposable TLS fixtures via
STAGING_CERT_FILE, STAGING_KEY_FILE, STAGING_CA_FILE,
STAGING_UNTRUSTED_CERT_FILE, STAGING_UNTRUSTED_KEY_FILE. The image's certifi
bundle must be overlaid with a bundle containing the trusted staging CA: httpx
trust_env=False intentionally ignores SSL_CERT_FILE. Never disable verification.
No app imports, dependency injection, external services, or production secrets.
"""
import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def no_calls(calls):
    return len(calls) == 0


class Fixture:
    """Independent credential-checked HTTPS server with observable protocol log."""
    def __init__(self, service, key, cert, private_key):
        self.service, self.key = service, key
        self.calls, self.rows, self.created = [], [{'id': 42}], None
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def handle_request(self):
                u = urllib.parse.urlsplit(self.path)
                query = urllib.parse.parse_qs(u.query)
                size = int(self.headers.get('Content-Length', '0'))
                payload = json.loads(self.rfile.read(size)) if size else None
                authorized = self.headers.get('X-Api-Key') == owner.key
                owner.calls.append((self.command, u.path, query, payload, authorized))
                if not authorized:
                    self.respond(401, {'error': 'fixture unauthorized'})
                    return
                status, data = owner.dispatch(self.command, u.path, query, payload)
                self.respond(status, data)

            def respond(self, status, data):
                raw = json.dumps(data).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = do_DELETE = handle_request

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, private_key)
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.url = f'https://127.0.0.1:{self.server.server_port}'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def dispatch(self, method, path, query, body):
        if self.service == 'seerr' and method == 'GET':
            if path == '/api/v1/request':
                return 200, {'pageInfo': {'results': len(self.rows)}, 'results': self.rows}
            if path.startswith('/api/v1/request/'):
                rows = [r for r in self.rows if str(r['id']) == path.rsplit('/', 1)[1]]
                return (200, rows[0]) if len(rows) == 1 else (404, {})
        if self.service == 'tautulli' and method == 'GET' and query == {'cmd': ['get_tautulli_info']}:
            return 200, {'response': {'result': 'success', 'data': {'tautulli_version': 'staging-fixture', 'secret': 'must-be-redacted'}}}
        if method == 'GET' and path == '/api/v3/system/status':
            return 200, {'version': 'staging-fixture', 'appName': self.service.title()}
        if method == 'GET' and path == '/api/v3/qualityprofile':
            return 200, [{'id': 7, 'name': 'HD'}]
        if method == 'GET' and path == '/api/v3/rootfolder':
            return 200, [{'id': 1, 'path': '/tv' if self.service == 'sonarr' else '/movies', 'freeSpace': 1000000000}]
        if self.service == 'sonarr':
            if method == 'GET' and path == '/api/v3/series/lookup':
                return 200, [self.lookup()]
            if method == 'GET' and path == '/api/v3/series':
                return 200, [self.created] if self.created else []
            if method == 'GET' and path == '/api/v3/series/101':
                return (200, self.created) if self.created else (404, {})
            if method == 'POST' and path == '/api/v3/series':
                self.created = dict(body, id=101, path='/tv/Fixture')
                return 201, self.created
            if method == 'POST' and path == '/api/v3/command':
                return 201, dict(body, id=201)
            if method == 'GET' and path == '/api/v3/episode':
                return 200, [dict(id=301 + n, seriesId=101, seasonNumber=n, monitored=True,
                                  hasFile=False, episodeFileId=0, airDateUtc='2020-01-01T00:00:00Z') for n in (1, 2)]
            if method == 'GET' and path == '/api/v3/queue':
                return 200, {'page': 1, 'pageSize': 100, 'totalRecords': 0, 'records': []}
        return 404, {'error': 'unsupported fixture protocol'}

    @staticmethod
    def lookup():
        return dict(tvdbId=12345, title='Fixture', titleSlug='fixture', images=[], seriesType='standard',
                    seasons=[{'seasonNumber': n, 'monitored': False} for n in (0, 1, 2)])

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)


def main():
    parser = argparse.ArgumentParser(description='Packaged gateway HTTPS protocol fixtures (not native Seerr)')
    parser.add_argument('--timeout', type=int, default=110, help='Total wall deadline, maximum 120 seconds')
    args = parser.parse_args()
    require(1 <= args.timeout <= 120, 'timeout must be between 1 and 120')
    require(os.geteuid() == 10001, 'run packaged harness as uid 10001')
    require({name for _, name in socket.if_nameindex()} <= {'lo'}, 'run with network_mode none; only loopback is permitted')
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(Failure('total staging deadline exceeded')))
    signal.alarm(args.timeout)
    os.umask(0o077)
    tls = {name: os.environ['STAGING_' + name + '_FILE'] for name in ('CERT', 'KEY', 'CA', 'UNTRUSTED_CERT', 'UNTRUSTED_KEY')}
    secrets_seen, output, checks = [], [], []
    deadline = time.monotonic() + args.timeout
    command = [sys.executable, '-m', 'quality_relay.gateway_main']

    with tempfile.TemporaryDirectory(prefix='gateway-staging-', dir=os.environ.get('STAGING_WORK_DIR', '/staging/work')) as temp, contextlib.ExitStack() as stack:
        root = Path(temp)
        root.chmod(0o700)
        env = {'PATH': os.environ.get('PATH', ''), 'HOME': str(root), 'PYTHONUNBUFFERED': '1'}
        fixtures = {}
        for service in ('radarr', 'sonarr', 'seerr', 'tautulli'):
            key = secrets.token_hex(24)
            secrets_seen.append(key)
            fixture = Fixture(service, key, tls['CERT'], tls['KEY'])
            fixtures[service] = fixture
            stack.callback(fixture.close)
            env[service.upper() + '_URL'] = fixture.url + ('' if service == 'seerr' else '/api/v2' if service == 'tautulli' else '/api/v3')
            path = root / (service + '-backend-key')
            path.write_text(key)
            path.chmod(0o600)
            env[service.upper() + '_KEY_FILE'] = str(path)
        callers = {}
        for service in ('radarr', 'sonarr', 'tautulli', 'tmdb'):
            key = secrets.token_hex(24)
            secrets_seen.append(key)
            path = root / (service + '-caller-key')
            path.write_text(key)
            path.chmod(0o600)
            env[service.upper() + ('_KEY_FILE' if service == 'tmdb' else '_CALLER_KEY_FILE')] = str(path)
            callers[service] = key
        # The harness is mounted outside the package; script sys.path need not
        # contain /app. Discover only policy data, not app importability here.
        candidates = [Path('/app/config/policy.json'), Path(__file__).resolve().parent.parent / 'config/policy.json']
        policy = next((p for p in candidates if p.is_file()), None)
        require(policy is not None, 'packaged config/policy.json missing')
        env.update(RADARR_STATE_FILE=str(root / 'radarr.db'), RADARR_ROOT_FOLDERS='["/movies"]',
                   RADARR_POLICY_FILE=str(policy), SONARR_STATE_FILE=str(root / 'sonarr.db'),
                   SONARR_ROOT_FOLDERS='["/tv"]',
                   RADARR_TIMEOUT='4', SONARR_TIMEOUT='4', TAUTULLI_TIMEOUT='4')
        # CLI listen controls are explicit, independent of production defaults.
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        env.update(RELAY_BIND='127.0.0.1', RELAY_PORT=str(port))

        def run(*arguments, overrides=None):
            result = subprocess.run(command + list(arguments), env={**env, **(overrides or {})},
                                    capture_output=True, text=True, timeout=min(12, max(1, deadline - time.monotonic())))
            output.extend([result.stdout, result.stderr])
            return result

        def expect_run(code, *arguments, overrides=None):
            result = run(*arguments, overrides=overrides)
            require(result.returncode == code, 'CLI lifecycle status mismatch: ' + ' '.join(arguments))
            return result

        def request(path, key=None, method='GET', data=None):
            headers = {'X-Api-Key': key} if key else {}
            if data is not None:
                headers['Content-Type'] = 'application/json'
            req = urllib.request.Request(f'http://127.0.0.1:{port}' + path,
                                         data=json.dumps(data).encode() if data is not None else None,
                                         headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=3) as response:
                    status, raw = response.status, response.read().decode()
            except urllib.error.HTTPError as error:
                status, raw = error.code, error.read().decode()
            output.append(raw)
            return status, raw

        def start():
            log = tempfile.TemporaryFile(mode='w+t')
            proc = subprocess.Popen(command, env=env, stdout=log, stderr=log)

            def owns_listener():
                # Match this child's socket descriptors, not merely a listener
                # in the shared network namespace (or one on a different port).
                try:
                    inodes = {os.readlink(fd) for fd in Path(f'/proc/{proc.pid}/fd').iterdir()}
                    with open('/proc/net/tcp') as tcp:
                        return any(
                            fields[1] == f'0100007F:{port:04X}' and fields[3] == '0A'
                            and f'socket:[{fields[9]}]' in inodes
                            for line in tcp.readlines()[1:] if len(fields := line.split()) > 9
                        )
                except OSError:
                    return False

            def announced():
                # pread does not move the descriptor offset shared with the
                # child: seeking while it writes could corrupt captured logs.
                text = os.pread(log.fileno(), os.fstat(log.fileno()).st_size, 0).decode(errors='replace')
                address = f'http://127.0.0.1:{port}'
                return any('Uvicorn running on ' in line and address in line.split()
                           for line in text.splitlines())

            try:
                end = min(deadline, time.monotonic() + 12)
                while time.monotonic() < end:
                    require(proc.poll() is None, 'gateway exited before becoming ready')
                    try:
                        if owns_listener() and announced() and request('/api/v3/system/status')[0] == 404:
                            status, raw = request('/healthz')
                            require(proc.poll() is None, 'gateway exited during final health check')
                            if (status == 200 and json.loads(raw) == {'status': 'ready'}
                                    and owns_listener() and proc.poll() is None):
                                return proc, log
                    except (OSError, urllib.error.URLError, ValueError):
                        pass
                    time.sleep(0.08)
                raise Failure('gateway readiness deadline exceeded')
            except BaseException:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=3)
                log.seek(0)
                output.append(log.read())
                log.close()
                raise

        def stop(proc, log):
            if proc.poll() is None:
                proc.terminate()
            try:
                code = proc.wait(timeout=5)
                # Uvicorn restores and re-raises SIGTERM after graceful cleanup.
                # The listener-release check below establishes cleanup, not rc=0.
                require(code in (0, -signal.SIGTERM), 'SIGTERM did not exit cleanly')
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3)
                log.seek(0)
                output.append(log.read())
                log.close()
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(('127.0.0.1', port))

        before = {p: p.read_bytes() for p in root.rglob('*') if p.is_file()}
        expect_run(0, '--check')
        require(before == {p: p.read_bytes() for p in root.rglob('*') if p.is_file()}, '--check wrote state')
        require(not any(f.calls for f in fixtures.values()), 'check contacted backend')
        checks.append('check is offline')

        proc, log = start()
        try:
            require(request('/api/v3/system/status')[0] == 404, 'bare route exposed')
            for service in ('radarr', 'sonarr', 'tautulli'):
                routes = ['/api/v2?cmd=get_tautulli_info'] if service == 'tautulli' else ['/api/v3/system/status', '/api/v3/qualityprofile', '/api/v3/rootfolder']
                for route in routes:
                    path = '/' + service + route
                    status, raw = request(path, callers[service])
                    require(status == 200 and 'must-be-redacted' not in raw, 'authenticated protocol read failed for ' + service)
                    require(fixtures[service].calls[-1][4], 'backend credential was not translated')
                    count = len(fixtures[service].calls)
                    for wrong in (None, 'wrong-key', *[callers[s] for s in ('radarr', 'sonarr', 'tautulli') if s != service]):
                        require(request(path, wrong)[0] == 401, 'missing/wrong/cross-service key accepted')
                    require(len(fixtures[service].calls) == count, 'denied authentication reached backend')
            counts = {s: len(f.calls) for s, f in fixtures.items()}
            denied = [('radarr', '/api/v3/movie/1', 'DELETE'), ('sonarr', '/api/v3/series/1', 'DELETE'),
                      ('tautulli', '/api/v2?cmd=delete_cache', 'GET')]
            for service, route, method in denied:
                require(request('/' + service + route, callers[service], method)[0] in (400, 403, 404, 405), 'denied route accepted')
            require(counts == {s: len(f.calls) for s, f in fixtures.items()}, 'denied route reached backend')
            checks.append('all mounts: authenticated HTTPS reads, missing/wrong/cross keys 401, forbidden routes offline')
            body = dict(Fixture.lookup(), qualityProfileId=7, rootFolderPath='/tv', monitored=True,
                        seasonFolder=True, tags=[], addOptions={'searchForMissingEpisodes': True})
            body['seasons'] = [{'seasonNumber': n, 'monitored': n == 2} for n in (0, 1, 2)]
            status, _ = request('/sonarr/api/v3/series', callers['sonarr'], 'POST', body)
            require(status == 200, 'new-series request failed')
            writes = [c for c in fixtures['sonarr'].calls if c[0] != 'GET']
            require(len(writes) == 3, 'unexpected Sonarr mutation count')
            created = writes[0][3]
            require(created['qualityProfileId'] == 7 and [s['seasonNumber'] for s in created['seasons'] if s['monitored']] == [2], 'requested season/profile was not preserved')
            require(created['addOptions']['searchForMissingEpisodes'] is False, 'broad add search enabled')
            require(writes[1][3] == {'name': 'RefreshSeries', 'seriesId': 101}, 'unexpected refresh identity')
            require(writes[2][3] == {'name': 'EpisodeSearch', 'episodeIds': [303]}, 'search escaped requested season')
            checks.append('HTTPS fixtures: new Sonarr series from trusted lookup, submitted profile kept, only requested season searched')
        finally:
            stop(proc, log)
        proc, log = start()
        try:
            require(request('/sonarr/api/v3/system/status', callers['sonarr'])[0] == 200, 'restart read failed')
        finally:
            stop(proc, log)
        checks.append('restart serves without any baseline; SIGTERM terminates and frees listener')
        require(no_calls(fixtures['seerr'].calls), 'gateway contacted the Seerr fixture (it holds no Seerr credential)')
        require(not any(c[0] != 'GET' for c in fixtures['radarr'].calls), 'Radarr backend mutation detected')
        require(not any(c[0] != 'GET' for c in fixtures['tautulli'].calls), 'Tautulli backend mutation detected')
        require(not any(key in text for key in secrets_seen for text in output), 'disposable credential leaked to output')
        checks.append('no credential leakage in CLI logs or gateway responses')
    signal.alarm(0)
    print(json.dumps({'status': 'passed', 'suite': 'HTTPS protocol fixtures', 'uid': os.geteuid(), 'checks': checks,
                      'limitations': ['Not native Seerr/Radarr/Sonarr/Tautulli interoperability.',
                                      'Radarr classification/mutations not exercised: real TMDB unavailable in network-none staging.']}, indent=2))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Do not print exception values: transports can contain credential-bearing URLs.
        print(json.dumps({'status': 'failed', 'suite': 'HTTPS protocol fixtures',
                          'reason': str(exc) if isinstance(exc, Failure) else type(exc).__name__}), file=sys.stderr)
        sys.exit(1)
