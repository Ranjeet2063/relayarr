"""Diagnostic logs must never format exception messages or request data."""
import json
import subprocess
import sys

import httpx
from httpx import AsyncClient
import pytest

from quality_relay import sonarr
from test_sonarr import rig, seerr_add


SECRET = 'private-token https://user:password@private.invalid/?apikey=hidden'


def diagnostics(caplog):
    records = [r for r in caplog.records if r.name == 'quality_relay.sonarr']
    assert len(records) == 1
    record = records[0]
    assert record.exc_info is None and record.stack_info is None
    assert SECRET not in caplog.text
    assert 'private.invalid' not in caplog.text
    assert 'a' * 32 not in caplog.text and 'b' * 32 not in caplog.text
    event = json.loads(record.getMessage())
    assert event['event'] == 'sonarr_failure'
    assert event['elapsed_ms'] >= 0
    assert event['frames']
    assert all(set(f) == {'file', 'function', 'line'} and f['line'] > 0 for f in event['frames'])
    return event


@pytest.mark.parametrize('search_now', [False, True])
async def test_completion_exception_logs_coordinates_not_messages(rig, caplog, monkeypatch, search_now):
    def fail_complete(self, *args, **kwargs):
        private_local = SECRET
        try:
            raise ValueError(private_local)
        except ValueError as cause:
            error = RuntimeError(private_local)
            error.add_note(private_local)
            raise error from cause
    monkeypatch.setattr(sonarr.Journal, 'complete', fail_complete)
    body = seerr_add(addOptions={'ignoreEpisodesWithFiles': True, 'searchForMissingEpisodes': search_now})
    body['title'] = SECRET
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=body)
    assert response.status_code == 503
    assert response.json() == {'error': 'Sonarr operation unavailable'}
    event = diagnostics(caplog)
    assert event['stage'] == 'journal.complete'
    assert event['exception'] == 'RuntimeError'
    assert event['route'] == 'series'
    assert event['method'] == 'POST'
    assert event['status'] == 503
    assert any(f['file'] == 'test_sonarr_diagnostics.py' and f['function'] == 'fail_complete' for f in event['frames'])
    assert len([c for c in rig.calls if c[0] == 'POST' and c[1] == '/api/v3/series']) == 1


@pytest.mark.parametrize('failure', ['status', 'connect', 'json'])
async def test_backend_failure_has_safe_stage_status_and_route(rig, caplog, monkeypatch, failure):
    real_client = AsyncClient
    async def backend(request):
        if failure == 'connect':
            raise httpx.ConnectError(SECRET, request=request)
        return httpx.Response(429 if failure == 'status' else 200,
                              stream=httpx.ByteStream(SECRET.encode()),
                              headers={'X-Private': SECRET})
    monkeypatch.setattr(sonarr.httpx, 'AsyncClient', lambda **kw: real_client(transport=httpx.MockTransport(backend), **kw))
    async with rig.client() as client:
        client.headers.pop('X-Api-Key')
        response = await client.get('/api/v3/series/987654321?apikey=' + 'a'*32,
                                    headers={'X-Private': SECRET})
    assert response.status_code == 503
    event = diagnostics(caplog)
    assert event['stage'] == 'backend.' + failure
    assert event['upstream_status'] == (None if failure == 'connect' else 429 if failure == 'status' else 200)
    assert event['exception'] == {'status': 'UpstreamRejected', 'connect': 'ConnectError', 'json': 'JSONDecodeError'}[failure]
    assert event['route'] == event['upstream_route'] == 'series/{id}'
    assert event['method'] == event['upstream_method'] == 'GET'
    assert event['operation'] == 'validate_request'
    assert '987654321' not in caplog.text


@pytest.mark.parametrize('path,headers,status,stage', [
    ('/api/v3/private-token?apikey=hidden', {'X-Api-Key': 'private-token'}, 401, 'authenticate'),
    ('/api/v3/private-token', {}, 403, 'validate_request'),
    ('/api/v3/series/987654321?unknown=private-token', {}, 400, 'validate_request'),
])
async def test_expected_rejections_never_log_unvalidated_values(rig, caplog, path, headers, status, stage):
    async with rig.client() as client:
        response = await client.get(path, headers=headers)
    assert response.status_code == status
    event = diagnostics(caplog)
    assert event['stage'] == stage and event['status'] == status
    assert event['route'] == 'unvalidated'
    assert 'private-token' not in caplog.text and '987654321' not in caplog.text
    assert rig.calls == []


@pytest.mark.parametrize('operation,stage', [
    ('begin', 'journal.begin'),
    ('complete', 'journal.complete'),
])
async def test_local_failures_identify_journal_stage(rig, caplog, monkeypatch, operation, stage):
    def fail(*args):
        raise RuntimeError(SECRET)
    monkeypatch.setattr(sonarr.Journal, operation, fail)
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add())
    assert response.status_code == 503
    assert diagnostics(caplog)['stage'] == stage


def test_default_python_logging_emits_sanitized_json_to_stderr():
    result = subprocess.run([sys.executable, '-c', '''
import time
from quality_relay.sonarr import _diagnostic, _log_failure
_diagnostic.set(dict(started=time.monotonic(), stage='journal.complete', route='series', method='POST'))
try:
    raise RuntimeError('secret-token https://private.invalid/?apikey=hidden')
except Exception as exc:
    _log_failure(exc, 503)
'''], capture_output=True, text=True, check=True)
    assert not result.stdout
    event = json.loads(result.stderr)
    assert event['exception'] == 'RuntimeError' and event['stage'] == 'journal.complete'
    assert 'secret-token' not in result.stderr and 'private.invalid' not in result.stderr


async def test_diagnostic_sink_failure_does_not_change_public_response(rig, monkeypatch):
    def failed_sink(*args, **kwargs):
        raise RuntimeError(SECRET)
    monkeypatch.setattr(sonarr._logger, 'log', failed_sink)
    async with rig.client() as client:
        response = await client.get('/api/v3/private-token')
    assert response.status_code == 403
    assert response.json() == {'error': 'Request rejected'}


async def test_success_emits_no_failure_diagnostics(rig, caplog):
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add())
    assert response.status_code == 200
    assert not [r for r in caplog.records if r.name == 'quality_relay.sonarr']
    with pytest.raises(LookupError):
        sonarr._diagnostic.get()


async def test_deep_failure_keeps_bounded_source_coordinates(rig, caplog, monkeypatch):
    def recurse(depth):
        if depth:
            return recurse(depth-1)
        raise RuntimeError(SECRET)
    def fail_complete(self, *args, **kwargs):
        recurse(50)
    monkeypatch.setattr(sonarr.Journal, 'complete', fail_complete)
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add())
    assert response.status_code == 503
    event = diagnostics(caplog)
    assert len(event['frames']) <= 12
    assert event['frames'][-1]['function'] == 'recurse'
    assert event['stage'] == 'journal.complete'
