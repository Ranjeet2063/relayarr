"""Captured Stick lookup/detail protocol regression; no production writes."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from quality_relay import sonarr


@pytest.fixture
def native(tmp_path, monkeypatch):
    saved = json.loads((Path(__file__).parent / 'fixtures/stick_existing_series.json').read_text())
    state = copy.deepcopy(saved['detail'])
    calls = []
    real_client = httpx.AsyncClient
    controls = SimpleNamespace(readback=None)
    def backend(req):
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, body))
        if req.method == 'GET' and req.url.path == '/api/v3/series/lookup':
            assert req.url.params['term'] == 'tvdb:455562'
            data = [saved['lookup']]
        elif req.method == 'GET' and req.url.path in ('/api/v3/series/709', '/api/v3/series/710'):
            data = copy.deepcopy(state)
            if controls.readback and any(c[0] == 'PUT' for c in calls):
                controls.readback(data)
        elif req.method == 'PUT' and req.url.path == '/api/v3/series':
            state.clear(); state.update(copy.deepcopy(body))
            data = state
        else:
            raise AssertionError((req.method, str(req.url)))
        return httpx.Response(200, stream=httpx.ByteStream(json.dumps(data).encode()))
    monkeypatch.setattr(sonarr.httpx, 'AsyncClient', lambda **kw: real_client(transport=httpx.MockTransport(backend), **kw))
    settings = sonarr.SonarrSettings('http://127.0.0.1/api/v3', 'a'*32, 'b'*32,
                                   tmp_path/'journal.db', ('/media/tv',))
    def client(module=sonarr):
        return real_client(transport=httpx.ASGITransport(module.create_sonarr_app(settings)),
                           base_url='http://test', headers={'X-Api-Key':'a'*32})
    body = copy.deepcopy(saved['lookup'])
    body['monitored'] = True
    body['seasons'][1]['monitored'] = True
    return SimpleNamespace(body=body, client=client, calls=calls, state=state,
                           saved=saved, controls=controls)


async def test_existing_series_cannot_be_moved_onto_an_approved_profile(native):
    native.state['qualityProfileId'] = 15
    native.body['qualityProfileId'] = 9
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code == 409
    assert all(call[0] == 'GET' for call in native.calls)
    assert native.state['qualityProfileId'] == 15


async def test_existing_series_keeps_unapproved_profile_while_monitoring(native):
    native.state['qualityProfileId'] = 15
    native.saved['detail']['qualityProfileId'] = 15
    native.saved['lookup']['qualityProfileId'] = 15
    native.body['qualityProfileId'] = 15
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code == 200, response.text
    writes = [c for c in native.calls if c[0] == 'PUT']
    assert len(writes) == 1
    assert writes[0][2]['qualityProfileId'] == 15
    assert writes[0][2]['seasons'][1]['monitored'] is True
    assert native.state['qualityProfileId'] == 15


async def test_sonarr5_empty_lookup_translations_keep_backend_translations(native):
    native.state['translations'] = [{'title': 'Stick', 'language': {'id': 1}}]
    native.saved['lookup']['translations'] = []
    native.body['translations'] = []
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code == 200, response.text
    expected = copy.deepcopy(native.saved['detail'])
    expected['monitored'] = True
    expected['seasons'][1]['monitored'] = True
    expected['translations'] = [{'title': 'Stick', 'language': {'id': 1}}]
    writes = [c for c in native.calls if c[0] == 'PUT']
    assert writes == [('PUT', '/api/v3/series', expected)]
    assert native.state['translations'] == expected['translations']


async def test_sonarr5_lookup_folders_still_monitors_requested_season(native):
    native.saved['lookup']['folders'] = []
    native.body['folders'] = []
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code == 200, response.text
    expected = copy.deepcopy(native.saved['detail'])
    expected['monitored'] = True
    expected['seasons'][1]['monitored'] = True
    assert 'folders' not in expected
    writes = [c for c in native.calls if c[0] == 'PUT']
    assert writes == [('PUT', '/api/v3/series', expected)]
    assert native.state == expected


async def test_captured_native_lookup_monitors_only_requested_season(native):
    async with native.client() as client:
        lookup = await client.get('/api/v3/series/lookup', params={'term':'tvdb:455562'})
        assert lookup.json() == [native.saved['lookup']]
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code == 200, response.text
    expected = copy.deepcopy(native.saved['detail'])
    expected['monitored'] = True
    expected['seasons'][1]['monitored'] = True
    assert native.state == expected
    assert response.json() == expected
    assert [c for c in native.calls if c[0] != 'GET'] == [('PUT', '/api/v3/series', expected)]
    assert native.calls[-1][:2] == ('GET', '/api/v3/series/709')


@pytest.mark.parametrize('identity', [710, True, 0, '709'])
async def test_native_cannot_retarget_series_id(native, identity):
    native.body['id'] = identity
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code in (400, 403, 503)
    assert all(c[0] == 'GET' for c in native.calls)
    assert native.state == native.saved['detail']


@pytest.mark.parametrize('field,value', [
    ('path', '/media/tv/other'), ('rootFolderPath', '/other'),
    ('qualityProfileId', 4), ('tvdbId', 123), ('tags', [123]),
    ('title', 'injected'), ('monitorNewItems', 'none'), ('unknown', True),
    ('folder', 'other'), ('remotePoster', 'https://attacker.invalid/poster'),
    ('folders', ['/other']),
    ('translations', 'nope'),
    ('monitored', False), ('statistics', None),
])
async def test_native_cannot_change_backend_fields(native, field, value):
    native.body[field] = value
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code in (400, 409)
    assert all(c[0] == 'GET' for c in native.calls)
    assert native.state == native.saved['detail']


@pytest.mark.parametrize('change', ['extra', 'duplicate', 'reorder', 'bool_number', 'unknown', 'missing'])
async def test_native_cannot_change_unrequested_or_malformed_seasons(native, change):
    if change == 'extra':
        native.body['seasons'].append({'seasonNumber':3, 'monitored':True})
    elif change == 'duplicate':
        native.body['seasons'][1]['seasonNumber'] = 1
    elif change == 'reorder':
        native.body['seasons'].reverse()
    elif change == 'bool_number':
        native.body['seasons'][0]['seasonNumber'] = True
    elif change == 'unknown':
        native.body['seasons'][1]['path'] = '/other'
    else:
        native.body['seasons'].pop()
    original = copy.deepcopy(native.state)
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code in (400, 409)
    assert all(c[0] == 'GET' for c in native.calls)
    assert native.state == original


@pytest.mark.parametrize('field,value', [('id', 710), ('tvdbId', 1)])
async def test_native_lookup_identity_must_match_details(native, field, value):
    native.saved['lookup'][field] = value
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code == 503
    assert all(c[0] == 'GET' for c in native.calls)


@pytest.mark.parametrize('change', ['requested', 'previous', 'path', 'profile', 'tags'])
async def test_native_readback_detects_unapproved_effect_and_blocks_retry(native, change):
    def drift(data):
        if change == 'requested':
            data['seasons'][1]['monitored'] = False
        elif change == 'previous':
            data['seasons'][0]['monitored'] = False
        else:
            data[{'path':'path', 'profile':'qualityProfileId', 'tags':'tags'}[change]] = {
                'path':'/media/tv/other', 'profile':4, 'tags':[123]}[change]
    native.controls.readback = drift
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code in (409, 503)
    assert len([c for c in native.calls if c[0] == 'PUT']) == 1
    native.controls.readback = None
    async with native.client() as client:  # new app, same durable journal
        retry = await client.put('/api/v3/series', json=native.body)
    assert retry.status_code == 503
    assert len([c for c in native.calls if c[0] == 'PUT']) == 1


@pytest.mark.parametrize('field', ['nextAiring', 'previousAiring'])
async def test_native_monitoring_readback_recalculates_airing_statistics(native, field):
    # Native Sonarr4 SeriesController.PopulateSeriesStatistics derives these
    # top-level fields alongside Statistics; monitoring changes nextAiring.
    def recalculate(data):
        data[field] = '2026-11-04T05:00:00Z'
    native.controls.readback = recalculate
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code == 200, response.text
    writes = [c for c in native.calls if c[0] == 'PUT']
    assert len(writes) == 1
    assert writes[0][2].get(field) == native.saved['detail'].get(field)
    assert native.state['seasons'][0]['monitored'] is True
    assert native.state['seasons'][1]['monitored'] is True


async def test_native_statistics_are_read_only_and_readback_may_recalculate(native):
    native.body['statistics'] = {'episodeCount': 123456, 'callerOnly': 'never forward'}
    native.body['seasons'][1]['statistics'] = {'episodeCount': 987654}
    def recalculate(data):
        data['statistics']['episodeCount'] += 10
        data['seasons'][1]['statistics']['episodeCount'] += 10
    native.controls.readback = recalculate
    async with native.client() as client:
        response = await client.put('/api/v3/series', json=native.body)
    assert response.status_code == 200, response.text
    write = next(c[2] for c in native.calls if c[0] == 'PUT')
    assert write['statistics'] == native.saved['detail']['statistics']
    assert write['seasons'][1]['statistics'] == native.saved['detail']['seasons'][1]['statistics']
    assert native.state['seasons'][0]['monitored'] is True
    assert native.state['seasons'][1]['monitored'] is True
