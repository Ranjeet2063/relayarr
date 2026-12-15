"""Deterministic fresh-state transitions, not live library mutation tests."""
import json
from types import SimpleNamespace

import httpx
import pytest

from quality_relay.radarr_security import RadarrSecurityPolicy, create_radarr_gateway
from quality_relay.relay import Settings

CALLER = 'fixture-caller-' + 'a' * 32
BACKEND = 'fixture-backend-' + 'b' * 32


def gateway_with_transition(monkeypatch, tmp_path, fresh_changes, original_changes=None,
                            allowed_tag_ids=()):
    original = {'id': 8, 'tmdbId': 27205, 'title': 'Fixture', 'year': 2010,
                'path': '/media/movies/fixture', 'monitored': False, 'tags': [],
                'overview': 'old value', 'qualityProfileId': 9,
                'hasFile': False, 'movieFileId': 0, 'movieFile': None}
    original.update(original_changes or {})
    state = {'reads': 0, 'writes': [], 'original': original}

    def backend(request):
        path = request.url.path
        if request.method == 'GET' and path == '/api/v3/movie/8':
            state['reads'] += 1
            movie = {**original, **(fresh_changes if state['reads'] >= 2 else {})}
            return httpx.Response(200, json=movie)
        if request.method == 'GET' and path == '/api/v3/qualityprofile':
            return httpx.Response(200, json=[{'id': 14, 'name': '2160p Efficient'}])
        if request.method == 'GET' and path == '/api/v3/queue':
            return httpx.Response(200, json={'totalRecords': 0, 'records': []})
        if request.method in ('PUT', 'POST'):
            payload = json.loads(request.content)
            state['writes'].append((request.method, path, payload))
            return httpx.Response(202 if request.method == 'PUT' else 201,
                                  json=payload if path.endswith('/movie') else {'id': 99})
        return httpx.Response(404, json={'error': 'Unexpected fixture route'})

    original_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        if 'transport' not in kwargs:
            kwargs['transport'] = httpx.MockTransport(backend)
        return original_client(*args, **kwargs)

    monkeypatch.setattr(httpx, 'AsyncClient', client_factory)

    async def classifier(_):
        return SimpleNamespace(profile_id=14)

    settings = Settings('http://127.0.0.1:1/api/v3', CALLER, BACKEND,
                        state_path=tmp_path / 'journal.db')
    app = create_radarr_gateway(settings, classifier,
                               RadarrSecurityPolicy(('/media/movies',), allowed_tag_ids))
    return app, state, original_client


@pytest.mark.asyncio
@pytest.mark.parametrize('mode', ['put', 'search'])
@pytest.mark.parametrize('fresh_changes', [
    {'hasFile': True}, {'movieFileId': 44}, {'movieFile': {'id': 44}},
])
async def test_inner_fresh_file_observation_blocks_every_write(
        monkeypatch, tmp_path, mode, fresh_changes):
    app, state, client_type = gateway_with_transition(monkeypatch, tmp_path, fresh_changes)
    async with client_type(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        if mode == 'put':
            body = {**state['original'], 'rootFolderPath': '/media/movies',
                    'monitored': True, 'addOptions': {'searchForMovie': False}}
            response = await client.put('/api/v3/movie', json=body, headers={'X-Api-Key': CALLER})
        else:
            response = await client.post('/api/v3/command',
                json={'name': 'MoviesSearch', 'movieIds': [8]}, headers={'X-Api-Key': CALLER})
    assert state['reads'] >= 2
    assert state['writes'] == [], 'Inner fresh state already contained a file'
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_put_preserves_fresh_metadata_and_merges_only_approved_tag_additions(monkeypatch, tmp_path):
    app, state, client_type = gateway_with_transition(
        monkeypatch, tmp_path, {'overview': 'fresh value', 'tags': [22]},
        original_changes={'tags': [33]}, allowed_tag_ids=(11,))
    body = {**state['original'], 'rootFolderPath': '/media/movies',
            'monitored': True, 'tags': [33, 11], 'addOptions': {'searchForMovie': False}}
    async with client_type(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.put('/api/v3/movie', json=body, headers={'X-Api-Key': CALLER})
    assert response.status_code == 202
    assert len(state['writes']) == 1
    updated = state['writes'][0][2]
    assert updated['overview'] == 'fresh value'
    assert updated['tags'] == [22, 11], 'Do not restore tags removed after the outer read'
    assert updated['monitored'] is True
    assert updated['minimumAvailability'] == 'released'
    assert updated['qualityProfileId'] == 14


@pytest.mark.asyncio
async def test_put_does_not_restore_removed_old_tag_even_when_policy_allows_it(monkeypatch, tmp_path):
    app, state, client_type = gateway_with_transition(
        monkeypatch, tmp_path, {'tags': [22]}, original_changes={'tags': [11]},
        allowed_tag_ids=(11, 44))
    body = {**state['original'], 'rootFolderPath': '/media/movies', 'monitored': True,
            'tags': [11, 44], 'addOptions': {'searchForMovie': False}}
    async with client_type(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.put('/api/v3/movie', json=body, headers={'X-Api-Key': CALLER})
    assert response.status_code == 202
    assert state['writes'][0][2]['tags'] == [22, 44]


@pytest.mark.asyncio
@pytest.mark.parametrize('mode', ['put', 'search'])
@pytest.mark.parametrize('fresh_changes', [
    {'id': 99}, {'tmdbId': 12345},
    {'rootFolderPath': '/unapproved'}, {'path': '/unapproved/fixture'},
])
async def test_inner_fresh_target_drift_blocks_every_write(monkeypatch, tmp_path, mode, fresh_changes):
    app, state, client_type = gateway_with_transition(monkeypatch, tmp_path, fresh_changes)
    async with client_type(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        if mode == 'put':
            body = {**state['original'], 'rootFolderPath': '/media/movies',
                    'monitored': True, 'addOptions': {'searchForMovie': False}}
            response = await client.put('/api/v3/movie', json=body, headers={'X-Api-Key': CALLER})
        else:
            response = await client.post('/api/v3/command',
                json={'name': 'MoviesSearch', 'movieIds': [8]}, headers={'X-Api-Key': CALLER})
    assert state['reads'] >= 2
    assert state['writes'] == [], 'Fresh target no longer matches the trusted identity/root'
    assert response.status_code == 409
