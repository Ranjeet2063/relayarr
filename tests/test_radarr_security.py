"""Security gateway tests use only conftest's guarded real loopback Radarr."""
import importlib.util
import httpx
import pytest
from conftest import Verdict
from quality_relay.relay import Settings

CALLER = 'caller-' + 'a' * 40
BACKEND = 'backend-' + 'b' * 40


def gateway(radarr, tmp_path):
    assert importlib.util.find_spec('quality_relay.radarr_security'), 'security gateway missing'
    from quality_relay.radarr_security import create_radarr_gateway, RadarrSecurityPolicy
    async def classify(tmdb):
        return Verdict(14)
    settings = Settings(radarr.url, CALLER, BACKEND, tmp_path / 'security.db')
    return create_radarr_gateway(settings, classify, RadarrSecurityPolicy(('/media/movies',), (3,)))


@pytest.mark.asyncio
async def test_authentication_precedes_every_backend_read(radarr, tmp_path):
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        for headers, query in [({}, ''), ({'X-Api-Key': 'wrong'}, ''), ({'X-Api-Key': CALLER}, '?apikey=' + CALLER)]:
            response = await client.get('/api/v3/system/status' + query, headers=headers)
            assert response.status_code == 401
    assert radarr.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize('method,path,raw', [
    ('GET', '/api/v3/movie?deleteFiles=true', b''),
    ('GET', '/api/v3/movie?tmdbId=1&tmdbId=2', b''),
    ('GET', '/api/v3/movie?tmdbId=01', b''),
    ('GET', '/api/v3/movie/lookup?term=evil', b''),
    ('GET', '/api/v3/queue?includeEpisode=false', b''),
    ('GET', '/api/v3/queue?pageSize=1001', b''),
    ('GET', '/api/v3/command/1', b''),
    ('GET', '/api/v3/%6dovie', b''),
    ('GET', '/api/v3/movie', b'{}'),
    ('POST', '/api/v3/command', b'{"name":"MoviesSearch","movieIds":[1],"evil":true}'),
    ('POST', '/api/v3/movie', b'{"tmdbId":1,"tmdbId":2}'),
    ('POST', '/api/v3/movie', b'{"tmdbId":1,"addOptions":{"searchForMovie":true,"searchForMovie":false}}'),
    ('POST', '/api/v3/movie', b'{"tmdbId":1,"path":"/etc"}'),
])
async def test_malicious_valid_key_request_never_reaches_backend(radarr, tmp_path, method, path, raw):
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.request(method, path, content=raw, headers={'X-Api-Key': CALLER})
    assert response.status_code in (400, 403)
    assert radarr.calls == []


def native_post(**changes):
    return dict({'tmdbId': 27205, 'title': 'caller title', 'year': 2020,
                 'titleSlug': '27205', 'qualityProfileId': 9, 'profileId': 9,
                 'minimumAvailability': 'released', 'rootFolderPath': '/media/movies',
                 'monitored': True, 'tags': [3], 'addOptions': {'searchForMovie': True}}, **changes)


@pytest.mark.asyncio
async def test_new_movie_constructed_from_lookup_and_journaled_profile(radarr, tmp_path):
    radarr.failure = lambda method, route, body: (200, [{'tmdbId': 27205, 'title': 'Trusted title', 'year': 2010, 'images': [{'url': 'trusted'}]}]) if route == 'movie/lookup' else None
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.post('/api/v3/movie', json=native_post(), headers={'X-Api-Key': CALLER})
    assert response.status_code == 201
    movie = radarr.movies[1]
    assert movie['title'] == 'Trusted title'
    assert movie['year'] == 2010
    assert movie['qualityProfileId'] == movie['profileId'] == 14
    assert movie['rootFolderPath'] == '/media/movies'
    assert (tmp_path / 'security.db').exists()
    assert CALLER not in repr(radarr.calls)


@pytest.mark.asyncio
async def test_post_cannot_collide_with_managed_movie(radarr, tmp_path):
    radarr.movies[8] = {'id': 8, 'tmdbId': 27205, 'hasFile': True}
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.post('/api/v3/movie', json=native_post(), headers={'X-Api-Key': CALLER})
    assert response.status_code == 409
    assert not any(c[0] != 'GET' for c in radarr.calls)


def existing_movie(**changes):
    return dict({'id': 8, 'tmdbId': 27205, 'title': 'Trusted title', 'year': 2010,
                 'titleSlug': 'trusted-slug', 'path': '/media/movies/trusted',
                 'rootFolderPath': '/media/movies', 'qualityProfileId': 9, 'profileId': 9,
                 'monitored': False, 'tags': [77], 'hasFile': False,
                 'statistics': {'sizeOnDisk': 0}, 'minimumAvailability': 'announced'}, **changes)


@pytest.mark.asyncio
async def test_native_missing_put_preserves_backend_and_only_adds_allowed_tags(radarr, tmp_path):
    old = existing_movie()
    radarr.movies[8] = old.copy()
    body = {**old, **native_post(), 'id': 8, 'title': old['title'], 'year': old['year']}
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.put('/api/v3/movie', json=body, headers={'X-Api-Key': CALLER})
        assert response.status_code == 202
        response = await client.post('/api/v3/command', json={'name': 'MoviesSearch', 'movieIds': [8]}, headers={'X-Api-Key': CALLER})
        assert response.status_code == 201
    expected = {**old, 'qualityProfileId': 14, 'profileId': 14, 'monitored': True,
                'minimumAvailability': 'released', 'tags': [77, 3], 'addOptions': {'searchForMovie': True}}
    assert radarr.movies[8] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize('filefield', [{'hasFile': True}, {'movieFileId': 12}, {'movieFile': {'id': 12}}])
@pytest.mark.parametrize('operation', ['PUT', 'search'])
async def test_existing_file_blocks_all_changes(radarr, tmp_path, filefield, operation):
    radarr.movies[8] = existing_movie(**filefield)
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        if operation == 'PUT':
            response = await client.put('/api/v3/movie', json={**native_post(), 'id': 8}, headers={'X-Api-Key': CALLER})
        else:
            response = await client.post('/api/v3/command', json={'name': 'MoviesSearch', 'movieIds': [8]}, headers={'X-Api-Key': CALLER})
    assert response.status_code == 409
    assert not any(c[0] != 'GET' for c in radarr.calls)


@pytest.mark.asyncio
@pytest.mark.parametrize('changes', [{'path': '/evil'}, {'tmdbId': 9}, {'rootFolderPath': '/other'}, {'title': 'evil'}, {'statistics': {'sizeOnDisk': 9}}, {'evil': True}, {'tags': [77, 4]}, {'monitored': False}, {'addOptions': {'searchForMovie': True, 'monitor': 'movieOnly'}}])
async def test_existing_put_cannot_authorize_arbitrary_edits(radarr, tmp_path, changes):
    old = existing_movie()
    radarr.movies[8] = old.copy()
    body = {**old, **native_post(), 'id': 8, 'title': old['title'], 'year': old['year'], **changes}
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.put('/api/v3/movie', json=body, headers={'X-Api-Key': CALLER})
    assert response.status_code in (400, 409)
    assert radarr.movies[8] == old
    assert not any(c[0] != 'GET' for c in radarr.calls)


@pytest.mark.parametrize('roots,tags,availability', [((), (), 'released'), (('/x/../etc',), (), 'released'), (('/x',), (True,), 'released'), (('/x',), (), 'unsafe')])
def test_policy_fails_closed(roots, tags, availability):
    from quality_relay.radarr_security import RadarrSecurityPolicy
    with pytest.raises(ValueError):
        RadarrSecurityPolicy(roots, tags, availability)


@pytest.mark.asyncio
async def test_mounted_native_get_and_active_queue_denial(radarr, tmp_path):
    from starlette.applications import Starlette
    from starlette.routing import Mount
    radarr.movies[8] = existing_movie(monitored=True)
    radarr.queue = [{'movieId': 8}]
    app = Starlette(routes=[Mount('/radarr', gateway(radarr, tmp_path))])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        for path in ['/system/status', '/qualityProfile', '/movie?tmdbId=27205', '/queue?includeEpisode=true&page=1&pageSize=100']:
            response = await client.get('/radarr/api/v3' + path + ('&' if '?' in path else '?') + 'apikey=' + CALLER)
            assert response.status_code == 200
        response = await client.post('/radarr/api/v3/command', json={'name': 'MoviesSearch', 'movieIds': [8]}, headers={'X-Api-Key': CALLER})
        assert response.status_code == 409
    assert not any(c[0] != 'GET' for c in radarr.calls)


@pytest.mark.asyncio
async def test_backend_redirect_and_errors_are_sanitized(radarr, tmp_path):
    radarr.failure = lambda method, route, body: (302, {'message': BACKEND + CALLER})
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.post('/api/v3/movie', json=native_post(), headers={'X-Api-Key': CALLER})
    assert response.status_code == 503
    assert CALLER not in response.text and BACKEND not in response.text
    assert len(radarr.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('avail', ['announced', 'inCinemas', 'released'])
async def test_radarr_accepts_all_valid_minimum_availabilities_and_seerr_tags(radarr, tmp_path, avail):
    """Issue #15: Seerr announced/inCinemas and positive tag IDs work when allowed_tag_ids is unrestricted."""
    from conftest import Verdict
    from quality_relay.radarr_security import RadarrSecurityPolicy, create_radarr_gateway
    from quality_relay.relay import Settings

    radarr.failure = lambda method, route, body: (200, [{'tmdbId': 27205, 'title': 'Inception', 'year': 2010, 'images': []}]) if route == 'movie/lookup' else None

    async def classify(_tmdb):
        return Verdict(14)

    settings = Settings(radarr.url, CALLER, BACKEND, tmp_path / f'radarr-{avail}.db')
    app = create_radarr_gateway(settings, classify, RadarrSecurityPolicy(('/media/movies',)))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        r = await client.post('/api/v3/movie', json=native_post(minimumAvailability=avail, tags=[5, 12]), headers={'X-Api-Key': CALLER})
    assert r.status_code == 201
    movie = radarr.movies[1]
    assert movie['minimumAvailability'] == avail
    assert movie['tags'] == [5, 12]
