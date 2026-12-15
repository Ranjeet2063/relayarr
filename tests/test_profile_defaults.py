"""Profile routing against guarded loopback fixtures only.

Rules are the only determiner of quality: a classifier verdict of None
means "no rule matched" and the Seerr-submitted (or existing movie)
profile is kept; a verdict profile is applied verbatim (id + name).
"""
import httpx
import pytest
from conftest import Verdict
from quality_relay.relay import Settings, create_app
from quality_relay.radarr_security import RadarrSecurityPolicy, create_radarr_gateway
from test_radarr_security import CALLER, BACKEND, native_post, existing_movie


def gateway(radarr, tmp_path, verdict=None, profile_name=None, **settings_changes):
    async def classifier(_):
        reasons = ("rule:fixture",) if verdict is not None else ("no_matching_rule",)
        return Verdict(verdict, reasons, "fixture-policy-v1", profile_name)
    settings = Settings(radarr.url, CALLER, BACKEND, tmp_path / 'profiles.db', **settings_changes)
    return create_radarr_gateway(settings, classifier, RadarrSecurityPolicy(('/media/movies',), (3,)))


@pytest.mark.asyncio
async def test_no_rule_post_preserves_seerr_default(radarr, tmp_path):
    def fixture(method, route, body):
        if route == 'qualityprofile':
            return 200, [{'id': 27, 'name': 'Seerr default'}]
        if route == 'movie/lookup':
            return 200, [{'tmdbId': 27205, 'title': 'Trusted', 'year': 2010}]
    radarr.failure = fixture
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.post('/api/v3/movie', json=native_post(qualityProfileId=27, profileId=27), headers={'X-Api-Key': CALLER})
    assert response.status_code == 201
    assert radarr.movies[1]['qualityProfileId'] == radarr.movies[1]['profileId'] == 27


@pytest.mark.asyncio
async def test_rule_profile_applied_verbatim(radarr, tmp_path):
    radarr.failure = lambda method, route, body: (200, [{'id': 42, 'name': 'Configured upgrade'}]) if route == 'qualityprofile' else ((200, [{'tmdbId': 27205, 'title': 'Trusted', 'year': 2010}]) if route == 'movie/lookup' else None)
    app = gateway(radarr, tmp_path, verdict=42, profile_name='Configured upgrade')
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.post('/api/v3/movie', json=native_post(), headers={'X-Api-Key': CALLER})
    assert response.status_code == 201
    assert radarr.movies[1]['qualityProfileId'] == radarr.movies[1]['profileId'] == 42


@pytest.mark.asyncio
async def test_no_rule_put_preserves_submitted_not_backend_profile(radarr, tmp_path):
    radarr.movies[8] = existing_movie()
    radarr.failure = lambda method, route, body: (200, [{'id': 27, 'name': 'Seerr default'}]) if route == 'qualityprofile' else None
    app = gateway(radarr, tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.put('/api/v3/movie', json={**native_post(qualityProfileId=27, profileId=27), 'id': 8, 'title': 'Trusted title', 'year': 2010}, headers={'X-Api-Key': CALLER})
    assert response.status_code == 202
    assert radarr.movies[8]['qualityProfileId'] == radarr.movies[8]['profileId'] == 27


@pytest.mark.asyncio
@pytest.mark.parametrize('verdict,verdict_name,target,name', [(None, None, 27, 'Seerr default'), (42, 'Configured upgrade', 42, 'Configured upgrade')])
async def test_search_uses_selected_target_and_reads_back_upgrade(radarr, tmp_path, verdict, verdict_name, target, name):
    radarr.movies[8] = existing_movie(qualityProfileId=27, profileId=27)
    radarr.failure = lambda method, route, body: (200, [{'id': target, 'name': name}]) if route == 'qualityprofile' else None
    app = gateway(radarr, tmp_path, verdict=verdict, profile_name=verdict_name)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.post('/api/v3/command', json={'name': 'MoviesSearch', 'movieIds': [8]}, headers={'X-Api-Key': CALLER})
    assert response.status_code == 201
    assert radarr.movies[8]['qualityProfileId'] == target
    writes = [c[0] for c in radarr.calls if c[0] != 'GET']
    assert writes == (['POST'] if verdict is None else ['PUT', 'POST'])


@pytest.mark.asyncio
@pytest.mark.parametrize('changes', [
    {'qualityProfileId': None}, {'qualityProfileId': True}, {'qualityProfileId': 0},
    {'qualityProfileId': '27'}, {'profileId': 14},
])
async def test_gateway_rejects_invalid_or_conflicting_submitted_profiles_before_reads(radarr, tmp_path, changes):
    app = gateway(radarr, tmp_path, verdict=14, profile_name='2160p Efficient')
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        response = await client.post('/api/v3/movie', json=native_post(**changes), headers={'X-Api-Key': CALLER})
    assert response.status_code == 400
    assert radarr.calls == []


@pytest.mark.parametrize('caller,backend', [('short', BACKEND), (CALLER, CALLER)])
def test_settings_configuration_fails_closed(tmp_path, caller, backend):
    with pytest.raises(ValueError):
        Settings('http://127.0.0.1:1/api/v3', caller, backend, tmp_path / 'unused.db')
