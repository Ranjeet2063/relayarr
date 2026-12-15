"""Pinned Seerr v3.5.1 wire-body regression, not native acquisition proof.

Source: server/api/servarr/sonarr.ts addSeries (lines 280-305) and
server/subscriber/MediaRequestSubscriber.ts (lines 713-725), tag v3.5.1.
Undefined languageProfileId is omitted by JSON serialization (Sonarr v4).
"""
import pytest

from test_sonarr import rig
from quality_relay import sonarr
import httpx
import copy


def native_body(**changes):
    body = {
        'tvdbId': 99, 'title': 'Seerr Title', 'qualityProfileId': 4,
        'seasons': [{'seasonNumber': n, 'monitored': n == 2} for n in (1, 2, 3)],
        'tags': [], 'seasonFolder': True, 'monitored': True,
        'monitorNewItems': 'all', 'rootFolderPath': '/tv', 'seriesType': 'standard',
        'addOptions': {'ignoreEpisodesWithFiles': True, 'searchForMissingEpisodes': True},
    }
    body.update(changes)
    return body


async def test_pinned_native_body_uses_checked_lookup_and_only_requested_season(rig):
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=native_body())
    assert response.status_code == 200, response.text
    posts = [c for c in rig.calls if c[0] == 'POST']
    assert len(posts) == 1
    added = posts[0][2]
    assert added['title'] == rig.lookup['title']
    assert added['titleSlug'] == rig.lookup['titleSlug']
    assert added['images'] == rig.lookup['images']
    assert added['qualityProfileId'] == 4
    assert added['monitorNewItems'] == 'all'  # caller-trusted: Seerr's choice is honored
    assert added['seasons'] == [{'seasonNumber': n, 'monitored': n == 2} for n in (1, 2, 3)]
    assert added['addOptions']['searchForMissingEpisodes'] is True


async def test_pinned_prevent_search_adds_without_any_backend_command(rig):
    body = native_body(addOptions={'ignoreEpisodesWithFiles': True, 'searchForMissingEpisodes': False})
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=body)
    assert response.status_code == 200, response.text
    writes = [c for c in rig.calls if c[0] != 'GET']
    assert len(writes) == 1 and writes[0][1] == '/api/v3/series'
    assert writes[0][2]['addOptions']['searchForMissingEpisodes'] is False
    assert writes[0][2]['monitorNewItems'] == 'all'


@pytest.mark.parametrize('changes', [
    {'monitorNewItems': 'future'}, {'monitorNewItems': True},
    {'languageProfileId': 1}, {'path': '/tv/arbitrary'},
    {'addOptions': {'ignoreEpisodesWithFiles': True, 'searchForMissingEpisodes': False, 'monitor': 'all'}},
    {'addOptions': {'ignoreEpisodesWithFiles': True, 'searchForMissingEpisodes': 0}},
    {'addOptions': {'ignoreEpisodesWithFiles': True}},
])
async def test_native_unknown_or_unvetted_fields_never_reach_backend(rig, changes):
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=native_body(**changes))
    assert response.status_code == 400
    assert rig.calls == []


@pytest.mark.parametrize('metadata', [
    {'tvdbId': 100}, {'id': 7}, {'titleSlug': ''}, {'images': None},
])
async def test_native_metadata_must_be_from_unambiguous_identity_checked_lookup(rig, metadata):
    rig.lookup.update(metadata)
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=native_body())
    assert response.status_code == 503
    assert all(c[0] == 'GET' for c in rig.calls)


@pytest.mark.parametrize('search_now', [False, True])
async def test_native_after_effect_completion_failure_blocks_add_retry_after_restart(rig, monkeypatch, search_now):
    def fail(self, *args, **kwargs):
        raise RuntimeError('completion unavailable after backend effect')
    monkeypatch.setattr(sonarr.Journal, 'complete', fail)
    body = native_body(addOptions={'ignoreEpisodesWithFiles': True, 'searchForMissingEpisodes': search_now})
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=body)
    assert response.status_code == 503
    writes = copy.deepcopy([c for c in rig.calls if c[0] != 'GET'])
    assert len([c for c in writes if c[1] == '/api/v3/series']) == 1
    assert rig.library_rows[0]['tvdbId'] == 99
    restarted = sonarr.create_sonarr_app(rig.settings)
    body['addOptions']['searchForMissingEpisodes'] = not search_now
    async with rig.client(restarted) as client:
        response = await client.post('/api/v3/series', json=body)
    assert response.status_code == 503
    assert [c for c in rig.calls if c[0] != 'GET'] == writes


