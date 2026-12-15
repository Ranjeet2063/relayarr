"""Sonarr profile handling after approved profiles + scope removal.

The Seerr-submitted profile is the default (any positive id, no whitelist);
a visual rule may retarget the add to any profile Sonarr actually has,
verified by id + exact name against the live profile list at apply time.
"""
import pytest

from quality_relay import sonarr
from test_sonarr import rig, seerr_add  # noqa: F401


def _app(rig, action):
    def rules_fn(ctx):
        assert ctx["tvdb_id"] == 99
        assert ctx["requested_profile_id"] == 4
        assert ctx["monitored_seasons_count"] == 1
        return action
    return sonarr.create_sonarr_app(rig.settings, rules_fn=rules_fn)


async def test_no_rule_keeps_submitted_profile(rig):
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add(qualityProfileId=15))
    assert response.status_code == 200, response.text
    posts = [c for c in rig.calls if c[0] == 'POST' and c[1] == '/api/v3/series']
    assert posts[0][2]['qualityProfileId'] == 15


async def test_rule_retargets_to_any_live_profile(rig):
    # 15 was outside the old approved {4, 9} whitelist; rules may use it now.
    app = _app(rig, {"profile_id": 15, "profile_name": "2160p Quality"})
    async with rig.client(app) as client:
        response = await client.post('/api/v3/series', json=seerr_add())
    assert response.status_code == 200, response.text
    posts = [c for c in rig.calls if c[0] == 'POST' and c[1] == '/api/v3/series']
    assert posts[0][2]['qualityProfileId'] == 15


@pytest.mark.parametrize('action', [
    {"profile_id": 15, "profile_name": "Wrong Name"},
    {"profile_id": 99, "profile_name": "Ghost"},
    {"profile_id": 0, "profile_name": "2160p Quality"},
    {"profile_id": 15, "profile_name": ""},
    15,  # legacy bare-id contract is rejected fail-closed
])
async def test_rule_profile_must_match_live_list(rig, action):
    app = _app(rig, action)
    async with rig.client(app) as client:
        response = await client.post('/api/v3/series', json=seerr_add())
    assert response.status_code == 503, response.text
    assert not [c for c in rig.calls if c[0] == 'POST' and c[1] == '/api/v3/series']


async def test_submitted_profile_must_be_positive(rig):
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add(qualityProfileId=0))
    assert response.status_code == 400
    assert not [c for c in rig.calls if c[0] != 'GET']
