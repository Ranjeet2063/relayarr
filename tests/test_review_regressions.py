"""Regression for uncertainty before an internal profile-correction mutation."""
import time

import httpx
import pytest

from conftest import Verdict
from quality_relay.relay import Settings, create_app

CALLER = "review-fixture-caller-" + "a" * 32
BACKEND = "review-fixture-backend-" + "b" * 32


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_mode", ["500_without_effect", "500_after_effect", "timeout_after_effect", "failed_verification"])
async def test_uncertain_internal_profile_update_blocks_all_later_writes_after_restart(radarr, tmp_path, failure_mode):
    radarr.movies[8] = {"id": 8, "tmdbId": 27205, "qualityProfileId": 9, "monitored": True, "path": "/media/movies/fixture", "tags": [6], "hasFile": False}
    puts = []
    def uncertainty(method, route, body):
        if method == "GET" and route == "movie/8" and failure_mode == "failed_verification" and puts:
            return 200, {**radarr.movies[8], "qualityProfileId": 9}
        if method == "PUT" and route == "movie":
            puts.append(body)
            if failure_mode == "500_without_effect":
                return 500, {"message": "explicit fixture rejection"}
            radarr.movies[8] = body.copy()
            if failure_mode == "500_after_effect":
                return 500, {"message": "explicit fixture failure after mutation"}
            if failure_mode == "timeout_after_effect":
                time.sleep(0.15)
            return 202, body
    radarr.failure = uncertainty
    async def classify(tmdb_id):
        return Verdict(14)
    timeout = 0.05 if failure_mode == "timeout_after_effect" else 2
    settings = Settings(radarr.url, CALLER, BACKEND, state_path=tmp_path / "journal.db", request_timeout=timeout)
    responses = []
    for _ in range(2):
        app = create_app(settings, classify)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
            responses.append(await client.post("/api/v3/command", json={"name": "MoviesSearch", "movieIds": [8]}, params={"apikey": CALLER}))
    assert responses[0].status_code == 503
    assert responses[1].status_code == 409
    assert len(puts) == 1
    assert not any(c[0] == "POST" for c in radarr.calls)
