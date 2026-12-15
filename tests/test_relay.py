import importlib.util

import httpx
import pytest

CALLER_KEY = "test-caller-key-" + "a" * 32
BACKEND_KEY = "test-backend-key-" + "b" * 32


def relay_module():
    assert importlib.util.find_spec("quality_relay.relay") is not None, "Relay feature is not implemented"
    from quality_relay import relay
    return relay


@pytest.mark.asyncio
async def test_authorized_status_uses_separate_backend_credential(radarr, tmp_path):
    relay = relay_module()
    settings = relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db")
    app = relay.create_app(settings, classifier=None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/api/v3/system/status", headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 200
    assert response.json() == {"version": "fixture-version"}
    headers = {k.lower(): v for k, v in radarr.calls[0][2].items()}
    assert headers["x-api-key"] == BACKEND_KEY
    assert CALLER_KEY not in repr(radarr.calls)

@pytest.mark.asyncio
async def test_new_movie_is_classified_before_forwarding_without_changing_other_fields(radarr, tmp_path):
    from conftest import Verdict
    relay = relay_module()
    async def choose(tmdb_id):
        assert tmdb_id == 27205
        assert not any(c[0] == "POST" for c in radarr.calls)
        return Verdict(14)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    body = {"title": "Transport fixture", "tmdbId": 27205, "qualityProfileId": 9, "profileId": 9, "rootFolderPath": "/media/movies", "tags": [3, 8], "monitored": True, "addOptions": {"searchForMovie": True}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", json=body, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 201
    forwarded = next(c[3] for c in radarr.calls if c[0] == "POST")
    assert forwarded == {**body, "qualityProfileId": 14, "profileId": 14}


@pytest.mark.asyncio
async def test_no_rule_match_preserves_submitted_profile_even_if_upgrade(radarr, tmp_path):
    # Pure rules model: no matching rule -> Seerr-submitted profile kept verbatim (even 14).
    from conftest import Verdict
    relay = relay_module()
    async def choose(tmdb_id):
        assert tmdb_id == 421892
        return Verdict(None, ("no_matching_rule",))
    settings = relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db")
    app = relay.create_app(settings, choose)
    body = {"title": "Unreleased fixture", "tmdbId": 421892, "qualityProfileId": 14, "profileId": 14, "rootFolderPath": "/media/movies", "monitored": True, "addOptions": {"searchForMovie": True}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", json=body, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 201, response.text
    forwarded = next(c[3] for c in radarr.calls if c[0] == "POST")
    assert forwarded["qualityProfileId"] == forwarded["profileId"] == 14


@pytest.mark.asyncio
async def test_classifier_exception_is_not_sent_to_radarr(radarr, tmp_path):
    relay = relay_module()
    async def choose(tmdb_id):
        raise RuntimeError("metadata lookup failed")
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", json={"tmdbId": 27205}, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 503
    assert not radarr.calls


@pytest.mark.asyncio
async def test_native_query_key_is_accepted_but_never_forwarded(radarr, tmp_path):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/api/v3/system/status", params={"apikey": CALLER_KEY})
    assert response.status_code == 200
    assert CALLER_KEY not in repr(radarr.calls)


@pytest.mark.asyncio
async def test_movie_lookup_keeps_tmdb_filter_and_strips_query_key(radarr, tmp_path):
    relay = relay_module()
    radarr.movies = {1: {"id": 1, "tmdbId": 27205}, 2: {"id": 2, "tmdbId": 100}}
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/api/v3/movie", params={"apikey": CALLER_KEY, "tmdbId": 27205})
    assert response.status_code == 200
    assert [m["tmdbId"] for m in response.json()] == [27205]
    assert CALLER_KEY not in repr(radarr.calls)


@pytest.mark.asyncio
async def test_existing_unmonitored_update_gets_target_profile_preserving_fields(radarr, tmp_path):
    from conftest import Verdict
    relay = relay_module()
    body = {"id": 8, "tmdbId": 27205, "qualityProfileId": 9, "profileId": 9, "title": "Existing fixture", "path": "/media/movies/existing", "tags": [77], "monitored": True}
    radarr.movies[8] = {**body, "monitored": False}
    async def choose(tmdb_id):
        return Verdict(14)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.put("/api/v3/movie", json=body, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 202
    assert radarr.movies[8] == {**body, "qualityProfileId": 14, "profileId": 14}


@pytest.mark.asyncio
async def test_existing_monitored_search_corrects_and_reads_back_profile_before_command(radarr, tmp_path):
    from conftest import Verdict
    relay = relay_module()
    old = {"id": 8, "tmdbId": 27205, "qualityProfileId": 9, "title": "Existing fixture", "path": "/media/movies/existing", "tags": [77], "monitored": True, "hasFile": False}
    radarr.movies[8] = old.copy()
    async def choose(tmdb_id):
        assert tmdb_id == 27205
        return Verdict(14)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/command", json={"name": "MoviesSearch", "movieIds": [8]}, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 201
    calls = [(c[0], c[1].split("?")[0]) for c in radarr.calls]
    assert calls.index(("PUT", "/api/v3/movie")) < calls.index(("POST", "/api/v3/command"))
    assert calls[calls.index(("PUT", "/api/v3/movie")) + 1] == ("GET", "/api/v3/movie/8")
    assert radarr.movies[8] == {**old, "qualityProfileId": 14, "profileId": 14}


@pytest.mark.asyncio
async def test_reused_target_profile_id_blocks_write(radarr, tmp_path):
    from conftest import Verdict
    relay = relay_module()
    radarr.failure = lambda method, route, body: (200, [{"id": 14, "name": "Wrong profile"}]) if route == "qualityprofile" else None
    async def choose(tmdb_id):
        return Verdict(14, ("rule:fixture",), "fixture-policy-v1", "2160p Efficient")
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", json={"tmdbId": 27205}, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 503
    assert not any(c[0] != "GET" for c in radarr.calls)


@pytest.mark.asyncio
async def test_existing_update_cannot_substitute_another_tmdb_identity(radarr, tmp_path):
    from conftest import Verdict
    relay = relay_module()
    radarr.movies[8] = {"id": 8, "tmdbId": 100, "qualityProfileId": 9}
    async def choose(tmdb_id):
        return Verdict(14)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.put("/api/v3/movie", json={"id": 8, "tmdbId": 27205}, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 409
    assert not any(c[0] == "PUT" for c in radarr.calls)


@pytest.mark.asyncio
async def test_existing_active_grab_is_not_reprofiled_or_researched(radarr, tmp_path):
    from conftest import Verdict
    relay = relay_module()
    radarr.movies[8] = {"id": 8, "tmdbId": 27205, "qualityProfileId": 9}
    radarr.queue = [{"id": 77, "movieId": 8, "status": "downloading"}]
    async def choose(tmdb_id):
        return Verdict(14)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/command", json={"name": "MoviesSearch", "movieIds": [8]}, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 409
    assert not any(c[0] in ("PUT", "POST") for c in radarr.calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [{}, {"tmdbId": True}, {"tmdbId": -1}, {"tmdbId": "27205"}, [1, 2]])
async def test_invalid_movie_identity_is_rejected_without_upstream_access(radarr, tmp_path, payload):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", json=payload, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 400
    assert not radarr.calls


@pytest.mark.asyncio
async def test_oversized_body_is_rejected_before_parsing_or_forwarding(radarr, tmp_path):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db", max_body_bytes=128), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", content=b"x" * 129, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 413
    assert not radarr.calls


@pytest.mark.asyncio
async def test_metadata_error_is_sanitized_without_an_acquisition(radarr, tmp_path):
    relay = relay_module()
    async def choose(tmdb_id):
        raise RuntimeError("upstream secret must never appear: " + BACKEND_KEY)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", json={"tmdbId": 27205}, headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 503
    assert BACKEND_KEY not in response.text
    assert not radarr.calls


@pytest.mark.asyncio
async def test_native_seerr_lookup_and_profile_discovery_paths(radarr, tmp_path):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        lookup = await client.get("/api/v3/movie/lookup", params={"apikey": CALLER_KEY, "term": "tmdb:27205"})
        profiles = await client.get("/api/v3/qualityProfile", params={"apikey": CALLER_KEY})
    assert lookup.status_code == profiles.status_code == 200
    assert lookup.json()[0]["tmdbId"] == 27205
    assert any(p["id"] == 14 for p in profiles.json())


@pytest.mark.asyncio
async def test_download_sync_refresh_does_not_require_classification(radarr, tmp_path):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        refreshed = await client.post("/api/v3/command", params={"apikey": CALLER_KEY}, json={"name": "RefreshMonitoredDownloads"})
        queue = await client.get("/api/v3/queue", params={"apikey": CALLER_KEY, "includeEpisode": "true"})
    assert refreshed.status_code == 201
    assert queue.status_code == 200


@pytest.mark.asyncio
async def test_duplicate_add_after_relay_restart_does_not_repeat_upstream_write(radarr, tmp_path):
    from conftest import Verdict
    relay = relay_module()
    async def choose(tmdb_id):
        return Verdict(14)
    settings = relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db")
    body = {"tmdbId": 27205, "qualityProfileId": 9, "addOptions": {"searchForMovie": True}}
    replies = []
    for _ in range(2):
        app = relay.create_app(settings, choose)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
            replies.append(await client.post("/api/v3/movie", json=body, headers={"X-Api-Key": CALLER_KEY}))
    assert replies[0].status_code == replies[1].status_code == 201
    assert replies[0].json() == replies[1].json()
    assert sum(c[0] == "POST" for c in radarr.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_mode", ["disconnect", "timeout"])
async def test_disconnect_after_effect_does_not_retry_a_mutation_after_restart(radarr, tmp_path, monkeypatch, failure_mode):
    import json
    import socket
    import threading
    from conftest import Verdict
    relay = relay_module()
    effect_applied = threading.Event()
    release_response = threading.Event()

    def lose_response_after_write(handler):
        raw = handler.rfile.read(int(handler.headers["Content-Length"]))
        body = json.loads(raw)
        radarr.calls.append((handler.command, handler.path, dict(handler.headers), body))
        radarr.movies[8] = {**body, "id": 8}
        effect_applied.set()
        # Exercise a real socket loss, or hold the response past the caller's
        # deadline. Neither failure can occur before the backend effect.
        if failure_mode == "timeout":
            release_response.wait(timeout=10)
        handler.close_connection = True
        try:
            handler.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        handler.connection.close()

    monkeypatch.setattr(radarr.server.RequestHandlerClass, "do_POST", lose_response_after_write)

    async def choose(tmdb_id):
        return Verdict(14)

    # Client setup, preflight reads and durable journaling share this budget.
    # A 50 ms total budget could expire before the POST under test was sent.
    settings = relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db", request_timeout=2)
    try:
        app = relay.create_app(settings, choose)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
            first = await client.post("/api/v3/movie", json={"tmdbId": 27205}, headers={"X-Api-Key": CALLER_KEY})
        assert first.status_code == 503
        assert effect_applied.is_set(), "Failure must occur after the backend write"
        assert radarr.movies[8]["tmdbId"] == 27205
        assert radarr.movies[8]["qualityProfileId"] == 14
        assert sum(c[0] == "POST" for c in radarr.calls) == 1

        # Reconstruct the app from the same persistent journal, not in-memory
        # state, and prove the uncertain operation cannot be sent again.
        restarted = relay.create_app(settings, choose)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(restarted), base_url="http://relay") as client:
            retry = await client.post("/api/v3/movie", json={"tmdbId": 27205}, headers={"X-Api-Key": CALLER_KEY})
        assert retry.status_code == 409
        assert sum(c[0] == "POST" for c in radarr.calls) == 1
        assert list(radarr.movies) == [8]
    finally:
        release_response.set()


@pytest.mark.asyncio
async def test_upstream_error_does_not_echo_either_credential(radarr, tmp_path):
    relay = relay_module()
    radarr.failure = lambda method, route, body: (500, {"message": CALLER_KEY + BACKEND_KEY})
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/api/v3/system/status", headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 503
    assert CALLER_KEY not in response.text and BACKEND_KEY not in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("headers,query", [([("X-Api-Key", CALLER_KEY), ("X-Api-Key", "wrong")], []), ([], [("apikey", CALLER_KEY), ("apikey", CALLER_KEY)]), ([("X-Api-Key", CALLER_KEY)], [("apikey", "wrong")])])
async def test_ambiguous_authentication_is_rejected(radarr, tmp_path, headers, query):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/api/v3/system/status", headers=headers, params=query)
    assert response.status_code == 401
    assert not radarr.calls


@pytest.mark.asyncio
async def test_encoded_path_is_not_accepted_as_an_allowed_operation(radarr, tmp_path):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/api/v3/%6dovie", headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 400
    assert not radarr.calls


@pytest.mark.asyncio
async def test_mutation_query_flags_cannot_expand_the_write_scope(radarr, tmp_path):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.put("/api/v3/movie", params={"apikey": CALLER_KEY, "moveFiles": "true"}, json={"id": 8, "tmdbId": 27205})
    assert response.status_code == 400
    assert not radarr.calls


@pytest.mark.asyncio
async def test_health_endpoint_has_no_secrets_and_does_not_call_backend(radarr, tmp_path):
    relay = relay_module()
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "instantApproval": "unchanged"}
    assert not radarr.calls


@pytest.mark.asyncio
async def test_fixed_upstream_prefix_is_not_advertised_as_relay_prefix(radarr, tmp_path):
    relay = relay_module()
    radarr.failure = lambda method, route, body: (200, {"urlBase": "/radarr", "version": "fixture-version"}) if route == "system/status" else None
    upstream = radarr.url.replace("/api/v3", "/radarr/api/v3")
    app = relay.create_app(relay.Settings(upstream, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/api/v3/system/status", params={"apikey": CALLER_KEY})
    assert response.status_code == 200
    assert response.json()["urlBase"] == ""
    assert radarr.calls[0][1].startswith("/radarr/api/v3/system/status")


@pytest.mark.asyncio
async def test_existing_update_cannot_move_or_repoint_movie_path(radarr, tmp_path):
    from conftest import Verdict
    relay = relay_module()
    radarr.movies[8] = {"id": 8, "tmdbId": 27205, "qualityProfileId": 9, "path": "/media/movies/original"}
    async def choose(tmdb_id):
        return Verdict(14)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.put("/api/v3/movie", json={"id": 8, "tmdbId": 27205, "path": "/media/movies/different"}, params={"apikey": CALLER_KEY})
    assert response.status_code == 409
    assert not any(c[0] == "PUT" for c in radarr.calls)


@pytest.mark.asyncio
async def test_total_deadline_prevents_writes_after_slow_preflight(radarr, tmp_path):
    import time
    import asyncio
    from conftest import Verdict
    relay = relay_module()
    def slow_preflight(method, route, body):
        if method == "GET":
            time.sleep(0.04)
    radarr.failure = slow_preflight
    async def choose(tmdb_id):
        await asyncio.sleep(0.03)
        return Verdict(14)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db", request_timeout=0.05), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/movie", json={"tmdbId": 27205}, params={"apikey": CALLER_KEY})
    assert response.status_code == 503
    assert not any(c[0] == "POST" for c in radarr.calls)


@pytest.mark.asyncio
async def test_unknown_prior_acquisition_blocks_internal_profile_write_too(radarr, tmp_path):
    from conftest import Verdict
    from quality_relay.journal import Journal
    relay = relay_module()
    path = tmp_path / "journal.db"
    Journal(path).begin("prior-uncertain-op", "tmdb:27205")
    radarr.movies[8] = {"id": 8, "tmdbId": 27205, "qualityProfileId": 9}
    async def choose(tmdb_id):
        return Verdict(14)
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=path), choose)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.post("/api/v3/command", json={"name": "MoviesSearch", "movieIds": [8]}, params={"apikey": CALLER_KEY})
    assert response.status_code == 409
    assert not any(c[0] in ("PUT", "POST") for c in radarr.calls)


@pytest.mark.asyncio
async def test_oversized_upstream_response_is_capped(radarr, tmp_path):
    relay = relay_module()
    radarr.failure = lambda method, route, body: (200, {"blob": "x" * 5_000_000}) if route == "tag" else None
    app = relay.create_app(relay.Settings(radarr.url, CALLER_KEY, BACKEND_KEY, state_path=tmp_path / "journal.db"), classifier=None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
        response = await client.get("/api/v3/tag", headers={"X-Api-Key": CALLER_KEY})
    assert response.status_code == 503
    assert response.json() == {"error": "Upstream response too large"}
