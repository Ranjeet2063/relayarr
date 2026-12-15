"""Read-only metadata-source integration against explicit loopback fixtures."""
import importlib.util
from pathlib import Path

import pytest


@pytest.mark.asyncio
async def test_metadata_adapter_uses_native_lookup_imdb_rating_before_deciding(radarr):
    assert importlib.util.find_spec("quality_relay.metadata") is not None, "Read-only metadata adapter is not implemented"
    from quality_relay.metadata import MetadataClassifier
    details = {"id": 900000001, "title": "Adapter fixture", "original_title": "Adapter fixture", "release_date": "2024-01-01", "adult": False, "genres": [{"id": 18}], "runtime": 100, "vote_average": 6.0, "vote_count": 100, "production_companies": [], "belongs_to_collection": None, "credits": {"cast": [], "crew": []}, "external_ids": {"imdb_id": "tt1234567"}}
    def fixture(method, route, body):
        if route == "tmdb/movie/900000001":
            return 200, details
        if route == "movie/lookup":
            return 200, [{"tmdbId": 900000001, "ratings": {"imdb": {"value": 8.0, "votes": 60000}}}]
    radarr.failure = fixture
    # Rules are the only determiner: no rules -> no decision (caller keeps submitted profile).
    plain = MetadataClassifier(Path(__file__).parents[1] / "config/policy.json", radarr.url, "fixture-backend-credential", "fixture-tmdb-credential", tmdb_base_url=radarr.url + "/tmdb")
    assert (await plain(900000001)).profile_id is None
    # A matching rule decides, using the native-lookup IMDb rating in context.
    def rules():
        return [{"id": "r1", "service": "radarr", "name": "imdb-hit", "enabled": True, "priority": 1,
                 "conditions": [{"field": "imdb_rating", "op": "gte", "value": 7.5},
                                {"field": "imdb_votes", "op": "gte", "value": 50000}],
                 "action": {"profile_id": 14, "profile_name": "2160p Efficient"}}]
    adapter = MetadataClassifier(Path(__file__).parents[1] / "config/policy.json", radarr.url, "fixture-backend-credential", "fixture-tmdb-credential", tmdb_base_url=radarr.url + "/tmdb", rules_provider=rules)
    decision = await adapter(900000001)
    assert decision.profile_id == 14
    assert decision.profile_name == "2160p Efficient"
    assert decision.reasons[0].startswith("rule:")
    assert all("fixture-backend-credential" not in call[1] for call in radarr.calls)

@pytest.mark.asyncio
async def test_rules_provider_failure_propagates_instead_of_no_match(radarr):
    from quality_relay.metadata import MetadataClassifier
    details = {"id": 900000001, "title": "Adapter fixture", "release_date": "2024-01-01", "adult": False,
               "genres": [], "production_companies": [], "belongs_to_collection": None,
               "credits": {"cast": [], "crew": []}}
    def fixture(method, route, body):
        if route == "tmdb/movie/900000001":
            return 200, details
        if route == "movie/lookup":
            return 200, [{"tmdbId": 900000001}]
    radarr.failure = fixture
    def boom():
        raise RuntimeError("rules store down")
    adapter = MetadataClassifier(Path(__file__).parents[1] / "config/policy.json", radarr.url,
                                 "fixture-backend-credential", "fixture-tmdb-credential",
                                 tmdb_base_url=radarr.url + "/tmdb", rules_provider=boom)
    with pytest.raises(RuntimeError, match="rules store down"):
        await adapter(900000001)


@pytest.mark.asyncio
async def test_adapter_rejects_a_wrong_tmdb_identity_even_if_it_is_an_approved_seed(radarr):
    from quality_relay.metadata import MetadataClassifier
    radarr.failure = lambda method, route, body: (200, {"id": 27205, "title": "Inception"}) if route.startswith("tmdb/movie/") else None
    adapter = MetadataClassifier(Path(__file__).parents[1] / "config/policy.json", radarr.url, "fixture-backend", "fixture-tmdb", tmdb_base_url=radarr.url + "/tmdb")
    with pytest.raises(ValueError, match="identity"):
        await adapter(900000001)

@pytest.mark.asyncio
async def test_metadata_client_does_not_log_its_query_credential(radarr, caplog):
    import logging
    from quality_relay.metadata import MetadataClassifier
    radarr.failure = lambda method, route, body: (200, {"id": 27205, "title": "Inception"}) if route.startswith("tmdb/movie/") else None
    caplog.set_level(logging.INFO)
    secret = "fixture-tmdb-key-that-must-not-be-logged"
    adapter = MetadataClassifier(Path(__file__).parents[1] / "config/policy.json", radarr.url, "fixture-backend", secret, tmdb_base_url=radarr.url + "/tmdb")
    await adapter(27205)
    assert secret not in caplog.text
