"""Exercise deadlines when synchronous work delays event-loop cancellation."""
import time

import httpx
import pytest

from conftest import Verdict
from quality_relay import relay


@pytest.mark.parametrize("slow_stage", ["classification", "journal"])
@pytest.mark.parametrize("operation", ["movie", "command"])
async def test_expired_preflight_cannot_write_when_transport_does_not_yield(tmp_path, monkeypatch, slow_stage, operation):
    real_client = httpx.AsyncClient
    calls = []
    movie = {"id":8, "tmdbId":27205, "qualityProfileId":9}

    async def backend(request):
        calls.append(request.method)
        if request.method == 'GET':
            if request.url.path.endswith('/qualityprofile'):
                return httpx.Response(200, json=[{'id':14, 'name':'2160p Efficient'}])
            if request.url.path.endswith('/queue'):
                return httpx.Response(200, json={'totalRecords':0, 'records':[]})
            return httpx.Response(200, json=movie)
        if request.method == 'PUT':
            import json
            movie.update(json.loads(request.content))
            return httpx.Response(202, json=movie)
        return httpx.Response(201, json={'id':8, 'tmdbId':27205})

    def clients(*args, **kwargs):
        return real_client(*args, transport=httpx.MockTransport(backend), **kwargs)

    async def classify(tmdb_id):
        # A synchronous metadata/cache step can exceed the budget without
        # yielding to the scheduled asyncio timeout callback.
        if slow_stage == "classification":
            time.sleep(0.08)
        return Verdict(14)

    if slow_stage == 'journal':
        original = relay.Journal.begin
        def slow_journal(self, *args, **kwargs):
            result = original(self, *args, **kwargs)
            time.sleep(0.08)
            return result
        monkeypatch.setattr(relay.Journal, 'begin', slow_journal)

    app = relay.create_app(relay.Settings('http://127.0.0.1/api/v3', 'a'*32, 'b'*32,
        state_path=tmp_path/'journal.db', request_timeout=0.05), classify)
    monkeypatch.setattr(relay.httpx, 'AsyncClient', clients)
    async with real_client(transport=httpx.ASGITransport(app), base_url='http://relay') as client:
        body = {'tmdbId':27205} if operation == 'movie' else {'name':'MoviesSearch', 'movieIds':[8]}
        response = await client.post('/api/v3/' + operation, json=body, headers={'X-Api-Key':'a'*32})
    assert response.status_code == 503
    assert not {'POST', 'PUT'}.intersection(calls)
