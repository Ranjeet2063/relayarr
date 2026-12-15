import copy
from dataclasses import replace
from types import SimpleNamespace
import httpx
import pytest

from quality_relay import sonarr


class Provider:
    """Backend-behaviour knobs for the mock transport (bad_ack, refresh_body,
    ready_episodes, after_effect, ...). The gateway no longer takes a scope
    provider; tests hang mock behaviours off this namespace."""
    pass


@pytest.fixture
def rig(tmp_path, monkeypatch):
    real_client = httpx.AsyncClient
    series = dict(id=7, tvdbId=99, path='/tv/show', rootFolderPath='/tv', qualityProfileId=4, monitored=False, tags=[5], statistics={'episodeCount': 9}, seasons=[{'seasonNumber': 1, 'monitored': False}, {'seasonNumber': 2, 'monitored': False}])
    lookup = dict(tvdbId=99, title='Lookup Title', titleSlug='lookup-title', seriesType='standard', images=[{'coverType': 'poster', 'url': '/poster.jpg'}], seasons=[{'seasonNumber': 1, 'monitored': False}, {'seasonNumber': 2, 'monitored': False}, {'seasonNumber': 3, 'monitored': False}])
    episodes = [dict(id=i, seriesId=7, seasonNumber=season, monitored=True, hasFile=file, episodeFileId=10 if file else 0, airDateUtc=date) for i, season, file, date in [(1,2,False,'2020-01-01T00:00:00Z'),(2,1,False,'2020-01-01T00:00:00Z'),(3,2,True,'2020-01-01T00:00:00Z'),(4,2,False,'2099-01-01T00:00:00Z'),(5,2,False,'2020-01-01T00:00:00Z')]]
    calls=[]
    library_listed=False
    library_rows=[]
    post_adds=0
    def backend(req):
        nonlocal library_listed, post_adds
        import json
        body=json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, body))
        path=req.url.path.removeprefix('/api/v3/')
        if req.method == 'GET':
            if path == 'series/7': return httpx.Response(200,json=series)
            if path == 'series': return httpx.Response(200,json=library_rows if req.url.params.get('tvdbId')=='99' else [])
            if path == 'command/123':
                provider.refresh_polls = getattr(provider, 'refresh_polls', 0) + 1
                if provider.refresh_polls >= getattr(provider, 'ready_after_polls', 1):
                    if hasattr(provider, 'ready_episodes'):
                        episodes[:] = copy.deepcopy(provider.ready_episodes)
                    status = getattr(provider, 'terminal_refresh_status', 'completed')
                else:
                    status = 'started'
                return httpx.Response(200, json={'id':123, 'name':'RefreshSeries', 'status':status,
                                                'body':getattr(provider, 'refresh_body', {'seriesIds':[7]})})
            if path == 'episode': return httpx.Response(200,json=episodes)
            if path.startswith('episode/'): return httpx.Response(200,json=next(e for e in episodes if e['id']==int(path.split('/')[1])))
            if path == 'queue': return httpx.Response(200,json={'page':1,'pageSize':100,'totalRecords':1,'records':[{'id':90,'seriesId':7,'episodeId':5}]})
            if path == 'series/lookup': return httpx.Response(200,json=[lookup])
            if path.lower() == 'qualityprofile': return httpx.Response(200,json=[{'id':4,'name':'Approved'},{'id':9,'name':'1080p Efficient'},{'id':15,'name':'2160p Quality'}])
            return httpx.Response(200,json=[])
        if path == 'series':
            if not isinstance(body, dict):
                return httpx.Response(400, json={})
            if req.method == 'PUT' and getattr(provider, 'reject_put_status', None):
                return httpx.Response(provider.reject_put_status, json={'message': 'validation failed'})
            if req.method == 'POST' and getattr(provider, 'reject_add_status', None):
                return httpx.Response(provider.reject_add_status, json={'message': 'validation failed'})
            if req.method == 'POST':
                post_adds += 1
                if getattr(provider, 'bad_ack', False):
                    return httpx.Response(201, json={})
                created = {**body, 'id': 7, 'path': '/tv/show', 'rootFolderPath': '/tv'}
                series.clear(); series.update(created)
                library_listed = True
                library_rows[:] = [created]
                return httpx.Response(201, json=created)
            series.clear(); series.update(body); return httpx.Response(200,json=series)
        if path == 'episode/monitor':
            for e in episodes:
                if e['id'] in body['episodeIds']: e['monitored']=True
            return httpx.Response(200,json=[])
        if getattr(provider, 'bad_ack', False):
            return httpx.Response(201,json={})
        if isinstance(body, dict) and body.get('name') == 'EpisodeSearch' and getattr(provider, 'reject_search_status', None):
            return httpx.Response(provider.reject_search_status, json={'message': 'validation failed'})
        return httpx.Response(201,json={'id':123,'name':body['name']})
    async def streamed_backend(req):
        response = backend(req)
        hook = getattr(provider, 'after_effect', None)
        if hook:
            await hook(req)
        return httpx.Response(response.status_code, headers=response.headers, stream=httpx.ByteStream(response.content))
    monkeypatch.setattr(sonarr.httpx, 'AsyncClient', lambda **kw: real_client(transport=httpx.MockTransport(streamed_backend), **kw))
    settings=sonarr.SonarrSettings('http://127.0.0.1/api/v3','a'*32,'b'*32,tmp_path/'journal.db',('/tv',))
    provider=Provider()
    app=sonarr.create_sonarr_app(settings)
    def raw_client(app=app): return real_client(transport=httpx.ASGITransport(app=app),base_url='http://test',headers={'X-Api-Key':'a'*32})
    from contextlib import asynccontextmanager
    @asynccontextmanager
    async def client(app=app):
        async with app.router.lifespan_context(app):
            async with raw_client(app) as c:
                yield c
    return SimpleNamespace(client=client, raw_client=raw_client, app=app, settings=settings, provider=provider, series=series, lookup=lookup, episodes=episodes, calls=calls, library_rows=library_rows)


async def test_existing_request_monitors_then_searches_only_requested_missing_aired_unqueued(rig):
    incoming=copy.deepcopy(rig.series)
    incoming['monitored']=True
    incoming['seasons'][1]['monitored']=True
    async with rig.client() as client:
        response=await client.put('/api/v3/series',json=incoming)
        assert response.status_code == 200, response.text
        response=await client.put('/api/v3/episode/monitor',json={'episodeIds':[1,3], 'monitored':True})
        assert response.status_code == 200, response.text
        response=await client.post('/api/v3/command',json={'name':'MissingEpisodeSearch','seriesId':7})
        assert response.status_code == 200, response.text
    writes=[c for c in rig.calls if c[0]!='GET']
    assert writes[0][2]['statistics']=={'episodeCount':9}
    assert writes[0][2]['seasons'][0]['monitored'] is False
    assert writes[1][2] == {'episodeIds':[1], 'monitored':True}
    assert writes[2][2] == {'name':'EpisodeSearch','episodeIds':[1]}


async def test_unknown_command_outcome_blocks_retry_after_restart(rig):
    incoming=copy.deepcopy(rig.series)
    incoming['monitored']=True
    incoming['seasons'][1]['monitored']=True
    async with rig.client() as client:
        assert (await client.put('/api/v3/series',json=incoming)).status_code == 200
    rig.provider.bad_ack=True
    async with rig.client() as client:
        response=await client.post('/api/v3/command',json={'name':'MissingEpisodeSearch','seriesId':7})
        assert response.status_code == 503
    restarted=sonarr.create_sonarr_app(rig.settings)
    count=len([c for c in rig.calls if c[0]=='POST'])
    async with rig.client(restarted) as client:
        response=await client.post('/api/v3/command',json={'name':'MissingEpisodeSearch','seriesId':7})
        assert response.status_code == 503
    assert len([c for c in rig.calls if c[0]=='POST'])==count


@pytest.mark.parametrize('method,path,body', [
    ('DELETE','/api/v3/series/7',None),
    ('POST','/api/v3/series',{'tvdbId':99}),
    ('POST','/api/v3/tag',{'label':'evil'}),
    ('POST','/api/v3/command',{'name':'SeriesSearch','seriesId':7}),
    ('POST','/api/v3/command',{'name':'MissingEpisodeSearch','seriesId':7,'episodeIds':[2]}),
    ('PUT','/api/v3/episode/monitor',{'episodeIds':[1], 'monitored':True,'extra':1}),
    ('PUT','/api/v3/series',{'id':7,'qualityProfileId':14,'monitored':True}),
])
async def test_stolen_valid_key_never_forwards_destructive_or_extra_fields(rig,method,path,body):
    async with rig.client() as client:
        response=await client.request(method,path,json=body)
        assert response.status_code in (400,403,409,501)
    assert not [c for c in rig.calls if c[0]!='GET']


async def test_json_syntax_is_client_error_without_backend_read(rig):
    async with rig.client() as client:
        response=await client.post('/api/v3/command',content=b'{')
        assert response.status_code==400
    assert not rig.calls


@pytest.mark.parametrize('body', [
    {'episodeIds':[True], 'monitored':True},
    {'episodeIds':[1,1], 'monitored':True},
])
async def test_episode_monitor_rejects_invalid_ids(rig,body):
    async with rig.client() as client:
        response=await client.put('/api/v3/episode/monitor',json=body)
        assert response.status_code in (400,409)
    assert all(c[0]=='GET' for c in rig.calls)


async def test_authentication_precedes_backend_reads(rig):
    async with rig.client() as client:
        for headers,path in [({'X-Api-Key':'bad'},'/api/v3/series'), ({'X-Api-Key':'a'*32},'/api/v3/series?apikey='+'a'*32)]:
            response=await client.get(path,headers=headers)
            assert response.status_code==401
    assert not rig.calls


def seerr_add(**changes):
    body = {
        'title': 'Caller Title', 'qualityProfileId': 4, 'titleSlug': 'caller-slug',
        'images': [{'coverType': 'banner', 'url': 'http://evil'}],
        'seasons': [{'seasonNumber': 2, 'monitored': True}],
        'rootFolderPath': '/tv', 'monitored': True, 'tvdbId': 99, 'seriesType': 'anime',
        'seasonFolder': False, 'tags': [5],
        'addOptions': {'ignoreEpisodesWithFiles': False, 'ignoreEpisodesWithoutFiles': True, 'searchForMissingEpisodes': True, 'searchForCutoffUnmetEpisodes': True},
    }
    body.update(changes)
    return body


async def test_new_series_keeps_submitted_profile_and_forwards_native_add_options(rig):
    added = None
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add())
        assert response.status_code == 200, response.text
        added = response.json()
    posts = [c for c in rig.calls if c[0] == 'POST']
    assert len(posts) == 1
    assert posts[0][1] == '/api/v3/series'
    forwarded = posts[0][2]
    assert forwarded['qualityProfileId'] == 4
    assert forwarded['title'] == rig.lookup['title'] and forwarded['titleSlug'] == rig.lookup['titleSlug']
    assert forwarded['images'] == rig.lookup['images'] and forwarded['seriesType'] == 'standard'
    assert forwarded['seasonFolder'] is True and forwarded['monitored'] is True and forwarded['tags'] == [5]
    assert forwarded['seasons'] == [{'seasonNumber': 1, 'monitored': False}, {'seasonNumber': 2, 'monitored': True}, {'seasonNumber': 3, 'monitored': False}]
    assert forwarded['addOptions'] == {'ignoreEpisodesWithFiles': False, 'ignoreEpisodesWithoutFiles': True, 'searchForMissingEpisodes': True, 'searchForCutoffUnmetEpisodes': True}
    assert added['id'] == 7 and added['qualityProfileId'] == 4


async def test_new_series_forwards_search_disabled_natively(rig):
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add(
            addOptions={'ignoreEpisodesWithFiles': True, 'searchForMissingEpisodes': False}))
        assert response.status_code == 200, response.text
    posts = [c for c in rig.calls if c[0] == 'POST']
    assert len(posts) == 1
    assert posts[0][2]['addOptions']['searchForMissingEpisodes'] is False


async def test_uncertain_new_series_add_stays_blocked_after_restart(rig):
    rig.provider.bad_ack = True
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add())
        assert response.status_code == 503
    posts = [c for c in rig.calls if c[0] == 'POST' and c[1] == '/api/v3/series']
    restarted = sonarr.create_sonarr_app(rig.settings)
    async with rig.client(restarted) as client:
        response = await client.post('/api/v3/series', json=seerr_add())
        assert response.status_code == 503
    assert [c for c in rig.calls if c[0] == 'POST' and c[1] == '/api/v3/series'] == posts


async def test_new_series_keeps_any_submitted_profile(rig):
    # No approved-profile whitelist and no rules: whatever Sonarr profile
    # Seerr submitted is kept verbatim.
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add(qualityProfileId=9))
        assert response.status_code == 200, response.text
    posts = [c for c in rig.calls if c[0] == 'POST']
    assert posts[0][2]['qualityProfileId'] == 9


@pytest.mark.parametrize('changes', [
    {'evil': True},
    {'qualityProfileId': True},
    {'rootFolderPath': '/other'},
    {'monitored': False},
    {'tvdbId': 0},
    {'addOptions': {'ignoreEpisodesWithFiles': True}},
    {'addOptions': {'searchForMissingEpisodes': True, 'monitor': 'all'}},
    {'seasons': []},
    {'tags': [1, 1]},
])
async def test_malformed_new_series_never_reaches_backend(rig, changes):
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add(**changes))
        assert response.status_code in (400, 409)
    assert not rig.calls


async def test_existing_library_series_is_not_added_again(rig):
    rig.library_rows.append(dict(rig.series))
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add())
        assert response.status_code == 409
    assert not [c for c in rig.calls if c[0] != 'GET']


async def test_new_series_rejects_lookup_without_safe_metadata(rig):
    rig.lookup.pop('images')
    rig.lookup.pop('seriesType')
    async with rig.client() as client:
        response = await client.post('/api/v3/series', json=seerr_add())
        assert response.status_code == 503
    assert not [c for c in rig.calls if c[0] == 'POST']


async def test_repeated_search_is_not_cancelled_by_cached_success(rig):
    incoming=copy.deepcopy(rig.series)
    incoming['monitored']=True
    incoming['seasons'][1]['monitored']=True
    async with rig.client() as client:
        assert (await client.put('/api/v3/series',json=incoming)).status_code == 200
        first = await client.post('/api/v3/command', json={'name':'MissingEpisodeSearch','seriesId':7})
        assert first.status_code == 200
        second = await client.post('/api/v3/command', json={'name':'MissingEpisodeSearch','seriesId':7})
        assert second.status_code == 503
    assert len([c for c in rig.calls if c[0]=='POST']) == 1


def _operation_rows(state_path):
    import sqlite3
    db = sqlite3.connect(state_path)
    return db.execute("SELECT subject,state,code FROM operations ORDER BY rowid").fetchall()



def _expire_operation_cache(state_path):
    import sqlite3
    db = sqlite3.connect(state_path)
    db.execute("UPDATE operations SET created = created - 120")
    db.commit()

async def test_add_rejected_4xx_completes_journal_and_retry_succeeds(rig):
    rig.provider.reject_add_status = 400
    async with rig.client() as client:
        first = await client.post('/api/v3/series', json=seerr_add())
        assert first.status_code == 503
        rows = [(s, st, code) for s, st, code in _operation_rows(rig.settings.state_path)
                if s.startswith('sonarr:new:99:')]
        assert rows and all(st == 'rejected' and code == 400 for _, st, code in rows)
        again = await client.post('/api/v3/series', json=seerr_add())
        assert again.status_code == 503  # 60s dedup cache: no re-dispatch yet
        assert len([c for c in rig.calls if c[0] == 'POST' and c[1] == '/api/v3/series']) == 1
        rig.provider.reject_add_status = None
        _expire_operation_cache(rig.settings.state_path)
        second = await client.post('/api/v3/series', json=seerr_add())
        assert second.status_code == 200, second.text
    assert len([c for c in rig.calls if c[0] == 'POST' and c[1] == '/api/v3/series']) == 2


async def test_monitor_put_rejected_4xx_completes_journal_and_retry_succeeds(rig):
    incoming = copy.deepcopy(rig.series)
    incoming['monitored'] = True
    incoming['seasons'][1]['monitored'] = True
    rig.provider.reject_put_status = 400
    async with rig.client() as client:
        first = await client.put('/api/v3/series', json=incoming)
        assert first.status_code == 503
        rows = [(s, st, code) for s, st, code in _operation_rows(rig.settings.state_path)
                if s.startswith('sonarr:7:')]
        assert rows and all(st == 'rejected' and code == 400 for _, st, code in rows)
        again = await client.put('/api/v3/series', json=incoming)
        assert again.status_code == 503  # 60s dedup cache
        rig.provider.reject_put_status = None
        _expire_operation_cache(rig.settings.state_path)
        second = await client.put('/api/v3/series', json=incoming)
        assert second.status_code == 200, second.text


async def test_search_first_chunk_rejected_4xx_completes_journal_and_retry_succeeds(rig):
    incoming = copy.deepcopy(rig.series)
    incoming['monitored'] = True
    incoming['seasons'][1]['monitored'] = True
    rig.provider.reject_search_status = 422
    async with rig.client() as client:
        assert (await client.put('/api/v3/series', json=incoming)).status_code == 200
        first = await client.post('/api/v3/command', json={'name': 'MissingEpisodeSearch', 'seriesId': 7})
        assert first.status_code == 503
        rows = [(s, st, code) for s, st, code in _operation_rows(rig.settings.state_path)
                if s.startswith('sonarr:7:')]
        assert any(st == 'rejected' and code == 422 for _, st, code in rows)
        assert not any(st == 'started' for _, st, _ in rows)
        again = await client.post('/api/v3/command', json={'name': 'MissingEpisodeSearch', 'seriesId': 7})
        assert again.status_code == 503  # 60s dedup cache: no re-dispatch yet
        rig.provider.reject_search_status = None
        _expire_operation_cache(rig.settings.state_path)
        second = await client.post('/api/v3/command', json={'name': 'MissingEpisodeSearch', 'seriesId': 7})
        assert second.status_code == 200, second.text
    searches = [c for c in rig.calls if c[0] == 'POST' and c[2].get('name') == 'EpisodeSearch']
    assert len(searches) == 2  # the rejected attempt + the successful retry
