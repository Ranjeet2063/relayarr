"""Retry/journal semantics after the scope removal.

A Seerr retry is simply a fresh caller request (same tvdb/seasons/profile).
Uncertain journal outcomes still block replays; proven adds (including
blocked follow-ups) do not poison new monitoring/search work. Loopback
protocol fixtures over a real HTTP Sonarr-shaped backend; no live writes.
"""
import pytest

from test_sonarr import rig  # noqa: F401  (re-exported fixture for readability)


@pytest.fixture
def retry_sonarr():
    import copy
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from pathlib import Path
    from types import SimpleNamespace
    from urllib.parse import urlsplit
    saved = json.loads((Path(__file__).parent / 'fixtures/stick_existing_series.json').read_text())
    state = SimpleNamespace(detail=copy.deepcopy(saved['detail']), calls=[], aired=False)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args): pass
        def handle_request(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length']))) if self.headers.get('Content-Length') else None
            route = urlsplit(self.path).path.removeprefix('/api/v3/')
            state.calls.append((self.command, route, body))
            if self.command == 'GET' and route == 'series/709':
                result = state.detail
            elif self.command == 'GET' and route == 'series/lookup':
                result = [saved['lookup']]
            elif self.command == 'GET' and route == 'episode':
                result = [dict(id=20, seriesId=709, seasonNumber=2, monitored=True,
                               hasFile=False, episodeFileId=0,
                               airDateUtc='2020-01-01T00:00:00Z' if state.aired else '2099-11-04T00:00:00Z')]
            elif self.command == 'GET' and route == 'queue':
                result = dict(page=1, pageSize=100, totalRecords=0, records=[])
            elif self.command == 'PUT' and route == 'series':
                state.detail = body
                result = body
            elif self.command == 'POST' and route == 'command':
                assert isinstance(body, dict)
                result = {**body, 'id': 12}
            else:
                raise AssertionError((self.command, route))
            raw = json.dumps(result).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers(); self.wfile.write(raw)
        do_GET = do_PUT = do_POST = handle_request
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    state.url = f'http://127.0.0.1:{server.server_port}/api/v3'
    state.body = copy.deepcopy(saved['lookup'])
    state.body['monitored'] = True
    state.body['seasons'][1]['monitored'] = True
    yield state
    server.shutdown(); server.server_close(); thread.join()


def retry_app(backend, tmp_path):
    import httpx
    from quality_relay.sonarr import SonarrSettings, create_sonarr_app
    settings = SonarrSettings(backend.url, 'a'*32, 'b'*32, tmp_path/'journal.db',
                              ('/media/tv',))
    app = create_sonarr_app(settings)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app),
                             base_url='http://test', headers={'X-Api-Key':'a'*32})


@pytest.mark.parametrize('aired', [False, True])
async def test_monitoring_then_search_and_replay_blocked(retry_sonarr, tmp_path, aired):
    retry_sonarr.aired = aired
    async with retry_app(retry_sonarr, tmp_path) as client:
        first = await client.put('/api/v3/series', json=retry_sonarr.body)
        assert first.status_code == 200, first.text
        done = await client.post('/api/v3/command', json={'name':'MissingEpisodeSearch', 'seriesId':709})
        assert done.status_code == 200, done.text
        replay = await client.post('/api/v3/command', json={'name':'MissingEpisodeSearch', 'seriesId':709})
        assert replay.status_code == 503
    assert retry_sonarr.detail['seasons'][1]['monitored'] is True
    searches = [c for c in retry_sonarr.calls if c[0] == 'POST']
    assert searches == ([('POST', 'command', {'name':'EpisodeSearch', 'episodeIds':[20]})] if aired else [])


@pytest.mark.parametrize('old_subject', ['sonarr:709:old-hash', 'sonarr:new:455562:old-hash'])
async def test_old_uncertain_journal_blocks_retry_attempts(retry_sonarr, tmp_path, old_subject):
    from quality_relay.journal import Journal
    Journal(tmp_path/'journal.db').begin('lost-response', old_subject)
    retry_sonarr.aired = True
    for _ in range(2):  # reconstruct application, preserve journal
        async with retry_app(retry_sonarr, tmp_path) as client:
            response = await client.put('/api/v3/series', json=retry_sonarr.body)
            search = await client.post('/api/v3/command', json={'name':'MissingEpisodeSearch', 'seriesId':709})
        assert response.status_code == 503, response.text
        assert search.status_code == 503, search.text
    assert all(c[0] == 'GET' for c in retry_sonarr.calls)


async def test_legacy_blocked_followup_row_allows_monitoring_and_search(retry_sonarr, tmp_path):
    """Pre-simplification sonarr.db rows in a legacy sonarr_jobs table with
    phase='blocked' must still not wedge monitoring/search on that series."""
    import json
    from quality_relay.journal import Journal
    journal = Journal(tmp_path / 'journal.db')
    journal.begin('proven-add', 'sonarr:new:455562:old-hash')
    with journal._connect() as db:
        db.execute('CREATE TABLE IF NOT EXISTS sonarr_jobs (key TEXT PRIMARY KEY, phase TEXT NOT NULL, data TEXT NOT NULL)')
        db.execute("UPDATE operations SET code=200, response=? WHERE key='proven-add'",
                   (json.dumps({'id': 709, 'tvdbId': 455562}),))
        db.execute("INSERT INTO sonarr_jobs VALUES ('proven-add','blocked','{}')")
    retry_sonarr.aired = True
    async with retry_app(retry_sonarr, tmp_path) as client:
        response = await client.put('/api/v3/series', json=retry_sonarr.body)
        search = await client.post('/api/v3/command', json={'name': 'MissingEpisodeSearch', 'seriesId': 709})
    assert response.status_code == 200, response.text
    assert search.status_code == 200, search.text
    assert any(c[0] == 'POST' and c[1] == 'command' and c[2].get('name') == 'EpisodeSearch' for c in retry_sonarr.calls)


async def test_queue_refresh_ignores_a_stuck_tracking_journal(retry_sonarr, tmp_path):
    from quality_relay.journal import Journal
    Journal(tmp_path / 'journal.db').begin('stuck-track', 'sonarr:0:tracking')
    async with retry_app(retry_sonarr, tmp_path) as client:
        response = await client.post('/api/v3/command', json={'name': 'RefreshMonitoredDownloads'})
    assert response.status_code == 200, response.text
    assert ('POST', 'command', {'name': 'RefreshMonitoredDownloads'}) in [
        (c[0], c[1], c[2]) for c in retry_sonarr.calls]
    with Journal(tmp_path / 'journal.db')._connect() as db:
        assert db.execute("SELECT state FROM operations WHERE key='stuck-track'").fetchone() == ('started',)
