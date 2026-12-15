"""Sonarr gateway with the same trust model and native add behavior as Radarr.

The caller key is fully trusted: the Seerr-submitted profile, monitored
seasons, and addOptions (including searchForMissingEpisodes) are forwarded
natively, visual rules are the only thing that changes the profile or root
folder (verified against Sonarr's live profile list and allowed roots), and
the add payload is built from Sonarr's trusted lookup rather than untrusted
caller metadata.
"""
import asyncio
import copy
from collections import deque
from contextvars import ContextVar
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import logging
from pathlib import Path, PurePosixPath
import re
import time
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .journal import Journal
from .rules import sonarr_context


_logger = logging.getLogger(__name__)
_diagnostic: ContextVar[dict] = ContextVar('sonarr_diagnostic')


def _stage(name):
    _diagnostic.get()['stage'] = name


def _log_failure(exc, status):
    """Log coordinates only: never format exceptions, chains, notes or locals.

    Warning/error records use Python's stderr fallback when no handler is
    configured. Do not configure the root logger or enable HTTP access logs.
    """
    state = _diagnostic.get()
    frames = deque(maxlen=12)
    tb = exc.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        frames.append({'file': Path(code.co_filename).name,
                       'function': code.co_name, 'line': tb.tb_lineno})
        tb = tb.tb_next
    event = {k: v for k, v in state.items() if k not in ('started', 'wall_deadline')}
    event.update(event='sonarr_failure', status=status,
                 exception=type(exc).__name__, frames=list(frames),
                 elapsed_ms=round((time.monotonic() - state['started']) * 1000, 3))
    try:
        _logger.log(logging.WARNING if isinstance(exc, Rejected) else logging.ERROR,
                    '%s', json.dumps(event, separators=(',', ':')))
    except Exception:
        # Diagnostics must not replace the original response if stderr fails.
        pass


@dataclass(frozen=True)
class SonarrSettings:
    upstream_url: str
    caller_key: str = field(repr=False)
    backend_key: str = field(repr=False)
    state_path: Path
    allowed_root_folders: tuple[str, ...]
    # Optional shared Seerr key accepted alongside the per-service caller key.
    shared_caller_key: str = field(default="", repr=False)
    request_timeout: float = 15


def positive(value):
    return type(value) is int and value > 0


class Rejected(Exception):
    def __init__(self, code=400):
        self.code = code


class UpstreamRejected(Rejected):
    """Upstream answered 4xx: the write provably had no effect, so callers
    may complete their journal row terminally instead of leaving it
    `started` (which wedges the TVDB id). Caller-visible code stays 503,
    matching the previous generic mapping."""

    def __init__(self, upstream_code):
        super().__init__(503)
        self.upstream_code = upstream_code


def require(condition, code=400):
    if not condition:
        raise Rejected(code)


def _eligible_episode_ids(rows, seasons, queued):
    """Select acquisition targets in backend order; inputs are already validated."""
    eligible = []
    for row in rows:
        if row['seasonNumber'] not in seasons or not row['monitored'] or row['hasFile'] or row['episodeFileId'] or row['id'] in queued:
            continue
        date = row.get('airDateUtc')
        # Unannounced episodes are ineligible, not a failure of the whole season.
        if date is None:
            continue
        require(isinstance(date, str), 503)
        aired = datetime.fromisoformat(date.replace('Z', '+00:00'))
        require(aired.tzinfo is not None, 503)
        if aired <= datetime.now(timezone.utc):
            eligible.append(row['id'])
    return eligible


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def create_sonarr_app(settings, rules_fn=None, audit_fn=None, action_policy=None, tmdb_fetcher=None):
    def _act(action_id):
        return True if action_policy is None else action_policy.is_allowed('sonarr', action_id)
    from .settings_store import is_local_http_host
    url = urlsplit(settings.upstream_url)
    if (not url.hostname or url.username or url.password or url.query or url.fragment or url.path != '/api/v3'
            or not (url.scheme == 'https' or (url.scheme == 'http' and is_local_http_host(url.hostname)))):
        raise ValueError('Fixed HTTPS or private-LAN/Docker HTTP /api/v3 backend required')
    if (any(not isinstance(k, str) or len(k) < 32 for k in (settings.caller_key, settings.backend_key))
            or settings.caller_key == settings.backend_key
            or (settings.shared_caller_key and (len(settings.shared_caller_key) < 32 or settings.shared_caller_key == settings.backend_key))
            or settings.request_timeout <= 0):
        raise ValueError('Invalid security settings')
    roots = settings.allowed_root_folders
    if not isinstance(roots, tuple) or not roots or any(not isinstance(p, str) or not p.startswith('/') or p == '/' or str(PurePosixPath(p)) != p or '..' in PurePosixPath(p).parts or '\\' in p or '\x00' in p for p in roots):
        raise ValueError('Canonical explicit roots required')
    journal = Journal(settings.state_path)
    lock = asyncio.Lock()
    # One shared backend HTTP client, created lazily on first use and closed
    # with the lifespan when one runs.
    _backend_client = []

    def _http_client():
        if not _backend_client:
            _backend_client.append(httpx.AsyncClient(trust_env=False, follow_redirects=False))
        return _backend_client[0]

    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            if _backend_client:
                await _backend_client.pop().aclose()

    async def backend(method, route, payload=None, params=None):
        state = _diagnostic.get()
        previous_stage = state['stage']
        # Routes are internal literals or validated numeric IDs; never log IDs.
        safe_route = re.sub(r'/[0-9]+$', '/{id}', route)
        state.update(operation=previous_stage, upstream_method=method,
                     upstream_route=safe_route, upstream_status=None)
        _stage('backend.connect')
        client = _http_client()
        if method != 'GET':
            require(time.monotonic() < state['started'] + settings.request_timeout, 503)
        _remaining = state['started'] + settings.request_timeout - time.monotonic()
        async with client.stream(method, settings.upstream_url + '/' + route,
                                 headers={'X-Api-Key': settings.backend_key, 'Accept-Encoding': 'identity'},
                                 json=payload, params=params, timeout=max(_remaining, 0.001)) as response:
            state['upstream_status'] = response.status_code
            _stage('backend.status')
            if not 200 <= response.status_code < 300:
                if 400 <= response.status_code < 500:
                    raise UpstreamRejected(response.status_code)
                raise Rejected(503)
            _stage('backend.encoding')
            require(response.headers.get('content-encoding', 'identity') == 'identity', 503)
            raw = bytearray()
            _stage('backend.read')
            # List reads (series/episode/queue) legitimately exceed 4 MiB
            # on real libraries (series list alone is ~9 MiB); other routes
            # keep the tight cap.
            limit = 32*1024*1024 if method == 'GET' and route.split('/')[0] in ('series', 'episode', 'queue') else 4*1024*1024
            async for chunk in response.aiter_raw():
                require(len(raw)+len(chunk) <= limit, 503)
                raw.extend(chunk)
            _stage('backend.json')
            result = json.loads(raw, object_pairs_hook=unique)
        _stage('backend.close')
        _stage(previous_stage)
        return result

    async def series(target):
        _stage('series.readback')
        fresh = await backend('GET', f'series/{target}')
        require(isinstance(fresh, dict) and type(fresh.get('id')) is int and fresh['id'] == target and positive(fresh.get('tvdbId')), 503)
        path = fresh.get('path')
        require(isinstance(path, str) and str(PurePosixPath(path)) == path and '..' not in PurePosixPath(path).parts and '\\' not in path and '\x00' not in path, 503)
        root = fresh.get('rootFolderPath', str(PurePosixPath(path).parent))
        # Existing series keep their profile; a monitoring update must not
        # retarget it (field-by-field equality with this readback below).
        if not isinstance(path, str) or not isinstance(root, str) or root not in roots or not path.startswith(root + '/'):
            raise Rejected(409)
        require(isinstance(fresh.get('seasons'), list), 503)
        numbers = [s['seasonNumber'] for s in fresh['seasons']]
        require(all(type(n) is int and n >= 0 for n in numbers) and len(set(numbers)) == len(numbers), 503)
        return fresh

    def check_identity(fresh):
        _stage('journal.check')
        journal.check_sonarr_identity(fresh['tvdbId'], fresh['id'])

    async def write(route, method, payload, target, readback=None):
        subject = f"sonarr:{target}:" + hashlib.sha256(json.dumps([route, payload], sort_keys=True).encode()).hexdigest()[:40]
        _stage('journal.check')
        journal.check_subject(subject)
        key = hashlib.sha256(json.dumps([subject, route, payload], sort_keys=True).encode()).hexdigest()
        _stage('journal.begin')
        previous = journal.begin(key, subject)
        if previous is not None:
            # Cached terminal reject (4xx completed below): same caller-visible
            # 503 as the original attempt, without re-dispatching within 60s.
            if not 200 <= previous[0] < 300:
                raise Rejected(503)
            return previous[1]
        _stage('write.validate')
        try:
            result = await backend(method, route, payload)
        except UpstreamRejected as exc:
            # Deterministic upstream reject: nothing landed, so complete the
            # row terminally (upstream code kept) instead of wedging `started`.
            journal.reject(key, exc.upstream_code, {'error': 'upstream rejected'})
            raise Rejected(503) from None
        if route == 'command':
            require(isinstance(result, dict) and positive(result.get('id')) and result.get('name') == payload['name'], 503)
        if readback:
            _stage('write.readback')
            await readback()
        _stage('journal.complete')
        journal.complete(key, 200, result)
        return result

    async def episodes_for(target):
        _stage('episodes.read')
        rows = await backend('GET', 'episode', params={'seriesId': target})
        require(isinstance(rows, list) and len(rows) <= 100000, 503)
        ids = []
        for row in rows:
            require(isinstance(row, dict) and positive(row.get('id')) and type(row.get('seriesId')) is int and row['seriesId'] == target and type(row.get('seasonNumber')) is int and row['seasonNumber'] >= 0, 503)
            require(type(row.get('hasFile')) is bool and type(row.get('episodeFileId')) is int and row['episodeFileId'] >= 0 and type(row.get('monitored')) is bool, 503)
            ids.append(row['id'])
        require(len(set(ids)) == len(ids), 503)
        return rows

    async def queued_ids():
        ids, seen, total = set(), set(), None
        page = 1
        while total is None or len(seen) < total:
            require(page <= 100, 503)
            _stage('queue.read')
            data = await backend('GET', 'queue', params={'includeEpisode':'true', 'page':page, 'pageSize':100})
            count = data['totalRecords']
            rows = data['records']
            require(type(count) is int and 0 <= count <= 10000 and (total is None or total == count) and isinstance(rows,list) and len(rows) <= 100, 503)
            require(data.get('page') == page and data.get('pageSize') == 100, 503)
            total = count
            require(bool(rows) or len(seen) == total, 503)
            for row in rows:
                require(positive(row.get('id')) and row['id'] not in seen and positive(row.get('seriesId')), 503)
                episode_id = row.get('episodeId', (row.get('episode') or {}).get('id'))
                require(positive(episode_id), 503)
                seen.add(row['id'])
                ids.add(episode_id)
            require(len(seen) <= total, 503)
            page += 1
        return ids

    async def add_series(body):
        fields = {'title', 'qualityProfileId', 'seasons', 'rootFolderPath', 'monitored', 'tvdbId', 'seriesType', 'seasonFolder', 'tags', 'addOptions'}
        # Seerr v3.5.1 omits lookup metadata; never use caller metadata to
        # construct the backend add. Only these vetted optional fields exist.
        require(fields <= body.keys() <= fields | {'titleSlug', 'images', 'monitorNewItems'})
        require(positive(body['qualityProfileId']))
        require(positive(body['tvdbId']) and body['monitored'] is True and body['rootFolderPath'] in roots)
        require(isinstance(body['title'], str) and body['title'])
        require('titleSlug' not in body or (isinstance(body['titleSlug'], str) and body['titleSlug']))
        require('images' not in body or isinstance(body['images'], list))
        require('monitorNewItems' not in body or body['monitorNewItems'] in ('all', 'none'))
        # Monitored seasons come from the caller's add body (Seerr sends the
        # requested seasons). They must exist in Sonarr's trusted lookup.
        require(isinstance(body['seasons'], list) and body['seasons'])
        monitored_seasons, seen_seasons = [], set()
        for entry in body['seasons']:
            require(isinstance(entry, dict) and type(entry.get('seasonNumber')) is int and entry['seasonNumber'] >= 0)
            require(entry['seasonNumber'] not in seen_seasons)
            seen_seasons.add(entry['seasonNumber'])
            if 'monitored' in entry:
                require(type(entry['monitored']) is bool)
                if entry['monitored']:
                    monitored_seasons.append(entry['seasonNumber'])
        require(monitored_seasons)
        require(body['seriesType'] in ('standard', 'daily', 'anime') and type(body['seasonFolder']) is bool)
        require(isinstance(body['tags'], list) and all(positive(t) for t in body['tags']) and len(set(body['tags'])) == len(body['tags']))
        options = body['addOptions']
        require(isinstance(options, dict) and set(options) <= {'ignoreEpisodesWithFiles', 'ignoreEpisodesWithoutFiles', 'searchForMissingEpisodes', 'searchForCutoffUnmetEpisodes'})
        require(all(type(options[k]) is bool for k in options))
        search_now = options.get('searchForMissingEpisodes')
        require(type(search_now) is bool)
        _stage('journal.check')
        journal.check_sonarr_identity(body['tvdbId'])
        _stage('series.existing')
        existing = await backend('GET', 'series', params={'tvdbId': body['tvdbId']})
        require(isinstance(existing, list), 503)
        subject = f"sonarr:new:{body['tvdbId']}:" + hashlib.sha256(json.dumps([body['tvdbId'], sorted(monitored_seasons)]).encode()).hexdigest()[:40]
        if existing:
            require(len(existing) == 1 and isinstance(existing[0], dict) and existing[0].get('tvdbId') == body['tvdbId'] and positive(existing[0].get('id')), 503)
            try:
                _stage('journal.check')
                journal.check_subject(subject)
            except Exception:
                raise Rejected(503) from None
            raise Rejected(409)
        _stage('journal.check')
        journal.check_subject(subject)
        # Look up before opening the journal. A caller timeout during this read
        # must not leave a started row for an add that never left.
        _stage('series.lookup')
        lookup = await backend('GET', 'series/lookup', params={'term': f"tvdb:{body['tvdbId']}"})
        require(isinstance(lookup, list) and len(lookup) == 1 and isinstance(lookup[0], dict) and lookup[0].get('tvdbId') == body['tvdbId'] and not lookup[0].get('id'), 503)
        trusted = lookup[0]
        numbers = [s.get('seasonNumber') for s in trusted.get('seasons', [])]
        require(isinstance(trusted.get('seasons'), list) and numbers and all(type(n) is int and n >= 0 for n in numbers) and len(set(numbers)) == len(numbers), 503)
        require(set(monitored_seasons) <= set(numbers), 503)
        require(isinstance(trusted.get('title'), str) and trusted['title'] and isinstance(trusted.get('titleSlug'), str) and trusted['titleSlug'], 503)
        require(trusted.get('seriesType') in ('standard', 'daily', 'anime') and isinstance(trusted.get('images'), list), 503)
        # Default is the Seerr-submitted profile; only a matching visual rule
        # changes it, to the rule's own profile (id + name verified against
        # Sonarr's live profile list, like Radarr).
        effective_profile = body['qualityProfileId']
        effective_root = body['rootFolderPath']
        expected_name = None
        _hit_rule_id = None
        _hit_rule_name = None
        if rules_fn:
            _tmdb_details = None
            if tmdb_fetcher and positive(trusted.get('tmdbId')):
                try:
                    _tmdb_details = await tmdb_fetcher(trusted['tmdbId'])
                except Exception:
                    _tmdb_details = None
            _ctx = sonarr_context(trusted, monitored_seasons, body['qualityProfileId'], _tmdb_details)
            _hit = rules_fn(_ctx)
            if _hit:
                require(isinstance(_hit, dict), 503)
                _hit_rule_id = _hit.get('rule_id')
                _hit_rule_name = _hit.get('rule_name')
                if _hit.get('type') != 'keep_default':
                    require(positive(_hit.get('profile_id'))
                            and isinstance(_hit.get('profile_name'), str) and _hit['profile_name'].strip(), 503)
                    effective_profile = _hit['profile_id']
                    expected_name = _hit['profile_name']
                if _hit.get('root_folder'):
                    require(_hit['root_folder'] in settings.allowed_root_folders, 503)
                    effective_root = _hit['root_folder']
        _pmap = {}
        if expected_name is not None:
            _stage('series.profiles')
            profiles = await backend('GET', 'qualityprofile')
            require(isinstance(profiles, list) and any(isinstance(pr, dict) and pr.get('id') == effective_profile and pr.get('name') == expected_name for pr in profiles), 503)
            _pmap = {pr['id']: str(pr.get('name') or f"#{pr['id']}") for pr in profiles if isinstance(pr, dict) and type(pr.get('id')) is int}
        else:
            try:
                profiles = await backend('GET', 'qualityprofile')
                if isinstance(profiles, list):
                    _pmap = {pr['id']: str(pr.get('name') or f"#{pr['id']}") for pr in profiles if isinstance(pr, dict) and type(pr.get('id')) is int}
            except Exception:
                pass
        _diagnostic.get()['_decision_meta'] = {
            'rule_id': _hit_rule_id,
            'rule_name': _hit_rule_name,
            'profile_submitted': _pmap.get(body['qualityProfileId'], f"#{body['qualityProfileId']}"),
            'profile_applied': expected_name or _pmap.get(effective_profile, f"#{effective_profile}"),
            'upgraded': bool(expected_name is not None),
        }
        intent_seasons = sorted(monitored_seasons)
        key = hashlib.sha256(json.dumps([subject, 'add-series', effective_profile, intent_seasons]).encode()).hexdigest()
        payload = {
            'title': trusted['title'], 'qualityProfileId': effective_profile, 'titleSlug': trusted['titleSlug'],
            'images': trusted['images'], 'rootFolderPath': effective_root, 'monitored': True,
            'monitorNewItems': body.get('monitorNewItems', 'none'),
            'tvdbId': body['tvdbId'], 'seriesType': trusted['seriesType'], 'seasonFolder': True, 'tags': body['tags'],
            'seasons': [{'seasonNumber': n, 'monitored': n in monitored_seasons} for n in numbers],
            'addOptions': {
                'ignoreEpisodesWithFiles': options.get('ignoreEpisodesWithFiles', True),
                'ignoreEpisodesWithoutFiles': options.get('ignoreEpisodesWithoutFiles', False),
                'searchForMissingEpisodes': search_now,
                'searchForCutoffUnmetEpisodes': options.get('searchForCutoffUnmetEpisodes', False),
            },
        }
        _stage('journal.begin')
        if journal.begin(key, subject) is not None:
            raise Rejected(503)
        _stage('series.add')
        try:
            created = await backend('POST', 'series', payload)
        except UpstreamRejected as exc:
            journal.reject(key, exc.upstream_code, {'error': 'upstream rejected'})
            raise Rejected(503) from None
        require(isinstance(created, dict) and positive(created.get('id')) and created.get('tvdbId') == body['tvdbId'] and created.get('qualityProfileId') == effective_profile, 503)
        target = created['id']
        _stage('series.readback')
        fresh = await series(target)
        require(fresh['tvdbId'] == body['tvdbId'] and fresh['qualityProfileId'] == effective_profile and set(intent_seasons) <= {s['seasonNumber'] for s in fresh['seasons']}, 503)
        _stage('journal.complete')
        journal.complete(key, 200, created)
        return created

    async def mutate(route, body):
        if route == 'series' and positive(body.get('id')):
            require(positive(body.get('id')))
            _stage('series.readback')
            fresh = await series(body['id'])
            check_identity(fresh)
            _stage('series.validate')
            # Seerr PUTs the whole native lookup representation. Lookup adds
            # display-only fields and omits season statistics. Sonarr 5 also
            # adds folders. None of that metadata replaces backend state.
            lookup_fields = {'folder', 'folders', 'remotePoster'}
            require(not (body.keys() - fresh.keys() - {'rootFolderPath'} - lookup_fields))
            require(body.get('monitored') is True)
            trusted_lookup = {}
            if body.keys() & lookup_fields:
                _stage('series.lookup')
                rows = await backend('GET', 'series/lookup', params={'term': f"tvdb:{fresh['tvdbId']}"})
                require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict), 503)
                trusted_lookup = rows[0]
                require(type(trusted_lookup.get('id')) is int and trusted_lookup['id'] == fresh['id'] and
                        type(trusted_lookup.get('tvdbId')) is int and trusted_lookup['tvdbId'] == fresh['tvdbId'], 503)
            _stage('series.validate')
            for key, value in body.items():
                if key in ('monitored', 'seasons'):
                    continue
                if key == 'statistics':
                    require(isinstance(value, dict))
                    continue  # volatile read-only aggregate; never forwarded
                if key == 'translations':
                    # Sonarr 5 lookup can return an empty list while series
                    # detail retains translations. Never replace that list.
                    require(isinstance(value, list))
                    continue
                if key in lookup_fields:
                    require(key in trusted_lookup and value == trusted_lookup[key], 409)
                    continue
                expected = fresh.get(key, str(PurePosixPath(fresh['path']).parent) if key == 'rootFolderPath' else None)
                require(type(value) is type(expected) and value == expected, 409)
            incoming = body.get('seasons')
            require(isinstance(incoming,list) and len(incoming)==len(fresh['seasons']))
            updated = copy.deepcopy(fresh)
            for old, new, dest in zip(fresh['seasons'], incoming, updated['seasons']):
                require(isinstance(new,dict) and not (new.keys() - old.keys() - {'statistics'}) and
                        new.keys() - {'statistics'} == old.keys() - {'statistics'} and
                        type(new.get('monitored')) is bool and type(new.get('seasonNumber')) is int)
                require(all(v == old[k] for k,v in new.items() if k not in ('monitored', 'statistics')),409)
                if 'statistics' in new:
                    require(isinstance(new['statistics'], dict))
                if new['monitored'] != old['monitored']:
                    dest['monitored'] = new['monitored']
            updated['monitored'] = True
            _cur_pid = fresh.get('qualityProfileId')
            if type(_cur_pid) is int and _cur_pid > 0:
                _pname = f"#{_cur_pid}"
                try:
                    _profs = await backend('GET', 'qualityprofile')
                    if isinstance(_profs, list):
                        for _pr in _profs:
                            if isinstance(_pr, dict) and _pr.get('id') == _cur_pid and _pr.get('name'):
                                _pname = str(_pr['name'])
                                break
                except Exception:
                    pass
                _diagnostic.get()['_decision_meta'] = {
                    'rule_id': None,
                    'rule_name': None,
                    'profile_submitted': _pname,
                    'profile_applied': _pname,
                    'upgraded': False,
                }
            async def check():
                actual = await series(fresh['id'])
                # Monitoring can recalculate counts without changing the
                # approved mutation. Retain strict readback for every other field.
                def without_statistics(value):
                    result = copy.deepcopy(value)
                    # Sonarr4 SeriesController.PopulateSeriesStatistics also
                    # derives these top-level values from episode monitoring.
                    for field in ('statistics', 'nextAiring', 'previousAiring'):
                        result.pop(field, None)
                    for season in result['seasons']:
                        season.pop('statistics', None)
                    return result
                require(without_statistics(actual) == without_statistics(updated),503)
            return await write('series','PUT',updated,fresh['id'],check)
        if route == 'episode/monitor':
            require(set(body)=={'episodeIds','monitored'} and body['monitored'] is True)
            ids=body['episodeIds']
            require(isinstance(ids,list) and 0 < len(ids) <= 10000 and all(positive(i) for i in ids) and len(set(ids))==len(ids))
            first=await backend('GET',f'episode/{ids[0]}')
            require(first.get('id') == ids[0] and positive(first.get('seriesId')),503)
            target=first['seriesId']
            _stage('series.readback')
            fresh=await series(target)
            check_identity(fresh)
            rows={e['id']:e for e in await episodes_for(target)}
            require(all(i in rows for i in ids),409)
            eligible=[i for i in ids if rows[i]['hasFile'] is False and rows[i]['episodeFileId']==0]
            if not eligible:
                return []
            async def check():
                latest={e['id']:e for e in await episodes_for(target)}
                require(all(i in latest and latest[i]['monitored'] is True for i in eligible),503)
            return await write('episode/monitor','PUT',{'episodeIds':eligible,'monitored':True},target,check)
        if route == 'series':
            return await add_series(body)
        require(set(body)=={'name','seriesId'} and body['name']=='MissingEpisodeSearch' and positive(body['seriesId']),403)
        target=body['seriesId']
        _stage('series.readback')
        fresh=await series(target)
        check_identity(fresh)
        rows=await episodes_for(target)
        queued=await queued_ids()
        _stage('episodes.eligible')
        # Search missing episodes in the series' currently monitored seasons.
        monitored_seasons=tuple(s['seasonNumber'] for s in fresh['seasons'] if s.get('monitored') is True)
        eligible = _eligible_episode_ids(rows, monitored_seasons, queued)
        subject=f"sonarr:{target}:" + hashlib.sha256(json.dumps([target, sorted(monitored_seasons), eligible]).encode()).hexdigest()[:40]
        _stage('journal.check')
        journal.check_subject(subject)
        result={'id':0,'name':'EpisodeSearch','status':'completed'}
        # A single durable intent spans every chunk: a crash between chunks
        # must not make earlier dispatches replayable.
        key=hashlib.sha256(json.dumps([subject,'acquisition',eligible]).encode()).hexdigest()
        _stage('journal.begin')
        previous=journal.begin(key,subject)
        if previous is not None:
            raise Rejected(503)
        dispatched=False
        for start in range(0,len(eligible),100):
            payload={'name':'EpisodeSearch','episodeIds':eligible[start:start+100]}
            _stage('episodes.search')
            try:
                result=await backend('POST','command',payload)
            except UpstreamRejected as exc:
                if not dispatched:
                    # First chunk rejected deterministically: nothing was sent,
                    # so the journal row completes terminally and may retry.
                    journal.reject(key, exc.upstream_code, {'error': 'upstream rejected'})
                raise Rejected(503) from None
            dispatched=True
            require(isinstance(result,dict) and positive(result.get('id')) and result.get('name')=='EpisodeSearch',503)
        _stage('journal.complete')
        journal.complete(key,200,result)
        return result

    async def handle(request: Request):
        token = _diagnostic.set({'started': time.monotonic(), 'stage': 'authenticate',
                                 'route': 'unvalidated', 'method': 'unvalidated'})
        try:
            async with asyncio.timeout(settings.request_timeout):
                credentials=request.headers.getlist('x-api-key')+[v for k,v in request.query_params.multi_items() if k=='apikey']
                require(len(credentials)==1 and (hmac.compare_digest(credentials[0].encode(),settings.caller_key.encode()) or (settings.shared_caller_key and hmac.compare_digest(credentials[0].encode(),settings.shared_caller_key.encode()))),401)
                path=request.scope['path']
                root=request.scope.get('root_path','')
                if root and path.startswith(root+'/'):
                    path=path[len(root):]
                raw=request.scope.get('raw_path',b'')
                require(b'%' not in raw and b'//' not in raw and b'\\' not in raw and path.startswith('/api/v3/') and '..' not in path)
                route=path[len('/api/v3/'):]
                pairs=list(request.query_params.multi_items())
                require(len({k for k,v in pairs})==len(pairs))
                params={k:v for k,v in pairs if k!='apikey'}
                method=request.method
                if method in {'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'}:
                    _diagnostic.get()['method'] = method
                _stage('validate_request')
                if method=='GET':
                    require(_act('reads'), 403)
                    if not (route in {'system/status','qualityProfile','qualityprofile','languageprofile','rootfolder','tag','queue','series','series/lookup','episode'} or re.fullmatch(r'series/[1-9][0-9]{0,9}',route)):
                        raise Rejected(403)
                    allowed={'queue':{'includeEpisode','page','pageSize'},'series':{'tvdbId'},'series/lookup':{'term'},'episode':{'seriesId'}}.get(route,set())
                    require(not params.keys()-allowed)
                    for key,value in params.items():
                        if key=='term':
                            require(0<len(value)<=200 and not any(ord(c)<32 for c in value) and (not value.startswith('tvdb:') or re.fullmatch(r'tvdb:[1-9][0-9]{0,9}',value)))
                        elif key=='includeEpisode': require(value=='true')
                        else: require(re.fullmatch(r'[1-9][0-9]{0,9}',value) and (key not in ('page','pageSize') or int(value)<=1000))
                    require(route!='episode' or 'seriesId' in params)
                    require(route!='series/lookup' or 'term' in params)
                elif method=='DELETE' and re.fullmatch(r'series/[1-9][0-9]{0,9}', route):
                    if action_policy is not None and _act('delete_series'):
                        require(not (params.keys() - {'deleteFiles', 'addImportExclusion'}))
                        require(all(v in ('true', 'false') for v in params.values()))
                        res = await backend('DELETE', route, params=params)
                        if audit_fn:
                            try:
                                audit_fn(route, 'DELETE', f"DELETE {route}", credentials[0] if credentials else "", 200, {})
                            except Exception:
                                pass
                        return JSONResponse(res if isinstance(res, (dict, list)) else {'ok': True})
                    raise Rejected(403)
                elif (method=='POST' and route=='tag') or (method=='PUT' and re.fullmatch(r'tag/[1-9][0-9]{0,9}', route)):
                    if action_policy is None or not _act('manage_tags'):
                        raise Rejected(403)
                    require(not params)
                    raw_tag = bytearray()
                    async for chunk in request.stream():
                        require(len(raw_tag)+len(chunk)<=8192,413)
                        raw_tag.extend(chunk)
                    try:
                        tag_body = json.loads(raw_tag, object_pairs_hook=unique)
                    except (ValueError, UnicodeError):
                        raise Rejected() from None
                    require(isinstance(tag_body, dict) and isinstance(tag_body.get('label'), str) and bool(tag_body['label'].strip()))
                    if method == 'POST':
                        require(set(tag_body) == {'label'})
                    else:
                        tid = int(route.split('/', 1)[1])
                        require(set(tag_body) == {'id', 'label'} and tag_body.get('id') == tid)
                    res = await backend(method, route, payload=tag_body)
                    if audit_fn:
                        try:
                            audit_fn(route, method, f"{method} {route}", credentials[0] if credentials else "", 200, {})
                        except Exception:
                            pass
                    return JSONResponse(res if isinstance(res, (dict, list)) else {'ok': True})
                else:
                    if not ((method=='PUT' and route in ('series','episode/monitor')) or (method=='POST' and route in ('series','command'))):
                        raise Rejected(403)
                    require(not params)
                rawbody=bytearray()
                _diagnostic.get()['route'] = 'series/{id}' if route.startswith('series/') and route != 'series/lookup' else route
                async for chunk in request.stream():
                    require(len(rawbody)+len(chunk)<=1024*1024,413)
                    rawbody.extend(chunk)
                if method=='GET':
                    require(not rawbody)
                    return JSONResponse(await backend('GET',route,params=params))
                try:
                    body=json.loads(rawbody,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(Rejected()))
                except (ValueError, UnicodeError):
                    raise Rejected() from None
                require(isinstance(body,dict))
                def _audit_success(subject, meta=None):
                    if audit_fn and method in ('POST', 'PUT'):
                        try:
                            audit_fn(route, method, subject, credentials[0] if credentials else "", 200, meta)
                        except Exception:
                            pass

                if route=='command' and body=={'name':'RefreshMonitoredDownloads'}:
                    require(_act('refresh_downloads'), 403)
                    # Idempotent queue refresh. A stuck tracking journal must
                    # not make every later poll fail, and this is not an add.
                    # It also must not wait behind the mutation lock, which a
                    # long acquisition may hold for most of the request budget.
                    _stage('queue.refresh')
                    result = await backend('POST', 'command', body)
                    require(isinstance(result, dict) and result.get('name') == 'RefreshMonitoredDownloads', 503)
                    _audit_success('RefreshMonitoredDownloads')
                    return JSONResponse(result)
                if route=='series' and method=='POST':
                    require(_act('add_series'), 403)
                elif route=='series' and method=='PUT':
                    require(_act('update_series'), 403)
                elif route=='episode/monitor' and method=='PUT':
                    require(_act('monitor_episodes'), 403)
                elif route=='command' and method=='POST':
                    if body.get('name') in ('MissingEpisodeSearch', 'EpisodeSearch'):
                        require(_act('search_episodes'), 403)
                    else:
                        raise Rejected(403)
                async with lock:
                    _stage('mutate')
                    result=await mutate(route,body)
                _parts = []
                if body.get('tvdbId'):
                    _parts.append(f"tvdb:{body['tvdbId']}")
                if body.get('name'):
                    _parts.append(f"cmd:{body['name']}")
                if body.get('id'):
                    _parts.append(f"id:{body['id']}")
                _meta = {}
                if isinstance(result, dict):
                    if isinstance(result.get('title'), str) and result['title']:
                        _meta['title'] = result['title']
                    if result.get('tmdbId'):
                        _meta['tmdb_id'] = result['tmdbId']
                    if result.get('tvdbId') or body.get('tvdbId'):
                        _meta['tvdb_id'] = result.get('tvdbId') or body.get('tvdbId')
                    if isinstance(result.get('seasons'), list):
                        _seasons = sorted({s['seasonNumber'] for s in result['seasons']
                                           if isinstance(s, dict) and s.get('monitored') is True
                                           and type(s.get('seasonNumber')) is int and s['seasonNumber'] >= 0})
                        if _seasons:
                            _meta['seasons'] = _seasons
                if isinstance(_diagnostic.get().get('_decision_meta'), dict):
                    _meta.update(_diagnostic.get()['_decision_meta'])
                _audit_success(" ".join(_parts), _meta)
                return JSONResponse(result)
        except Rejected as exc:
            _log_failure(exc, exc.code)
            return JSONResponse({'error':'Request rejected'},status_code=exc.code)
        except Exception as exc:
            _log_failure(exc, 503)
            return JSONResponse({'error':'Sonarr operation unavailable'},status_code=503)
        finally:
            _diagnostic.reset(token)

    app = Starlette(lifespan=lifespan, routes=[Route('/{path:path}',handle,methods=['GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS'])])
    return app
