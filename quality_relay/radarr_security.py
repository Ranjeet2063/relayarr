"""Fail-closed Radarr request boundary; mutations remain owned by relay.create_app."""
from dataclasses import dataclass
import hmac
import json
import re
from urllib.parse import parse_qsl, urlencode
from starlette.responses import JSONResponse
from .relay import create_app


@dataclass(frozen=True)
class RadarrSecurityPolicy:
    allowed_root_folders: tuple[str, ...]
    allowed_tag_ids: tuple[int, ...] = ()
    minimum_availability: str = 'released'

    def __post_init__(self):
        from pathlib import PurePosixPath
        roots = self.allowed_root_folders
        if not isinstance(roots, tuple) or not roots or any(not isinstance(p, str) or not p.startswith('/') or p == '/' or str(PurePosixPath(p)) != p or '..' in PurePosixPath(p).parts or '\\' in p or '\x00' in p for p in roots):
            raise ValueError('Explicit canonical root folders required')
        if not isinstance(self.allowed_tag_ids, tuple) or any(type(t) is not int or t <= 0 for t in self.allowed_tag_ids):
            raise ValueError('Positive tag IDs required')
        if self.minimum_availability not in ('announced', 'inCinemas', 'released'):
            raise ValueError('Unsupported minimum availability')


def create_radarr_gateway(settings, classifier, policy: RadarrSecurityPolicy, audit_fn=None, action_policy=None):
    inner = create_app(settings, classifier, security_policy=policy)
    def _act(action_id):
        return True if action_policy is None else action_policy.is_allowed('radarr', action_id)
    async def _forward_opt_in(method, route, params, body_bytes, scope, receive, send, credentials):
        import httpx
        headers = {'X-Api-Key': settings.backend_key}
        if settings.upstream_host:
            headers['Host'] = settings.upstream_host
        if body_bytes:
            headers['Content-Type'] = 'application/json'
        try:
            async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=settings.request_timeout) as client:
                r = await client.request(method, f"{settings.upstream_url}/{route}", params=params or None,
                                         content=(body_bytes if body_bytes else None), headers=headers)
            if audit_fn and 200 <= r.status_code < 300:
                try:
                    audit_fn(route, method, f"{method} {route}", credentials[0] if credentials else "", r.status_code, {})
                except Exception:
                    pass
            from starlette.responses import Response
            ct = r.headers.get("content-type", "application/json")
            await Response(r.content[:4 * 1024 * 1024], status_code=r.status_code, media_type=ct.split(";")[0])(scope, receive, send)
        except httpx.HTTPError:
            await JSONResponse({'error': 'Upstream unavailable'}, status_code=503)(scope, receive, send)
    async def app(scope, receive, send):
        if scope['type'] != 'http':
            return await inner(scope, receive, send)
        from starlette.requests import Request
        request = Request(scope, receive)
        credentials = request.headers.getlist('x-api-key') + [v for k, v in request.query_params.multi_items() if k == 'apikey']
        if len(credentials) != 1 or not (hmac.compare_digest(credentials[0].encode(), settings.caller_key.encode())
                or (getattr(settings, "shared_caller_key", "") and hmac.compare_digest(credentials[0].encode(), settings.shared_caller_key.encode()))):
            return await JSONResponse({'error': 'Unauthorized'}, status_code=401)(scope, receive, send)
        async def reject(code=400):
            await JSONResponse({'error': 'Request rejected'}, status_code=code)(scope, receive, send)
        raw_path = scope.get('raw_path', b'')
        path = scope['path']
        # root_path accommodates a parent mounting this adapter at /radarr.
        root = scope.get('root_path', '')
        if root and path.startswith(root + '/'):
            path = path[len(root):]
        if b'%' in raw_path or b'//' in raw_path or b'\\' in raw_path or not path.startswith('/api/v3/') or '..' in path:
            return await reject()
        route = path[len('/api/v3/'):]
        method = scope['method']
        pairs = list(request.query_params.multi_items())
        if len({k for k, v in pairs}) != len(pairs):
            return await reject()
        params = {k: v for k, v in pairs if k != 'apikey'}
        if method == 'GET':
            if not _act('reads'):
                return await reject(403)
            allowed = {'system/status', 'qualityProfile', 'qualityprofile', 'rootfolder', 'tag', 'movie', 'movie/lookup', 'queue'}
            if route not in allowed and not re.fullmatch(r'movie/[1-9][0-9]*', route):
                return await reject(403)
            keys = {'movie': {'tmdbId'}, 'movie/lookup': {'term'}, 'queue': {'includeEpisode', 'page', 'pageSize'}}.get(route, set())
            if params.keys() - keys:
                return await reject()
            for k, v in params.items():
                if k == 'term' and not re.fullmatch(r'tmdb:[1-9][0-9]*', v):
                    return await reject()
                if k == 'includeEpisode' and v != 'true':
                    return await reject()
                if k in ('tmdbId', 'page', 'pageSize') and (not re.fullmatch(r'[1-9][0-9]{0,9}', v) or (k in ('page', 'pageSize') and int(v) > 1000)):
                    return await reject()
            if route == 'movie/lookup' and 'term' not in params:
                return await reject()
        elif method == 'DELETE' and re.fullmatch(r'movie/[1-9][0-9]*', route):
            if action_policy is not None and _act('delete_movie'):
                if params.keys() - {'deleteFiles', 'addImportExclusion'}:
                    return await reject()
                if any(v not in ('true', 'false') for v in params.values()):
                    return await reject()
                return await _forward_opt_in(method, route, params, b'', scope, receive, send, credentials)
            return await reject(403)
        elif (method == 'POST' and route == 'tag') or (method == 'PUT' and re.fullmatch(r'tag/[1-9][0-9]*', route)):
            if action_policy is None or not _act('manage_tags'):
                return await reject(403)
            if params:
                return await reject()
            raw_tag = bytearray()
            async for chunk in request.stream():
                raw_tag.extend(chunk)
                if len(raw_tag) > 8192:
                    return await reject(413)
            try:
                tag_body = json.loads(raw_tag)
            except (ValueError, UnicodeError):
                return await reject()
            if not isinstance(tag_body, dict) or not isinstance(tag_body.get('label'), str) or not tag_body['label'].strip():
                return await reject()
            if method == 'POST' and set(tag_body) != {'label'}:
                return await reject()
            if method == 'PUT':
                tid = int(route.split('/', 1)[1])
                if set(tag_body) != {'id', 'label'} or tag_body.get('id') != tid:
                    return await reject()
            return await _forward_opt_in(method, route, params, json.dumps(tag_body).encode(), scope, receive, send, credentials)
        elif not ((method in ('POST', 'PUT') and route == 'movie') or (method == 'POST' and route == 'command')):
            return await reject(403)
        elif params:
            return await reject()
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > settings.max_body_bytes:
                return await reject(413)
        if method == 'GET' and raw:
            return await reject()
        body = None
        approved_tag_additions = []
        submitted_profile = None
        expected_target = None
        if method != 'GET':
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError('duplicate')
                    result[key] = value
                return result
            try:
                body = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (ValueError, UnicodeError):
                return await reject()
            if not isinstance(body, dict):
                return await reject()
            positive = lambda v: type(v) is int and v > 0
            if route == 'command':
                if body == {'name': 'RefreshMonitoredDownloads'}:
                    if not _act('refresh_downloads'):
                        return await reject(403)
                elif set(body) == {'name', 'movieIds'} and body['name'] == 'MoviesSearch' and isinstance(body['movieIds'], list) and len(body['movieIds']) == 1 and positive(body['movieIds'][0]):
                    if not _act('search_movie'):
                        return await reject(403)
                else:
                    return await reject(403)
            else:
                if method == 'POST' and not _act('add_movie'):
                    return await reject(403)
                if method == 'PUT' and not _act('update_movie'):
                    return await reject(403)
                submitted_profile = body.get('qualityProfileId')
                if not positive(submitted_profile) or ('profileId' in body and (not positive(body['profileId']) or body['profileId'] != submitted_profile)):
                    return await reject()
                post_fields = {'title', 'qualityProfileId', 'profileId', 'titleSlug', 'minimumAvailability', 'tmdbId', 'year', 'rootFolderPath', 'monitored', 'tags', 'addOptions'}
                if method == 'POST' and body.keys() - post_fields:
                    return await reject()
                if method == 'PUT':
                    # Native Seerr spreads a Radarr lookup row. These keys are
                    # assertions only; never caller-authorized updates.
                    assertion_fields = {'id', 'path', 'folderName', 'originalTitle', 'originalLanguage', 'alternateTitles', 'secondaryYear', 'sortTitle', 'sizeOnDisk', 'status', 'overview', 'inCinemas', 'physicalRelease', 'digitalRelease', 'physicalReleaseNote', 'images', 'website', 'youTubeTrailerId', 'studio', 'runtime', 'cleanTitle', 'imdbId', 'titleSlug', 'certification', 'genres', 'keywords', 'ratings', 'collection', 'popularity', 'isAvailable', 'hasFile', 'movieFileId', 'movieFile', 'added', 'lastSearchTime', 'statistics', 'remotePoster', 'isSaving', 'languageProfileId', 'movieFolder', 'releaseDate', 'recommendations'}
                    if body.keys() - post_fields - assertion_fields:
                        return await reject()
                if not positive(body.get('tmdbId')) or (method == 'PUT' and not positive(body.get('id'))):
                    return await reject()
                if body.get('monitored') is not True or body.get('rootFolderPath') not in policy.allowed_root_folders:
                    return await reject()
                if body.get('minimumAvailability', policy.minimum_availability) not in ('announced', 'inCinemas', 'released'):
                    return await reject()
                tags = body.get('tags', [])
                if not isinstance(tags, list) or any(not positive(t) for t in tags) or len(tags) != len(set(tags)):
                    return await reject()
                if method == 'POST' and policy.allowed_tag_ids and not set(tags) <= set(policy.allowed_tag_ids):
                    return await reject()
                options = body.get('addOptions')
                if not isinstance(options, dict) or set(options) != {'searchForMovie'} or type(options['searchForMovie']) is not bool:
                    return await reject()
        if method == 'PUT' or (route == 'command' and body.get('name') == 'MoviesSearch'):
            import httpx
            from pathlib import PurePosixPath
            target = body['id'] if method == 'PUT' else body['movieIds'][0]
            headers = {'X-Api-Key': settings.backend_key}
            if settings.upstream_host:
                headers['Host'] = settings.upstream_host
            try:
                async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=settings.request_timeout) as client:
                    response = await client.get(f'{settings.upstream_url}/movie/{target}', headers=headers)
                    if response.status_code != 200:
                        return await reject(503)
                    trusted = response.json()
                    if not isinstance(trusted, dict) or type(trusted.get('id')) is not int or trusted['id'] != target or type(trusted.get('tmdbId')) is not int or trusted['tmdbId'] <= 0:
                        return await reject(409)
                    if trusted.get('hasFile') or trusted.get('movieFileId') or trusted.get('movieFile'):
                        return await reject(409)
                    root_folder = trusted.get('rootFolderPath') or str(PurePosixPath(trusted.get('path', '')).parent)
                    if root_folder not in policy.allowed_root_folders:
                        return await reject(409)
                    expected_target = {'id': target, 'tmdbId': trusted['tmdbId'],
                                       'path': trusted.get('path'), 'rootFolderPath': root_folder,
                                       'title': trusted.get('title') if isinstance(trusted.get('title'), str) else None}
                    if method == 'PUT':
                        if body['tmdbId'] != trusted['tmdbId'] or body['rootFolderPath'] != root_folder:
                            return await reject(409)
                        mutable = {'qualityProfileId', 'profileId', 'monitored', 'minimumAvailability', 'tags', 'addOptions', 'rootFolderPath'}
                        for key, value in body.items():
                            if key in mutable:
                                continue
                            # Seerr replaces titleSlug with TMDB ID. Accept that
                            # assertion but retain the original backend slug.
                            if key == 'titleSlug' and value == str(trusted['tmdbId']):
                                continue
                            if key not in trusted or json.dumps(value, sort_keys=True) != json.dumps(trusted[key], sort_keys=True):
                                return await reject(409)
                        old_tags = trusted.get('tags', [])
                        if not isinstance(old_tags, list) or any(type(t) is not int or t <= 0 for t in old_tags):
                            return await reject(503)
                        if policy.allowed_tag_ids and set(body.get('tags', [])) - set(old_tags) - set(policy.allowed_tag_ids):
                            return await reject(409)
                        approved_tag_additions = [t for t in body.get('tags', []) if t not in old_tags and (not policy.allowed_tag_ids or t in policy.allowed_tag_ids)]
                        body = {**trusted, 'monitored': True,
                                'minimumAvailability': body.get('minimumAvailability', policy.minimum_availability),
                                'tags': list(dict.fromkeys(old_tags + body.get('tags', []))), 'addOptions': body['addOptions']}
            except (httpx.HTTPError, ValueError, TypeError, KeyError):
                return await reject(503)
        if method == 'POST' and route == 'movie':
            import httpx
            headers = {'X-Api-Key': settings.backend_key}
            if settings.upstream_host:
                headers['Host'] = settings.upstream_host
            try:
                async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=settings.request_timeout) as client:
                    existing = await client.get(settings.upstream_url + '/movie', params={'tmdbId': body['tmdbId']}, headers=headers)
                    if existing.status_code != 200 or not isinstance(existing.json(), list):
                        return await reject(503)
                    if existing.json():
                        return await reject(409)
                    lookup = await client.get(settings.upstream_url + '/movie/lookup', params={'term': f"tmdb:{body['tmdbId']}"}, headers=headers)
                    if lookup.status_code != 200:
                        return await reject(503)
                    rows = lookup.json()
                    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict) or rows[0].get('tmdbId') != body['tmdbId']:
                        return await reject(503)
                    trusted = rows[0]
                    if trusted.get('id') or trusted.get('hasFile') or trusted.get('movieFileId') or trusted.get('movieFile'):
                        return await reject(409)
                    if not isinstance(trusted.get('title'), str) or not trusted['title'] or type(trusted.get('year')) is not int or trusted['year'] <= 0:
                        return await reject(503)
                    body = {**body, 'title': trusted['title'], 'year': trusted['year'], 'titleSlug': str(body['tmdbId']),
                            'minimumAvailability': body.get('minimumAvailability', policy.minimum_availability)}
                    if 'images' in trusted:
                        body['images'] = trusted['images']
            except (httpx.HTTPError, ValueError, TypeError, KeyError):
                return await reject(503)
        sanitized = dict(scope)
        sanitized['_radarr_submitted_profile'] = submitted_profile
        sanitized['_radarr_tag_additions'] = approved_tag_additions
        sanitized['_radarr_expected_target'] = expected_target
        sanitized['query_string'] = urlencode(params).encode()
        sanitized['headers'] = [(b'x-api-key', settings.caller_key.encode()), (b'content-type', b'application/json')]
        encoded = json.dumps(body).encode() if body is not None else b''
        async def replay():
            return {'type': 'http.request', 'body': encoded, 'more_body': False}
        _status = {}

        async def _send(message):
            if message["type"] == "http.response.start":
                _status["status"] = message["status"]
            await send(message)

        await inner(sanitized, replay, _send)
        if audit_fn and method in ("POST", "PUT"):
            _st = _status.get("status", 0)
            if 200 <= _st < 300:
                _subject = ""
                if isinstance(body, dict):
                    if body.get("tmdbId"):
                        _subject = f"tmdb:{body['tmdbId']}"
                    if body.get("name"):
                        _subject = f"cmd:{body['name']}"
                _meta = {}
                if isinstance(body, dict):
                    if isinstance(body.get("title"), str) and body["title"]:
                        _meta["title"] = body["title"]
                    _tmdb = body.get("tmdbId") or (expected_target or {}).get("tmdbId")
                    if type(_tmdb) is int and _tmdb > 0:
                        _meta["tmdb_id"] = _tmdb
                    if not _meta.get("title") and isinstance((expected_target or {}).get("title"), str):
                        _meta["title"] = expected_target["title"]
                if isinstance(sanitized.get("_radarr_decision_meta"), dict):
                    _meta.update(sanitized["_radarr_decision_meta"])
                try:
                    audit_fn(route, method, _subject, credentials[0] if credentials else "", _st, _meta)
                except Exception:
                    pass
    return app
