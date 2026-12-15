"""Deterministic selective-4K decisions; no network or application writes."""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import unicodedata


def _positive_id(value):
    return type(value) is int and value > 0


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _id_records(value):
    return isinstance(value, list) and all(isinstance(v, dict) and _positive_id(v.get('id')) for v in value)


_POLICY_CACHE = {}


def load_policy(path) -> dict:
    """Validate local data and capture a clock; classify itself reads no clock.

    Reload per routing decision, or explicitly refresh evaluation_utc. Saved
    browser membership is NOT automatically refreshed by loading this file.

    Parsed+validated results are cached by (path, mtime_ns, size): the file
    is ~444KB and this runs on the Radarr decision path. The cached dict is
    returned directly (callers must not mutate it); evaluation_utc is
    re-stamped on every call.
    """
    p = Path(path)
    try:
        st = p.stat()
        cache_key = (str(p), st.st_mtime_ns, st.st_size)
    except OSError:
        cache_key = None
    if cache_key is not None and cache_key in _POLICY_CACHE:
        policy = _POLICY_CACHE[cache_key]
        policy['evaluation_utc'] = datetime.now(timezone.utc).isoformat()
        return policy
    policy = json.loads(p.read_text())
    def require(condition):
        if not condition:
            raise ValueError('Invalid selective-4K policy snapshot')
    try:
        require(isinstance(policy['version'], str) and bool(policy['version']))
        mode = policy.get('curated_source_policy', 'rolling')
        require(mode in ('rolling', 'approved_snapshot'))
        if mode == 'approved_snapshot':
            approval = policy.get('source_snapshot_approval')
            require(isinstance(approval, dict) and isinstance(approval.get('approved_by'), str) and bool(approval['approved_by'].strip()))
            require(isinstance(approval.get('approved_at_utc'), str) and datetime.fromisoformat(approval['approved_at_utc']).tzinfo is not None)
        for name in ('4k', '1080p'):
            require(_positive_id(policy['profiles'][name]))
        require(policy['profiles']['4k'] != policy['profiles']['1080p'])
        for key in ('approved_4k_tmdb_ids', 'held_tmdb_ids', 'company_ids', 'uncertain_company_ids',
                    'collection_ids', 'compilation_tmdb_ids', 'director_ids', 'actor_ids'):
            ids = policy[key]
            require(isinstance(ids, list) and all(_positive_id(i) for i in ids) and len(ids) == len(set(ids)))
        require(not set(policy['held_tmdb_ids']) & set(policy['approved_4k_tmdb_ids']))
        require(type(policy['maximum_billing_order']) is int and policy['maximum_billing_order'] >= 0)
        require(_positive_id(policy['max_source_age_days']))
        require(datetime.fromisoformat(policy['source_snapshot_utc']).tzinfo is not None)
        for lane in ('imdb', 'tmdb'):
            threshold = policy['audience'][lane]
            require(_number(threshold['minimum_rating']) and 0 <= threshold['minimum_rating'] <= 10)
            require(type(threshold['minimum_votes']) is int and threshold['minimum_votes'] >= 0)
        require(isinstance(policy['sources'], list) and bool(policy['sources']))
        for source in policy['sources']:
            require(isinstance(source['name'], str) and type(source['complete']) is bool)
            require(isinstance(source['entries'], list))
            for entry in source['entries']:
                require(isinstance(entry['title'], str) and bool(entry['title']))
                require(type(entry['year']) is int and entry['year'] > 1800)
                require(isinstance(entry['url'], str) and entry['url'].startswith('https://'))
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError('Invalid selective-4K policy snapshot') from exc
    policy['evaluation_utc'] = datetime.now(timezone.utc).isoformat()
    if cache_key is not None:
        _POLICY_CACHE.clear()
        _POLICY_CACHE[cache_key] = policy
    return policy


def normalize_title(value: str) -> str:
    return ''.join(c for c in unicodedata.normalize('NFKD', value.casefold()) if c.isalnum())


_UPCOMING = frozenset({'Rumored', 'Planned', 'In Production', 'Post Production'})


def _unreleased(metadata: dict, policy: dict) -> bool:
    """TMDB production status, or a release date after the policy clock."""
    status = metadata.get('status')
    if status in _UPCOMING:
        return True
    if status == 'Canceled':
        return False
    release = metadata.get('release_date')
    if not isinstance(release, str) or len(release) < 10:
        return False
    try:
        day = datetime.fromisoformat(release[:10]).date()
        evaluated = datetime.fromisoformat(policy['evaluation_utc']).date()
    except (ValueError, TypeError, KeyError):
        return False
    return day > evaluated


@dataclass(frozen=True)
class Decision:
    profile_id: int | None
    reasons: tuple[str, ...]
    version: str
    profile_name: str | None = None
    rule_id: str | None = None
    rule_name: str | None = None
    root_folder: str | None = None


def classify(metadata: dict, policy: dict) -> Decision:
    """OR the positive lanes; uncertain negatives return profile_id=None.

    Retained for policy-build tooling and tests. The gateway request path
    no longer calls this: visual rules are the only determiner of quality
    (see metadata.py), with the frozen snapshot used as rule context only.

    Input is actual TMDB movie details (not a search hit). The adapter must
    verify the requested ID equals details.id before calling. Approved seed IDs
    are explicit grandfathered exceptions, not automatic filmography imports.
    """
    def result(profile, *reasons):
        return Decision(profile, tuple(reasons), policy['version'])
    if not isinstance(metadata, dict):
        return result(None, 'unresolved_movie_identity')
    tmdb_id = metadata.get('id')
    if (not _positive_id(tmdb_id) or metadata.get('media_type', 'movie') != 'movie' or
            metadata.get('error') or metadata.get('success') is False or
            not isinstance(metadata.get('title'), str) or not metadata['title'].strip()):
        return result(None, 'unresolved_movie_identity')
    if tmdb_id in policy['approved_4k_tmdb_ids']:
        runtime = metadata.get('runtime')
        flags = [] if _number(runtime) and runtime > 0 else ['unknown_runtime']
        return result(policy['profiles']['4k'], 'approved_seed', *flags)
    genres = metadata.get('genres')
    if type(metadata.get('adult')) is not bool or not _id_records(genres):
        return result(None, 'unresolved_safety_metadata')
    runtime = metadata.get('runtime')
    excluded = []
    if metadata['adult'] or any(str(g.get('name', '')).casefold() == 'adult' for g in genres):
        excluded.append('excluded_adult')
    if any(g['id'] == 99 or str(g.get('name', '')).casefold() == 'documentary' for g in genres):
        excluded.append('excluded_documentary')
    if _number(runtime) and 0 < runtime < 60:
        excluded.append('excluded_short')
    if tmdb_id in policy['compilation_tmdb_ids']:
        excluded.append('excluded_compilation')
    if excluded:
        return result(policy['profiles']['1080p'], *excluded)
    flags = [] if _number(runtime) and runtime > 0 else ['unknown_runtime']
    reasons, unresolved = [], []
    for source, rating_key, votes_key in [('imdb', 'imdb_rating', 'imdb_votes'), ('tmdb', 'vote_average', 'vote_count')]:
        threshold = policy['audience'][source]
        rating, votes = metadata.get(rating_key), metadata.get(votes_key)
        valid = _number(rating) and 0 <= rating <= 10 and type(votes) is int and votes >= 0
        status = metadata.get('imdb_rating_status') if source == 'imdb' else 'ok'
        if status == 'ok' and valid:
            if rating >= threshold['minimum_rating'] and votes >= threshold['minimum_votes']:
                reasons.append('audience_' + source)
        elif status != 'unrated':
            unresolved.append('unresolved_' + source + '_rating')
    companies = metadata.get('production_companies')
    if not _id_records(companies):
        companies = []
        unresolved.append('unresolved_companies')
    if any(c['id'] in policy['company_ids'] for c in companies):
        reasons.append('approved_company')
    if any(c['id'] in policy['uncertain_company_ids'] for c in companies):
        unresolved.append('unresolved_company_ownership')
    collection = metadata.get('belongs_to_collection')
    if collection is not None and isinstance(collection, dict) and _positive_id(collection.get('id')):
        if collection['id'] in policy['collection_ids']:
            reasons.append('approved_collection')
    elif collection is not None or 'belongs_to_collection' not in metadata:
        unresolved.append('unresolved_collection')
    credits = metadata.get('credits')
    if not isinstance(credits, dict):
        credits = {}
    cast, crew = credits.get('cast'), credits.get('crew')
    if not _id_records(crew):
        crew = []
        unresolved.append('unresolved_crew')
    if any(c['id'] in policy['director_ids'] and c.get('job') == 'Director' for c in crew):
        reasons.append('approved_director')
    if any(c['id'] in policy['director_ids'] and not isinstance(c.get('job'), str) for c in crew):
        unresolved.append('unresolved_director_job')
    if not _id_records(cast):
        cast = []
        unresolved.append('unresolved_cast')
    for actor in cast:
        if actor['id'] not in policy['actor_ids']:
            continue
        character, order = actor.get('character'), actor.get('order')
        if type(order) is not int or not isinstance(character, str) or not character.strip():
            unresolved.append('unresolved_actor_role')
        elif 0 <= order <= policy['maximum_billing_order'] and not any(t in character.casefold() for t in ('self', 'archive')):
            reasons.append('approved_actor:' + str(actor['id']))
    titles = {normalize_title(t) for t in (metadata.get('title'), metadata.get('original_title')) if isinstance(t, str)}
    year = str(metadata.get('release_date', ''))[:4]
    curated_reasons, matched_urls = [], set()
    for source in policy['sources']:
        matches = [e for e in source['entries'] if str(e['year']) == year and normalize_title(e['title']) in titles]
        matched_urls.update(e['url'] for e in matches)
        if matches:
            curated_reasons.append('curated_source:' + source['name'])
    if len(matched_urls) > 1:
        unresolved.append('unresolved_title_year_collision')
    else:
        reasons.extend(curated_reasons)
    if tmdb_id not in policy['held_tmdb_ids'] and _unreleased(metadata, policy):
        reasons.append('unreleased')
    if reasons:
        return result(policy['profiles']['4k'], *reasons, *flags)
    if tmdb_id in policy['held_tmdb_ids']:
        unresolved.append('unresolved_prior_hold')
    if not policy['sources'] or any(s.get('complete') is not True for s in policy['sources']):
        unresolved.append('unresolved_incomplete_sources')
    try:
        snapshot = datetime.fromisoformat(policy['source_snapshot_utc'])
        evaluated = datetime.fromisoformat(policy['evaluation_utc'])
        age = (evaluated - snapshot).total_seconds()
        approval = policy.get('source_snapshot_approval')
        fixed = policy.get('curated_source_policy') == 'approved_snapshot' and isinstance(approval, dict) and isinstance(approval.get('approved_by'), str) and bool(approval['approved_by'].strip()) and isinstance(approval.get('approved_at_utc'), str) and bool(approval['approved_at_utc'])
        if snapshot.tzinfo is None or evaluated.tzinfo is None or age < 0 or (not fixed and age > policy['max_source_age_days'] * 86400):
            unresolved.append('unresolved_stale_sources')
    except (ValueError, TypeError, KeyError):
        unresolved.append('unresolved_source_clock')
    if unresolved:
        return result(None, *unresolved, *flags)
    return result(policy['profiles']['1080p'], 'no_qualifying_lane', *flags)
