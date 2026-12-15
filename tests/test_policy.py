"""Offline policy tests. movie() is explicitly synthetic edge-case data."""
import copy
import json
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]


def movie(**changes):
    data = dict(id=90000001, title='Synthetic Feature', release_date='2020-01-01',
                adult=False, genres=[{'id': 18, 'name': 'Drama'}], runtime=100,
                production_companies=[], belongs_to_collection=None,
                credits={'cast': [], 'crew': []}, vote_average=5, vote_count=100,
                external_ids={'imdb_id': 'tt1234567'}, imdb_rating=5,
                imdb_votes=100, imdb_rating_status='ok')
    data.update(changes)
    return data

def policy():
    return dict(version='test-v1', profiles={'4k': 14, '1080p': 9},
        approved_4k_tmdb_ids=[13377], held_tmdb_ids=[], company_ids=[2],
        uncertain_company_ids=[], collection_ids=[10], compilation_tmdb_ids=[126444],
        director_ids=[525], actor_ids=[500,6968,3894], maximum_billing_order=5,
        audience={'imdb': {'minimum_rating':7.5,'minimum_votes':50000},
                  'tmdb': {'minimum_rating':7.5,'minimum_votes':5000}},
        sources=[{'name':'Synthetic complete source','complete':True,'entries':[]}],
        source_snapshot_utc='2026-10-23T00:00:00+00:00',
        evaluation_utc='2026-10-24T00:00:00+00:00', max_source_age_days=7)

@pytest.mark.parametrize('changes,expected', [
    ({'id': None}, None), ({'id': True}, None), ({'id': '13377'}, None),
    ({'media_type':'tv'}, None), ({'adult':True}, 9),
    ({'genres':[{'id':99,'name':'Documentary'}]}, 9),
    ({'runtime':59}, 9), ({'id':126444}, 9),
    ({'adult':None}, None), ({'genres':None}, None), ({'error':'HTTPError'}, None),
    ({'id':13377,'adult':True}, 14),
])
def test_identity_safety_exclusions_and_explicit_override(changes, expected):
    from quality_relay.policy import classify
    assert classify(movie(**changes),policy()).profile_id == expected


@pytest.mark.parametrize('changes,expected', [
    ({'imdb_rating':7.5,'imdb_votes':50000},14),
    ({'imdb_rating':7.5,'imdb_votes':49999},9),
    ({'vote_average':7.5,'vote_count':5000,'imdb_rating_status':'unknown'},14),
    ({'vote_average':7.5,'vote_count':4999},9),
    ({'production_companies':[{'id':2,'name':'unimportant'}]},14),
    ({'production_companies':[{'id':999,'name':'Disney'}]},9),
    ({'belongs_to_collection':{'id':10}},14),
    ({'credits':{'cast':[],'crew':[{'id':525,'job':'Director'}]}},14),
    ({'credits':{'cast':[],'crew':[{'id':525,'job':'Producer'}]}},9),
    ({'credits':{'cast':[{'id':6968,'order':5,'character':'Hero'}],'crew':[]}},14),
    ({'credits':{'cast':[{'id':3894,'order':6,'character':'Hero'}],'crew':[]}},9),
    ({'credits':{'cast':[{'id':500,'order':0,'character':'Self (archive footage)'}],'crew':[]}},9),
    ({'runtime':None,'vote_average':7.5,'vote_count':5000},14),
])
def test_eligibility_lanes_are_or_not_shared_rating_gate(changes,expected):
    from quality_relay.policy import classify
    decision=classify(movie(**changes),policy())
    assert decision.profile_id == expected
    if changes.get('runtime','present') is None:
        assert 'unknown_runtime' in decision.reasons


def test_curated_exact_typographic_title_year_keeps_cult_independent():
    from quality_relay.policy import classify
    p=policy()
    p['sources'][0]['entries']=[{'title':'Amélie!', 'year':2001, 'url':'https://example.invalid/amelie'}]
    assert classify(movie(title='Amelie',release_date='2001-04-25'),p).profile_id == 14
    assert classify(movie(title='Amelie',release_date='2002-04-25'),p).profile_id == 9
    p['sources'][0]['entries'].append({'title':'Amelie','year':2001,'url':'https://example.invalid/other'})
    assert classify(movie(title='Amelie',release_date='2001-04-25'),p).profile_id is None


@pytest.mark.parametrize('changes',[
    {'imdb_rating_status':'unknown'}, {'imdb_rating':None}, {'credits':None},
    {'production_companies':None}, {'vote_average':None},
])
def test_unavailable_lane_is_unresolved_but_positive_independent_lane_suffices(changes):
    from quality_relay.policy import classify
    assert classify(movie(**changes),policy()).profile_id is None
    assert classify(movie(**(changes | {'belongs_to_collection':{'id':10}})),policy()).profile_id == 14


@pytest.mark.parametrize('change',[
    {'evaluation_utc':'2026-11-24T00:00:00+00:00'},
    {'evaluation_utc':'2026-10-22T00:00:00+00:00'},
    {'source_snapshot_utc':'bad'},
    {'sources':[{'name':'missing','complete':False,'entries':[]}]},
    {'held_tmdb_ids':[90000001]},
    {'uncertain_company_ids':[999]},
])
def test_incomplete_stale_or_prior_hold_cannot_be_negative(change):
    from quality_relay.policy import classify
    p=policy() | change
    m=movie(production_companies=[{'id':999}])
    assert classify(m,p).profile_id is None
    assert classify(m | {'vote_average':8,'vote_count':6000},p).profile_id == 14


def test_unreleased_movie_is_4k_without_ratings_and_exclusions_still_win():
    from quality_relay.policy import classify
    upcoming = movie(status='Post Production', release_date='2027-06-30', runtime=0,
                     imdb_rating_status='unknown', imdb_rating=None, imdb_votes=None,
                     vote_average=0, vote_count=0)
    decision = classify(upcoming, policy())
    assert decision.profile_id == 14
    assert 'unreleased' in decision.reasons
    assert classify(movie(status='Released', release_date='2020-01-01', imdb_rating_status='unknown'), policy()).profile_id is None
    assert classify(movie(status='Post Production', adult=True, runtime=0), policy()).profile_id == 9
    assert classify(movie(status='Post Production', genres=[{'id': 99, 'name': 'Documentary'}]), policy()).profile_id == 9
    held = policy() | {'held_tmdb_ids': [90000001]}
    assert classify(movie(status='Post Production', release_date='2027-06-30'), held).profile_id is None
    assert classify(movie(status='Canceled', release_date='2027-06-30', imdb_rating_status='unknown'), policy()).profile_id is None


def test_load_policy_validates_snapshot_and_stamps_clock_without_mutation(tmp_path):
    from quality_relay.policy import classify, load_policy
    path=tmp_path/'policy.json'
    raw=policy()
    del raw['evaluation_utc']
    path.write_text(json.dumps(raw))
    loaded=load_policy(path)
    assert loaded['evaluation_utc'].endswith('+00:00')
    before=copy.deepcopy(loaded)
    classify(movie(),loaded)
    assert loaded == before
    assert json.loads(path.read_text()) == raw
    raw['profiles']['4k']=True
    path.write_text(json.dumps(raw))
    with pytest.raises(ValueError):
        load_policy(path)


@pytest.mark.parametrize('changes',[
    {'genres':['Drama']}, {'genres':[{}]}, {'production_companies':['Disney']},
    {'credits':{'cast':['Tom Cruise'],'crew':[]}}, {'credits':'unavailable'},
    {'vote_average':float('nan')}, {'imdb_votes':float('inf')},
    {'credits':{'cast':[{'id':6968,'order':0}],'crew':[]}},
    {'production_companies':[{'id':True}]},
])
def test_malformed_metadata_is_unresolved_never_raises_or_invents_negative(changes):
    from quality_relay.policy import classify
    assert classify(movie(**changes),policy()).profile_id is None


def test_policy_validation_is_not_disabled_by_python_optimization(tmp_path):
    import subprocess,sys
    raw=policy(); raw['profiles']['4k']=True
    path=tmp_path/'invalid.json'; path.write_text(json.dumps(raw))
    proc=subprocess.run([sys.executable,'-O','-c',
        'from quality_relay.policy import load_policy; load_policy('+repr(str(path))+')'],
        cwd=ROOT,capture_output=True,text=True)
    assert proc.returncode != 0
    assert 'ValueError' in proc.stderr


def test_collisions_across_sources_do_not_turn_into_positive_membership():
    from quality_relay.policy import classify
    p=policy()
    p['sources']=[{'name':'one','complete':True,'entries':[{'title':'Same Title','year':2001,'url':'https://example.invalid/one'}]},
                  {'name':'two','complete':True,'entries':[{'title':'Same Title','year':2001,'url':'https://example.invalid/two'}]}]
    m=movie(title='Same Title',release_date='2001-02-03')
    assert classify(m,p).profile_id is None
    assert classify(m | {'vote_average':8,'vote_count':6000},p).profile_id == 14


def test_seed_still_flags_unknown_runtime_and_failed_metadata_holds():
    from quality_relay.policy import classify
    p=policy()
    assert 'unknown_runtime' in classify(movie(id=13377,runtime=None),p).reasons
    assert classify(movie(id=13377,error='HTTPError'),p).profile_id is None


def test_missing_known_director_job_is_not_definite_nonmembership():
    from quality_relay.policy import classify
    assert classify(movie(credits={'cast':[],'crew':[{'id':525}]}),policy()).profile_id is None


def test_explicit_seed_is_immutable_versioned_decision():
    from quality_relay.policy import classify
    result = classify(movie(id=13377, runtime=26), policy())
    assert result.profile_id == 14
    assert result.version == 'test-v1'
    assert 'approved_seed' in result.reasons
    with pytest.raises(AttributeError):
        result.profile_id = 9


def test_load_policy_caches_by_mtime_and_size(tmp_path):
    from quality_relay.policy import load_policy
    path = tmp_path / 'policy.json'
    data = policy()
    path.write_text(json.dumps(data))
    first = load_policy(path)
    second = load_policy(path)
    assert second is first  # cached: no re-read/revalidate on unchanged file
    assert first['evaluation_utc']  # re-stamped per call
    data['version'] = 'test-v2-longer'
    path.write_text(json.dumps(data))
    import os
    st = path.stat()
    os.utime(path, (st.st_atime, st.st_mtime + 10))
    third = load_policy(path)
    assert third is not first
    assert third['version'] == 'test-v2-longer'
