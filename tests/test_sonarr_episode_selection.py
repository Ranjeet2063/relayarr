"""Pin selection behavior shared by new- and existing-series acquisition."""
from datetime import datetime, timezone

import pytest

from quality_relay import sonarr


def episode(identity, **changes):
    return dict(id=identity, seasonNumber=2, monitored=True, hasFile=False,
                episodeFileId=0, airDateUtc='2020-01-01T00:00:00Z', **changes)


def selector():
    select = getattr(sonarr, '_eligible_episode_ids', None)
    assert callable(select), 'The two acquisition paths must share an episode selector'
    return select


def test_selector_preserves_backend_order_without_mutating_records():
    rows = [episode(9), episode(3), episode(7)]
    original = [dict(row) for row in rows]
    assert selector()(rows, (2,), set()) == [9, 3, 7]
    assert rows == original


@pytest.mark.parametrize('changes,queued', [
    ({'seasonNumber':1}, set()),
    ({'monitored':False}, set()),
    ({'hasFile':True}, set()),
    ({'episodeFileId':10}, set()),
    ({}, {8}),
])
def test_excluded_episodes_do_not_require_an_air_date(changes, queued):
    row = episode(8)
    row.update(changes)
    row.pop('airDateUtc')
    assert selector()([row], (2,), queued) == []


@pytest.mark.parametrize('date', [False, 0, [], {}, '2020-01-01T00:00:00'])
def test_eligible_episode_requires_a_timezone_aware_air_date(date):
    row = episode(8)
    row['airDateUtc'] = date
    with pytest.raises(sonarr.Rejected) as exc:
        selector()([row], (2,), set())
    assert exc.value.code == 503


@pytest.mark.parametrize('missing', [False, True])
def test_undated_episode_does_not_block_aired_targets(missing):
    rows = [episode(98145), episode(98146), episode(98147), episode(98148)]
    rows[2]['airDateUtc'] = None
    if missing:
        rows[2].pop('airDateUtc')
    rows[3]['airDateUtc'] = '2099-01-01T00:00:00Z'
    original = [dict(row) for row in rows]
    assert selector()(rows, (2,), set()) == [98145, 98146]
    assert rows == original


@pytest.mark.parametrize('missing', [False, True])
def test_all_undated_episodes_are_ineligible(missing):
    rows = [episode(8), episode(9)]
    for row in rows:
        row['airDateUtc'] = None
        if missing:
            row.pop('airDateUtc')
    assert selector()(rows, (2,), set()) == []


@pytest.mark.parametrize('date', ['', 'not-a-date', '2026-13-40T00:00:00Z'])
def test_malformed_non_null_air_dates_still_reject(date):
    row = episode(8)
    row['airDateUtc'] = date
    with pytest.raises(ValueError):
        selector()([row], (2,), set())


def test_future_air_date_is_not_selected():
    row = episode(8)
    row['airDateUtc'] = '2099-01-01T00:00:00Z'
    assert selector()([row], (2,), set()) == []


def test_clock_is_sampled_per_eligible_episode_not_frozen_once(monkeypatch):
    moments = iter([datetime(2020, 1, 1, tzinfo=timezone.utc),
                    datetime(2020, 1, 2, tzinfo=timezone.utc)])

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return next(moments)

    monkeypatch.setattr(sonarr, 'datetime', Clock)
    rows = [episode(9), episode(3)]
    for row in rows:
        row['airDateUtc'] = '2020-01-01T12:00:00Z'
    assert selector()(rows, (2,), set()) == [3]
