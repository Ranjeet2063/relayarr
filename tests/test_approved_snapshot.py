"""Approved fixed-list policy must not age out ordinary requests."""
from test_policy import movie, policy


def fixed_policy():
    data = policy()
    data.update(curated_source_policy="approved_snapshot", source_snapshot_approval={"approved_by": "unit-test-user", "approved_at_utc": "2026-10-24T00:00:00+00:00"}, evaluation_utc="2027-10-24T00:00:00+00:00")
    return data


def test_explicitly_approved_fixed_snapshot_can_classify_after_seven_days():
    from quality_relay.policy import classify
    decision = classify(movie(), fixed_policy())
    assert decision.profile_id == 9

def test_empty_approval_does_not_disable_source_freshness():
    from quality_relay.policy import classify
    data = fixed_policy()
    data['source_snapshot_approval'] = {}
    assert classify(movie(), data).profile_id is None

def test_loading_unknown_or_unapproved_source_mode_fails_closed(tmp_path):
    import json
    import pytest
    from quality_relay.policy import load_policy
    for mode, approval in [('invalid-mode', None), ('approved_snapshot', {}), ('approved_snapshot', {'approved_by': 'user', 'approved_at_utc': 'bad'})]:
        data = fixed_policy()
        data['curated_source_policy'] = mode
        data['source_snapshot_approval'] = approval
        path = tmp_path / 'policy.json'
        path.write_text(json.dumps(data))
        with pytest.raises(ValueError):
            load_policy(path)


