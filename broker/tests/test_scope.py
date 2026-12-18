from datetime import datetime

import pytest

from app.scope import CaseScope, Entity, ScopeError, TimeWindow, check_request


def _scope():
    return CaseScope(
        case_id="C1",
        entities=frozenset({Entity("ip", "203.0.113.42"), Entity("user", "svc-deploy")}),
        window=TimeWindow(datetime(2026, 12, 18, 14, 0), datetime(2026, 12, 18, 15, 0)),
        indices=frozenset({"aws-*"}),
    )


def test_in_scope_request_passes():
    check_request(
        _scope(),
        entity=Entity("ip", "203.0.113.42"),
        window=TimeWindow(datetime(2026, 12, 18, 14, 5), datetime(2026, 12, 18, 14, 30)),
        index_set=frozenset({"aws-*"}),
    )


def test_out_of_scope_entity_denied():
    with pytest.raises(ScopeError):
        check_request(
            _scope(),
            entity=Entity("ip", "10.0.0.1"),
            window=TimeWindow(datetime(2026, 12, 18, 14, 5), datetime(2026, 12, 18, 14, 30)),
            index_set=frozenset({"aws-*"}),
        )


def test_widened_time_window_denied():
    with pytest.raises(ScopeError):
        check_request(
            _scope(),
            entity=Entity("ip", "203.0.113.42"),
            window=TimeWindow(datetime(2026, 12, 18, 13, 0), datetime(2026, 12, 18, 14, 30)),
            index_set=frozenset({"aws-*"}),
        )


def test_out_of_scope_index_denied():
    with pytest.raises(ScopeError):
        check_request(
            _scope(),
            entity=Entity("ip", "203.0.113.42"),
            window=TimeWindow(datetime(2026, 12, 18, 14, 5), datetime(2026, 12, 18, 14, 30)),
            index_set=frozenset({"secrets-*"}),
        )
