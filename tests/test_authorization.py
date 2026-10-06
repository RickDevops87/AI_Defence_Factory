from datetime import datetime, timedelta, timezone

import pytest

from core.authorization import Grant, Lease, Worker, authorize_tool_call
from core.state_machine import GuardError


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def identities():
    worker = Worker("w1", "s1", "env1", "scanner", "sha256:" + "a" * 64)
    lease = Lease("l1", "s1", "w1", NOW + timedelta(minutes=5))
    grant = Grant(
        "g1", "s1", "w1", "semgrep", frozenset({"repo:/target"}),
        "sha256:" + "b" * 64, NOW + timedelta(minutes=5),
        approval_ref="approval-1", provenance_hash="sha256:" + "c" * 64,
    )
    return worker, lease, grant


def call(worker, lease, grant, **overrides):
    values = {
        "session_id": "s1", "tool_id": "semgrep", "scope": {"repo:/target"},
        "arguments_hash": "sha256:" + "b" * 64,
        "provenance_hash": "sha256:" + "c" * 64, "now": NOW,
    }
    values.update(overrides)
    authorize_tool_call(worker, lease, grant, **values)


def test_valid_exact_grant_is_allowed():
    call(*identities())


@pytest.mark.parametrize("overrides", [
    {"session_id": "other"},
    {"tool_id": "gitleaks"},
    {"arguments_hash": "sha256:" + "d" * 64},
    {"provenance_hash": "sha256:" + "e" * 64},
    {"scope": {"repo:/target", "host:/etc"}},
])
def test_identity_tool_arguments_scope_and_provenance_mismatch_fail(overrides):
    with pytest.raises(GuardError):
        call(*identities(), **overrides)


def test_wrong_worker_fails():
    worker, lease, grant = identities()
    with pytest.raises(GuardError):
        call(Worker("w2", "s1", "env2", "scanner", worker.identity_hash), lease, grant)


def test_expired_lease_and_grant_fail():
    worker, lease, grant = identities()
    with pytest.raises(GuardError):
        call(worker, Lease(lease.lease_id, lease.session_id, lease.worker_id, NOW - timedelta(seconds=1)), grant)
    with pytest.raises(GuardError):
        call(worker, lease, Grant(**{**grant.__dict__, "expires_at": NOW - timedelta(seconds=1)}))


def test_revoked_and_replayed_grants_fail():
    worker, lease, grant = identities()
    with pytest.raises(GuardError):
        call(worker, lease, Grant(**{**grant.__dict__, "revoked": True}))
    with pytest.raises(GuardError):
        call(worker, lease, Grant(**{**grant.__dict__, "consumed": True}))
