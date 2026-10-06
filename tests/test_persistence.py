from datetime import datetime, timedelta, timezone
import json

import pytest

from core.persistence import SQLiteControlPlane, provenance_hash
from core.state_machine import GuardError, SessionFacts, SessionState


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
VALID_FACTS = SessionFacts(True, True, True, True, True, True, True)


def records():
    session = {
        "schema_version": "session.v1",
        "session_id": "abcdefghijklmnop",
        "status": "created",
        "created_at": NOW.isoformat(),
        "updated_at": NOW.isoformat(),
        "target": {
            "target_id": "target-1",
            "repository": "/authorized/repository",
            "revision": "commit-abc",
            "scope": ["repo:/authorized/repository"],
            "authorization_ref": "approval-1",
        },
        "provenance_ref": "manifest-1",
        "authorization_ref": "approval-1",
        "policy_ref": "policy-1",
        "workspace_ref": None,
        "terminal_reason": None,
    }
    provenance = {
        "schema_version": "provenance.v1",
        "manifest_id": "manifest-1",
        "session_id": session["session_id"],
        "agent_role_id": "scanner",
        "base_model_id": "none",
        "provider": "local",
        "system_policy_hash": "sha256:" + "a" * 64,
        "doctrine_version": "phase-0",
        "skill_set_hash": "sha256:" + "b" * 64,
        "tool_manifest_hash": "sha256:" + "c" * 64,
        "memory_context_source_set": [],
        "session_parent": None,
        "lineage": ["root"],
        "operator_authorization": {
            "operator_id": "rick",
            "scope": ["target-1"],
            "issued_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "approval_ref": "approval-1",
        },
        "baseline_manifest_hash": None,
        "canonical_hash": "",
        "signature": None,
    }
    provenance["canonical_hash"] = provenance_hash(provenance)
    policy = {
        "schema_version": "policy.v1",
        "policy_id": "policy-1",
        "version": "1",
        "target_id": "target-1",
        "allowed_tools": ["fixture-scanner"],
        "allowed_scopes": ["repo:/authorized/repository"],
        "network": "none",
        "credential_access": "denied",
        "retention_days": 30,
        "notes": "deterministic phase 0 policy",
    }
    approval = {
        "schema_version": "approval.v1",
        "approval_id": "approval-1",
        "session_id": session["session_id"],
        "requested_action": "state_change",
        "scope": ["target-1"],
        "status": "approved",
        "requested_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(hours=1)).isoformat(),
        "operator_id": "rick",
        "decision_reason": "authorized local Phase 0 test",
    }
    return session, provenance, policy, approval


def test_control_plane_persists_and_rehydrates_an_integrity_checked_session(tmp_path):
    path = tmp_path / "control-plane.sqlite"
    session, provenance, policy, approval = records()
    store = SQLiteControlPlane(path)
    store.create_session(
        session=session,
        provenance=provenance,
        policy=policy,
        approval=approval,
        actor="rick",
    )
    store.close()

    reopened = SQLiteControlPlane(path)
    assert reopened.load_session(session["session_id"])["status"] == "created"
    assert reopened.load_policy("policy-1")["target_id"] == "target-1"
    assert reopened.load_provenance("manifest-1")["session_id"] == session["session_id"]
    assert reopened.load_approval("approval-1")["status"] == "approved"
    chain = reopened.audit_chain(session["session_id"])
    assert len(chain.events) == 1
    assert chain.events[0].event_type == "session_created"
    reopened.close()


def test_tampered_persisted_session_record_is_rejected(tmp_path):
    session, provenance, policy, approval = records()
    store = SQLiteControlPlane(tmp_path / "control.sqlite")
    store.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor="rick")
    store.connection.execute(
        "UPDATE sessions SET record_json = ? WHERE session_id = ?",
        (json.dumps({**session, "status": "running"}), session["session_id"]),
    )
    store.connection.commit()

    with pytest.raises(GuardError, match="record hash mismatch"):
        store.load_session(session["session_id"])


def test_tampered_persisted_audit_record_is_rejected(tmp_path):
    session, provenance, policy, approval = records()
    store = SQLiteControlPlane(tmp_path / "control.sqlite")
    store.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor="rick")
    row = store.connection.execute("SELECT record_json FROM audit_events").fetchone()
    event = json.loads(row[0])
    event["actor"] = "tampered"
    store.connection.execute("UPDATE audit_events SET record_json = ?", (json.dumps(event),))
    store.connection.commit()

    with pytest.raises(GuardError, match="audit event hash mismatch"):
        store.audit_chain(session["session_id"])


def test_tampered_persisted_policy_is_rejected(tmp_path):
    session, provenance, policy, approval = records()
    store = SQLiteControlPlane(tmp_path / "control.sqlite")
    store.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor="rick")
    store.connection.execute(
        "UPDATE policies SET record_json = ? WHERE policy_id = ?",
        (json.dumps({**policy, "network": "unrestricted"}), "policy-1"),
    )
    store.connection.commit()

    with pytest.raises(GuardError, match="policy record hash mismatch"):
        store.load_policy("policy-1")


def test_session_transition_is_durable_and_appends_an_audit_event(tmp_path):
    session, provenance, policy, approval = records()
    store = SQLiteControlPlane(tmp_path / "control.sqlite")
    store.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor="rick")

    authorized = store.transition_session(session["session_id"], "authorize", VALID_FACTS, actor="rick")
    running = store.transition_session(session["session_id"], "start", VALID_FACTS, actor="supervisor")

    assert authorized is SessionState.AUTHORIZED
    assert running is SessionState.RUNNING
    assert store.load_session(session["session_id"])["status"] == "running"
    assert [event.event_type for event in store.audit_chain(session["session_id"]).events] == [
        "session_created", "state_changed", "state_changed"
    ]


def test_invalid_initial_cross_references_leave_no_partial_session(tmp_path):
    session, provenance, policy, approval = records()
    policy = {**policy, "target_id": "other-target"}
    store = SQLiteControlPlane(tmp_path / "control.sqlite")

    with pytest.raises(GuardError, match="policy target"):
        store.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor="rick")
    assert store.connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_missing_transition_facts_fail_closed_in_persistent_control_plane(tmp_path):
    session, provenance, policy, approval = records()
    store = SQLiteControlPlane(tmp_path / "control.sqlite")
    store.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor="rick")

    with pytest.raises(GuardError, match="verified session facts"):
        store.transition_session(session["session_id"], "authorize", None, actor="rick")


def running_store(path):
    session, provenance, policy, approval = records()
    store = SQLiteControlPlane(path)
    store.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor="rick")
    store.transition_session(session["session_id"], "authorize", VALID_FACTS, actor="rick")
    store.transition_session(session["session_id"], "start", VALID_FACTS, actor="supervisor")
    return store, session


def test_interrupted_running_execution_is_recovered_without_inheriting_authority(tmp_path):
    store, session = running_store(tmp_path / "control.sqlite")
    store.begin_execution(
        run_id="run-1",
        session_id=session["session_id"],
        target_revision="commit-abc",
        manifest_hash="sha256:" + "d" * 64,
        capability_grant_id="grant-1",
        lease_id="lease-1",
    )
    store.mark_execution_started("run-1")
    store.close()

    reopened = SQLiteControlPlane(tmp_path / "control.sqlite")
    assert reopened.recover_incomplete() == ["run-1"]
    execution = reopened.load_execution("run-1")
    assert execution["status"] == "recovery_required"
    with pytest.raises(GuardError, match="prepared state"):
        reopened.mark_execution_started("run-1")
    assert reopened.audit_chain(session["session_id"]).events[-1].event_type == "execution_recovery_required"


def test_commit_pending_execution_is_recovered_and_not_marked_complete(tmp_path):
    store, session = running_store(tmp_path / "control.sqlite")
    store.begin_execution(
        run_id="run-commit",
        session_id=session["session_id"],
        target_revision="commit-abc",
        manifest_hash="sha256:" + "d" * 64,
        capability_grant_id="grant-1",
        lease_id="lease-1",
    )
    store.mark_execution_started("run-commit")
    store.mark_execution_commit_pending("run-commit")
    assert store.recover_incomplete() == ["run-commit"]
    assert store.load_execution("run-commit")["status"] == "recovery_required"


def test_execution_completion_is_single_use_and_preserves_evidence_ids(tmp_path):
    store, session = running_store(tmp_path / "control.sqlite")
    store.begin_execution(
        run_id="run-complete",
        session_id=session["session_id"],
        target_revision="commit-abc",
        manifest_hash="sha256:" + "d" * 64,
        capability_grant_id="grant-1",
        lease_id="lease-1",
    )
    store.mark_execution_started("run-complete")
    store.complete_execution("run-complete", receipt_id="receipt-1", evidence_ids=["evidence-1"])
    assert store.load_execution("run-complete")["evidence_ids"] == ["evidence-1"]
    with pytest.raises(GuardError, match="cannot complete"):
        store.complete_execution("run-complete", receipt_id="receipt-2", evidence_ids=["evidence-2"])


def test_execution_transaction_rolls_back_on_injected_crash(tmp_path):
    store, session = running_store(tmp_path / "control.sqlite")
    with pytest.raises(KeyboardInterrupt):
        with store.transaction() as connection:
            connection.execute(
                "INSERT INTO execution_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("crashed", session["session_id"], "commit-abc", "sha256:" + "d" * 64, "grant", "lease", "running", None, NOW.isoformat(), None, "[]", None),
            )
            raise KeyboardInterrupt()
    assert store.connection.execute("SELECT 1 FROM execution_runs WHERE run_id = 'crashed'").fetchone() is None
