from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core.authorization import Worker
from core.audit import AuditChain
from core.evidence import (
    ApprovalRecord,
    EvidenceStore,
    ProvenanceBinding,
    ToolBinding,
    content_hash,
    validate_lineage,
)
from core.state_machine import GuardError


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
HASH_A = "sha256:" + "a" * 64
HASH_B = "sha256:" + "b" * 64


def identities():
    worker = Worker("worker-1", "session-1", "env-1", "scanner", HASH_A)
    tool = ToolBinding("scanner", "1.2.3", HASH_B)
    provenance = ProvenanceBinding("manifest-1", "session-1", HASH_A)
    approval = ApprovalRecord(
        "approval-1",
        "session-1",
        "approved",
        frozenset({"target-1"}),
        NOW + timedelta(hours=1),
    )
    chain = AuditChain("session-1")
    store = EvidenceStore(
        session_id="session-1",
        target_id="target-1",
        target_revision="commit-abc",
        provenance=provenance,
        tools=(tool,),
        audit_chain=chain,
        now=NOW,
    )
    return store, worker, tool, approval


def create_artifact(store, worker, tool, *, evidence_id="evidence-1", parents=(), approval=None):
    return store.create(
        evidence_id=evidence_id,
        kind="scanner_report",
        status="unreviewed",
        source="scanner/stdout.json",
        content=b"stable scanner report",
        worker=worker,
        tool=tool,
        approval=approval,
        parent_artifact_refs=parents,
    )


def test_evidence_has_complete_custody_chain_and_verifies():
    store, worker, tool, approval = identities()
    artifact = create_artifact(store, worker, tool, approval=approval)

    assert artifact.session_id == "session-1"
    assert artifact.worker_id == worker.worker_id
    assert artifact.tool_id == tool.tool_id
    assert artifact.tool_version == tool.version
    assert artifact.target_revision == "commit-abc"
    assert artifact.provenance_ref == "manifest-1"
    assert artifact.approval_ref == approval.approval_id
    assert artifact.content_hash == content_hash(b"stable scanner report")
    assert artifact.audit_event_ref == "artifact-created:evidence-1"
    assert store.verify() == artifact.audit_event_hash


def test_evidence_hash_mismatch_is_rejected_before_audit_append():
    store, worker, tool, _ = identities()
    with pytest.raises(GuardError):
        store.create(
            evidence_id="evidence-1",
            kind="scanner_report",
            status="unreviewed",
            source="scanner/stdout.json",
            content=b"actual",
            declared_content_hash=content_hash(b"different"),
            worker=worker,
            tool=tool,
        )
    assert store.audit_chain.events == ()


def test_artifact_swapped_after_creation_is_detected():
    store, worker, tool, _ = identities()
    create_artifact(store, worker, tool)
    store._blobs["evidence-1"] = b"swapped after creation"

    with pytest.raises(GuardError, match="content hash mismatch"):
        store.verify()


def test_evidence_metadata_tampering_is_detected_by_record_hash():
    store, worker, tool, _ = identities()
    artifact = create_artifact(store, worker, tool)
    store._artifacts[artifact.evidence_id] = replace(artifact, status="confirmed")

    with pytest.raises(GuardError, match="record hash mismatch"):
        store.verify()


def test_wrong_session_evidence_is_rejected():
    store, worker, tool, _ = identities()
    artifact = create_artifact(store, worker, tool)
    store._artifacts[artifact.evidence_id] = replace(artifact, session_id="session-2")

    with pytest.raises(GuardError, match="another session"):
        store.verify()


def test_stale_approval_cannot_be_attached_to_evidence():
    store, worker, tool, approval = identities()
    stale = replace(approval, expires_at=NOW - timedelta(seconds=1))

    with pytest.raises(GuardError, match="stale"):
        create_artifact(store, worker, tool, approval=stale)


def test_approval_expiry_is_checked_again_at_verification_time():
    store, worker, tool, approval = identities()
    create_artifact(store, worker, tool, approval=approval)
    store._clock = lambda: NOW + timedelta(hours=2)

    with pytest.raises(GuardError, match="stale"):
        store.verify()


def test_evidence_created_by_unauthorized_worker_is_rejected():
    store, worker, tool, _ = identities()
    wrong_worker = replace(worker, session_id="session-2")

    with pytest.raises(GuardError, match="unauthorized worker"):
        create_artifact(store, wrong_worker, tool)


def test_artifact_lineage_cycle_is_rejected():
    store, worker, tool, _ = identities()
    first = create_artifact(store, worker, tool, evidence_id="evidence-1")
    second = create_artifact(store, worker, tool, evidence_id="evidence-2", parents=(first.evidence_id,))
    cyclic_first = replace(first, parent_artifact_refs=(second.evidence_id,))

    with pytest.raises(GuardError, match="cycle"):
        validate_lineage((cyclic_first, second))


def test_missing_parent_artifact_is_rejected():
    store, worker, tool, _ = identities()
    with pytest.raises(GuardError, match="parent artifact"):
        create_artifact(store, worker, tool, parents=("missing-parent",))


def test_audit_event_referencing_missing_evidence_is_rejected():
    store, worker, tool, _ = identities()
    create_artifact(store, worker, tool)
    store.audit_chain.append(
        event_id="artifact-created:missing",
        event_type="artifact_created",
        actor=worker.worker_id,
        payload_hash=HASH_A,
        evidence_ref="missing-evidence",
    )

    with pytest.raises(GuardError, match="missing evidence"):
        store.verify()


def test_evidence_reference_to_another_sessions_audit_event_is_rejected():
    store, worker, tool, _ = identities()
    artifact = create_artifact(store, worker, tool)
    other_chain = AuditChain("session-2")
    other_event = other_chain.append(
        event_id="artifact-created:other",
        event_type="artifact_created",
        actor="worker-2",
        payload_hash=artifact.content_hash,
        evidence_ref=artifact.evidence_id,
    )
    forged = replace(
        artifact,
        audit_event_ref=other_event.event_id,
        audit_event_hash=other_event.event_hash,
    )
    store._artifacts[artifact.evidence_id] = replace(
        forged,
        record_hash=forged.calculate_record_hash(),
    )

    with pytest.raises(GuardError, match="audit event does not exist"):
        store.verify()
