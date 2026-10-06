"""Evidence objects and artifact custody checks for the Phase 0 control plane."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from contextlib import contextmanager
import json
from typing import Callable, Iterable

from .authorization import Worker
from .audit import AuditChain, AuditEvent, HASH_RE
from .state_machine import GuardError


EVIDENCE_KINDS = frozenset(
    {
        "scanner_report",
        "validation_test",
        "reproduction_log",
        "patch",
        "test_result",
        "verification_package",
        "audit_export",
    }
)
EVIDENCE_STATUSES = frozenset(
    {"confirmed", "disproved", "inconclusive", "blocked", "failed", "unreviewed"}
)


def content_hash(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _check_timestamp(value: str) -> None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise GuardError("evidence created_at must be an RFC 3339 date-time") from exc
    if parsed.tzinfo is None:
        raise GuardError("evidence created_at must include a timezone")


@dataclass(frozen=True)
class ToolBinding:
    """The exact tool identity accepted by the control plane."""

    tool_id: str
    version: str
    manifest_hash: str

    def __post_init__(self) -> None:
        if not self.tool_id or not self.version or not HASH_RE.fullmatch(self.manifest_hash):
            raise GuardError("tool binding identity is invalid")


@dataclass(frozen=True)
class ProvenanceBinding:
    manifest_id: str
    session_id: str
    canonical_hash: str


@dataclass(frozen=True)
class ApprovalRecord:
    approval_id: str
    session_id: str
    status: str
    scope: frozenset[str]
    expires_at: datetime


@dataclass(frozen=True)
class EvidenceArtifact:
    """A schema-shaped artifact with complete custody references."""

    schema_version: str
    evidence_id: str
    session_id: str
    kind: str
    status: str
    content_hash: str
    source: str
    created_at: str
    target_id: str
    target_revision: str
    worker_id: str
    tool_id: str
    tool_version: str
    tool_manifest_hash: str
    provenance_ref: str
    provenance_hash: str
    approval_ref: str | None
    parent_artifact_refs: tuple[str, ...]
    record_hash: str
    audit_event_ref: str
    audit_event_hash: str
    environment_identity: str | None = None
    human_verifier_id: str | None = None
    limitations: tuple[str, ...] = ()

    def record_payload(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "evidence_id": self.evidence_id,
            "session_id": self.session_id,
            "kind": self.kind,
            "status": self.status,
            "content_hash": self.content_hash,
            "source": self.source,
            "created_at": self.created_at,
            "target_id": self.target_id,
            "target_revision": self.target_revision,
            "worker_id": self.worker_id,
            "tool_id": self.tool_id,
            "tool_version": self.tool_version,
            "tool_manifest_hash": self.tool_manifest_hash,
            "provenance_ref": self.provenance_ref,
            "provenance_hash": self.provenance_hash,
            "approval_ref": self.approval_ref,
            "parent_artifact_refs": list(self.parent_artifact_refs),
            "audit_event_ref": self.audit_event_ref,
            "environment_identity": self.environment_identity,
            "human_verifier_id": self.human_verifier_id,
            "limitations": list(self.limitations),
        }

    def calculate_record_hash(self) -> str:
        return content_hash(
            json.dumps(
                self.record_payload(),
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )

    def record(self) -> dict[str, object]:
        return {
            **self.record_payload(),
            "record_hash": self.record_hash,
            "audit_event_hash": self.audit_event_hash,
        }


def validate_lineage(artifacts: Iterable[EvidenceArtifact]) -> None:
    """Require existing parents, matching sessions, and an acyclic graph."""
    by_id: dict[str, EvidenceArtifact] = {}
    for artifact in artifacts:
        if artifact.evidence_id in by_id:
            raise GuardError("duplicate evidence identity")
        by_id[artifact.evidence_id] = artifact

    for artifact in by_id.values():
        for parent_id in artifact.parent_artifact_refs:
            parent = by_id.get(parent_id)
            if parent is None:
                raise GuardError("evidence parent artifact does not exist")
            if parent.session_id != artifact.session_id:
                raise GuardError("evidence lineage crosses session boundary")

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(evidence_id: str) -> None:
        if evidence_id in visiting:
            raise GuardError("evidence artifact lineage contains a cycle")
        if evidence_id in visited:
            return
        visiting.add(evidence_id)
        for parent_id in by_id[evidence_id].parent_artifact_refs:
            visit(parent_id)
        visiting.remove(evidence_id)
        visited.add(evidence_id)

    for evidence_id in by_id:
        visit(evidence_id)


class EvidenceStore:
    """Session-bound artifact store with audit and lineage verification."""

    def __init__(
        self,
        *,
        session_id: str,
        target_id: str,
        target_revision: str,
        provenance: ProvenanceBinding,
        tools: Iterable[ToolBinding],
        audit_chain: AuditChain,
        now: datetime | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not session_id or not target_id or not target_revision:
            raise GuardError("evidence store requires session target identity")
        if provenance.session_id != session_id:
            raise GuardError("provenance manifest belongs to another session")
        if audit_chain.session_id != session_id:
            raise GuardError("audit chain belongs to another session")
        if not HASH_RE.fullmatch(provenance.canonical_hash):
            raise GuardError("provenance manifest hash is invalid")
        self.session_id = session_id
        self.target_id = target_id
        self.target_revision = target_revision
        self.provenance = provenance
        self.audit_chain = audit_chain
        if now is not None and clock is not None:
            raise GuardError("provide either a fixed test time or a live evidence clock")
        self._clock = (lambda: now) if now is not None else (clock or (lambda: datetime.now(timezone.utc)))
        self._tools = {tool.tool_id: tool for tool in tools}
        self._workers: dict[str, Worker] = {}
        self._approvals: dict[str, ApprovalRecord] = {}
        self._artifacts: dict[str, EvidenceArtifact] = {}
        self._blobs: dict[str, bytes] = {}

    @property
    def now(self) -> datetime:
        return self._clock()

    @property
    def artifacts(self) -> tuple[EvidenceArtifact, ...]:
        return tuple(self._artifacts.values())

    def validate_tool(self, tool: ToolBinding) -> None:
        """Require an exact registered tool identity before execution."""
        if self._tools.get(tool.tool_id) != tool:
            raise GuardError("evidence tool identity is not registered")

    @contextmanager
    def atomic(self):
        """Commit artifacts and their audit events as one in-memory unit."""
        artifacts = self._artifacts.copy()
        blobs = self._blobs.copy()
        workers = self._workers.copy()
        approvals = self._approvals.copy()
        with self.audit_chain.transaction():
            try:
                yield
            except Exception:
                self._artifacts = artifacts
                self._blobs = blobs
                self._workers = workers
                self._approvals = approvals
                raise

    def create(
        self,
        *,
        evidence_id: str,
        kind: str,
        status: str,
        source: str,
        content: bytes,
        worker: Worker,
        tool: ToolBinding,
        approval: ApprovalRecord | None = None,
        parent_artifact_refs: Iterable[str] = (),
        environment_identity: str | None = None,
        limitations: Iterable[str] = (),
        created_at: str | None = None,
        declared_content_hash: str | None = None,
    ) -> EvidenceArtifact:
        if evidence_id in self._artifacts:
            raise GuardError("evidence identity has already been used")
        if not evidence_id or kind not in EVIDENCE_KINDS or status not in EVIDENCE_STATUSES or not source:
            raise GuardError("evidence metadata is invalid")
        if not worker.active or worker.session_id != self.session_id:
            raise GuardError("evidence created by an unauthorized worker")
        self.validate_tool(tool)
        if approval is not None:
            self._validate_approval(approval)
        actual_hash = content_hash(content)
        if declared_content_hash is not None and declared_content_hash != actual_hash:
            raise GuardError("evidence content hash does not match content")
        timestamp = created_at or self.now.isoformat()
        _check_timestamp(timestamp)
        parents = tuple(parent_artifact_refs)
        for parent_id in parents:
            if parent_id not in self._artifacts:
                raise GuardError("evidence parent artifact does not exist")

        candidate = EvidenceArtifact(
            schema_version="evidence.v1",
            evidence_id=evidence_id,
            session_id=self.session_id,
            kind=kind,
            status=status,
            content_hash=actual_hash,
            source=source,
            created_at=timestamp,
            target_id=self.target_id,
            target_revision=self.target_revision,
            worker_id=worker.worker_id,
            tool_id=tool.tool_id,
            tool_version=tool.version,
            tool_manifest_hash=tool.manifest_hash,
            provenance_ref=self.provenance.manifest_id,
            provenance_hash=self.provenance.canonical_hash,
            approval_ref=approval.approval_id if approval else None,
            parent_artifact_refs=parents,
            record_hash="sha256:" + "0" * 64,
            audit_event_ref=f"artifact-created:{evidence_id}",
            audit_event_hash="sha256:" + "0" * 64,
            environment_identity=environment_identity,
            limitations=tuple(limitations),
        )
        candidate = EvidenceArtifact(
            **{
                **candidate.__dict__,
                "record_hash": candidate.calculate_record_hash(),
            }
        )
        validate_lineage((*self.artifacts, candidate))

        event = self.audit_chain.append(
            event_id=candidate.audit_event_ref,
            event_type="artifact_created",
            actor=worker.worker_id,
            payload_hash=candidate.record_hash,
            approval_ref=candidate.approval_ref,
            evidence_ref=evidence_id,
            occurred_at=timestamp,
        )
        artifact = EvidenceArtifact(
            **{
                **candidate.__dict__,
                "audit_event_hash": event.event_hash,
            }
        )
        self._workers[worker.worker_id] = worker
        if approval is not None:
            self._approvals[approval.approval_id] = approval
        self._artifacts[evidence_id] = artifact
        self._blobs[evidence_id] = bytes(content)
        return artifact

    def verify_content(self, evidence_id: str, observed_content: bytes | None = None) -> None:
        artifact = self._artifacts.get(evidence_id)
        if artifact is None:
            raise GuardError("evidence artifact does not exist")
        content = self._blobs[evidence_id] if observed_content is None else observed_content
        if content_hash(content) != artifact.content_hash:
            raise GuardError("evidence artifact content hash mismatch")

    def verify(self, *, expected_tip: str | None = None) -> str | None:
        validate_lineage(self.artifacts)
        for artifact in self.artifacts:
            self._validate_artifact_binding(artifact)
            self.verify_content(artifact.evidence_id)
        for event in self.audit_chain.events:
            if event.evidence_ref is not None and event.evidence_ref not in self._artifacts:
                raise GuardError("audit event references missing evidence")
        return self.audit_chain.verify(expected_tip=expected_tip)

    def _validate_approval(self, approval: ApprovalRecord) -> None:
        if approval.session_id != self.session_id:
            raise GuardError("approval belongs to another session")
        if approval.status != "approved" or approval.expires_at <= self.now:
            raise GuardError("approval is stale or not approved")
        if not ({"*", self.target_id, f"target:{self.target_id}"} & approval.scope):
            raise GuardError("approval scope does not cover the target")

    def _validate_artifact_binding(self, artifact: EvidenceArtifact) -> None:
        if artifact.schema_version != "evidence.v1":
            raise GuardError("unsupported evidence schema")
        if artifact.session_id != self.session_id:
            raise GuardError("evidence belongs to another session")
        if artifact.target_id != self.target_id or artifact.target_revision != self.target_revision:
            raise GuardError("evidence target identity does not match session")
        if artifact.provenance_ref != self.provenance.manifest_id or artifact.provenance_hash != self.provenance.canonical_hash:
            raise GuardError("evidence provenance does not match session")
        if artifact.record_hash != artifact.calculate_record_hash():
            raise GuardError("evidence record hash mismatch")
        worker = self._workers.get(artifact.worker_id)
        if worker is None or not worker.active or worker.session_id != self.session_id:
            raise GuardError("evidence worker is unauthorized")
        tool = self._tools.get(artifact.tool_id)
        if tool is None or tool.version != artifact.tool_version or tool.manifest_hash != artifact.tool_manifest_hash:
            raise GuardError("evidence tool identity does not match registered tool")
        if artifact.approval_ref is not None:
            approval = self._approvals.get(artifact.approval_ref)
            if approval is None:
                raise GuardError("evidence approval reference does not exist")
            self._validate_approval(approval)
        event = next((item for item in self.audit_chain.events if item.event_id == artifact.audit_event_ref), None)
        if event is None:
            raise GuardError("evidence audit event does not exist")
        if event.session_id != self.session_id or event.event_type != "artifact_created":
            raise GuardError("evidence audit event has the wrong session or type")
        if event.evidence_ref != artifact.evidence_id or event.event_hash != artifact.audit_event_hash:
            raise GuardError("evidence audit event binding is invalid")
        if event.payload_hash != artifact.record_hash or event.actor != artifact.worker_id:
            raise GuardError("evidence audit event does not bind content or worker")
        if event.approval_ref != artifact.approval_ref:
            raise GuardError("evidence audit event does not bind approval")
