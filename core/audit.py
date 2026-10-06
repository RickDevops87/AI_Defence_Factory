"""Tamper-evident, append-only audit events for the Phase 0 control plane.

The JSON schema describes the event record that is persisted.  The event hash is
kept as an integrity value alongside the in-memory envelope rather than added to
that closed schema.  A persisted store can keep the hash in its storage index or
calculate it again when loading the record.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from contextlib import contextmanager
from typing import Iterable

from .state_machine import GuardError


HASH_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
EVENT_TYPES = frozenset(
    {
        "session_created",
        "authorization_granted",
        "provenance_bound",
        "state_changed",
        "tool_requested",
        "tool_granted",
        "tool_denied",
        "approval_requested",
        "approval_decided",
        "artifact_created",
        "drift_detected",
        "fallback_declared",
        "human_verification_recorded",
        "session_finished",
        "execution_receipt_created",
        "execution_recovery_required",
        "supervisor_process_started",
        "supervisor_identity_verified",
        "supervisor_exit_observed",
        "supervisor_reconciliation",
        "supervisor_identity_mismatch",
        "supervisor_termination_observed",
        "supervisor_termination_requested",
        "supervisor_reconciliation_blocked",
        "supervisor_recovery_handoff",
    }
)


def _sha256(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _timestamp(value: str | None) -> str:
    if value is not None:
        if not value or "T" not in value:
            raise GuardError("occurred_at must be an RFC 3339 date-time")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise GuardError("occurred_at must be an RFC 3339 date-time") from exc
        if parsed.tzinfo is None:
            raise GuardError("occurred_at must include a timezone")
        return value
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class AuditEvent:
    """One schema-shaped event plus its derived integrity hash."""

    schema_version: str
    event_id: str
    session_id: str
    sequence: int
    occurred_at: str
    event_type: str
    actor: str
    payload_hash: str
    previous_event_hash: str | None
    approval_ref: str | None = None
    evidence_ref: str | None = None
    receipt_ref: str | None = None

    def record(self) -> dict[str, object]:
        """Return exactly the closed ``event.v1`` record, without hash metadata."""
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "session_id": self.session_id,
            "sequence": self.sequence,
            "occurred_at": self.occurred_at,
            "event_type": self.event_type,
            "actor": self.actor,
            "payload_hash": self.payload_hash,
            "previous_event_hash": self.previous_event_hash,
            "approval_ref": self.approval_ref,
            "evidence_ref": self.evidence_ref,
            "receipt_ref": self.receipt_ref,
        }

    @property
    def event_hash(self) -> str:
        return _sha256(_canonical_json(self.record()))

    @classmethod
    def from_record(cls, record: dict[str, object]) -> "AuditEvent":
        """Rehydrate a schema-shaped event without trusting persisted hashes."""
        try:
            return cls(
                schema_version=str(record["schema_version"]),
                event_id=str(record["event_id"]),
                session_id=str(record["session_id"]),
                sequence=int(record["sequence"]),
                occurred_at=str(record["occurred_at"]),
                event_type=str(record["event_type"]),
                actor=str(record["actor"]),
                payload_hash=str(record["payload_hash"]),
                previous_event_hash=record.get("previous_event_hash"),
                approval_ref=record.get("approval_ref"),
                evidence_ref=record.get("evidence_ref"),
                receipt_ref=record.get("receipt_ref"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise GuardError("persisted audit event is malformed") from exc


def _validate_event(event: AuditEvent, *, session_id: str | None = None) -> None:
    if event.schema_version != "event.v1":
        raise GuardError("unsupported audit event schema")
    if not event.event_id or not event.session_id or not event.actor:
        raise GuardError("audit event identity fields are required")
    if session_id is not None and event.session_id != session_id:
        raise GuardError("audit event session identity mismatch")
    if event.sequence < 0:
        raise GuardError("audit event sequence cannot be negative")
    if event.event_type not in EVENT_TYPES:
        raise GuardError("unknown audit event type")
    if not HASH_RE.fullmatch(event.payload_hash):
        raise GuardError("audit payload hash is invalid")
    if event.previous_event_hash is not None and not HASH_RE.fullmatch(event.previous_event_hash):
        raise GuardError("previous audit event hash is invalid")
    if event.evidence_ref is not None and not event.evidence_ref:
        raise GuardError("audit evidence reference cannot be empty")
    if event.event_type == "artifact_created" and event.evidence_ref is None:
        raise GuardError("artifact_created event requires an evidence reference")
    if event.event_type == "execution_receipt_created" and event.receipt_ref is None:
        raise GuardError("execution_receipt_created event requires a receipt reference")


def verify_chain(
    events: Iterable[AuditEvent],
    *,
    session_id: str | None = None,
    expected_tip: str | None = None,
) -> str | None:
    """Verify ordering, session binding, and every hash link.

    Returns the verified tip hash, or ``None`` for an empty chain.  A supplied
    ``expected_tip`` lets a durable store detect truncation as well as mutation.
    """
    previous: str | None = None
    expected_sequence = 0
    tip: str | None = None

    for event in events:
        _validate_event(event, session_id=session_id)
        if event.sequence != expected_sequence:
            raise GuardError("audit event sequence is not contiguous")
        if event.previous_event_hash != previous:
            raise GuardError("audit event previous hash does not match chain")
        tip = event.event_hash
        previous = tip
        expected_sequence += 1

    if expected_tip is not None:
        if not HASH_RE.fullmatch(expected_tip):
            raise GuardError("expected audit tip hash is invalid")
        if tip != expected_tip:
            raise GuardError("audit chain tip does not match committed tip")
    return tip


class AuditChain:
    """An immutable-view append-only chain for one session."""

    def __init__(self, session_id: str) -> None:
        if not session_id:
            raise GuardError("audit chain requires a session identity")
        self._session_id = session_id
        self._events: tuple[AuditEvent, ...] = ()

    @classmethod
    def from_events(cls, session_id: str, events: Iterable[AuditEvent]) -> "AuditChain":
        chain = cls(session_id)
        chain._events = tuple(events)
        chain.verify()
        return chain

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        return self._events

    @property
    def tip_hash(self) -> str | None:
        return self._events[-1].event_hash if self._events else None

    def append(
        self,
        *,
        event_id: str,
        event_type: str,
        actor: str,
        payload_hash: str,
        occurred_at: str | None = None,
        approval_ref: str | None = None,
        evidence_ref: str | None = None,
        receipt_ref: str | None = None,
    ) -> AuditEvent:
        """Append one event after validating it; existing events are never changed."""
        if any(existing.event_id == event_id for existing in self._events):
            raise GuardError("audit event identity has already been used")
        event = AuditEvent(
            schema_version="event.v1",
            event_id=event_id,
            session_id=self._session_id,
            sequence=len(self._events),
            occurred_at=_timestamp(occurred_at),
            event_type=event_type,
            actor=actor,
            payload_hash=payload_hash,
            previous_event_hash=self.tip_hash,
            approval_ref=approval_ref,
            evidence_ref=evidence_ref,
            receipt_ref=receipt_ref,
        )
        _validate_event(event, session_id=self._session_id)
        self._events = (*self._events, event)
        return event

    @contextmanager
    def transaction(self):
        """Rollback appended events if a multi-record commit fails."""
        original = self._events
        try:
            yield
        except Exception:
            self._events = original
            raise

    def verify(self, *, expected_tip: str | None = None) -> str | None:
        return verify_chain(
            self._events,
            session_id=self._session_id,
            expected_tip=expected_tip,
        )

    def synchronize(self, authoritative: "AuditChain") -> None:
        """Extend a local mirror only from a verified, compatible durable chain."""
        authoritative.verify()
        self.verify()
        if self.session_id != authoritative.session_id or authoritative.events[:len(self.events)] != self.events:
            raise GuardError("audit mirror conflicts with durable chain")
        self._events = authoritative.events
