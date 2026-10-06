"""Tamper-evident execution receipts for bounded tool runs."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from typing import Iterable

from .audit import AuditChain, HASH_RE
from .state_machine import GuardError


EXIT_STATES = frozenset({"completed", "failed", "timed_out", "start_failed"})


def _canonical_hash(value: object) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _check_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise GuardError("execution receipt timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise GuardError("execution receipt timestamp requires a timezone")
    return parsed


@dataclass(frozen=True)
class ExecutionReceipt:
    """The single structured claim of what a scanner execution did."""

    schema_version: str
    receipt_id: str
    session_id: str
    run_id: str
    manifest_hash: str
    executable_hash: str
    capability_grant_id: str
    lease_id: str
    target_id: str
    target_revision: str
    launcher_id: str
    launcher_version: str
    launcher_hash: str
    execution_mode: str
    seccomp_profile_hash: str | None
    seccomp_mode: int | None
    network_isolation_enforced: bool
    argv_hash: str
    launched_argv_hash: str
    env_hash: str
    started_at: str
    finished_at: str
    exit_state: str
    exit_code: int | None
    timed_out: bool
    evidence_ids: tuple[str, ...]
    receipt_hash: str
    audit_event_ref: str
    audit_event_hash: str

    def payload(self) -> dict[str, object]:
        """Return the execution claim covered by ``receipt_hash``."""
        return {
            "schema_version": self.schema_version,
            "receipt_id": self.receipt_id,
            "session_id": self.session_id,
            "run_id": self.run_id,
            "manifest_hash": self.manifest_hash,
            "executable_hash": self.executable_hash,
            "capability_grant_id": self.capability_grant_id,
            "lease_id": self.lease_id,
            "target_id": self.target_id,
            "target_revision": self.target_revision,
            "launcher_id": self.launcher_id,
            "launcher_version": self.launcher_version,
            "launcher_hash": self.launcher_hash,
            "execution_mode": self.execution_mode,
            "seccomp_profile_hash": self.seccomp_profile_hash,
            "seccomp_mode": self.seccomp_mode,
            "network_isolation_enforced": self.network_isolation_enforced,
            "argv_hash": self.argv_hash,
            "launched_argv_hash": self.launched_argv_hash,
            "env_hash": self.env_hash,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "exit_state": self.exit_state,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "evidence_ids": list(self.evidence_ids),
        }

    def calculate_hash(self) -> str:
        return _canonical_hash(self.payload())

    def record(self) -> dict[str, object]:
        return {
            **self.payload(),
            "receipt_hash": self.receipt_hash,
            "audit_event_ref": self.audit_event_ref,
            "audit_event_hash": self.audit_event_hash,
        }


def validate_receipt(receipt: ExecutionReceipt) -> None:
    if receipt.schema_version != "execution-receipt.v1":
        raise GuardError("unsupported execution receipt schema")
    required = (
        receipt.receipt_id,
        receipt.session_id,
        receipt.run_id,
        receipt.capability_grant_id,
        receipt.lease_id,
        receipt.target_id,
        receipt.target_revision,
        receipt.launcher_id,
        receipt.launcher_version,
        receipt.execution_mode,
        receipt.argv_hash,
        receipt.launched_argv_hash,
        receipt.env_hash,
        receipt.audit_event_ref,
    )
    if any(not value for value in required):
        raise GuardError("execution receipt identity is incomplete")
    for value in (
        receipt.manifest_hash,
        receipt.executable_hash,
        receipt.launcher_hash,
        receipt.argv_hash,
        receipt.launched_argv_hash,
        receipt.env_hash,
        receipt.receipt_hash,
        receipt.audit_event_hash,
    ):
        if not HASH_RE.fullmatch(value):
            raise GuardError("execution receipt contains an invalid hash")
    if receipt.seccomp_profile_hash is not None and not HASH_RE.fullmatch(receipt.seccomp_profile_hash):
        raise GuardError("execution receipt seccomp profile hash is invalid")
    if receipt.seccomp_profile_hash is not None and receipt.seccomp_mode != 2:
        raise GuardError("receipt seccomp profile is not confirmed by runtime mode 2")
    if receipt.exit_state not in EXIT_STATES:
        raise GuardError("execution receipt exit state is invalid")
    if not receipt.evidence_ids or len(set(receipt.evidence_ids)) != len(receipt.evidence_ids):
        raise GuardError("execution receipt evidence IDs are incomplete or duplicated")
    started = _check_time(receipt.started_at)
    finished = _check_time(receipt.finished_at)
    if finished < started:
        raise GuardError("execution receipt finished before it started")
    if receipt.timed_out != (receipt.exit_state == "timed_out"):
        raise GuardError("execution receipt timeout state is inconsistent")
    if receipt.exit_state == "completed" and receipt.exit_code != 0:
        raise GuardError("completed receipt must have exit code zero")
    if receipt.exit_state == "timed_out" and receipt.exit_code == 0:
        raise GuardError("timed-out receipt cannot have a successful exit code")
    if receipt.exit_state == "start_failed" and receipt.exit_code is not None:
        raise GuardError("start-failed receipt cannot have a process exit code")
    if receipt.execution_mode not in {"production", "test"}:
        raise GuardError("execution receipt mode is invalid")
    if receipt.execution_mode == "production" and not receipt.network_isolation_enforced:
        raise GuardError("receipt cannot claim a scanner run without network isolation")
    if receipt.execution_mode == "test" and receipt.network_isolation_enforced:
        raise GuardError("test receipt cannot claim production network isolation")
    if receipt.receipt_hash != receipt.calculate_hash():
        raise GuardError("execution receipt hash mismatch")


def verify_receipt_against(
    receipt: ExecutionReceipt,
    *,
    session_id: str,
    run_id: str,
    manifest_hash: str,
    executable_hash: str,
    capability_grant_id: str,
    lease_id: str,
    target_id: str,
    target_revision: str,
    launcher_id: str,
    launcher_version: str,
    launcher_hash: str,
    execution_mode: str,
    seccomp_profile_hash: str | None,
    seccomp_mode: int | None,
    network_isolation_enforced: bool,
    argv_hash: str,
    launched_argv_hash: str,
    env_hash: str,
    evidence_ids: Iterable[str],
) -> None:
    """Verify a receipt against the trusted execution context."""
    validate_receipt(receipt)
    expected = {
        "session_id": session_id,
        "run_id": run_id,
        "manifest_hash": manifest_hash,
        "executable_hash": executable_hash,
        "capability_grant_id": capability_grant_id,
        "lease_id": lease_id,
        "target_id": target_id,
        "target_revision": target_revision,
        "launcher_id": launcher_id,
        "launcher_version": launcher_version,
        "launcher_hash": launcher_hash,
        "execution_mode": execution_mode,
        "seccomp_profile_hash": seccomp_profile_hash,
        "seccomp_mode": seccomp_mode,
        "network_isolation_enforced": network_isolation_enforced,
        "argv_hash": argv_hash,
        "launched_argv_hash": launched_argv_hash,
        "env_hash": env_hash,
    }
    actual = {
        key: getattr(receipt, key)
        for key in expected
    }
    if actual != expected:
        raise GuardError("execution receipt does not match the trusted run context")
    if tuple(evidence_ids) != receipt.evidence_ids:
        raise GuardError("execution receipt evidence IDs do not match produced evidence")


def verify_receipt_audit(receipt: ExecutionReceipt, audit_chain: AuditChain) -> None:
    validate_receipt(receipt)
    audit_chain.verify()
    if receipt.session_id != audit_chain.session_id:
        raise GuardError("execution receipt belongs to another audit session")
    event = next(
        (item for item in audit_chain.events if item.event_id == receipt.audit_event_ref),
        None,
    )
    if event is None:
        raise GuardError("execution receipt audit event does not exist")
    if (
        event.event_type != "execution_receipt_created"
        or event.receipt_ref != receipt.receipt_id
        or event.payload_hash != receipt.receipt_hash
        or event.event_hash != receipt.audit_event_hash
    ):
        raise GuardError("execution receipt audit binding is invalid")


class ReceiptLedger:
    """Reject duplicate receipt IDs and retain accepted receipts."""

    def __init__(self, audit_chain: AuditChain) -> None:
        self.audit_chain = audit_chain
        self._receipts: dict[str, ExecutionReceipt] = {}

    @property
    def receipts(self) -> tuple[ExecutionReceipt, ...]:
        return tuple(self._receipts.values())

    def accept(self, receipt: ExecutionReceipt) -> None:
        validate_receipt(receipt)
        if receipt.receipt_id in self._receipts:
            raise GuardError("execution receipt has already been accepted")
        verify_receipt_audit(receipt, self.audit_chain)
        self._receipts[receipt.receipt_id] = receipt
