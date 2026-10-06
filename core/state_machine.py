"""Pure, side-effect-free Phase 0 session and evidence guards."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class SessionState(str, Enum):
    CREATED = "created"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    PAUSED = "paused"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


class GuardError(ValueError):
    """Raised when a transition or evidence promotion violates a contract."""


TERMINAL = frozenset(
    {
        SessionState.COMPLETED,
        SessionState.BLOCKED,
        SessionState.FAILED,
        SessionState.CANCELLED,
        SessionState.EXPIRED,
    }
)


@dataclass(frozen=True)
class SessionFacts:
    provenance_matches_baseline: bool | None = None
    authorization_valid: bool | None = None
    workspace_intact: bool | None = None
    evidence_complete: bool | None = None
    coverage_complete: bool | None = None
    validation_valid: bool | None = None
    audit_chain_intact: bool | None = None


def transition(
    state: SessionState,
    event: str,
    facts: SessionFacts | None = None,
) -> SessionState:
    """Return the only permitted next state, failing closed on bad input."""
    if facts is None:
        raise GuardError("verified session facts are required for every transition")
    if facts.audit_chain_intact is not True:
        raise GuardError("audit corruption halts further append")
    if state in TERMINAL:
        raise GuardError(f"terminal session cannot transition: {state.value}")
    if event == "authorize" and state is SessionState.CREATED:
        if facts.provenance_matches_baseline is not True or facts.authorization_valid is not True:
            raise GuardError("authorization requires valid provenance and authority")
        return SessionState.AUTHORIZED
    if event == "start" and state is SessionState.AUTHORIZED:
        if facts.provenance_matches_baseline is not True or facts.authorization_valid is not True:
            raise GuardError("start requires valid provenance and authority")
        if facts.workspace_intact is not True:
            raise GuardError("start requires an intact workspace")
        return SessionState.RUNNING
    if event == "pause" and state is SessionState.RUNNING:
        return SessionState.PAUSED
    if event == "resume" and state is SessionState.PAUSED:
        if facts.authorization_valid is not True:
            return SessionState.EXPIRED
        if facts.provenance_matches_baseline is not True or facts.workspace_intact is not True:
            raise GuardError("resume requires revalidated provenance and workspace")
        return SessionState.RUNNING
    if event == "request_approval" and state is SessionState.RUNNING:
        return SessionState.AWAITING_APPROVAL
    if event == "approve" and state is SessionState.AWAITING_APPROVAL:
        if facts.authorization_valid is not True:
            return SessionState.BLOCKED
        return SessionState.RUNNING
    if event == "deny" and state is SessionState.AWAITING_APPROVAL:
        return SessionState.BLOCKED
    if event == "complete" and state is SessionState.RUNNING:
        if facts.evidence_complete is not True or facts.coverage_complete is not True:
            raise GuardError("incomplete evidence or coverage cannot complete cleanly")
        if facts.validation_valid is not True:
            raise GuardError("invalid validation cannot silently fall back")
        return SessionState.COMPLETED
    if event == "block" and state in {SessionState.RUNNING, SessionState.PAUSED}:
        return SessionState.BLOCKED
    if event == "fail" and state in {
        SessionState.CREATED,
        SessionState.AUTHORIZED,
        SessionState.RUNNING,
        SessionState.PAUSED,
        SessionState.AWAITING_APPROVAL,
    }:
        return SessionState.FAILED
    if event == "cancel" and state in {
        SessionState.CREATED,
        SessionState.AUTHORIZED,
        SessionState.RUNNING,
        SessionState.PAUSED,
        SessionState.AWAITING_APPROVAL,
    }:
        return SessionState.CANCELLED
    if event == "expire" and state not in TERMINAL:
        return SessionState.EXPIRED
    raise GuardError(f"invalid transition: {state.value} + {event}")


def promote_evidence_status(
    current: str,
    requested: str,
    *,
    actor_kind: str,
    human_authorization: bool = False,
    evidence_complete: bool | None = None,
) -> str:
    """Promote evidence only when the actor and evidence support the state."""
    allowed = {
        "unreviewed",
        "confirmed",
        "disproved",
        "inconclusive",
        "blocked",
        "failed",
        "fixed",
        "still_vulnerable",
        "human_verified",
    }
    if current not in allowed or requested not in allowed:
        raise GuardError("unknown evidence status")
    if evidence_complete is not True and requested in {"confirmed", "fixed", "human_verified"}:
        raise GuardError("consequential evidence status requires complete evidence")
    if requested == "human_verified":
        if actor_kind != "human" or not human_authorization:
            raise GuardError("human_verified requires an authorized human actor")
    return requested
