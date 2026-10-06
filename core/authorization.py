"""Pure capability and lease authorization checks for Phase 0."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .state_machine import GuardError


@dataclass(frozen=True)
class Worker:
    worker_id: str
    session_id: str
    environment_id: str
    role_id: str
    identity_hash: str
    active: bool = True


@dataclass(frozen=True)
class Lease:
    lease_id: str
    session_id: str
    worker_id: str
    expires_at: datetime
    active: bool = True


@dataclass(frozen=True)
class Grant:
    grant_id: str
    session_id: str
    worker_id: str
    tool_id: str
    scope: frozenset[str]
    arguments_hash: str
    expires_at: datetime
    approval_ref: str | None = None
    provenance_hash: str | None = None
    consumed: bool = False
    revoked: bool = False


def authorize_tool_call(
    worker: Worker,
    lease: Lease,
    grant: Grant,
    *,
    session_id: str,
    tool_id: str,
    scope: set[str],
    arguments_hash: str,
    provenance_hash: str,
    now: datetime | None = None,
) -> None:
    """Authorize one exact tool call; any mismatch fails closed."""
    now = now or datetime.now(timezone.utc)
    if not worker.active:
        raise GuardError("worker identity is inactive")
    if worker.session_id != session_id or lease.session_id != session_id or grant.session_id != session_id:
        raise GuardError("session identity mismatch")
    if lease.worker_id != worker.worker_id or grant.worker_id != worker.worker_id:
        raise GuardError("worker identity mismatch")
    if not lease.active or lease.expires_at <= now:
        raise GuardError("worker lease is expired or inactive")
    if grant.revoked or grant.consumed or grant.expires_at <= now:
        raise GuardError("capability grant is expired, revoked, or replayed")
    if grant.tool_id != tool_id:
        raise GuardError("tool is not the granted tool")
    if not scope or not scope <= grant.scope:
        raise GuardError("requested scope expands beyond grant")
    if grant.arguments_hash != arguments_hash:
        raise GuardError("arguments differ from granted arguments")
    if grant.provenance_hash is not None and grant.provenance_hash != provenance_hash:
        raise GuardError("provenance differs from granted provenance")
