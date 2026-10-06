"""Durable Phase 0 control-plane records and audit-chain persistence."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Iterator, Mapping
import uuid

from .audit import AuditChain, AuditEvent
from .state_machine import GuardError, SessionFacts, SessionState, transition


SCHEMA_DIR = Path(__file__).parents[1] / "schemas"


def _canonical(record: Mapping[str, object]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")


def record_hash(record: Mapping[str, object]) -> str:
    return "sha256:" + hashlib.sha256(_canonical(record)).hexdigest()


def provenance_hash(record: Mapping[str, object]) -> str:
    payload = dict(record)
    payload.pop("canonical_hash", None)
    payload.pop("signature", None)
    return record_hash(payload)


def _validate_schema(name: str, record: Mapping[str, object]) -> None:
    try:
        from jsonschema import Draft202012Validator
    except ImportError as exc:
        raise GuardError("JSON schema validation is unavailable") from exc
    try:
        schema = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    except OSError as exc:
        raise GuardError(f"schema cannot be loaded: {name}") from exc
    errors = sorted(Draft202012Validator(schema).iter_errors(dict(record)), key=lambda error: list(error.path))
    if errors:
        raise GuardError(f"record violates {name}: {errors[0].message}")


class SQLiteControlPlane:
    """An authoritative local store for sessions and their audit chains."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA journal_mode = WAL")
        self._create_tables()

    def close(self) -> None:
        self.connection.close()

    def _create_tables(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                version INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS provenance_manifests (
                manifest_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(session_id),
                record_json TEXT NOT NULL,
                record_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS policies (
                policy_id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                record_json TEXT NOT NULL,
                record_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(session_id),
                record_json TEXT NOT NULL,
                record_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                session_id TEXT NOT NULL REFERENCES sessions(session_id),
                sequence INTEGER NOT NULL,
                event_id TEXT NOT NULL UNIQUE,
                record_json TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                PRIMARY KEY (session_id, sequence)
            );
            CREATE TABLE IF NOT EXISTS execution_runs (
                run_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(session_id),
                target_revision TEXT NOT NULL,
                manifest_hash TEXT NOT NULL,
                capability_grant_id TEXT NOT NULL,
                lease_id TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT,
                updated_at TEXT NOT NULL,
                receipt_id TEXT,
                evidence_ids_json TEXT NOT NULL,
                failure_reason TEXT
            );
            """
        )
        self.connection.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        # Allow supervisor operations to include the accepted state transitions
        # in a larger transaction without splitting their audit/state commit.
        savepoint = f"nested_{uuid.uuid4().hex}" if self.connection.in_transaction else None
        try:
            self.connection.execute(f"SAVEPOINT {savepoint}" if savepoint else "BEGIN IMMEDIATE")
            yield self.connection
            if savepoint:
                self.connection.execute(f"RELEASE {savepoint}")
            else:
                self.connection.commit()
        except BaseException:
            if savepoint:
                self.connection.execute(f"ROLLBACK TO {savepoint}")
                self.connection.execute(f"RELEASE {savepoint}")
            else:
                self.connection.rollback()
            raise

    def create_session(
        self,
        *,
        session: Mapping[str, object],
        provenance: Mapping[str, object],
        policy: Mapping[str, object],
        approval: Mapping[str, object],
        actor: str,
    ) -> None:
        _validate_schema("session.schema.json", session)
        _validate_schema("provenance.schema.json", provenance)
        _validate_schema("policy.schema.json", policy)
        _validate_schema("approval.schema.json", approval)
        session_id = str(session["session_id"])
        manifest_id = str(provenance["manifest_id"])
        policy_id = str(policy["policy_id"])
        approval_id = str(approval["approval_id"])
        if provenance["session_id"] != session_id or approval["session_id"] != session_id:
            raise GuardError("initial control-plane records cross session boundaries")
        if session["provenance_ref"] != manifest_id or session["policy_ref"] != policy_id:
            raise GuardError("session references do not match supplied records")
        if session["authorization_ref"] != approval_id:
            raise GuardError("session authorization reference does not match approval")
        if provenance["canonical_hash"] != provenance_hash(provenance):
            raise GuardError("provenance canonical hash mismatch")
        if policy["target_id"] != session["target"]["target_id"]:
            raise GuardError("policy target does not match session target")
        created_at = str(session["created_at"])
        updated_at = str(session.get("updated_at", created_at))
        session_record = dict(session)
        with self.transaction() as connection:
            if connection.execute("SELECT 1 FROM sessions WHERE session_id = ?", (session_id,)).fetchone():
                raise GuardError("session already exists")
            connection.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)",
                (session_id, json.dumps(session_record, sort_keys=True), record_hash(session_record), session["status"], 0, created_at, updated_at),
            )
            connection.execute(
                "INSERT INTO provenance_manifests VALUES (?, ?, ?, ?)",
                (manifest_id, session_id, json.dumps(dict(provenance), sort_keys=True), record_hash(provenance)),
            )
            connection.execute(
                "INSERT INTO policies VALUES (?, ?, ?, ?)",
                (policy_id, policy["target_id"], json.dumps(dict(policy), sort_keys=True), record_hash(policy)),
            )
            connection.execute(
                "INSERT INTO approvals VALUES (?, ?, ?, ?)",
                (approval_id, session_id, json.dumps(dict(approval), sort_keys=True), record_hash(approval)),
            )
            event = AuditChain(session_id).append(
                event_id=f"session-created:{session_id}",
                event_type="session_created",
                actor=actor,
                payload_hash=record_hash(session_record),
                occurred_at=created_at,
            )
            self._insert_event(connection, event)

    def load_session(self, session_id: str) -> dict[str, object]:
        row = self.connection.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if row is None:
            raise GuardError("session does not exist")
        record = json.loads(row["record_json"])
        if (
            record_hash(record) != row["record_hash"]
            or record.get("session_id") != session_id
            or record.get("status") != row["status"]
            or record.get("updated_at") != row["updated_at"]
        ):
            raise GuardError("persisted session record hash mismatch")
        _validate_schema("session.schema.json", record)
        return record

    def load_policy(self, policy_id: str) -> dict[str, object]:
        row = self.connection.execute("SELECT * FROM policies WHERE policy_id = ?", (policy_id,)).fetchone()
        if row is None:
            raise GuardError("policy does not exist")
        record = json.loads(row["record_json"])
        if record_hash(record) != row["record_hash"]:
            raise GuardError("persisted policy record hash mismatch")
        _validate_schema("policy.schema.json", record)
        return record

    def load_provenance(self, manifest_id: str) -> dict[str, object]:
        row = self.connection.execute(
            "SELECT * FROM provenance_manifests WHERE manifest_id = ?", (manifest_id,)
        ).fetchone()
        if row is None:
            raise GuardError("provenance manifest does not exist")
        record = json.loads(row["record_json"])
        if record_hash(record) != row["record_hash"] or record.get("manifest_id") != manifest_id:
            raise GuardError("persisted provenance record hash mismatch")
        _validate_schema("provenance.schema.json", record)
        if record["canonical_hash"] != provenance_hash(record):
            raise GuardError("persisted provenance canonical hash mismatch")
        return record

    def load_approval(self, approval_id: str) -> dict[str, object]:
        row = self.connection.execute(
            "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
        ).fetchone()
        if row is None:
            raise GuardError("approval does not exist")
        record = json.loads(row["record_json"])
        if record_hash(record) != row["record_hash"] or record.get("approval_id") != approval_id:
            raise GuardError("persisted approval record hash mismatch")
        _validate_schema("approval.schema.json", record)
        return record

    def audit_chain(self, session_id: str) -> AuditChain:
        self.load_session(session_id)
        rows = self.connection.execute(
            "SELECT * FROM audit_events WHERE session_id = ? ORDER BY sequence", (session_id,)
        ).fetchall()
        events = []
        for row in rows:
            record = json.loads(row["record_json"])
            _validate_schema("event.schema.json", record)
            event = AuditEvent.from_record(record)
            if event.event_hash != row["event_hash"]:
                raise GuardError("persisted audit event hash mismatch")
            events.append(event)
        return AuditChain.from_events(session_id, events)

    def transition_session(self, session_id: str, event_name: str, facts: SessionFacts, *, actor: str) -> SessionState:
        with self.transaction() as connection:
            record = self.load_session(session_id)
            chain = self.audit_chain(session_id)
            next_state = transition(SessionState(record["status"]), event_name, facts)
            now = datetime.now(timezone.utc).isoformat()
            updated = dict(record)
            updated["status"] = next_state.value
            updated["updated_at"] = now
            _validate_schema("session.schema.json", updated)
            updated_hash = record_hash(updated)
            audit_event = chain.append(
                event_id=f"state-changed:{uuid.uuid4().hex}",
                event_type="state_changed",
                actor=actor,
                payload_hash=updated_hash,
                occurred_at=now,
            )
            connection.execute(
                "UPDATE sessions SET record_json = ?, record_hash = ?, status = ?, version = version + 1, updated_at = ? WHERE session_id = ?",
                (json.dumps(updated, sort_keys=True), updated_hash, next_state.value, now, session_id),
            )
            self._insert_event(connection, audit_event)
            return next_state

    def _insert_event(self, connection: sqlite3.Connection, event: AuditEvent) -> None:
        _validate_schema("event.schema.json", event.record())
        connection.execute(
            "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?)",
            (event.session_id, event.sequence, event.event_id, json.dumps(event.record(), sort_keys=True), event.event_hash),
        )

    def begin_execution(
        self,
        *,
        run_id: str,
        session_id: str,
        target_revision: str,
        manifest_hash: str,
        capability_grant_id: str,
        lease_id: str,
        now: str | None = None,
    ) -> None:
        session = self.load_session(session_id)
        if session["status"] != SessionState.RUNNING.value:
            raise GuardError("execution requires a running session")
        timestamp = now or datetime.now(timezone.utc).isoformat()
        with self.transaction() as connection:
            if connection.execute("SELECT 1 FROM execution_runs WHERE run_id = ?", (run_id,)).fetchone():
                raise GuardError("execution run already exists")
            connection.execute(
                "INSERT INTO execution_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    session_id,
                    target_revision,
                    manifest_hash,
                    capability_grant_id,
                    lease_id,
                    "prepared",
                    None,
                    timestamp,
                    None,
                    "[]",
                    None,
                ),
            )

    def mark_execution_started(self, run_id: str, *, started_at: str | None = None) -> None:
        timestamp = started_at or datetime.now(timezone.utc).isoformat()
        with self.transaction() as connection:
            row = self._execution_row(connection, run_id)
            if row["status"] != "prepared":
                raise GuardError("execution can only start from prepared state")
            connection.execute(
                "UPDATE execution_runs SET status = 'running', started_at = ?, updated_at = ? WHERE run_id = ?",
                (timestamp, timestamp, run_id),
            )

    def mark_execution_commit_pending(self, run_id: str, *, now: str | None = None) -> None:
        timestamp = now or datetime.now(timezone.utc).isoformat()
        with self.transaction() as connection:
            row = self._execution_row(connection, run_id)
            if row["status"] != "running":
                raise GuardError("execution commit can only follow running state")
            connection.execute(
                "UPDATE execution_runs SET status = 'committing', updated_at = ? WHERE run_id = ?",
                (timestamp, run_id),
            )

    def complete_execution(
        self,
        run_id: str,
        *,
        receipt_id: str,
        evidence_ids: list[str],
        now: str | None = None,
    ) -> None:
        timestamp = now or datetime.now(timezone.utc).isoformat()
        if not receipt_id or not evidence_ids or len(set(evidence_ids)) != len(evidence_ids):
            raise GuardError("execution completion requires receipt and unique evidence IDs")
        with self.transaction() as connection:
            row = self._execution_row(connection, run_id)
            if row["status"] not in {"running", "committing"}:
                raise GuardError("execution cannot complete from its current state")
            connection.execute(
                "UPDATE execution_runs SET status = 'completed', updated_at = ?, receipt_id = ?, evidence_ids_json = ?, failure_reason = NULL WHERE run_id = ?",
                (timestamp, receipt_id, json.dumps(evidence_ids), run_id),
            )

    def fail_execution(self, run_id: str, reason: str, *, now: str | None = None) -> None:
        timestamp = now or datetime.now(timezone.utc).isoformat()
        if not reason:
            raise GuardError("execution failure requires a reason")
        with self.transaction() as connection:
            row = self._execution_row(connection, run_id)
            if row["status"] in {"completed", "failed", "recovery_required"}:
                raise GuardError("terminal execution cannot be failed again")
            connection.execute(
                "UPDATE execution_runs SET status = 'failed', updated_at = ?, failure_reason = ? WHERE run_id = ?",
                (timestamp, reason, run_id),
            )

    def load_execution(self, run_id: str) -> dict[str, object]:
        row = self.connection.execute("SELECT * FROM execution_runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise GuardError("execution run does not exist")
        return {
            "run_id": row["run_id"],
            "session_id": row["session_id"],
            "target_revision": row["target_revision"],
            "manifest_hash": row["manifest_hash"],
            "capability_grant_id": row["capability_grant_id"],
            "lease_id": row["lease_id"],
            "status": row["status"],
            "started_at": row["started_at"],
            "updated_at": row["updated_at"],
            "receipt_id": row["receipt_id"],
            "evidence_ids": json.loads(row["evidence_ids_json"]),
            "failure_reason": row["failure_reason"],
        }

    def recover_incomplete(self, *, actor: str = "supervisor", now: str | None = None, run_ids: list[str] | None = None) -> list[str]:
        timestamp = now or datetime.now(timezone.utc).isoformat()
        recovered: list[str] = []
        with self.transaction() as connection:
            rows = connection.execute(
                "SELECT run_id, session_id, status FROM execution_runs WHERE status IN ('prepared', 'running', 'committing') ORDER BY run_id"
            ).fetchall()
            for row in rows:
                run_id = row["run_id"]
                if run_ids is not None and run_id not in run_ids:
                    continue
                session_id = row["session_id"]
                chain = self.audit_chain(session_id)
                event = chain.append(
                    event_id=f"execution-recovery-required:{run_id}",
                    event_type="execution_recovery_required",
                    actor=actor,
                    payload_hash=record_hash({"run_id": run_id, "previous_status": row["status"]}),
                    occurred_at=timestamp,
                )
                self._insert_event(connection, event)
                connection.execute(
                    "UPDATE execution_runs SET status = 'recovery_required', updated_at = ?, failure_reason = ? WHERE run_id = ?",
                    (timestamp, "interrupted execution requires explicit recovery review", run_id),
                )
                recovered.append(run_id)
        return recovered

    def _execution_row(self, connection: sqlite3.Connection, run_id: str) -> sqlite3.Row:
        row = connection.execute("SELECT * FROM execution_runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise GuardError("execution run does not exist")
        return row
