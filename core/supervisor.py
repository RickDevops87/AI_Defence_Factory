"""Local Linux process ownership and fail-closed restart reconciliation.

OS effects cannot be rolled back. Decisions and recovery handoffs are committed
transactionally; after a crash we inspect the OS again, never replay a signal
using a PID alone. Only one supervisor may own a database at a time.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import uuid

from .persistence import SQLiteControlPlane, record_hash, _validate_schema
from .authorization import authorize_tool_call
from .state_machine import GuardError


# Install PDEATHSIG before execing bwrap and close the pre-install race by
# comparing getppid with the supervisor PID captured before Popen. This code
# runs before the seccomp filter; bwrap still retains --die-with-parent.
PARENT_DEATH_BOOTSTRAP = (
    "import ctypes, os, signal, sys; "
    "libc=ctypes.CDLL(None, use_errno=True); "
    "result=libc.prctl(1, signal.SIGKILL, 0, 0, 0); "
    "expected=int(sys.argv[1]); "
    "\nif result != 0 or os.getppid() != expected: os.kill(os.getpid(), signal.SIGKILL)"
    "\nos.execv(sys.argv[2], sys.argv[2:])"
)


def parent_death_command(command: tuple[str, ...]) -> tuple[str, ...]:
    return ("/usr/bin/python3", "-c", PARENT_DEATH_BOOTSTRAP, str(os.getpid()), *command)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class ProcessIdentity:
    boot_id: str
    pid: int
    pgid: int
    session_id: int  # OS session, not the harness session ID
    start_ticks: int


@dataclass(frozen=True)
class ProcessSnapshot:
    identity: ProcessIdentity
    state: str

    @property
    def alive(self) -> bool:
        return self.state not in {"Z", "X", "x"}


class LinuxProcesses:
    """Read identity from procfs; pidfds are live pins, not restart credentials."""

    def boot_id(self) -> str:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

    def read(self, pid: int) -> ProcessSnapshot | None:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise GuardError("cannot establish process identity") from exc
        # comm may contain spaces and ')' characters. Fields after the final ')'
        # start at field 3; starttime is field 22, pgrp=5, session=6.
        try:
            fields = raw[raw.rindex(")") + 2:].split()
            actual_pid = int(raw.split(" ", 1)[0])
            identity = ProcessIdentity(self.boot_id(), actual_pid, int(fields[2]), int(fields[3]), int(fields[19]))
        except (ValueError, IndexError) as exc:
            raise GuardError("malformed procfs identity") from exc
        if identity.pid != pid:
            raise GuardError("procfs PID identity mismatch")
        return ProcessSnapshot(identity, fields[0])

    def group(self, pgid: int) -> list[ProcessSnapshot]:
        members = []
        for entry in Path("/proc").iterdir():
            if entry.name.isdecimal():
                snapshot = self.read(int(entry.name))
                if snapshot is not None and snapshot.identity.pgid == pgid and snapshot.alive:
                    members.append(snapshot)
        return members

    def terminate(self, identity: ProcessIdentity, *, timeout: float = 3.0) -> list[int]:
        """Pin and recheck the leader before signaling its private process group."""
        if identity.boot_id != self.boot_id():
            raise GuardError("boot changed before termination; no signal sent")
        current = self.read(identity.pid)
        if current is None or current.identity != identity:
            raise GuardError("process changed before termination; no signal sent")
        if identity.pgid != identity.pid or identity.session_id != identity.pid:
            raise GuardError("execution does not own a private process group")
        fd = os.pidfd_open(identity.pid)
        try:
            current = self.read(identity.pid)
            if current is None or current.identity != identity:
                raise GuardError("PID reuse during pidfd acquisition; no signal sent")
            if current.alive:
                signal.pidfd_send_signal(fd, signal.SIGSTOP)
            # The pinned leader cannot be replaced by an unrelated process. All
            # group members must belong to its dedicated OS session and postdate it.
            members = self.group(identity.pgid)
            if any(member.identity.session_id != identity.session_id or member.identity.start_ticks < identity.start_ticks for member in members):
                raise GuardError("process group containment is ambiguous")
            if members:
                os.killpg(identity.pgid, signal.SIGKILL)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if not self.group(identity.pgid):
                    return [member.identity.pid for member in members]
                time.sleep(0.01)
            raise GuardError("verified execution process group did not terminate")
        finally:
            os.close(fd)


@dataclass(frozen=True)
class ExitObservation:
    run_id: str
    identity: dict[str, object] | None
    stdout: bytes
    stderr: bytes
    exit_code: int | None
    timed_out: bool
    started_at: str
    finished_at: str
    error: str | None = None


class ExecutionSupervisor:
    """Single local supervisor; production launches require a durable store."""

    def __init__(self, store: SQLiteControlPlane | None, *, test_mode: bool = False, processes: LinuxProcesses | None = None, clock=None) -> None:
        if store is None and not test_mode:
            raise GuardError("production execution requires durable supervisor state")
        self.store = store
        self.test_mode = test_mode
        self.processes = processes or LinuxProcesses()
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock_fd: int | None = None
        self.startup_report: dict[str, str] = {}
        if store is not None:
            if store.path == ":memory:" and not test_mode:
                raise GuardError("production supervisor database must be durable")
            lock_path = str(Path(store.path).resolve()) + ".supervisor.lock"
            self._lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                os.close(self._lock_fd)
                self._lock_fd = None
                raise GuardError("another supervisor owns this control plane") from exc
            try:
                self._create_tables()
                self.startup_report = self.reconcile()
            except BaseException:
                self.close()
                raise

    def close(self) -> None:
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None

    def _create_tables(self) -> None:
        self.store.connection.executescript("""
            CREATE TABLE IF NOT EXISTS supervisor_observations (
                event_id TEXT PRIMARY KEY REFERENCES audit_events(event_id),
                run_id TEXT NOT NULL REFERENCES execution_runs(run_id),
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS supervised_outputs (
                run_id TEXT PRIMARY KEY REFERENCES execution_runs(run_id),
                artifact_json TEXT NOT NULL,
                content BLOB NOT NULL,
                receipt_json TEXT NOT NULL
            );
        """)
        self.store.connection.commit()

    def _observe(self, run_id: str, kind: str, payload: dict[str, object]) -> None:
        if "run_id" in payload and payload["run_id"] != run_id:
            raise GuardError("supervisor observation execution ownership mismatch")
        payload = {**payload, "run_id": run_id}
        run = self.store.load_execution(run_id)
        chain = self.store.audit_chain(run["session_id"])
        event = chain.append(
            event_id=f"{kind}:{run_id}:{uuid.uuid4().hex}", event_type=kind,
            actor="supervisor", payload_hash=record_hash(payload), occurred_at=_now(),
        )
        self.store._insert_event(self.store.connection, event)
        self.store.connection.execute("INSERT INTO supervisor_observations VALUES (?, ?, ?, ?, ?)",
                                      (event.event_id, run_id, kind, json.dumps(payload, sort_keys=True), event.payload_hash))

    def observations(self, run_id: str) -> list[dict[str, object]]:
        run = self.store.load_execution(run_id)
        chain = self.store.audit_chain(run["session_id"])
        events = {event.event_id: event for event in chain.events}
        rows = self.store.connection.execute("SELECT * FROM supervisor_observations WHERE run_id = ? ORDER BY rowid", (run_id,)).fetchall()
        result = []
        for row in rows:
            payload = json.loads(row["payload_json"])
            event = events.get(row["event_id"])
            if record_hash(payload) != row["payload_hash"] or event is None or event.payload_hash != row["payload_hash"] or event.event_type != row["kind"]:
                raise GuardError("supervisor observation integrity mismatch")
            # The SQL owner is an index, not authority. Ownership comes from the
            # payload protected by the audit hash and must match both the row
            # and the requested execution before any consumer sees the data.
            if not isinstance(payload, dict) or payload.get("run_id") != row["run_id"] or row["run_id"] != run_id:
                raise GuardError("supervisor observation execution ownership mismatch")
            result.append({"kind": row["kind"], "payload": payload})
        return result

    def prepare(self, *, run_id: str, session_id: str, target_revision: str, manifest_hash: str, capability_grant_id: str, lease_id: str) -> None:
        if self.store is None:
            return
        with self.store.transaction():
            unresolved = self.store.connection.execute("SELECT 1 FROM execution_runs WHERE status IN ('prepared', 'running', 'committing')").fetchone()
            if unresolved:
                raise GuardError("unreconciled execution blocks new launch")
            reused = self.store.connection.execute("SELECT 1 FROM execution_runs WHERE capability_grant_id = ? OR lease_id = ?", (capability_grant_id, lease_id)).fetchone()
            if reused:
                raise GuardError("historical lease or capability grant cannot authorize a retry")
            session = self.store.load_session(session_id)
            self.store.audit_chain(session_id).verify()
            if session["target"]["revision"] != target_revision:
                raise GuardError("supervisor target commit differs from session")
            self.store.begin_execution(run_id=run_id, session_id=session_id, target_revision=target_revision,
                                       manifest_hash=manifest_hash, capability_grant_id=capability_grant_id, lease_id=lease_id)

    def execute(self, *, run_id: str, command: tuple[str, ...], cwd: Path, env: dict[str, str], launcher, requested_argv: tuple[str, ...], timeout: float, authority=None, tool_id: str | None = None) -> ExitObservation:
        """Launch, verify, persist running, monitor, and persist observed exit."""
        from .scanner import linux_bwrap_scanner_command, argv_hash, execution_arguments_hash, _hash_file
        if not self.test_mode:
            if authority is None or tool_id is None:
                raise GuardError("supervisor requires live authorization for process launch")
            run = self.store.load_execution(run_id)
            duplicate_authority = self.store.connection.execute(
                "SELECT 1 FROM execution_runs WHERE run_id != ? AND (capability_grant_id = ? OR lease_id = ?)",
                (run_id, run["capability_grant_id"], run["lease_id"]),
            ).fetchone()
            if duplicate_authority:
                raise GuardError("historical authority cannot authorize a process launch")
            session = self.store.load_session(run["session_id"])
            self.store.audit_chain(run["session_id"]).verify()
            provenance = self.store.load_provenance(session["provenance_ref"])
            policy = self.store.load_policy(session["policy_ref"])
            approval = self.store.load_approval(session["authorization_ref"])
            now = self.clock()
            if session["status"] != "running" or approval["status"] != "approved" or not approval.get("expires_at"):
                raise GuardError("session authority is unavailable")
            if datetime.fromisoformat(approval["expires_at"]) <= now or datetime.fromisoformat(provenance["operator_authorization"]["expires_at"]) <= now:
                raise GuardError("session authority expired before launch")
            if cwd.resolve() != Path(session["target"]["repository"]).resolve() or policy["network"] != "none" or tool_id not in policy["allowed_tools"]:
                raise GuardError("supervisor policy denies target or tool")
            scope = {f"repo:{cwd.resolve()}"}
            if not scope <= set(policy["allowed_scopes"]) or not scope <= set(session["target"]["scope"]):
                raise GuardError("supervisor policy denies scope")
            if authority.grant.grant_id != run["capability_grant_id"] or authority.lease.lease_id != run["lease_id"]:
                raise GuardError("launch authority differs from prepared run")
            authorize_tool_call(authority.worker, authority.lease, authority.grant, session_id=run["session_id"],
                                tool_id=tool_id, scope=scope, arguments_hash=execution_arguments_hash(requested_argv, cwd=cwd, env=env),
                                provenance_hash=provenance["canonical_hash"], now=now)
            if launcher.launcher_id != "linux-bwrap" or launcher.test_double:
                raise GuardError("production supervisor requires the enforcing Bubblewrap launcher")
            if not launcher.seccomp_profile or len(launcher.pass_fds) != 1:
                raise GuardError("supervisor requires sealed seccomp FD custody")
            launcher.seccomp_profile.verify_fd(launcher.pass_fds[0])
            expected = linux_bwrap_scanner_command(requested_argv, cwd, seccomp_fd=launcher.pass_fds[0], seccomp_profile_hash=launcher.seccomp_profile_hash)
            if command != expected or _hash_file(Path(command[4])) != launcher.identity_hash:
                raise GuardError("supervisor rejected substituted launcher command")
        if self.store is not None and self.store.load_execution(run_id)["status"] != "prepared":
            raise GuardError("supervisor launch requires a new prepared execution")
        started_at = _now()
        process = None
        pidfd = None
        identity = None
        timed_out = False
        try:
            process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False,
                                       start_new_session=True, close_fds=True, pass_fds=launcher.pass_fds)
            pidfd = os.pidfd_open(process.pid)
            snapshot = self.processes.read(process.pid)
            if snapshot is None or snapshot.identity.pgid != process.pid or snapshot.identity.session_id != process.pid:
                raise GuardError("created worker identity could not be verified")
            identity = snapshot.identity
            payload = {**asdict(identity), "run_id": run_id, "launcher_id": launcher.launcher_id,
                       "launcher_hash": launcher.identity_hash, "launched_argv_hash": argv_hash(command)}
            if self.store is not None:
                with self.store.transaction():
                    self._observe(run_id, "supervisor_process_started", payload)
                    self._observe(run_id, "supervisor_identity_verified", payload)
                    self.store.mark_execution_started(run_id, started_at=started_at)
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                self.processes.terminate(identity)
                stdout, stderr = process.communicate(timeout=3)
            # Even a exited leader must not conceal a surviving group member.
            if self.processes.group(identity.pgid):
                raise GuardError("worker exited but live group members remain")
            finished_at = _now()
            observation = ExitObservation(run_id, payload, stdout, stderr, process.returncode, timed_out, started_at, finished_at)
            if self.store is not None:
                with self.store.transaction():
                    self._observe(run_id, "supervisor_exit_observed", {
                        "exit_code": process.returncode, "timed_out": timed_out, "finished_at": finished_at,
                        "stdout_hash": "sha256:" + hashlib.sha256(stdout).hexdigest(),
                        "stderr_hash": "sha256:" + hashlib.sha256(stderr).hexdigest(),
                    })
            return observation
        except BaseException:
            # Popen succeeded but identity/SQLite/monitoring failed: remove the
            # owned group before surfacing the failure. SIGKILL supervisor death
            # is instead handled by the real bwrap --die-with-parent boundary.
            if process is not None:
                current = self.processes.read(process.pid)
                if current is not None and (identity is None or current.identity == identity):
                    self.processes.terminate(current.identity)
                process.wait(timeout=3)
            raise
        finally:
            if pidfd is not None:
                os.close(pidfd)

    def commit(self, run_id: str, *, artifact, content: bytes, receipt, chain) -> None:
        """Persist real output and its audit chain before durable completion."""
        from .receipt import verify_receipt_audit
        if self.store is None:
            return
        with self.store.transaction():
            run = self.store.load_execution(run_id)
            exits = [entry["payload"] for entry in self.observations(run_id) if entry["kind"] == "supervisor_exit_observed"]
            identities = [entry["payload"] for entry in self.observations(run_id) if entry["kind"] == "supervisor_identity_verified"]
            if run["status"] != "running" or len(exits) != 1:
                raise GuardError("durable commit requires one supervisor-observed exit")
            if len(identities) != 1:
                raise GuardError("durable commit requires one verified process identity")
            identity = identities[0]
            expected = {"session_id": run["session_id"], "manifest_hash": run["manifest_hash"],
                        "capability_grant_id": run["capability_grant_id"], "lease_id": run["lease_id"],
                        "target_revision": run["target_revision"], "launcher_id": identity["launcher_id"],
                        "launcher_hash": identity["launcher_hash"], "launched_argv_hash": identity["launched_argv_hash"]}
            if any(getattr(receipt, key) != value for key, value in expected.items()):
                raise GuardError("receipt execution identity differs from supervisor")
            if receipt.run_id != run_id or receipt.exit_code != exits[0]["exit_code"] or receipt.timed_out != exits[0]["timed_out"]:
                raise GuardError("receipt contradicts supervisor exit observation")
            if receipt.evidence_ids != (artifact.evidence_id,) or artifact.session_id != run["session_id"]:
                raise GuardError("output evidence belongs to another execution")
            if artifact.content_hash != "sha256:" + hashlib.sha256(content).hexdigest() or artifact.record_hash != artifact.calculate_record_hash():
                raise GuardError("durable output hash mismatch")
            report = json.loads(content)
            if report.get("process_identity") != identity or report.get("exit_code") != receipt.exit_code or report.get("timed_out") != receipt.timed_out:
                raise GuardError("report process identity or exit differs from supervisor")
            for stream in ("stdout", "stderr"):
                raw = base64.b64decode(report[f"{stream}_base64"], validate=True)
                if "sha256:" + hashlib.sha256(raw).hexdigest() != exits[0][f"{stream}_hash"]:
                    raise GuardError("report stream differs from supervisor capture")
            _validate_schema("evidence.schema.json", artifact.record())
            _validate_schema("execution-receipt.schema.json", receipt.record())
            verify_receipt_audit(receipt, chain)
            durable = self.store.audit_chain(run["session_id"])
            if chain.events[:len(durable.events)] != durable.events:
                raise GuardError("output audit chain conflicts with supervisor")
            self.store.mark_execution_commit_pending(run_id)
            for event in chain.events[len(durable.events):]:
                self.store._insert_event(self.store.connection, event)
            self.store.connection.execute("INSERT INTO supervised_outputs VALUES (?, ?, ?, ?)",
                                          (run_id, json.dumps(artifact.record(), sort_keys=True), content, json.dumps(receipt.record(), sort_keys=True)))
            self.store.complete_execution(run_id, receipt_id=receipt.receipt_id, evidence_ids=list(receipt.evidence_ids))

    def reconcile(self) -> dict[str, str]:
        """Never resume; decide by OS identity, then invoke accepted recovery."""
        if self.store is None:
            raise GuardError("restart reconciliation requires durable state")
        results = {}
        rows = self.store.connection.execute("SELECT run_id FROM execution_runs WHERE status IN ('prepared', 'running', 'committing') ORDER BY run_id").fetchall()
        for row in rows:
            run_id = row["run_id"]
            run = self.store.load_execution(run_id)
            observations = self.observations(run_id)
            identities = [item["payload"] for item in observations if item["kind"] == "supervisor_identity_verified"]
            decision = run["status"] + "_interrupted"
            terminated = None
            mismatch = False
            try:
                if identities:
                    saved = identities[-1]
                    identity = ProcessIdentity(**{key: saved[key] for key in ProcessIdentity.__dataclass_fields__})
                    if self.processes.boot_id() != identity.boot_id:
                        decision, mismatch = "boot_id_mismatch_no_signal", True
                    else:
                        current = self.processes.read(identity.pid)
                        if current is None:
                            if self.processes.group(identity.pgid):
                                raise GuardError("leader absent but group containment is unresolved")
                            decision = "process_absent_no_signal"
                        elif current.identity != identity:
                            decision, mismatch = "pid_reuse_or_group_mismatch_no_signal", True
                        elif current.alive or self.processes.group(identity.pgid):
                            # A durable intent survives a crash between signal
                            # and observation; it is never a claim of death.
                            intent = {**asdict(identity), "run_id": run_id, "signal": "SIGKILL"}
                            if not any(item["kind"] == "supervisor_termination_requested" and item["payload"] == intent for item in observations):
                                with self.store.transaction():
                                    self._observe(run_id, "supervisor_termination_requested", intent)
                            terminated = self.processes.terminate(identity)
                            decision = "verified_group_termination_observed"
                        else:
                            decision = "process_already_dead_no_signal"
                elif run["status"] == "running":
                    raise GuardError("running execution has no verified process identity")
                # A crash while committing decision/handoff rolls back both.
                with self.store.transaction():
                    payload = {"decision": decision, "previous_status": run["status"], "run_id": run_id}
                    self._observe(run_id, "supervisor_reconciliation", payload)
                    if mismatch:
                        self._observe(run_id, "supervisor_identity_mismatch", payload)
                    if terminated is not None:
                        self._observe(run_id, "supervisor_termination_observed", {"run_id": run_id, "pids": terminated, "signal": "SIGKILL" if terminated else None})
                    self.store.recover_incomplete(run_ids=[run_id])
                    self._observe(run_id, "supervisor_recovery_handoff", {"run_id": run_id, "old_authority": "historical_only"})
                results[run_id] = decision
            except (GuardError, OSError) as exc:
                with self.store.transaction():
                    payload = {"run_id": run_id, "reason": str(exc)}
                    prior = self.observations(run_id)
                    if not any(item["kind"] == "supervisor_reconciliation_blocked" and item["payload"] == payload for item in prior):
                        self._observe(run_id, "supervisor_reconciliation_blocked", payload)
                raise GuardError(f"reconciliation blocked for {run_id}: {exc}") from exc
        return results
