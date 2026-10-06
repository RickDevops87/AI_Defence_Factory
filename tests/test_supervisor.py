from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

from core.persistence import SQLiteControlPlane
from core.evidence import ProvenanceBinding
from core.supervisor import ExecutionSupervisor, LinuxProcesses, ProcessSnapshot
from core.scanner import ScannerAdapter, argv_hash, linux_bwrap_scanner_binding
from core.state_machine import GuardError
from tests.test_persistence import running_store, records, VALID_FACTS
from tests.test_scanner import context, NOW, HASH_B


def durable_scanner(tmp_path, *, script):
    session, provenance, policy, approval = records()
    _, request, evidence, target, manifest = context(
        tmp_path, script=script, executable_path="/usr/bin/python3", session_id=session["session_id"],
    )
    session["target"]["repository"] = str(target)
    session["target"]["scope"] = [f"repo:{target}"]
    policy["allowed_scopes"] = [f"repo:{target}"]
    db = SQLiteControlPlane(tmp_path / "control.sqlite")
    db.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor="rick")
    db.transition_session(session["session_id"], "authorize", VALID_FACTS, actor="rick")
    db.transition_session(session["session_id"], "start", VALID_FACTS, actor="rick")
    evidence.provenance = ProvenanceBinding("manifest-1", session["session_id"], provenance["canonical_hash"])
    request = replace(request, grant=replace(request.grant, provenance_hash=provenance["canonical_hash"]))
    supervisor = ExecutionSupervisor(db, clock=lambda: NOW)
    adapter = ScannerAdapter(manifest=replace(manifest, require_seccomp=True), evidence_store=evidence,
                             authorized_target=target, launcher=linux_bwrap_scanner_binding(target),
                             now=NOW, supervisor=supervisor)
    return adapter, request, evidence, supervisor


def prepare(supervisor, session, run_id="run-1", grant="grant-1", lease="lease-1"):
    supervisor.prepare(run_id=run_id, session_id=session["session_id"], target_revision="commit-abc",
                       manifest_hash=HASH_B, capability_grant_id=grant, lease_id=lease)


def record_worker(supervisor, process, run_id="run-1", identity=None):
    identity = identity or LinuxProcesses().read(process.pid).identity
    payload = {**asdict(identity), "launcher_id": "fixture-worker", "launcher_hash": HASH_B,
               "launched_argv_hash": argv_hash(("fixture-worker",))}
    with supervisor.store.transaction():
        supervisor._observe(run_id, "supervisor_process_started", payload)
        supervisor._observe(run_id, "supervisor_identity_verified", payload)
        supervisor.store.mark_execution_started(run_id)
    return identity


@pytest.fixture
def worker():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
    try:
        yield p
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
        p.wait(timeout=5)


def restart(supervisor):
    path = supervisor.store.path
    supervisor.close()
    supervisor.store.close()
    return ExecutionSupervisor(SQLiteControlPlane(path))


def test_production_identity_survives_reopen_and_exit_precedes_output_commit(tmp_path):
    adapter, request, evidence, supervisor = durable_scanner(tmp_path, script="print('{}')")
    result = adapter.run(request)
    reopened = restart(supervisor)
    entries = reopened.observations(request.evidence_id)
    identity = entries[1]["payload"]
    assert identity["boot_id"] == LinuxProcesses().boot_id()
    assert identity["pid"] == identity["pgid"] == identity["session_id"]
    assert identity["start_ticks"] > 0
    assert identity["launcher_hash"] == adapter.launcher.identity_hash
    assert identity["launched_argv_hash"] == result.receipt.launched_argv_hash
    assert entries[2]["kind"] == "supervisor_exit_observed"
    assert reopened.store.load_execution(request.evidence_id)["status"] == "completed"
    output = reopened.store.connection.execute("SELECT * FROM supervised_outputs WHERE run_id = ?", (request.evidence_id,)).fetchone()
    assert json.loads(output["receipt_json"]) == result.receipt.record()
    assert json.loads(output["artifact_json"]) == result.artifact.record()
    assert json.loads(output["content"])["process_identity"] == identity
    types = [event.event_type for event in reopened.store.audit_chain(evidence.session_id).events]
    assert types.index("supervisor_exit_observed") < types.index("artifact_created") < types.index("execution_receipt_created")
    assert reopened.reconcile() == {}
    reopened.close()


def test_disappeared_process_is_recovery_required_without_a_termination_claim(tmp_path, worker):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    record_worker(supervisor, worker)
    worker.kill()
    worker.wait()
    reopened = restart(supervisor)
    assert reopened.startup_report == {"run-1": "process_absent_no_signal"}
    assert reopened.store.load_execution("run-1")["status"] == "recovery_required"
    assert not any(entry["kind"] == "supervisor_termination_observed" for entry in reopened.observations("run-1"))
    reopened.close()


@pytest.mark.parametrize("mismatch", ["start_ticks", "boot_id", "pgid"])
def test_pid_reuse_boot_and_group_mismatch_never_signal_unrelated_live_process(tmp_path, worker, mismatch):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    identity = LinuxProcesses().read(worker.pid).identity
    values = asdict(identity)
    values[mismatch] = "old-boot" if mismatch == "boot_id" else values[mismatch] + 1
    record_worker(supervisor, worker, identity=type(identity)(**values))
    reopened = restart(supervisor)
    # Mismatches are modeled; the unaffected process itself is real.
    reopened.processes.terminate = lambda *_args, **_kwargs: pytest.fail("unrelated process must never be signaled")
    decision = reopened.startup_report["run-1"]
    assert "mismatch" in decision
    assert worker.poll() is None
    assert reopened.store.load_execution("run-1")["status"] == "recovery_required"
    reopened.close()


def test_surviving_verified_group_is_terminated_and_death_observed(tmp_path, worker):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    record_worker(supervisor, worker)
    reopened = restart(supervisor)
    assert reopened.startup_report["run-1"] == "verified_group_termination_observed"
    assert worker.wait(timeout=5) == -signal.SIGKILL
    entries = reopened.observations("run-1")
    termination = next(entry for entry in entries if entry["kind"] == "supervisor_termination_observed")
    assert worker.pid in termination["payload"]["pids"]
    assert not LinuxProcesses().group(worker.pid)
    assert reopened.store.load_execution("run-1")["status"] == "recovery_required"
    reopened.close()


def test_verified_group_termination_removes_descendants_not_just_leader(tmp_path):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    script = "import subprocess, sys, time; child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); print(child.pid, flush=True); time.sleep(30)"
    parent = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, start_new_session=True)
    child_pid = int(parent.stdout.readline())
    try:
        record_worker(supervisor, parent)
        supervisor.reconcile()
        assert parent.wait(timeout=5) == -signal.SIGKILL
        child = LinuxProcesses().read(child_pid)
        assert child is None or not child.alive
        assert not LinuxProcesses().group(parent.pid)
    finally:
        if parent.poll() is None:
            os.killpg(parent.pid, signal.SIGKILL)
        parent.wait(timeout=5)
        parent.stdout.close()
        supervisor.close()


def test_reconciliation_terminates_a_real_surviving_bubblewrap_execution(tmp_path):
    adapter, request, evidence, supervisor = durable_scanner(tmp_path, script="import time; time.sleep(30)")
    supervisor.prepare(run_id=request.evidence_id, session_id=evidence.session_id, target_revision=evidence.target_revision,
                       manifest_hash=adapter.manifest.manifest_hash, capability_grant_id=request.grant.grant_id, lease_id=request.lease.lease_id)
    binding = adapter.launcher
    command = binding.launch(request.argv)
    process = subprocess.Popen(command, pass_fds=binding.pass_fds, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True, env=dict(request.env))
    try:
        assert process.stderr.readline().startswith(b"forge-seccomp:")
        identity = LinuxProcesses().read(process.pid).identity
        payload = {**asdict(identity), "launcher_id": binding.launcher_id,
                   "launcher_hash": binding.identity_hash, "launched_argv_hash": argv_hash(command)}
        with supervisor.store.transaction():
            supervisor._observe(request.evidence_id, "supervisor_process_started", payload)
            supervisor._observe(request.evidence_id, "supervisor_identity_verified", payload)
            supervisor.store.mark_execution_started(request.evidence_id)
        reopened = restart(supervisor)
        assert reopened.startup_report[request.evidence_id] == "verified_group_termination_observed"
        process.communicate(timeout=5)
        assert not LinuxProcesses().group(identity.pgid)
        assert reopened.store.load_execution(request.evidence_id)["status"] == "recovery_required"
        reopened.close()
    finally:
        if process.poll() is None:
            LinuxProcesses().terminate(LinuxProcesses().read(process.pid).identity)
        process.communicate(timeout=5)


def test_pid_reuse_during_pidfd_acquisition_never_sends_signal(worker, monkeypatch):
    processes = LinuxProcesses()
    original_read = processes.read
    identity = original_read(worker.pid).identity
    calls = 0

    def reuse(pid):
        nonlocal calls
        calls += 1
        snapshot = original_read(pid)
        if calls == 2:
            return ProcessSnapshot(replace(snapshot.identity, start_ticks=identity.start_ticks + 1), snapshot.state)
        return snapshot

    monkeypatch.setattr(processes, "read", reuse)
    monkeypatch.setattr(signal, "pidfd_send_signal", lambda *_args: pytest.fail("must not signal reused PID"))
    monkeypatch.setattr(os, "killpg", lambda *_args: pytest.fail("must not signal unrelated group"))
    with pytest.raises(GuardError, match="PID reuse"):
        processes.terminate(identity)
    assert worker.poll() is None


def test_prepared_restart_does_not_launch_and_is_idempotent(tmp_path):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    reopened = restart(supervisor)
    assert reopened.startup_report == {"run-1": "prepared_interrupted"}
    count = len(reopened.store.audit_chain(session["session_id"]).events)
    assert reopened.reconcile() == {}
    assert len(reopened.store.audit_chain(session["session_id"]).events) == count
    assert not any(entry["kind"] == "supervisor_process_started" for entry in reopened.observations("run-1"))
    reopened.close()


def test_committing_restart_never_infers_completion_from_disappearance(tmp_path, worker):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    record_worker(supervisor, worker)
    db.mark_execution_commit_pending("run-1")
    worker.kill()
    worker.wait()
    reopened = restart(supervisor)
    reopened.reconcile()
    assert reopened.store.load_execution("run-1")["status"] == "recovery_required"
    assert reopened.store.load_execution("run-1")["receipt_id"] is None
    reopened.close()


def test_old_authority_and_run_id_cannot_authorize_retry(tmp_path):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    supervisor.reconcile()
    for grant, lease in [("grant-1", "new-lease"), ("new-grant", "lease-1")]:
        with pytest.raises(GuardError, match="historical"):
            prepare(supervisor, session, "retry", grant, lease)
    with pytest.raises(GuardError, match="already exists"):
        prepare(supervisor, session, "run-1", "new-grant", "new-lease")
    prepare(supervisor, session, "new-attempt", "new-grant", "new-lease")
    supervisor.close()


def test_completed_execution_is_ignored_even_if_its_old_pid_is_now_unrelated(tmp_path):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    db.mark_execution_started("run-1")
    db.complete_execution("run-1", receipt_id="historical", evidence_ids=["historical"])
    supervisor.processes.read = lambda _pid: pytest.fail("terminal run must not consult PID")
    assert supervisor.reconcile() == {}
    supervisor.close()


def test_injected_reconciliation_crash_rolls_back_audit_and_handoff(tmp_path, monkeypatch):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    count = len(db.audit_chain(session["session_id"]).events)
    original = supervisor._observe

    def crash(run_id, kind, payload):
        original(run_id, kind, payload)
        if kind == "supervisor_recovery_handoff":
            raise KeyboardInterrupt()

    monkeypatch.setattr(supervisor, "_observe", crash)
    with pytest.raises(KeyboardInterrupt):
        supervisor.reconcile()
    assert db.load_execution("run-1")["status"] == "prepared"
    assert len(db.audit_chain(session["session_id"]).events) == count
    monkeypatch.setattr(supervisor, "_observe", original)
    assert supervisor.reconcile()["run-1"] == "prepared_interrupted"
    supervisor.close()


def test_crash_after_real_termination_preserves_intent_and_rechecks_os(tmp_path, worker, monkeypatch):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    record_worker(supervisor, worker)
    original = supervisor._observe

    def crash(run_id, kind, payload):
        original(run_id, kind, payload)
        if kind == "supervisor_recovery_handoff":
            raise KeyboardInterrupt()

    monkeypatch.setattr(supervisor, "_observe", crash)
    with pytest.raises(KeyboardInterrupt):
        supervisor.reconcile()
    assert worker.wait(timeout=5) == -signal.SIGKILL
    assert db.load_execution("run-1")["status"] == "running"
    entries = supervisor.observations("run-1")
    assert any(entry["kind"] == "supervisor_termination_requested" for entry in entries)
    assert not any(entry["kind"] == "supervisor_termination_observed" for entry in entries)
    reopened = restart(supervisor)
    assert reopened.startup_report["run-1"] == "process_absent_no_signal"
    assert reopened.store.load_execution("run-1")["status"] == "recovery_required"
    reopened.close()


def test_unverifiable_or_unterminable_worker_blocks_new_launch(tmp_path, worker):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    record_worker(supervisor, worker)

    def denied(*args, **kwargs):
        raise GuardError("termination denied")

    supervisor.processes.terminate = denied
    with pytest.raises(GuardError, match="reconciliation blocked"):
        supervisor.reconcile()
    assert worker.poll() is None
    assert db.load_execution("run-1")["status"] == "running"
    with pytest.raises(GuardError, match="unreconciled"):
        prepare(supervisor, session, "new-run", "new-grant", "new-lease")
    count = len(db.audit_chain(session["session_id"]).events)
    with pytest.raises(GuardError):
        supervisor.reconcile()
    assert len(db.audit_chain(session["session_id"]).events) == count
    assert not any(entry["kind"] == "supervisor_termination_observed" for entry in supervisor.observations("run-1"))
    supervisor.close()


def test_tampered_process_identity_fails_before_signaling(tmp_path, worker):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    record_worker(supervisor, worker)
    row = db.connection.execute("SELECT * FROM supervisor_observations WHERE kind = 'supervisor_identity_verified'").fetchone()
    changed = json.loads(row["payload_json"])
    changed["start_ticks"] += 1
    db.connection.execute("UPDATE supervisor_observations SET payload_json = ? WHERE event_id = ?", (json.dumps(changed), row["event_id"]))
    db.connection.commit()
    supervisor.processes.terminate = lambda *_args: pytest.fail("tampered identity must never authorize a signal")
    with pytest.raises(GuardError, match="integrity mismatch"):
        supervisor.reconcile()
    assert worker.poll() is None
    supervisor.close()


@pytest.mark.parametrize("kind", [
    "supervisor_identity_verified",
    "supervisor_termination_requested",
    "supervisor_termination_observed",
    "supervisor_exit_observed",
])
def test_column_only_observation_reassignment_rejected_before_reconciliation(tmp_path, monkeypatch, kind):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    try:
        prepare(supervisor, session, "run-a")
        # Authored synthetic lifecycle data: impossible boot identity ensures
        # the QC reproduction requires no destructive wrong-process signal.
        payload = {
            "boot_id": "deliberately-old-boot", "pid": 999999, "pgid": 999999,
            "session_id": 999999, "start_ticks": 1, "launcher_id": "fixture-worker",
            "launcher_hash": HASH_B, "launched_argv_hash": argv_hash(("fixture-worker",)),
        }
        if kind == "supervisor_termination_requested":
            payload["signal"] = "SIGKILL"
        elif kind == "supervisor_termination_observed":
            payload.update({"pids": [999999], "signal": "SIGKILL"})
        elif kind == "supervisor_exit_observed":
            payload.update({"exit_code": 0, "timed_out": False, "stdout_hash": HASH_B, "stderr_hash": HASH_B})
        with db.transaction():
            supervisor._observe("run-a", kind, payload)
        assert supervisor.observations("run-a")[0]["payload"]["run_id"] == "run-a"
        assert db.recover_incomplete(run_ids=["run-a"]) == ["run-a"]
        prepare(supervisor, session, "run-b", "grant-b", "lease-b")
        assert supervisor.observations("run-b") == []
        row_before = dict(db.connection.execute(
            "SELECT * FROM supervisor_observations WHERE run_id = ? AND kind = ?", ("run-a", kind)
        ).fetchone())
        event_before = db.audit_chain(session["session_id"]).events
        # Precisely the independent QC mutation: only the ownership column.
        db.connection.execute("UPDATE supervisor_observations SET run_id = ? WHERE event_id = ?",
                              ("run-b", row_before["event_id"]))
        db.connection.commit()
        row_after = dict(db.connection.execute(
            "SELECT * FROM supervisor_observations WHERE event_id = ?", (row_before["event_id"],)
        ).fetchone())
        assert row_after == {**row_before, "run_id": "run-b"}
        assert db.audit_chain(session["session_id"]).events == event_before
        db.audit_chain(session["session_id"]).verify()

        def forbidden(*args, **kwargs):
            pytest.fail("reassigned observation must not authorize OS inspection or signaling")

        monkeypatch.setattr(supervisor.processes, "boot_id", forbidden)
        monkeypatch.setattr(supervisor.processes, "read", forbidden)
        monkeypatch.setattr(supervisor.processes, "group", forbidden)
        monkeypatch.setattr(supervisor.processes, "terminate", forbidden)
        monkeypatch.setattr(os, "killpg", forbidden)
        monkeypatch.setattr(signal, "pidfd_send_signal", forbidden)
        with pytest.raises(GuardError, match="execution ownership mismatch"):
            supervisor.observations("run-b")
        with pytest.raises(GuardError, match="execution ownership mismatch"):
            supervisor.reconcile()
        assert db.load_execution("run-b")["status"] == "prepared"
        assert db.load_execution("run-a")["status"] == "recovery_required"
        assert db.audit_chain(session["session_id"]).events == event_before
        with pytest.raises(GuardError, match="unreconciled"):
            prepare(supervisor, session, "run-c", "grant-c", "lease-c")
        # Startup uses the same guard; it cannot consume reassigned identity.
        supervisor.close()
        with pytest.raises(GuardError, match="execution ownership mismatch"):
            ExecutionSupervisor(db, processes=supervisor.processes)
        assert db.load_execution("run-b")["status"] == "prepared"
    finally:
        supervisor.close()
        db.close()


def test_observation_writer_rejects_contradictory_embedded_run_id(tmp_path):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    try:
        prepare(supervisor, session, "run-a")
        count = len(db.audit_chain(session["session_id"]).events)
        with pytest.raises(GuardError, match="execution ownership mismatch"):
            with db.transaction():
                supervisor._observe("run-a", "supervisor_exit_observed", {"run_id": "run-b", "exit_code": 0})
        assert supervisor.observations("run-a") == []
        assert len(db.audit_chain(session["session_id"]).events) == count
    finally:
        supervisor.close()
        db.close()


def test_running_without_identity_fails_closed(tmp_path):
    db, session = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    prepare(supervisor, session)
    db.mark_execution_started("run-1")
    with pytest.raises(GuardError, match="no verified process identity"):
        supervisor.reconcile()
    assert db.load_execution("run-1")["status"] == "running"
    supervisor.close()


def test_nonprivate_process_group_is_never_signaled(tmp_path, monkeypatch):
    # This child inherits pytest's group; killing that group would be unsafe.
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        identity = LinuxProcesses().read(process.pid).identity
        monkeypatch.setattr(os, "killpg", lambda *_args: pytest.fail("shared process group must never be signaled"))
        with pytest.raises(GuardError, match="private process group"):
            LinuxProcesses().terminate(identity)
        assert process.poll() is None
    finally:
        process.kill()
        process.wait(timeout=5)


def test_production_scanner_cannot_launch_without_supervisor(tmp_path):
    _, request, evidence, target, manifest = context(tmp_path, script="print('{}')")
    adapter = ScannerAdapter(manifest=manifest, evidence_store=evidence, authorized_target=target,
                             launcher=linux_bwrap_scanner_binding(target), now=NOW)
    with pytest.raises(GuardError, match="durable execution supervisor"):
        adapter.run(request)
    assert evidence.artifacts == ()


def test_only_one_live_supervisor_can_own_database(tmp_path):
    db, _ = running_store(tmp_path / "control.sqlite")
    supervisor = ExecutionSupervisor(db)
    with pytest.raises(GuardError, match="another supervisor"):
        ExecutionSupervisor(SQLiteControlPlane(db.path))
    supervisor.close()


@pytest.mark.parametrize("boundary", ["before_identity_commit", "after_running_commit"])
def test_actual_scanner_supervisor_sigkill_reopens_into_recovery(tmp_path, boundary):
    script = r'''
import os, signal, sys, threading, time
from pathlib import Path
from tests.test_supervisor import durable_scanner
adapter, request, evidence, supervisor = durable_scanner(Path(sys.argv[1]), script="import time; print('{}', flush=True); time.sleep(30)")
original = supervisor.processes.read
def crash_at_read(pid):
    snapshot = original(pid)
    print('child:' + str(pid), flush=True)
    if sys.argv[2] == 'before_identity_commit':
        os.kill(os.getpid(), signal.SIGKILL)
    def later():
        deadline = time.monotonic() + 4
        # Wait for the parent's SQLite transaction to become visible from a
        # separate connection; then kill while the actual worker is running.
        import sqlite3
        db = sqlite3.connect(supervisor.store.path)
        while time.monotonic() < deadline:
            row = db.execute('SELECT status FROM execution_runs WHERE run_id = ?', (request.evidence_id,)).fetchone()
            if row and row[0] == 'running': os.kill(os.getpid(), signal.SIGKILL)
            time.sleep(.01)
        raise RuntimeError('running commit was never observed')
    threading.Thread(target=later, daemon=True).start()
    return snapshot
supervisor.processes.read = crash_at_read
adapter.run(request)
'''
    child = subprocess.Popen([sys.executable, "-c", script, str(tmp_path), boundary],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        stdout, stderr = child.communicate(timeout=10)
        assert child.returncode == -signal.SIGKILL, stderr.decode(errors="replace")
        pid = int(next(line for line in stdout.splitlines() if line.startswith(b"child:")).split(b":", 1)[1])
        deadline = time.monotonic() + 3
        while LinuxProcesses().group(pid) and time.monotonic() < deadline:
            time.sleep(.01)
        assert not LinuxProcesses().group(pid)
        db = SQLiteControlPlane(tmp_path / "control.sqlite")
        old_status = db.load_execution("scan-1")["status"]
        assert old_status == ("prepared" if boundary == "before_identity_commit" else "running")
        reopened = ExecutionSupervisor(db)
        assert db.load_execution("scan-1")["status"] == "recovery_required"
        assert reopened.reconcile() == {}
        reopened.close()
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)


@pytest.mark.parametrize("boundary", ["after_popen", "after_identity", "worker_executing"])
def test_real_bwrap_die_with_parent_on_supervisor_sigkill(tmp_path, boundary):
    # Supervisor subprocess is killed at real launch boundaries. A probe in the
    # sandbox emits a heartbeat; it must stop even before running was committed.
    script = r'''
import os, signal, subprocess, sys, time
from pathlib import Path
from core.scanner import linux_bwrap_scanner_binding
from core.supervisor import LinuxProcesses
target = Path(sys.argv[1]); boundary = sys.argv[2]
binding = linux_bwrap_scanner_binding(target)
worker = "import time; print('worker-ready', flush=True);\nwhile True: print('heartbeat', flush=True); time.sleep(0.02)"
command = binding.launch(('/usr/bin/python3', '-c', worker))
p = subprocess.Popen(command, pass_fds=binding.pass_fds, start_new_session=True)
print('child:' + str(p.pid), flush=True)
if boundary == 'after_identity':
    assert LinuxProcesses().read(p.pid).identity.pgid == p.pid
elif boundary == 'worker_executing':
    time.sleep(0.3)
os.kill(os.getpid(), signal.SIGKILL)
'''
    target = tmp_path / "target"
    target.mkdir()
    outer = subprocess.Popen([sys.executable, "-c", script, str(target), boundary],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout, stderr = outer.communicate(timeout=8)
    assert outer.returncode == -signal.SIGKILL, stderr.decode(errors="replace")
    line = next(line for line in stdout.splitlines() if line.startswith(b"child:"))
    pid = int(line.split(b":", 1)[1])
    deadline = time.monotonic() + 3
    while LinuxProcesses().group(pid) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not LinuxProcesses().group(pid), (stdout, stderr)
    if boundary == "worker_executing":
        assert b"worker-ready" in stdout
        assert b"heartbeat" in stdout
