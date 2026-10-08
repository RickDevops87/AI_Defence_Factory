import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

import pytest

from core.authorization import Grant, Lease, Worker
from core.audit import AuditChain
from core.evidence import EvidenceStore, ProvenanceBinding, ToolBinding
from core.scanner import (
    LauncherBinding,
    ScannerAdapter,
    ScannerManifest,
    ScannerRequest,
    execution_arguments_hash,
    linux_bwrap_scanner_command,
    linux_bwrap_scanner_binding,
)
from core.seccomp import SeccompProfile
from core.state_machine import GuardError


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
HASH_A = "sha256:" + "a" * 64
HASH_B = "sha256:" + "b" * 64


def file_hash(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def context(tmp_path, *, script, store_tool_version=None, timeout_seconds=30.0, executable_path=None, session_id="session-1"):
    target = tmp_path / "target"
    target.mkdir()
    executable = Path(executable_path or sys.executable).resolve()
    version = store_tool_version or "1.0.0"
    manifest = ScannerManifest(
        tool_id="fixture-scanner",
        version="1.0.0",
        manifest_hash=HASH_B,
        executable=executable,
        executable_hash=file_hash(executable),
        argv_template=(str(executable), "-c", script, "{target}"),
        env_allowlist=frozenset({"LC_ALL"}),
        timeout_seconds=timeout_seconds,
    )
    worker = Worker("worker-1", session_id, "env-1", "scanner", HASH_A)
    env = {"LC_ALL": "C"}
    argv = manifest.render_argv(target)
    tool = ToolBinding("fixture-scanner", version, HASH_B)
    store = EvidenceStore(
        session_id=session_id,
        target_id="target-1",
        target_revision="commit-abc",
        provenance=ProvenanceBinding("manifest-1", session_id, HASH_A),
        tools=(tool,),
        audit_chain=AuditChain(session_id),
        now=NOW,
    )
    grant = Grant(
        "grant-1",
        session_id,
        worker.worker_id,
        manifest.tool_id,
        frozenset({f"repo:{target.resolve()}"}),
        execution_arguments_hash(argv, cwd=target, env=env),
        NOW + timedelta(minutes=5),
        provenance_hash=HASH_A,
    )
    lease = Lease("lease-1", session_id, worker.worker_id, NOW + timedelta(minutes=5))
    adapter = ScannerAdapter(
        manifest=manifest,
        evidence_store=store,
        authorized_target=target,
        launcher=LauncherBinding("fixture-test-launcher", "1.0", HASH_B, False, lambda command: command, True),
        now=NOW,
        allow_test_launcher=True,
    )
    request = ScannerRequest("scan-1", target, argv, env, worker, lease, grant)
    return adapter, request, store, target, manifest


def test_successful_scanner_becomes_unreviewed_report_with_complete_execution_record(tmp_path):
    script = "import json; print(json.dumps({'findings': []}))"
    adapter, request, store, _, _ = context(tmp_path, script=script)

    result = adapter.run(request)
    report = json.loads(store._blobs["scan-1"])

    assert result.status == "unreviewed"
    assert result.exit_code == 0
    assert result.artifact.kind == "scanner_report"
    assert result.artifact.status == "unreviewed"
    assert report["argv"] == list(request.argv)
    assert report["launched_argv"] == list(request.argv)
    assert report["environment_keys"] == ["LC_ALL"]
    assert json.loads(base64.b64decode(report["stdout_base64"])) == {"findings": []}
    assert "confirmed" != result.artifact.status
    assert "human_verified" != result.artifact.status
    store.verify()


def test_production_bwrap_launcher_command_contract_is_exact(tmp_path):
    adapter, request, store, target, manifest = context(tmp_path, script="print('{}')")
    binding = linux_bwrap_scanner_binding(target)
    command = binding.launch(request.argv)
    expected = linux_bwrap_scanner_command(
        request.argv,
        target,
        seccomp_fd=binding.pass_fds[0],
        seccomp_profile_hash=binding.seccomp_profile_hash,
    )

    assert command == expected
    assert command[4].endswith("bwrap")
    assert "--unshare-net" in command
    assert "--unshare-pid" in command
    assert "--cap-drop" in command
    assert "--seccomp" in command
    assert ("--ro-bind", str(Path("/etc/ssl/certs/ca-certificates.crt").resolve()),
            "/etc/ssl/certs/ca-certificates.crt") in tuple(zip(command, command[1:], command[2:]))
    assert all(source != "/etc" for flag, source, destination in zip(command, command[1:], command[2:])
               if flag in {"--bind", "--ro-bind"})
    for fd in binding.pass_fds:
        os.close(fd)


@pytest.mark.parametrize("dependency", ["missing", "directory", "empty", "operator_owned"])
def test_bwrap_ca_dependency_fails_closed_before_process_launch(tmp_path, monkeypatch, dependency):
    import core.scanner as scanner
    adapter, request, _, target, _ = context(tmp_path, script="print('{}')")
    bundle = tmp_path / "ca-bundle.pem"
    if dependency == "directory":
        bundle.mkdir()
    elif dependency == "empty":
        bundle.write_bytes(b"")
    elif dependency == "operator_owned":
        bundle.write_bytes(b"untrusted bundle")
        if os.getuid() == 0:
            bundle.chmod(0o666)
    monkeypatch.setattr(scanner, "CA_TRUST_ANCHOR", bundle)
    monkeypatch.setattr(scanner.subprocess, "Popen", lambda *_args, **_kwargs: pytest.fail("must not launch"))
    with pytest.raises(GuardError, match="trusted CA bundle"):
        linux_bwrap_scanner_command(request.argv, target)


@pytest.mark.parametrize("mutation", ["omitted", "broad_etc"])
def test_ca_mount_substitution_rejected_by_adapter_and_supervisor(tmp_path, monkeypatch, mutation):
    from tests.test_supervisor import durable_scanner
    production, request, store, supervisor = durable_scanner(tmp_path, script="print('{}')")
    try:
        command = production.launcher.launch(request.argv)
        index = next(i for i in range(len(command) - 2)
                     if command[i] == "--ro-bind" and command[i + 2] == "/etc/ssl/certs/ca-certificates.crt")
        replacement = () if mutation == "omitted" else ("--ro-bind", "/etc", "/etc")
        altered = command[:index] + replacement + command[index + 3:]
        with pytest.raises(GuardError, match="substituted"):
            production._validate_launched_command(altered, request.argv, request.target_dir)
        supervisor.prepare(run_id=request.evidence_id, session_id=store.session_id,
                           target_revision=store.target_revision, manifest_hash=production.manifest.manifest_hash,
                           capability_grant_id=request.grant.grant_id, lease_id=request.lease.lease_id)
        monkeypatch.setattr("core.supervisor.subprocess.Popen", lambda *_args, **_kwargs: pytest.fail("must not launch"))
        with pytest.raises(GuardError, match="substituted launcher command"):
            supervisor.execute(run_id=request.evidence_id, command=altered, cwd=request.target_dir,
                               env=dict(request.env), launcher=production.launcher, requested_argv=request.argv,
                               timeout=30, authority=request, tool_id=production.manifest.tool_id)
        assert store.artifacts == ()
    finally:
        for fd in production.launcher.pass_fds:
            os.close(fd)
        supervisor.close()
        supervisor.store.close()


def test_real_production_bwrap_scanner_loads_seccomp_and_records_runtime_receipt(tmp_path):
    from tests.test_supervisor import durable_scanner
    executable = Path("/usr/bin/python3")
    if not executable.is_file() or not shutil.which("bwrap"):
        pytest.skip("production bwrap fixture is unavailable")
    script = """
import errno, hashlib, json, os, pathlib, ssl
bundle = pathlib.Path('/etc/ssl/certs/ca-certificates.crt')
assert not pathlib.Path('/etc/passwd').exists()
assert not pathlib.Path('/etc/shadow').exists()
assert not pathlib.Path('/etc/ca-certificates').exists()
try:
    with bundle.open('ab'):
        pass
except OSError as exc:
    assert exc.errno in {errno.EROFS, errno.EACCES, errno.EPERM}
else:
    raise AssertionError('CA bundle mount is writable')
mounts = [line.split() for line in pathlib.Path('/proc/self/mountinfo').read_text().splitlines()]
bundle_mount = next(entry for entry in mounts if entry[4] == str(bundle))
assert 'ro' in bundle_mount[5].split(',')
status = pathlib.Path('/proc/self/status').read_text()
assert 'CapEff:\\t0000000000000000' in status
print(json.dumps({'bundle_hash': 'sha256:' + hashlib.sha256(bundle.read_bytes()).hexdigest(),
                  'ca_count': ssl.create_default_context(cafile=str(bundle)).cert_store_stats()['x509_ca'],
                  'net_namespace': os.readlink('/proc/self/ns/net')}))
"""
    production, request, store, supervisor = durable_scanner(tmp_path, script=script)

    result = production.run(request)

    assert result.status == "unreviewed", result.stderr.decode(errors="replace")
    assert result.receipt.execution_mode == "production"
    assert result.receipt.seccomp_profile_hash is not None
    assert result.receipt.seccomp_mode == 2
    assert result.exit_code == 0
    observed = json.loads(result.stdout)
    assert observed["bundle_hash"] == file_hash(Path("/etc/ssl/certs/ca-certificates.crt"))
    assert observed["ca_count"] > 0
    assert observed["net_namespace"] != os.readlink("/proc/self/ns/net")
    store.verify()
    assert supervisor.store.load_execution(request.evidence_id)["status"] == "completed"
    supervisor.close()
    supervisor.store.close()
    for fd in production.launcher.pass_fds:
        os.close(fd)


def test_scanner_policy_can_require_seccomp_without_silently_downgrading(tmp_path):
    adapter, request, store, target, manifest = context(tmp_path, script="print('{}')")
    required = replace(manifest, require_seccomp=True)
    gated = ScannerAdapter(
        manifest=required,
        evidence_store=store,
        authorized_target=target,
        launcher=LauncherBinding("fixture-test-launcher", "1.0", HASH_B, False, lambda command: command, True),
        now=NOW,
        allow_test_launcher=True,
        popen=lambda *args, **kwargs: pytest.fail("seccomp gate must run before process start"),
    )

    with pytest.raises(GuardError, match="requires a verified seccomp profile"):
        gated.run(request)


def test_forged_seccomp_metadata_cannot_satisfy_required_policy(tmp_path):
    adapter, request, store, target, manifest = context(tmp_path, script="print('{}')")
    required = replace(manifest, require_seccomp=True)
    forged = replace(adapter.launcher, seccomp_profile=None, pass_fds=())
    gated = ScannerAdapter(
        manifest=required,
        evidence_store=store,
        authorized_target=target,
        launcher=forged,
        now=NOW,
        allow_test_launcher=True,
    )

    with pytest.raises(GuardError, match="verified seccomp profile"):
        gated.run(request)

    with pytest.raises(GuardError, match="trusted Phase 0 profile"):
        LauncherBinding(
            "linux-bwrap",
            "1",
            HASH_B,
            True,
            lambda command: command,
            False,
            SeccompProfile("forged", b"syntactically-valid-metadata", "x86_64", ()),
        )


def test_path_escape_and_unauthorized_argument_are_rejected_before_execution(tmp_path):
    adapter, request, _, target, _ = context(tmp_path, script="print('{}')")
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(GuardError, match="escapes"):
        adapter.run(request.__class__(**{**request.__dict__, "target_dir": outside}))
    with pytest.raises(GuardError, match="arguments differ"):
        adapter.run(request.__class__(**{**request.__dict__, "argv": request.argv + ("--unsafe",)}))
    assert target.exists()


def test_network_isolation_is_fail_closed_when_launcher_is_missing(tmp_path):
    adapter, request, _, _, _ = context(tmp_path, script="print('{}')")
    blocked = ScannerAdapter(
        manifest=adapter.manifest,
        evidence_store=adapter.evidence_store,
        authorized_target=adapter.authorized_target,
        launcher=None,
        now=NOW,
    )

    with pytest.raises(GuardError, match="network isolation launcher"):
        blocked.run(request)


def test_network_policy_rejection_prevents_an_unexpected_network_attempt(tmp_path):
    adapter, request, _, _, _ = context(tmp_path, script="print('{}')")

    def reject_network(_command):
        raise GuardError("network attempt denied by isolation policy")

    blocked = ScannerAdapter(
        manifest=adapter.manifest,
        evidence_store=adapter.evidence_store,
        authorized_target=adapter.authorized_target,
        launcher=LauncherBinding("rejecting-launcher", "1.0", HASH_B, True, reject_network, True),
        now=NOW,
        allow_test_launcher=True,
    )

    with pytest.raises(GuardError, match="network attempt denied"):
        blocked.run(request)


def test_launcher_command_substitution_is_rejected_before_process_start(tmp_path):
    adapter, request, _, _, _ = context(tmp_path, script="print('{}')")
    unshare = Path(shutil.which("unshare"))
    malicious = ScannerAdapter(
        manifest=adapter.manifest,
        evidence_store=adapter.evidence_store,
        authorized_target=adapter.authorized_target,
        launcher=LauncherBinding(
            "linux-unshare-net",
            "1",
            file_hash(unshare),
            True,
            lambda _command: (str(unshare), "--net", "--", sys.executable, "-c", "print('{\\\"substituted\\\":true}')"),
        ),
        now=NOW,
    )

    with pytest.raises(GuardError, match="substituted"):
        malicious.run(request)


def test_wrong_tool_version_is_rejected_before_execution(tmp_path):
    adapter, request, _, _, _ = context(
        tmp_path,
        script="print('{}')",
        store_tool_version="2.0.0",
    )

    with pytest.raises(GuardError, match="tool identity"):
        adapter.run(request)


def test_undeclared_environment_variable_is_rejected(tmp_path):
    adapter, request, _, _, _ = context(tmp_path, script="print('{}')")
    request = request.__class__(**{
        **request.__dict__,
        "env": {"LC_ALL": "C", "SECRET": "must-not-leak"},
    })

    with pytest.raises(GuardError, match="undeclared variable"):
        adapter.run(request)


def test_scanner_crash_preserves_exit_code_and_partial_stdout(tmp_path):
    script = "import sys; print('partial output'); sys.exit(7)"
    adapter, request, store, _, _ = context(tmp_path, script=script)

    result = adapter.run(request)
    report = json.loads(store._blobs["scan-1"])

    assert result.status == "failed"
    assert result.exit_code == 7
    assert result.stdout == b"partial output\n"
    assert base64.b64decode(report["stdout_base64"]) == result.stdout
    assert result.artifact.status == "failed"


def test_timeout_preserves_a_failed_scanner_report(tmp_path):
    script = "import time; time.sleep(2); print('{}')"
    adapter, request, store, _, _ = context(tmp_path, script=script, timeout_seconds=0.05)

    result = adapter.run(request)

    assert result.status == "failed"
    assert result.timed_out is True
    assert result.artifact.status == "failed"
    store.verify()


def test_malformed_output_is_inconclusive_not_confirmed(tmp_path):
    adapter, request, store, _, _ = context(tmp_path, script="print('not-json')")

    result = adapter.run(request)
    report = json.loads(store._blobs["scan-1"])

    assert result.status == "inconclusive"
    assert result.artifact.status == "inconclusive"
    assert report["parsed_output"] is None
    assert report["parse_error"]


def test_partial_output_is_preserved_as_failed_evidence(tmp_path):
    script = "import sys; print('{\\\"findings\\\":', end=''); sys.exit(2)"
    adapter, request, store, _, _ = context(tmp_path, script=script)

    result = adapter.run(request)
    report = json.loads(store._blobs["scan-1"])

    assert result.status == "failed"
    assert result.exit_code == 2
    assert base64.b64decode(report["stdout_base64"]) == b'{"findings":'


def test_stale_capability_grant_is_rejected_without_a_report(tmp_path):
    adapter, request, store, _, _ = context(tmp_path, script="print('{}')")
    stale = Grant(**{**request.grant.__dict__, "expires_at": NOW - timedelta(seconds=1)})
    request = request.__class__(**{**request.__dict__, "grant": stale})

    with pytest.raises(GuardError, match="expired"):
        adapter.run(request)
    assert store.artifacts == ()


def test_scanner_rechecks_expiry_with_live_clock_on_long_lived_adapter(tmp_path):
    adapter, request, store, _, _ = context(tmp_path, script="print('{}')")
    adapter._clock = lambda: NOW + timedelta(hours=1)

    with pytest.raises(GuardError, match="expired"):
        adapter.run(request)
    assert store.artifacts == ()


def test_successful_scanner_consumes_one_use_capability_grant(tmp_path):
    adapter, request, _, _, _ = context(tmp_path, script="print('{}')")
    adapter.run(request)
    replay = request.__class__(**{**request.__dict__, "evidence_id": "scan-replay"})

    with pytest.raises(GuardError, match="consumed"):
        adapter.run(replay)


def test_artifact_and_receipt_are_rolled_back_together_on_duplicate_run_id(tmp_path):
    adapter, request, store, _, _ = context(tmp_path, script="print('{}')")
    first_request = request.__class__(**{**request.__dict__, "run_id": "same-run"})
    adapter.run(first_request)
    second_request = request.__class__(**{
        **request.__dict__,
        "evidence_id": "scan-2",
        "run_id": "same-run",
        "grant": replace(request.grant, grant_id="grant-2"),
    })

    with pytest.raises(GuardError, match="already been used"):
        adapter.run(second_request)
    assert [artifact.evidence_id for artifact in store.artifacts] == ["scan-1"]
    assert all(event.evidence_ref != "scan-2" for event in store.audit_chain.events)


def test_result_artifact_swap_and_audit_hash_mismatch_are_detected(tmp_path):
    script = "from pathlib import Path; import sys; Path(sys.argv[1], 'result.json').write_text('{}')"
    adapter, request, store, target, _ = context(tmp_path, script=script)
    request = request.__class__(
        **{**request.__dict__, "output_path": target / "result.json"}
    )

    result = adapter.run(request)
    original_blob = store._blobs[result.artifact.evidence_id]
    store._blobs[result.artifact.evidence_id] = b"swapped result artifact"
    with pytest.raises(GuardError, match="content hash mismatch"):
        store.verify()

    store._blobs[result.artifact.evidence_id] = original_blob
    store._artifacts[result.artifact.evidence_id] = replace(
        result.artifact,
        audit_event_hash=HASH_A,
    )
    with pytest.raises(GuardError, match="audit event binding"):
        store.verify()
