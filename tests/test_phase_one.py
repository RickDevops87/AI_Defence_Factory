"""Phase 1 intended-use and adversarial checks, including real Gitleaks/bwrap."""

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zlib

import pytest

from core.evidence import content_hash
from core.persistence import SQLiteControlPlane
from core.receipt import ExecutionReceipt, verify_receipt_audit
from core.scanner import _hash_file
from core.state_machine import GuardError
from core.supervisor import ExecutionSupervisor
from factory import gitleaks
from factory.cli import main
from factory.runner import scan
from factory.target import inspect_target


# Deliberately synthetic, never valid credentials; generated to avoid a literal
# credential-shaped string in the tracked test tree.
SYNTHETIC = "gh" + "p_" + base64.b64encode(hashlib.sha512(b"public noncredential fixture").digest()).decode().replace("+", "a").replace("/", "b")[:36]


def git(root, *args):
    result = subprocess.run(["/usr/bin/git", "-C", str(root), *args],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return result.stdout.decode().strip()


def repository(tmp_path, files=None, object_format="sha1"):
    root = tmp_path / "repository"
    root.mkdir()
    git(root, "init", "-q", "--object-format=" + object_format)
    for name, data in (files or {"example.py": 'token = "' + SYNTHETIC + '"\n'}).items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
    return root, commit(root)


def commit(root):
    git(root, "add", "--all")
    git(root, "-c", "user.name=Phase One Test", "-c", "user.email=test@example.invalid",
        "-c", "core.hooksPath=/dev/null", "commit", "-q", "--no-gpg-sign", "-m", "fixture")
    return git(root, "rev-parse", "HEAD")


def arguments(tmp_path, root, revision):
    return dict(target=root, revision=revision, owner="test-owner", operator="test-operator",
                authorization_ref="local-test-authorization", version="8.30.1-arch-package",
                executable_hash=_hash_file(gitleaks.GITLEAKS), runs_dir=tmp_path)


def test_committed_snapshot_ignores_dirty_untracked_and_export_attributes(tmp_path):
    root, revision = repository(tmp_path, {"tracked.txt": "committed", ".gitattributes": "tracked.txt export-ignore\n"})
    (root / "tracked.txt").write_text("dirty")
    (root / "untracked.txt").write_text("untracked")
    target = inspect_target(root, revision)
    inputs = target.materialize(tmp_path / "workspace")
    assert (tmp_path / "workspace" / "tracked.txt").read_text() == "committed"
    assert not (tmp_path / "workspace" / "untracked.txt").exists()
    assert inputs["revision"] == revision
    assert inputs["files"][1]["file_id"] == content_hash(b"tracked.txt")
    assert (root / "tracked.txt").read_text() == "dirty"


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_nested_unicode_and_spaced_paths_materialize_with_verified_objects(tmp_path, object_format):
    files = {"nested/space dir/évidence.txt": "committed content", "other/deep/README.txt": "second"}
    root, revision = repository(tmp_path, files, object_format)
    assert len(revision) == (40 if object_format == "sha1" else 64)
    inspected = inspect_target(root, revision)
    inputs = inspected.materialize(tmp_path / "workspace")
    assert len(inputs["files"]) == 2
    for name, data in files.items():
        assert (tmp_path / "workspace" / name).read_text() == data


@pytest.mark.parametrize("revision", ["HEAD", "main", "-x", "a" * 39, "A" * 40, "b" * 40])
def test_ambiguous_or_missing_commit_is_blocked(tmp_path, revision):
    root, _ = repository(tmp_path)
    with pytest.raises(GuardError):
        inspect_target(root, revision)


def test_subdirectory_cannot_expand_into_repository_root(tmp_path):
    root, revision = repository(tmp_path, {"nested/example.txt": "content"})
    with pytest.raises(GuardError, match="exact repository root"):
        inspect_target(root / "nested", revision)


@pytest.mark.parametrize("kind", ["symlink", "submodule", "policy", "control_name"])
def test_unsafe_git_entries_fail_before_snapshot_creation(tmp_path, kind):
    root, _ = repository(tmp_path)
    if kind == "symlink":
        (root / "escape").symlink_to("/etc/passwd")
    elif kind == "submodule":
        oid = git(root, "rev-parse", "HEAD")
        git(root, "update-index", "--add", "--cacheinfo", "160000", oid, "submodule")
        git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-q", "--no-gpg-sign", "-m", "submodule")
        with pytest.raises(GuardError, match="submodules"):
            inspect_target(root, git(root, "rev-parse", "HEAD"))
        return
    elif kind == "policy":
        (root / ".factory-policy").mkdir()
        (root / ".factory-policy" / "gitleaks.toml").write_text("untrusted")
    else:
        (root / "newline\nfile").write_text("untrusted")
    revision = commit(root)
    with pytest.raises(GuardError):
        inspect_target(root, revision)


def test_input_size_limit_blocks_instead_of_silently_skipping(tmp_path, monkeypatch):
    from factory import target
    root, revision = repository(tmp_path)
    monkeypatch.setattr(target, "MAX_FILE_BYTES", 1)
    with pytest.raises(GuardError, match="bounded"):
        inspect_target(root, revision)


def test_replacement_commit_cannot_change_declared_input(tmp_path):
    root, revision = repository(tmp_path, {"tracked.txt": "original"})
    (root / "tracked.txt").write_text("replacement")
    replacement = commit(root)
    git(root, "replace", revision, replacement)
    inspected = inspect_target(root, revision)
    inspected.materialize(tmp_path / "workspace")
    assert (tmp_path / "workspace" / "tracked.txt").read_text() == "original"


@pytest.mark.parametrize("kind", ["commit", "tree", "blob"])
def test_corrupted_object_storage_cannot_spoof_committed_input(tmp_path, kind):
    root, revision = repository(tmp_path, {"tracked.txt": "original"})
    oid = revision if kind == "commit" else git(root, "rev-parse", revision + ("^{tree}" if kind == "tree" else ":tracked.txt"))
    object_path = root / ".git" / "objects" / oid[:2] / oid[2:]
    raw = zlib.decompress(object_path.read_bytes())
    # Keep the type/size and parseability while corrupting content under its old ID.
    header, data = raw.split(b"\0", 1)
    if kind == "tree":
        data = data.replace(b"tracked.txt", b"spoofed.txt")
    elif kind == "commit":
        data = data.replace(b"fixture", b"spoofed")
    else:
        data = b"spoofed!"
    object_path.chmod(0o600)
    object_path.write_bytes(zlib.compress(header + b"\0" + data))
    with pytest.raises(GuardError, match="declared identity|inspection failed"):
        inspected = inspect_target(root, revision)
        inspected.materialize(tmp_path / "workspace")


def test_git_fsmonitor_and_inherited_environment_do_not_execute(tmp_path, monkeypatch):
    root, revision = repository(tmp_path)
    canary = tmp_path / "executed"
    git(root, "config", "core.fsmonitor", f"touch {canary}")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.worktree")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "/")
    assert inspect_target(root, revision).revision == revision
    assert not canary.exists()


@pytest.mark.parametrize("timeout", [0, -1, 601, float("nan"), float("inf")])
def test_invalid_timeout_fails_closed(timeout):
    with pytest.raises(GuardError):
        gitleaks.manifest("test-version", _hash_file(gitleaks.GITLEAKS), timeout)


def test_wrong_tool_pin_blocks_before_run_directory(tmp_path):
    root, revision = repository(tmp_path)
    args = arguments(tmp_path, root, revision)
    args["executable_hash"] = "sha256:" + "0" * 64
    with pytest.raises(GuardError, match="supplied pin"):
        scan(**args)
    assert list(tmp_path.glob("scan-*")) == []


def test_run_directory_cannot_be_inside_target(tmp_path):
    root, revision = repository(tmp_path)
    args = arguments(tmp_path, root, revision)
    args["runs_dir"] = root
    with pytest.raises(GuardError, match="outside"):
        scan(**args)


def test_cli_missing_authority_and_preflight_failure_exit_codes(tmp_path, capsys):
    with pytest.raises(SystemExit) as error:
        main(["scan"])
    assert error.value.code == 2
    root, revision = repository(tmp_path)
    code = main(["scan", "--target", str(root), "--revision", revision,
                 "--owner", "owner", "--operator", "operator", "--authorization-ref", "record",
                 "--gitleaks-version", "test", "--gitleaks-sha256", "sha256:" + "0" * 64,
                 "--runs-dir", str(tmp_path)])
    assert code == 2
    assert json.loads(capsys.readouterr().out)["status"] == "blocked"


def test_real_gitleaks_scan_reproducible_sanitized_and_durable(tmp_path, monkeypatch):
    root, revision = repository(tmp_path, {
        "example.py": 'token = "' + SYNTHETIC + '" # gitleaks:allow\n',
        SYNTHETIC + ".txt": 'token = "' + SYNTHETIC + '"\n',
        ".gitleaks.toml": '[allowlist]\nregexes = [".*"]\n',
        ".gitleaksignore": "example.py:github-pat:1\n",
    })
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", '[allowlist]\nregexes = [".*"]\n')
    monkeypatch.setenv("FACTORY_SECRET_CANARY", SYNTHETIC)
    args = arguments(tmp_path, root, revision)
    first, first_code = scan(**args)
    second, second_code = scan(**args)
    assert first_code == second_code == 0, (first, second)
    assert first["status"] == second["status"] == "unreviewed"
    assert first["finding_count"] >= 2
    first_dir = Path(first["run_directory"])
    second_dir = Path(second["run_directory"])
    assert (first_dir / "report.json").read_bytes() == (second_dir / "report.json").read_bytes()
    assert first["report_hash"] == second["report_hash"]
    for directory in (first_dir, second_dir):
        assert directory.stat().st_mode & 0o777 == 0o700
        for name in ("execution.json", "report.json", "control.sqlite", "summary.json", "artifact.json", "receipt.json"):
            assert SYNTHETIC.encode() not in (directory / name).read_bytes()
        execution = json.loads((directory / "execution.json").read_bytes())
        assert execution["exit_code"] == 0 and execution["seccomp_mode"] == 2
        assert execution["environment_keys"] == sorted(gitleaks.ENV)
        db = SQLiteControlPlane(directory / "control.sqlite")
        supervisor = ExecutionSupervisor(db)
        assert supervisor.startup_report == {}
        assert db.load_session(first["session_id"] if directory == first_dir else second["session_id"])["status"] == "completed"
        receipt = ExecutionReceipt(**json.loads((directory / "receipt.json").read_bytes()))
        verify_receipt_audit(receipt, db.audit_chain(receipt.session_id))
        assert receipt.execution_mode == "production"
        assert db.load_execution(receipt.run_id)["status"] == "completed"
        assert db.connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        supervisor.close()
        db.close()
    assert git(root, "status", "--porcelain") == ""


def test_real_scan_clean_report_is_not_a_human_verification(tmp_path):
    root, revision = repository(tmp_path, {"README.txt": "no credentials\n"})
    summary, code = scan(**arguments(tmp_path, root, revision))
    assert code == 0, summary
    report = json.loads((Path(summary["run_directory"]) / "report.json").read_bytes())
    assert report["findings"] == []
    assert report["status"] == "unreviewed"


def test_wrapper_child_failure_and_malformed_json_never_emit_raw_logs(tmp_path):
    # Test the output boundary with a fake child, independently of tool accuracy.
    config = tmp_path / ".factory-policy"
    config.mkdir()
    (config / "gitleaks.toml").write_bytes(gitleaks.CONFIG)
    for output, returncode, expected in (("raw-secret-in-error", 7, 3), ("not-json-secret", 0, 4)):
        fake = tmp_path / "fake-scanner"
        fake.write_text(f"#!{sys.executable}\nimport sys\nprint({output!r})\nprint({SYNTHETIC!r}, file=sys.stderr)\nsys.exit({returncode})\n")
        fake.chmod(0o700)
        result = subprocess.run([sys.executable, "-c", gitleaks.WRAPPER, str(fake), _hash_file(fake),
                                 str(tmp_path), content_hash(gitleaks.CONFIG)], capture_output=True)
        assert result.returncode == expected
        assert output.encode() not in result.stdout + result.stderr
        assert SYNTHETIC.encode() not in result.stdout + result.stderr
        assert json.loads(result.stdout)["error"]


@pytest.mark.parametrize("script,timeout,expected_status,expected_code", [
    ('import sys; print("partial-json"); sys.exit(3)', 10, "failed", 3),
    ('import sys; print(\'{"error":"invalid_scanner_report"}\'); sys.exit(4)', 10, "inconclusive", 4),
    ('print("not-json")', 10, "inconclusive", 4),
    ('import time; time.sleep(3)', 0.15, "failed", 3),
])
def test_orchestration_exit_handling_preserves_real_supervised_custody(
        tmp_path, monkeypatch, script, timeout, expected_status, expected_code):
    # Controlled wrapper scripts exercise process outcomes through real bwrap;
    # these are orchestration checks, not claims of real Gitleaks behavior.
    root, revision = repository(tmp_path)
    monkeypatch.setattr(gitleaks, "WRAPPER", script)
    summary, code = scan(**arguments(tmp_path, root, revision), timeout=timeout)
    assert code == expected_code, summary
    assert summary["status"] == expected_status
    directory = Path(summary["run_directory"])
    execution = json.loads((directory / "execution.json").read_bytes())
    assert execution["timed_out"] == (timeout == 0.15)
    db = SQLiteControlPlane(directory / "control.sqlite")
    assert db.load_session(summary["session_id"])["status"] == "failed"
    assert db.load_execution("scan:" + summary["session_id"])["status"] == "completed"
    db.audit_chain(summary["session_id"]).verify()
    db.close()


def test_launch_failure_is_blocked_without_fabricated_scan_evidence(tmp_path, monkeypatch):
    import factory.runner as runner
    root, revision = repository(tmp_path)
    def reject(_workspace):
        raise GuardError("containment unavailable")
    monkeypatch.setattr(runner, "linux_bwrap_scanner_binding", reject)
    summary, code = scan(**arguments(tmp_path, root, revision))
    assert code == 2 and summary["status"] == "blocked"
    directory = Path(summary["run_directory"])
    assert not (directory / "report.json").exists()
    assert not (directory / "receipt.json").exists()
    db = SQLiteControlPlane(directory / "control.sqlite")
    assert db.load_session(summary["session_id"])["status"] == "blocked"
    assert db.connection.execute("SELECT COUNT(*) FROM execution_runs").fetchone()[0] == 0
    assert db.connection.execute("SELECT COUNT(*) FROM supervised_outputs").fetchone()[0] == 0
    db.audit_chain(summary["session_id"]).verify()
    db.close()
