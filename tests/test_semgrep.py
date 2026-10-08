"""Semgrep adapter contract tests; connected Semgrep is unavailable on this host."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.scanner import _hash_file
from core.state_machine import GuardError
from factory import semgrep


RAW_SECRET = "synthetic-semgrep-source-must-not-cross-boundary"


def hash_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def fake_tool(tmp_path, payload, *, code=0, stderr=""):
    path = tmp_path / "fake-semgrep"
    path.write_text(
        "#!" + sys.executable + "\n"
        "import json,sys\n"
        "print(json.dumps(" + repr(payload) + "))\n"
        "print(" + repr(stderr) + ", file=sys.stderr)\n"
        "sys.exit(" + str(code) + ")\n"
    )
    path.chmod(0o700)
    return path


def rules(tmp_path, content=b"rules:\n  - id: test.rule\n"):
    path = tmp_path / "rules.yml"
    path.write_bytes(content)
    path.chmod(0o600)
    return path


def run_wrapper(tmp_path, payload, *, code=0, stderr="", rules_bytes=b"rules:\n"):
    tool = fake_tool(tmp_path, payload, code=code, stderr=stderr)
    target = tmp_path / "target"
    (target / ".factory-policy").mkdir(parents=True)
    (target / ".factory-policy" / "semgrep.yml").write_bytes(rules_bytes)
    (target / "example.py").write_text("print('fixture')\n")
    expected_rules = hash_bytes(rules_bytes)
    result = subprocess.run(
        [sys.executable, "-c", semgrep.WRAPPER, str(tool), _hash_file(tool), str(target), expected_rules],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return result


def test_semgrep_wrapper_normalizes_findings_and_excludes_message_source_and_diagnostics(tmp_path):
    payload = {"results": [{
        "check_id": "python.lang.security.audit",
        "path": str(tmp_path / "target" / "example.py"),
        "start": {"line": 1, "col": 1}, "end": {"line": 1, "col": 8},
        "extra": {"severity": "WARNING", "message": RAW_SECRET,
                  "lines": RAW_SECRET, "metavars": {"$X": RAW_SECRET}},
    }], "errors": [], "paths": {"scanned": ["example.py"]}}
    result = run_wrapper(tmp_path, payload, stderr=RAW_SECRET)
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report == {"schema_version": "semgrep-sanitized.v1", "findings": [{
        "file_id": hash_bytes(b"example.py"), "rule_id": "python.lang.security.audit",
        "start_line": 1, "end_line": 1, "start_col": 1, "end_col": 8, "severity": "WARNING",
    }]}
    assert RAW_SECRET.encode() not in result.stdout + result.stderr


@pytest.mark.parametrize("payload", [
    {"results": [], "errors": [{"message": RAW_SECRET}]},
    {"results": [{"check_id": "bad", "path": "../escape.py", "start": {"line": 1},
                   "end": {"line": 1}, "extra": {"severity": "INFO"}}], "errors": []},
    {"results": [{"check_id": "bad", "path": "example.py", "start": {"line": 0},
                   "end": {"line": 1}, "extra": {"severity": "INFO"}}], "errors": []},
    {"results": [{"check_id": "bad", "path": "example.py", "start": {"line": 1},
                   "end": {"line": 1}, "extra": {"severity": "CRITICAL"}}], "errors": []},
])
def test_semgrep_wrapper_rejects_errors_paths_lines_and_unknown_severity(tmp_path, payload):
    result = run_wrapper(tmp_path, payload)
    assert result.returncode == 4
    assert json.loads(result.stdout)["error"] in {
        "scanner_report_errors", "invalid_scanner_path", "invalid_scanner_finding"
    }
    assert RAW_SECRET.encode() not in result.stdout + result.stderr


def test_semgrep_wrapper_hides_child_failure_and_raw_stderr(tmp_path):
    result = run_wrapper(tmp_path, {"results": []}, code=7, stderr=RAW_SECRET)
    assert result.returncode == 3
    assert json.loads(result.stdout) == {"error": "scanner_failed", "scanner_exit_code": 7}
    assert RAW_SECRET.encode() not in result.stdout + result.stderr


def test_semgrep_wrapper_rejects_tool_or_rules_identity_mismatch(tmp_path):
    payload = {"results": [], "errors": []}
    tool = fake_tool(tmp_path, payload)
    target = tmp_path / "target"
    (target / ".factory-policy").mkdir(parents=True)
    (target / ".factory-policy" / "semgrep.yml").write_bytes(b"rules:\n")
    result = subprocess.run([sys.executable, "-c", semgrep.WRAPPER, str(tool), "sha256:" + "0" * 64,
                             str(target), hash_bytes(b"rules:\n")], capture_output=True)
    assert result.returncode == 3
    assert json.loads(result.stdout)["error"] == "tool_identity_mismatch"
    result = subprocess.run([sys.executable, "-c", semgrep.WRAPPER, str(tool), _hash_file(tool),
                             str(target), hash_bytes(b"changed\n")], capture_output=True)
    assert result.returncode == 3
    assert json.loads(result.stdout)["error"] == "rules_identity_mismatch"


def test_semgrep_manifest_requires_pinned_offline_rules_and_binary(tmp_path, monkeypatch):
    with pytest.raises(GuardError, match="offline rules"):
        semgrep.manifest("test", "sha256:" + "a" * 64, 10, None)
    rule_path = rules(tmp_path)
    fake = fake_tool(tmp_path, {"results": [], "errors": []})
    monkeypatch.setattr(semgrep, "SEMGREP", fake)
    pinned, record = semgrep.manifest("test-version", _hash_file(fake), 10, rule_path)
    assert pinned.tool_id == "semgrep"
    assert record["rules_hash"] == hash_bytes(rule_path.read_bytes())
    assert record["wrapper_hash"] == hash_bytes(semgrep.WRAPPER.encode())
    assert record["argv_template"][-1] == record["rules_hash"]


@pytest.mark.parametrize("mode", [0o622, 0o777])
def test_semgrep_rules_must_not_be_group_or_world_writable(tmp_path, mode):
    rule_path = rules(tmp_path)
    rule_path.chmod(mode)
    with pytest.raises(GuardError, match="private"):
        semgrep.manifest("test", "sha256:" + "a" * 64, 10, rule_path)


def test_semgrep_configure_copies_exact_rules_into_reserved_policy(tmp_path):
    source = rules(tmp_path, b"rules:\n  - id: exact\n")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    record = semgrep.configure(workspace, source)
    destination = workspace / ".factory-policy" / "semgrep.yml"
    assert destination.read_bytes() == source.read_bytes()
    assert destination.stat().st_mode & 0o777 == 0o400
    assert record == {"rules_hash": hash_bytes(source.read_bytes()), "rules_size": source.stat().st_size}
