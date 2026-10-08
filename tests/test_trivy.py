"""Trivy adapter contract tests; connected Trivy is unavailable on this host."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.scanner import _hash_file
from core.state_machine import GuardError
from factory import trivy


RAW_SECRET = "synthetic-trivy-secret-and-message-must-not-cross-boundary"


def fake_tool(tmp_path, payload, *, code=0, stderr=""):
    path = tmp_path / "fake-trivy"
    path.write_text(
        "#!" + sys.executable + "\n"
        "import json,sys\n"
        "print(json.dumps(" + repr(payload) + "))\n"
        "print(" + repr(stderr) + ", file=sys.stderr)\n"
        "sys.exit(" + str(code) + ")\n"
    )
    path.chmod(0o700)
    return path


def database(tmp_path, data=b"offline-db-fixture"):
    path = tmp_path / "trivy-db"
    path.mkdir()
    (path / "metadata.json").write_bytes(data)
    path.chmod(0o700)
    return path


def run_wrapper(tmp_path, payload, *, code=0, stderr="", db_bytes=b"offline-db-fixture"):
    tool = fake_tool(tmp_path, payload, code=code, stderr=stderr)
    target = tmp_path / "target"
    cache = target / ".factory-policy" / "trivy-cache"
    cache.mkdir(parents=True)
    (cache / "metadata.json").write_bytes(db_bytes)
    (target / ".factory-policy" / "empty.ignore").write_bytes(b"")
    (target / "package.json").write_text("{}\n")
    (target / "config.yaml").write_text("key: value\n")
    _, database_hash, _ = trivy._database(cache)
    result = subprocess.run(
        [sys.executable, "-c", trivy.WRAPPER, str(tool), _hash_file(tool), str(target), database_hash],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return result


def test_trivy_wrapper_normalizes_vulnerability_misconfiguration_and_secret_without_raw_fields(tmp_path):
    payload = {"Results": [
        {"Target": str(tmp_path / "target" / "package.json"), "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2099-0001", "PkgName": "fixture-package",
            "InstalledVersion": "1.2.3", "Severity": "HIGH", "Title": RAW_SECRET,
        }]},
        {"Target": "config.yaml", "Misconfigurations": [{
            "ID": "AVD-TEST-0001", "Severity": "MEDIUM", "Message": RAW_SECRET,
            "CauseMetadata": {"Code": {"StartLine": 2, "EndLine": 3}, "Title": RAW_SECRET},
        }]},
        {"Target": "package.json", "Secrets": [{
            "RuleID": "generic-test-secret", "Severity": "CRITICAL", "StartLine": 1,
            "EndLine": 1, "Match": RAW_SECRET, "Title": RAW_SECRET,
        }]},
    ], "Errors": []}
    result = run_wrapper(tmp_path, payload, stderr=RAW_SECRET)
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["schema_version"] == "trivy-sanitized.v1"
    assert sorted(finding["category"] for finding in report["findings"]) == ["misconfiguration", "secret", "vulnerability"]
    assert all("subject_id" not in finding for finding in report["findings"] if finding["category"] != "vulnerability")
    vulnerability = next(finding for finding in report["findings"] if finding["category"] == "vulnerability")
    assert vulnerability["subject_id"].startswith("sha256:")
    assert all("message" not in finding and "title" not in finding for finding in report["findings"])
    assert RAW_SECRET.encode() not in result.stdout + result.stderr


@pytest.mark.parametrize("payload", [
    {"Results": [], "Errors": [{"Message": RAW_SECRET}]},
    {"Results": [{"Target": "../escape", "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "LOW"}]}]},
    {"Results": [{"Target": "package.json", "Secrets": [{"RuleID": "rule", "Severity": "SEVERE", "StartLine": 1}]}]},
    {"Results": [{"Target": "package.json", "Misconfigurations": [{"ID": "rule", "Severity": "LOW",
                 "CauseMetadata": {"Code": {"StartLine": 4, "EndLine": 2}}}]}]},
])
def test_trivy_wrapper_rejects_errors_unsafe_paths_bad_severity_and_ranges(tmp_path, payload):
    result = run_wrapper(tmp_path, payload)
    assert result.returncode == 4
    assert json.loads(result.stdout)["error"] in {
        "scanner_report_errors", "invalid_scanner_path", "invalid_scanner_finding"
    }
    assert RAW_SECRET.encode() not in result.stdout + result.stderr


def test_trivy_wrapper_hides_child_failure_and_raw_stderr(tmp_path):
    result = run_wrapper(tmp_path, {"Results": []}, code=7, stderr=RAW_SECRET)
    assert result.returncode == 3
    assert json.loads(result.stdout) == {"error": "scanner_failed", "scanner_exit_code": 7}
    assert RAW_SECRET.encode() not in result.stdout + result.stderr


def test_trivy_wrapper_rejects_binary_or_database_identity_mismatch(tmp_path):
    payload = {"Results": [], "Errors": []}
    tool = fake_tool(tmp_path, payload)
    target = tmp_path / "target"
    cache = target / ".factory-policy" / "trivy-cache"
    cache.mkdir(parents=True)
    (cache / "metadata.json").write_bytes(b"db")
    (target / ".factory-policy" / "empty.ignore").write_bytes(b"")
    result = subprocess.run([sys.executable, "-c", trivy.WRAPPER, str(tool), "sha256:" + "0" * 64,
                             str(target), "sha256:" + "a" * 64], capture_output=True)
    assert result.returncode == 3
    assert json.loads(result.stdout)["error"] == "tool_identity_mismatch"
    _, db_hash, _ = trivy._database(cache)
    result = subprocess.run([sys.executable, "-c", trivy.WRAPPER, str(tool), _hash_file(tool),
                             str(target), "sha256:" + "b" * 64], capture_output=True)
    assert result.returncode == 3
    assert json.loads(result.stdout)["error"] == "database_identity_mismatch"


def test_trivy_manifest_requires_explicit_offline_database_and_binary_pin(tmp_path, monkeypatch):
    with pytest.raises(GuardError, match="offline database"):
        trivy.manifest("test", "sha256:" + "a" * 64, 10, None)
    db = database(tmp_path)
    fake = fake_tool(tmp_path, {"Results": [], "Errors": []})
    monkeypatch.setattr(trivy, "TRIVY", fake)
    pinned, record = trivy.manifest("test-version", _hash_file(fake), 10, db)
    assert pinned.tool_id == "trivy"
    assert record["database_hash"] == trivy._database(db)[1]
    assert record["wrapper_hash"].startswith("sha256:")
    assert record["argv_template"][-1] == record["database_hash"]


def test_trivy_configure_copies_exact_database_and_creates_empty_ignore(tmp_path):
    source = database(tmp_path, b"exact-db")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    record = trivy.configure(workspace, source)
    destination = workspace / ".factory-policy" / "trivy-cache" / "metadata.json"
    assert destination.read_bytes() == b"exact-db"
    assert destination.stat().st_mode & 0o777 == 0o400
    assert (workspace / ".factory-policy" / "empty.ignore").read_bytes() == b""
    assert record == {"database_hash": trivy._database(source)[1], "database_size": 8}


def test_trivy_wrapper_accepts_nested_database_directories(tmp_path):
    payload = {"Results": [], "Errors": []}
    result = run_wrapper(tmp_path, payload)
    assert result.returncode == 0
    assert json.loads(result.stdout) == {"schema_version": "trivy-sanitized.v1", "findings": []}


def test_trivy_database_rejects_symlinks_and_writable_parent(tmp_path):
    source = database(tmp_path)
    (source / "link").symlink_to(source / "metadata.json")
    with pytest.raises(GuardError, match="symlinks"):
        trivy.manifest("test", "sha256:" + "a" * 64, 10, source)
