"""Pinned Semgrep adapter with an offline, field-minimizing JSON boundary."""

from pathlib import Path
import re

from core.evidence import content_hash
from core.persistence import record_hash
from core.scanner import ScannerManifest, _hash_file
from core.state_machine import GuardError

from .target import POLICY_DIR


TOOL_ID = "semgrep"
REPORT_SCHEMA = "semgrep-sanitized.v1"
ENV = {"LC_ALL": "C", "TZ": "UTC", "HOME": "/tmp", "PATH": "/usr/bin:/bin", "PYTHONHASHSEED": "0"}
SEMGREP = Path("/usr/bin/semgrep")
PYTHON = Path("/usr/bin/python3").resolve()
MAX_RULE_BYTES = 4 * 1024 * 1024


# This program is passed as the scanner command's Python body and runs inside
# Bubblewrap. It never forwards Semgrep's raw JSON, diagnostics, messages or
# source snippets to the supervisor.
WRAPPER = r'''
import hashlib, json, pathlib, re, subprocess, sys

def emit(payload, code=0):
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")), flush=True)
    raise SystemExit(code)

tool, expected_tool, target, expected_rules = sys.argv[1:]
try:
    if "sha256:" + hashlib.sha256(pathlib.Path(tool).read_bytes()).hexdigest() != expected_tool:
        emit({"error": "tool_identity_mismatch"}, 3)
    rules = pathlib.Path(target, ".factory-policy", "semgrep.yml")
    if "sha256:" + hashlib.sha256(rules.read_bytes()).hexdigest() != expected_rules:
        emit({"error": "rules_identity_mismatch"}, 3)
    command = [tool, "scan", "--config", str(rules), "--json", "--no-git-ignore",
               "--disable-version-check", "--metrics=off", "--no-autofix", "--quiet",
               "--exclude", ".factory-policy", target]
    child = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, check=False)
    if child.returncode != 0:
        emit({"error": "scanner_failed", "scanner_exit_code": child.returncode}, 3)
    raw = json.loads(child.stdout)
    if not isinstance(raw, dict) or not isinstance(raw.get("results"), list):
        emit({"error": "invalid_scanner_report"}, 4)
    if raw.get("errors"):
        emit({"error": "scanner_report_errors", "error_count": len(raw["errors"])}, 4)
    findings = []
    for item in raw["results"]:
        if not isinstance(item, dict):
            emit({"error": "invalid_scanner_finding"}, 4)
        path, rule = item.get("path"), item.get("check_id")
        start, end = item.get("start"), item.get("end")
        if isinstance(path, str) and path.startswith(target + "/"):
            path = path[len(target) + 1:]
        if (not isinstance(path, str) or not isinstance(rule, str)
                or not re.fullmatch(r"[a-zA-Z0-9_.:/-]{1,256}", rule)
                or not isinstance(start, dict) or not isinstance(end, dict)):
            emit({"error": "invalid_scanner_finding"}, 4)
        start_line, end_line = start.get("line"), end.get("line")
        start_col, end_col = start.get("col", 1), end.get("col", 1)
        severity = item.get("extra", {}).get("severity") if isinstance(item.get("extra"), dict) else None
        if (type(start_line) is not int or type(end_line) is not int or type(start_col) is not int
                or type(end_col) is not int or not 1 <= start_line <= end_line
                or not 1 <= start_col or not 1 <= end_col or severity not in {"ERROR", "WARNING", "INFO"}):
            emit({"error": "invalid_scanner_finding"}, 4)
        parts = pathlib.PurePosixPath(path).parts
        candidate = pathlib.Path(target, path)
        if (not parts or path.startswith("/") or any(p in {".", ".."} for p in parts)
                or not candidate.is_file()):
            emit({"error": "invalid_scanner_path"}, 4)
        file_id = "sha256:" + hashlib.sha256(path.encode()).hexdigest()
        findings.append({"file_id": file_id, "rule_id": rule, "start_line": start_line,
                         "end_line": end_line, "start_col": start_col, "end_col": end_col,
                         "severity": severity})
    findings.sort(key=lambda item: (item["file_id"], item["start_line"], item["start_col"],
                                    item["end_line"], item["end_col"], item["rule_id"]))
    emit({"schema_version": "semgrep-sanitized.v1", "findings": findings})
except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
    emit({"error": "scanner_output_unavailable"}, 4)
'''.strip()


def _rules(path: Path) -> tuple[bytes, str]:
    try:
        resolved = path.resolve(strict=True)
        stat = resolved.stat()
        if not resolved.is_file() or stat.st_size > MAX_RULE_BYTES or stat.st_mode & 0o022:
            raise GuardError("Semgrep rules must be a private bounded regular file")
        data = resolved.read_bytes()
    except OSError as exc:
        raise GuardError("Semgrep rules file is unavailable") from exc
    return data, content_hash(data)


def manifest(version: str, expected_hash: str, timeout: float, rules_path: Path | None) -> tuple[ScannerManifest, dict]:
    if rules_path is None:
        raise GuardError("Semgrep requires an explicit offline rules file")
    rules, rules_hash = _rules(rules_path)
    timeout = float(timeout)
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}", version):
        raise GuardError("Semgrep version label must be explicit and printable")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", expected_hash):
        raise GuardError("Semgrep pin must be sha256 followed by a lowercase digest")
    if not SEMGREP.is_file() or _hash_file(SEMGREP) != expected_hash:
        raise GuardError("Semgrep binary is missing or differs from its supplied pin")
    if not PYTHON.is_file():
        raise GuardError("sandbox Python interpreter unavailable")
    if not 0 < timeout <= 600:
        raise GuardError("scan timeout must be between zero and 600 seconds")
    argv = (str(PYTHON), "-c", WRAPPER, str(SEMGREP), expected_hash, "{target}", rules_hash)
    record = {
        "schema_version": "factory-scanner-manifest.v1", "tool_id": TOOL_ID,
        "version": version, "version_source": "operator_declared",
        "scanner_executable": str(SEMGREP), "scanner_executable_hash": expected_hash,
        "executable": str(PYTHON), "executable_hash": _hash_file(PYTHON),
        "wrapper_hash": content_hash(WRAPPER.encode()), "rules_hash": rules_hash,
        "rules_size": len(rules), "argv_template": list(argv), "environment": ENV,
        "network": "none", "timeout_seconds": timeout, "require_seccomp": True,
    }
    pinned = ScannerManifest(TOOL_ID, version, record_hash(record), PYTHON,
                             record["executable_hash"], argv, frozenset(ENV),
                             timeout_seconds=timeout, require_seccomp=True)
    return pinned, {**record, "manifest_hash": pinned.manifest_hash}


def configure(workspace: Path, rules_path: Path | None) -> dict:
    if rules_path is None:
        raise GuardError("Semgrep requires an explicit offline rules file")
    data, rules_hash = _rules(rules_path)
    directory = workspace / POLICY_DIR
    directory.mkdir(mode=0o700)
    destination = directory / "semgrep.yml"
    destination.write_bytes(data)
    destination.chmod(0o400)
    return {"rules_hash": rules_hash, "rules_size": len(data)}
