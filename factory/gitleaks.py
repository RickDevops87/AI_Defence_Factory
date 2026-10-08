"""Pinned Gitleaks invocation and field-minimizing in-sandbox wrapper."""

from pathlib import Path
import re

from core.evidence import content_hash
from core.persistence import record_hash
from core.scanner import ScannerManifest, _hash_file
from core.state_machine import GuardError

from .target import POLICY_DIR


CONFIG = b'[extend]\nuseDefault = true\n'
ENV = {"LC_ALL": "C", "TZ": "UTC", "HOME": "/tmp", "PATH": "/usr/bin:/bin", "GOMAXPROCS": "1"}
GITLEAKS = Path("/usr/bin/gitleaks")
PYTHON = Path("/usr/bin/python3").resolve()
TOOL_ID = "gitleaks"
REPORT_SCHEMA = "gitleaks-sanitized.v1"

# Runs inside the accepted sandbox. Child output never reaches supervisor pipes.
# Do not print child exceptions/logs: they may contain raw repository content.
WRAPPER = r'''
import hashlib, json, pathlib, re, subprocess, sys

def emit(payload, code=0):
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")), flush=True)
    raise SystemExit(code)

tool, expected_hash, target, expected_config = sys.argv[1:]
try:
    if "sha256:" + hashlib.sha256(pathlib.Path(tool).read_bytes()).hexdigest() != expected_hash:
        emit({"error": "tool_identity_mismatch"}, 3)
    config = pathlib.Path(target, ".factory-policy", "gitleaks.toml")
    if "sha256:" + hashlib.sha256(config.read_bytes()).hexdigest() != expected_config:
        emit({"error": "configuration_identity_mismatch"}, 3)
    command = [tool, "dir", target, "--config", str(config),
               "--gitleaks-ignore-path", str(config.parent / "empty.ignore"),
               "--ignore-gitleaks-allow", "--redact=100", "--report-format", "json",
               "--report-path", "-", "--exit-code", "0", "--no-banner", "--no-color",
               "--log-level", "error", "--max-decode-depth", "0", "--max-archive-depth", "0"]
    child = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, check=False)
    if child.returncode != 0:
        emit({"error": "scanner_failed", "scanner_exit_code": child.returncode}, 3)
    raw = json.loads(child.stdout)
    if not isinstance(raw, list):
        emit({"error": "invalid_scanner_report"}, 4)
    findings = []
    for item in raw:
        if not isinstance(item, dict):
            emit({"error": "invalid_scanner_finding"}, 4)
        path, rule = item.get("File"), item.get("RuleID")
        start, end = item.get("StartLine"), item.get("EndLine")
        if (not isinstance(path, str) or not isinstance(rule, str)
                or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", rule)
                or type(start) is not int or type(end) is not int or not 1 <= start <= end):
            emit({"error": "invalid_scanner_finding"}, 4)
        if path.startswith(target + "/"):
            path = path[len(target) + 1:]
        parts = pathlib.PurePosixPath(path).parts
        if not parts or path.startswith("/") or any(p in {".", ".."} for p in parts):
            emit({"error": "invalid_scanner_path"}, 4)
        file_id = "sha256:" + hashlib.sha256(path.encode()).hexdigest()
        findings.append({"file_id": file_id, "rule_id": rule, "start_line": start, "end_line": end})
    findings.sort(key=lambda item: (item["file_id"], item["start_line"], item["end_line"], item["rule_id"]))
    emit({"schema_version": "gitleaks-sanitized.v1", "findings": findings})
except (OSError, ValueError, TypeError, KeyError):
    emit({"error": "scanner_output_unavailable"}, 4)
'''.strip()


def manifest(version: str, expected_hash: str, timeout: float, rules_path=None) -> tuple[ScannerManifest, dict]:
    if rules_path is not None:
        raise GuardError("Gitleaks does not accept an external rules bundle in this slice")
    timeout = float(timeout)
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}", version):
        raise GuardError("Gitleaks version label must be explicit and printable")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", expected_hash):
        raise GuardError("Gitleaks pin must be sha256 followed by a lowercase digest")
    if not GITLEAKS.is_file() or _hash_file(GITLEAKS) != expected_hash:
        raise GuardError("Gitleaks binary is missing or differs from its supplied pin")
    if not PYTHON.is_file():
        raise GuardError("sandbox Python interpreter unavailable")
    if not 0 < timeout <= 600:
        raise GuardError("scan timeout must be between zero and 600 seconds")
    argv = (str(PYTHON), "-c", WRAPPER, str(GITLEAKS), expected_hash, "{target}", content_hash(CONFIG))
    record = {
        "schema_version": "factory-scanner-manifest.v1", "tool_id": "gitleaks",
        "version": version, "version_source": "operator_declared",
        "scanner_executable": str(GITLEAKS), "scanner_executable_hash": expected_hash,
        "executable": str(PYTHON), "executable_hash": _hash_file(PYTHON),
        "wrapper_hash": content_hash(WRAPPER.encode()), "configuration_hash": content_hash(CONFIG),
        "argv_template": list(argv), "environment": ENV, "network": "none",
        "timeout_seconds": timeout, "require_seccomp": True,
    }
    pinned = ScannerManifest("gitleaks", version, record_hash(record), PYTHON,
                             record["executable_hash"], argv, frozenset(ENV),
                             timeout_seconds=timeout, require_seccomp=True)
    return pinned, {**record, "manifest_hash": pinned.manifest_hash}


def configure(workspace: Path, rules_path=None) -> dict:
    directory = workspace / POLICY_DIR
    directory.mkdir(mode=0o700)
    (directory / "gitleaks.toml").write_bytes(CONFIG)
    (directory / "empty.ignore").write_bytes(b"")
    for path in directory.iterdir():
        path.chmod(0o400)
    return {"configuration_hash": content_hash(CONFIG)}
