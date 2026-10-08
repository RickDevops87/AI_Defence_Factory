"""Pinned Trivy filesystem adapter with an explicit offline cache boundary."""

from pathlib import Path
import hashlib
import json
import re

from core.evidence import content_hash
from core.persistence import record_hash
from core.scanner import ScannerManifest, _hash_file
from core.state_machine import GuardError

from .target import POLICY_DIR


TOOL_ID = "trivy"
REPORT_SCHEMA = "trivy-sanitized.v1"
ENV = {"LC_ALL": "C", "TZ": "UTC", "HOME": "/tmp", "PATH": "/usr/bin:/bin", "GOMAXPROCS": "1"}
TRIVY = Path("/usr/bin/trivy")
PYTHON = Path("/usr/bin/python3").resolve()
# The official Trivy v2 database is a compiled BoltDB artifact and is currently
# about 1.34 GiB extracted. Keep a bounded whole-input policy without truncating
# or rejecting the complete supported database.
MAX_DATABASE_BYTES = 2 * 1024 * 1024 * 1024
MAX_DATABASE_FILES = 50_000
HASH_BLOCK_BYTES = 1024 * 1024


WRAPPER = r'''
import hashlib, json, pathlib, re, subprocess, sys

SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

def emit(payload, code=0):
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")), flush=True)
    raise SystemExit(code)

def cache_hash(root):
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            emit({"error": "database_cache_changed"}, 3)
        if path.is_dir():
            continue
        if not path.is_file():
            emit({"error": "database_cache_changed"}, 3)
        relative = path.relative_to(root).as_posix()
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(block)
                digest.update(block)
        entries.append({"path": relative, "size": size,
                        "content_hash": "sha256:" + digest.hexdigest()})
    payload = {"files": entries}
    return "sha256:" + hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def clean_path(value, target):
    if isinstance(value, str) and value.startswith(target + "/"):
        value = value[len(target) + 1:]
    parts = pathlib.PurePosixPath(value).parts if isinstance(value, str) else ()
    candidate = pathlib.Path(target, value) if isinstance(value, str) else pathlib.Path("/")
    if (not parts or value.startswith("/") or any(part in {".", ".."} for part in parts)
            or not candidate.exists()):
        emit({"error": "invalid_scanner_path"}, 4)
    return value, "sha256:" + hashlib.sha256(value.encode()).hexdigest()

def add_finding(findings, target, category, rule_id, severity, start_line=0, end_line=0, subject=None):
    if (not isinstance(rule_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", rule_id)
            or severity not in SEVERITIES or type(start_line) is not int or type(end_line) is not int
            or start_line < 0 or end_line < start_line):
        emit({"error": "invalid_scanner_finding"}, 4)
    path, file_id = clean_path(target, ROOT)
    item = {"category": category, "file_id": file_id, "rule_id": rule_id,
            "severity": severity, "start_line": start_line, "end_line": end_line}
    if subject is not None:
        if not isinstance(subject, str) or len(subject) > 512:
            emit({"error": "invalid_scanner_finding"}, 4)
        item["subject_id"] = "sha256:" + hashlib.sha256(subject.encode()).hexdigest()
    findings.append(item)

tool, expected_tool, target, expected_database = sys.argv[1:]
ROOT = target
try:
    if "sha256:" + hashlib.sha256(pathlib.Path(tool).read_bytes()).hexdigest() != expected_tool:
        emit({"error": "tool_identity_mismatch"}, 3)
    database = pathlib.Path(target, ".factory-policy", "trivy-cache")
    if cache_hash(database) != expected_database:
        emit({"error": "database_identity_mismatch"}, 3)
    empty_ignore = pathlib.Path(target, ".factory-policy", "empty.ignore")
    command = [tool, "fs", "--format", "json", "--scanners", "vuln,misconfig,secret",
               "--cache-dir", str(database), "--skip-db-update", "--skip-java-db-update",
               "--skip-check-update", "--offline-scan", "--ignorefile", str(empty_ignore),
               "--no-progress", "--quiet",
               "--exit-code", "0", target]
    child = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, check=False)
    if child.returncode != 0:
        emit({"error": "scanner_failed", "scanner_exit_code": child.returncode}, 3)
    raw = json.loads(child.stdout)
    if not isinstance(raw, dict) or raw.get("Results") is not None and not isinstance(raw.get("Results"), list):
        emit({"error": "invalid_scanner_report"}, 4)
    if raw.get("Errors") or raw.get("errors"):
        emit({"error": "scanner_report_errors", "error_count": len(raw.get("Errors") or raw.get("errors"))}, 4)
    findings = []
    for result in raw.get("Results") or []:
        if not isinstance(result, dict):
            emit({"error": "invalid_scanner_result"}, 4)
        target_name = result.get("Target")
        if not isinstance(target_name, str):
            emit({"error": "invalid_scanner_path"}, 4)
        for item in result.get("Vulnerabilities") or []:
            if not isinstance(item, dict):
                emit({"error": "invalid_scanner_finding"}, 4)
            add_finding(findings, target_name, "vulnerability", item.get("VulnerabilityID"),
                        item.get("Severity"), subject=(str(item.get("PkgName")) + "@" + str(item.get("InstalledVersion")))
                        if item.get("PkgName") is not None else None)
        for item in result.get("Misconfigurations") or []:
            if not isinstance(item, dict):
                emit({"error": "invalid_scanner_finding"}, 4)
            code = item.get("CauseMetadata", {}).get("Code", {}) if isinstance(item.get("CauseMetadata"), dict) else {}
            add_finding(findings, target_name, "misconfiguration", item.get("ID"), item.get("Severity"),
                        code.get("StartLine", 0), code.get("EndLine", code.get("StartLine", 0)))
        for item in result.get("Secrets") or []:
            if not isinstance(item, dict):
                emit({"error": "invalid_scanner_finding"}, 4)
            add_finding(findings, target_name, "secret", item.get("RuleID"), item.get("Severity"),
                        item.get("StartLine", 0), item.get("EndLine", item.get("StartLine", 0)))
    findings.sort(key=lambda item: (item["file_id"], item["category"], item["start_line"],
                                    item["end_line"], item["rule_id"], item.get("subject_id", "")))
    emit({"schema_version": "trivy-sanitized.v1", "findings": findings})
except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
    emit({"error": "scanner_output_unavailable"}, 4)
'''.strip()


def _file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(HASH_BLOCK_BYTES), b""):
            digest.update(block)
    return "sha256:" + digest.hexdigest()


def _database(path: Path) -> tuple[list[tuple[str, Path, str, int]], str, int]:
    try:
        root = path.resolve(strict=True)
        stat = root.stat()
        if not root.is_dir() or stat.st_mode & 0o022:
            raise GuardError("Trivy database must be a private directory")
    except OSError as exc:
        raise GuardError("Trivy offline database is unavailable") from exc
    files, total = [], 0
    for candidate in sorted(root.rglob("*")):
        if candidate.is_symlink() or candidate.is_dir():
            if candidate.is_symlink():
                raise GuardError("Trivy database cannot contain symlinks")
            continue
        if not candidate.is_file():
            raise GuardError("Trivy database contains an unsupported entry")
        relative = candidate.relative_to(root).as_posix()
        if any(part in {"", ".", ".."} for part in Path(relative).parts):
            raise GuardError("Trivy database contains an unsafe path")
        size = candidate.stat().st_size
        file_hash = _file_hash(candidate)
        total += size
        if total > MAX_DATABASE_BYTES or len(files) >= MAX_DATABASE_FILES:
            raise GuardError("Trivy database exceeds bounded input limits")
        files.append((relative, candidate, file_hash, size))
    payload = {"files": [{"path": name, "size": size, "content_hash": file_hash}
                         for name, _source, file_hash, size in files]}
    return files, record_hash(payload), total


def manifest(version: str, expected_hash: str, timeout: float, database_path: Path | None) -> tuple[ScannerManifest, dict]:
    if database_path is None:
        raise GuardError("Trivy requires an explicit offline database directory")
    files, database_hash, database_size = _database(database_path)
    timeout = float(timeout)
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}", version):
        raise GuardError("Trivy version label must be explicit and printable")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", expected_hash):
        raise GuardError("Trivy pin must be sha256 followed by a lowercase digest")
    if not TRIVY.is_file() or _hash_file(TRIVY) != expected_hash:
        raise GuardError("Trivy binary is missing or differs from its supplied pin")
    if not PYTHON.is_file():
        raise GuardError("sandbox Python interpreter unavailable")
    if not 0 < timeout <= 600:
        raise GuardError("scan timeout must be between zero and 600 seconds")
    argv = (str(PYTHON), "-c", WRAPPER, str(TRIVY), expected_hash, "{target}", database_hash)
    record = {
        "schema_version": "factory-scanner-manifest.v1", "tool_id": TOOL_ID,
        "version": version, "version_source": "operator_declared",
        "scanner_executable": str(TRIVY), "scanner_executable_hash": expected_hash,
        "executable": str(PYTHON), "executable_hash": _hash_file(PYTHON),
        "wrapper_hash": content_hash(WRAPPER.encode()), "database_hash": database_hash,
        "database_size": database_size, "argv_template": list(argv), "environment": ENV,
        "network": "none", "timeout_seconds": timeout, "require_seccomp": True,
    }
    pinned = ScannerManifest(TOOL_ID, version, record_hash(record), PYTHON,
                             record["executable_hash"], argv, frozenset(ENV),
                             timeout_seconds=timeout, require_seccomp=True)
    return pinned, {**record, "manifest_hash": pinned.manifest_hash}


def configure(workspace: Path, database_path: Path | None) -> dict:
    if database_path is None:
        raise GuardError("Trivy requires an explicit offline database directory")
    files, database_hash, database_size = _database(database_path)
    policy = workspace / POLICY_DIR
    policy.mkdir(mode=0o700)
    cache = policy / "trivy-cache"
    cache.mkdir(mode=0o700)
    for relative, source, expected_hash, expected_size in files:
        destination = cache / relative
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            with source.open("rb") as source_stream, destination.open("xb") as destination_stream:
                for block in iter(lambda: source_stream.read(HASH_BLOCK_BYTES), b""):
                    destination_stream.write(block)
        except OSError as exc:
            raise GuardError("Trivy database could not be copied into the private workspace") from exc
        destination.chmod(0o400)
        if destination.stat().st_size != expected_size or _file_hash(destination) != expected_hash:
            raise GuardError("Trivy database changed during private workspace custody")
    (policy / "empty.ignore").write_bytes(b"")
    (policy / "empty.ignore").chmod(0o400)
    return {"database_hash": database_hash, "database_size": database_size}
