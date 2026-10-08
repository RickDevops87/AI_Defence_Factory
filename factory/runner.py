"""One fresh, declared-authority scan through the accepted production supervisor."""

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import uuid

from core.authorization import Grant, Lease, Worker
from core.evidence import EvidenceStore, ProvenanceBinding, content_hash
from core.persistence import SQLiteControlPlane, provenance_hash, record_hash
from core.scanner import ScannerAdapter, ScannerRequest, execution_arguments_hash, linux_bwrap_scanner_binding
from core.state_machine import GuardError, SessionFacts
from core.supervisor import ExecutionSupervisor

from . import gitleaks
from .target import inspect_target


def write_json(path: Path, payload: dict) -> None:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def authority_records(*, session_id, target_id, workspace, revision, operator, authorization_ref,
                      manifest_hash, inputs_hash, authority_hash, tool_id, now, expires):
    scope = [f"repo:{workspace}"]
    approval_id, policy_id, provenance_id = (f"{name}:{session_id}" for name in ("approval", "policy", "provenance"))
    session = {
        "schema_version": "session.v1", "session_id": session_id, "status": "created",
        "created_at": now.isoformat(), "updated_at": now.isoformat(),
        "target": {"target_id": target_id, "repository": str(workspace), "revision": revision,
                   "scope": scope, "authorization_ref": approval_id},
        "provenance_ref": provenance_id, "authorization_ref": approval_id,
        "policy_ref": policy_id, "workspace_ref": str(workspace), "terminal_reason": None,
    }
    policy = {
        "schema_version": "policy.v1", "policy_id": policy_id, "version": f"phase1-{tool_id}.v1",
        "target_id": target_id, "allowed_tools": [tool_id], "allowed_scopes": scope,
        "network": "none", "credential_access": "denied", "retention_days": 30,
        "notes": "One committed snapshot; trusted config; sanitized output; no model",
    }
    approval = {
        "schema_version": "approval.v1", "approval_id": approval_id, "session_id": session_id,
        "requested_action": "state_change", "scope": [target_id, *scope], "status": "approved",
        "requested_at": now.isoformat(), "expires_at": expires.isoformat(), "operator_id": operator,
        "decision_reason": f"Operator-declared local scan authority: {authorization_ref}",
    }
    provenance = {
        "schema_version": "provenance.v1", "manifest_id": provenance_id, "session_id": session_id,
        "agent_role_id": "deterministic-scanner.v1", "base_model_id": "none", "provider": "local",
        "system_policy_hash": record_hash(policy), "doctrine_version": "phase1-slice.v1",
        "skill_set_hash": record_hash({"workflow": f"committed-tree-{tool_id}.v1"}),
        "tool_manifest_hash": manifest_hash,
        "memory_context_source_set": [
            {"source_id": "input-manifest", "kind": "operator_input", "hash": inputs_hash, "trust": "untrusted"},
            {"source_id": "operator-authority", "kind": "operator_input", "hash": authority_hash, "trust": "trusted"},
        ],
        "session_parent": None, "lineage": [session_id],
        "operator_authorization": {"operator_id": operator, "scope": [target_id, *scope],
                                   "issued_at": now.isoformat(), "expires_at": expires.isoformat(),
                                   "approval_ref": approval_id},
        "baseline_manifest_hash": None, "canonical_hash": "", "signature": None,
    }
    provenance["canonical_hash"] = provenance_hash(provenance)
    return session, provenance, policy, approval


def scan(*, target: Path, revision: str, owner: str, operator: str, authorization_ref: str,
         version: str, executable_hash: str, runs_dir: Path, timeout: float = 60,
         scanner_module=gitleaks, rules_path: Path | None = None) -> tuple[dict, int]:
    for name, value in (("owner", owner), ("operator", operator), ("authorization reference", authorization_ref)):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:@/+ -]{0,255}", value):
            raise GuardError(f"{name} must be an explicit printable identifier")
    committed = inspect_target(target, revision)
    pinned, manifest_record = scanner_module.manifest(version, executable_hash, timeout, rules_path)
    tool_id = scanner_module.TOOL_ID
    try:
        parent = runs_dir.resolve(strict=True)
    except OSError as exc:
        raise GuardError("run parent must already exist") from exc
    if not parent.is_dir() or parent == committed.root or committed.root in parent.parents:
        raise GuardError("run parent must be a directory outside the source repository")
    stat = parent.stat()
    if stat.st_uid != os.getuid() or stat.st_mode & 0o022:
        raise GuardError("run parent must be operator-owned and not group/world writable")
    directory = parent / ("scan-" + uuid.uuid4().hex)
    directory.mkdir(mode=0o700)
    workspace = directory / "workspace"
    db = supervisor = launcher = None
    session_id = None
    session_created = False
    stage = "snapshot"
    try:
        inventory = committed.materialize(workspace)
        scanner_inputs = scanner_module.configure(workspace, rules_path)
        # Files and directories remain inaccessible to other host users; bwrap's
        # read-only mount is the enforcement boundary against scanner mutation.
        for entry in sorted(workspace.rglob("*"), reverse=True):
            if entry.is_dir():
                entry.chmod(0o500)
        workspace.chmod(0o500)
        inputs = {"schema_version": "factory-inputs.v1", "repository": str(committed.root),
                  "owner": owner, **inventory, **(scanner_inputs or {})}
        write_json(directory / "inputs.json", inputs)
        write_json(directory / "manifest.json", manifest_record)
        authority = {"owner": owner, "operator": operator, "authorization_ref": authorization_ref,
                     "repository": str(committed.root), "revision": revision,
                     "scope": "committed-tree-directory-scan"}
        write_json(directory / "authority.json", authority)
        session_id = base64.b32encode(os.urandom(20)).decode().lower()
        target_id = "target:" + record_hash({"repository": str(committed.root), "revision": revision})[7:]
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=timeout + 120)
        session, provenance, policy, approval = authority_records(
            session_id=session_id, target_id=target_id, workspace=workspace, revision=revision,
            operator=operator, authorization_ref=authorization_ref, manifest_hash=pinned.manifest_hash,
            inputs_hash=record_hash(inputs), authority_hash=record_hash(authority), tool_id=tool_id,
            now=now, expires=expires)
        fd = os.open(directory / "control.sqlite", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        stage = "control_plane"
        db = SQLiteControlPlane(directory / "control.sqlite")
        supervisor = ExecutionSupervisor(db)
        db.create_session(session=session, provenance=provenance, policy=policy, approval=approval, actor=operator)
        session_created = True
        facts = SessionFacts(provenance_matches_baseline=(
            db.load_provenance(provenance["manifest_id"])["canonical_hash"] == provenance["canonical_hash"]),
            authorization_valid=(db.load_approval(approval["approval_id"])["status"] == "approved"),
            workspace_intact=True, audit_chain_intact=True)
        db.transition_session(session_id, "authorize", facts, actor=operator)
        db.transition_session(session_id, "start", facts, actor=operator)
        evidence = EvidenceStore(session_id=session_id, target_id=target_id, target_revision=revision,
            provenance=ProvenanceBinding(provenance["manifest_id"], session_id, provenance["canonical_hash"]),
            tools=(pinned.tool_binding(),), audit_chain=db.audit_chain(session_id))
        worker = Worker(f"worker:{session_id}", session_id, "linux-bwrap", "deterministic-scanner",
                        pinned.manifest_hash)
        argv = pinned.render_argv(workspace)
        grant = Grant(f"grant:{session_id}", session_id, worker.worker_id, tool_id,
                      frozenset({f"repo:{workspace}"}), execution_arguments_hash(argv, cwd=workspace, env=scanner_module.ENV),
                      expires, approval_ref=approval["approval_id"], provenance_hash=provenance["canonical_hash"])
        lease = Lease(f"lease:{session_id}", session_id, worker.worker_id, expires)
        stage = "containment"
        launcher = linux_bwrap_scanner_binding(workspace)
        adapter = ScannerAdapter(manifest=pinned, evidence_store=evidence, authorized_target=workspace,
                                 launcher=launcher, supervisor=supervisor)
        stage = "execution"
        result = adapter.run(ScannerRequest(f"scan:{session_id}", workspace, argv, scanner_module.ENV, worker, lease, grant))
        evidence.verify()
        row = db.connection.execute("SELECT content FROM supervised_outputs WHERE run_id = ?",
                                    (f"scan:{session_id}",)).fetchone()
        execution = json.loads(row["content"])
        parsed = execution["parsed_output"]
        valid = (isinstance(parsed, dict) and parsed.get("schema_version") == scanner_module.REPORT_SCHEMA
                 and isinstance(parsed.get("findings"), list))
        status = result.status
        if not valid and result.exit_code == 4 and not result.timed_out:
            status = "inconclusive"
        elif not valid and status == "unreviewed":
            status = "inconclusive"
        findings = parsed["findings"] if valid and status == "unreviewed" else None
        report = {
            "schema_version": "factory-report.v1", "scanner": tool_id, "version": version,
            "scanner_executable_hash": executable_hash, "manifest_hash": pinned.manifest_hash,
            "snapshot_hash": inventory["snapshot_hash"], "revision": revision,
            "status": status, "timed_out": result.timed_out, "exit_code": result.exit_code,
            "findings": findings,
        }
        stage = "export"
        write_json(directory / "execution.json", execution)
        write_json(directory / "artifact.json", result.artifact.record())
        write_json(directory / "receipt.json", result.receipt.record())
        write_json(directory / "report.json", report)
        final_facts = SessionFacts(evidence_complete=True, coverage_complete=valid,
                                  validation_valid=valid, audit_chain_intact=True)
        db.transition_session(session_id, "complete" if status == "unreviewed" else "fail",
                              final_facts, actor=operator)
        summary = {"status": status, "run_directory": str(directory), "session_id": session_id,
                   "revision": revision, "finding_count": len(findings) if findings is not None else None,
                   "report_hash": content_hash((directory / "report.json").read_bytes()),
                   "audit_tip": db.audit_chain(session_id).tip_hash}
        write_json(directory / "summary.json", summary)
        return summary, {"unreviewed": 0, "failed": 3, "inconclusive": 4}[status]
    except (GuardError, OSError, sqlite3.Error):
        # Preserve custody for explicit reconciliation. Do not infer an exit or
        # overwrite an existing final summary after a partial export failure.
        summary = {"status": "blocked", "run_directory": str(directory),
                   "session_id": session_id, "reason": "scan_preparation_or_execution_blocked", "stage": stage}
        if session_created:
            try:
                state = db.load_session(session_id)["status"]
                if state in {"created", "authorized", "running"}:
                    db.transition_session(session_id, "block" if state == "running" else "fail",
                                          SessionFacts(audit_chain_intact=True), actor=operator)
            except (GuardError, sqlite3.Error):
                # Corrupt or unavailable custody cannot authorize an audit append.
                pass
        if not (directory / "summary.json").exists():
            write_json(directory / "summary.json", summary)
        return summary, 2
    finally:
        if launcher is not None:
            for fd in launcher.pass_fds:
                os.close(fd)
        if supervisor is not None:
            supervisor.close()
        if db is not None:
            db.close()
