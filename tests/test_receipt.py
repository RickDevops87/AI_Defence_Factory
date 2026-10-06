from dataclasses import replace

import pytest

from core.scanner import argv_hash, environment_hash
from core.receipt import validate_receipt, verify_receipt_against, verify_receipt_audit
from core.state_machine import GuardError

from tests.test_scanner import context


def completed_run(tmp_path):
    adapter, request, store, target, manifest = context(
        tmp_path,
        script="print('{\\\"findings\\\": []}')",
    )
    result = adapter.run(request)
    receipt = result.receipt
    return adapter, request, store, target, manifest, result, receipt


def verify_context(adapter, request, store, target, manifest, receipt, *, evidence_ids=None, **overrides):
    values = {
        "session_id": store.session_id,
        "run_id": request.run_id or request.evidence_id,
        "manifest_hash": manifest.manifest_hash,
        "executable_hash": manifest.executable_hash,
        "capability_grant_id": request.grant.grant_id,
        "lease_id": request.lease.lease_id,
        "target_id": store.target_id,
        "target_revision": store.target_revision,
        "launcher_id": adapter.launcher.launcher_id,
        "launcher_version": adapter.launcher.version,
        "launcher_hash": adapter.launcher.identity_hash,
        "execution_mode": "test",
        "seccomp_profile_hash": None,
        "seccomp_mode": None,
        "network_isolation_enforced": False,
        "argv_hash": argv_hash(request.argv),
        "launched_argv_hash": argv_hash(request.argv),
        "env_hash": environment_hash(request.env),
        "evidence_ids": evidence_ids or (receipt.evidence_ids[0],),
    }
    values.update(overrides)
    verify_receipt_against(receipt, **values)


def test_receipt_is_bound_to_every_execution_identity_and_audit_event(tmp_path):
    adapter, request, store, target, manifest, result, receipt = completed_run(tmp_path)

    verify_context(adapter, request, store, target, manifest, receipt)
    verify_receipt_audit(receipt, store.audit_chain)
    assert receipt.exit_state == "completed"
    assert receipt.exit_code == 0
    assert receipt.evidence_ids == (result.artifact.evidence_id,)


def test_altered_receipt_is_rejected_by_its_content_hash(tmp_path):
    _, _, _, _, _, _, receipt = completed_run(tmp_path)
    altered = replace(receipt, target_revision="different-commit")

    with pytest.raises(GuardError, match="receipt hash mismatch"):
        validate_receipt(altered)


def test_mismatched_launcher_identity_is_rejected(tmp_path):
    adapter, request, store, target, manifest, _, receipt = completed_run(tmp_path)

    with pytest.raises(GuardError, match="trusted run context"):
        verify_context(
            adapter, request, store, target, manifest, receipt,
            launcher_id="different-launcher",
        )


def test_wrong_executable_hash_is_rejected(tmp_path):
    adapter, request, store, target, manifest, _, receipt = completed_run(tmp_path)

    with pytest.raises(GuardError, match="trusted run context"):
        verify_context(
            adapter, request, store, target, manifest, receipt,
            executable_hash="sha256:" + "f" * 64,
        )


def test_receipt_replay_is_rejected_by_the_receipt_ledger(tmp_path):
    adapter, _, _, _, _, _, receipt = completed_run(tmp_path)

    with pytest.raises(GuardError, match="already been accepted"):
        adapter.receipts.accept(receipt)


def test_target_commit_mismatch_is_rejected(tmp_path):
    adapter, request, store, target, manifest, _, receipt = completed_run(tmp_path)

    with pytest.raises(GuardError, match="trusted run context"):
        verify_context(
            adapter, request, store, target, manifest, receipt,
            target_revision="other-commit",
        )


def test_environment_and_argv_hash_mismatch_are_rejected(tmp_path):
    adapter, request, store, target, manifest, _, receipt = completed_run(tmp_path)

    with pytest.raises(GuardError, match="trusted run context"):
        verify_context(
            adapter, request, store, target, manifest, receipt,
            env_hash="sha256:" + "e" * 64,
        )
    with pytest.raises(GuardError, match="trusted run context"):
        verify_context(
            adapter, request, store, target, manifest, receipt,
            argv_hash="sha256:" + "d" * 64,
        )


def test_receipt_must_list_the_produced_evidence_ids(tmp_path):
    adapter, request, store, target, manifest, _, receipt = completed_run(tmp_path)

    with pytest.raises(GuardError, match="evidence IDs"):
        verify_context(
            adapter, request, store, target, manifest, receipt,
            evidence_ids=("missing-evidence",),
        )


def test_receipt_cannot_claim_completion_when_scanner_timed_out(tmp_path):
    _, _, _, _, _, _, receipt = completed_run(tmp_path)
    altered = replace(receipt, timed_out=True)

    with pytest.raises(GuardError, match="timeout state"):
        validate_receipt(altered)


def test_receipt_cannot_claim_network_isolation_for_a_non_enforcing_launcher(tmp_path):
    _, _, _, _, _, _, receipt = completed_run(tmp_path)
    altered = replace(receipt, execution_mode="production", network_isolation_enforced=False)

    with pytest.raises(GuardError, match="without network isolation"):
        validate_receipt(altered)
