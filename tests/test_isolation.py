from pathlib import Path

import pytest

from core.isolation import BwrapIsolation
from core.state_machine import GuardError


def test_bwrap_isolation_proves_target_only_read_only_no_network_boundary(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    canary = tmp_path / "host-only-canary"
    canary.write_text("host secret marker", encoding="utf-8")

    try:
        proof = BwrapIsolation().prove(target=target, host_canary=canary)
    except GuardError as exc:
        pytest.skip(str(exc))

    if proof.status == "failed" and b"Operation not permitted" in proof.stderr:
        pytest.skip("host does not permit bubblewrap namespace creation")
    assert proof.status == "verified", proof.stderr.decode(errors="replace")
    assert proof.target_visible is True
    assert proof.host_canary_hidden is True
    assert proof.target_write_denied is True
    assert proof.network_routes_hidden is True
    assert proof.capabilities_dropped is True
    assert proof.seccomp_configured is True
    assert proof.seccomp_profile_hash is not None
    assert proof.blocked_syscall_denied is True
    assert not (target / ".phase0-write-probe").exists()


def test_bwrap_rejects_missing_containment_inputs(tmp_path):
    canary = tmp_path / "canary"
    canary.write_text("marker", encoding="utf-8")
    with pytest.raises(GuardError, match="inputs"):
        BwrapIsolation().command(tmp_path / "missing-target", canary)
