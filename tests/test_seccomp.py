import hashlib
import fcntl
import os

import pytest

from core.seccomp import (
    F_GET_SEALS,
    F_SEAL_GROW,
    F_SEAL_SEAL,
    F_SEAL_SHRINK,
    F_SEAL_WRITE,
    SeccompProfile,
    default_profile,
)
from core.state_machine import GuardError


def test_default_profile_fd_bytes_match_receipt_identity():
    profile = default_profile()
    fd = profile.open_fd()
    try:
        raw = os.pread(fd, len(profile.profile_bytes), 0)
        assert raw == profile.profile_bytes
        assert "sha256:" + hashlib.sha256(raw).hexdigest() == profile.profile_hash
        seals = fcntl.fcntl(fd, F_GET_SEALS)
        required = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL
        assert seals & required == required
        with pytest.raises(OSError):
            os.write(fd, b"mutation")
        profile.verify_fd(fd)
    finally:
        os.close(fd)


def test_forged_profile_bytes_are_rejected_before_fd_creation():
    forged = SeccompProfile("forged", b"not-a-bpf-profile", "x86_64", ())
    with pytest.raises(GuardError, match="trusted Phase 0 profile"):
        forged.open_fd()
