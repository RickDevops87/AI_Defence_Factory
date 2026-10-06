"""Trusted, deterministic seccomp-BPF profile construction for Phase 0."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import platform
import struct
import fcntl

from .state_machine import GuardError


AUDIT_ARCH_X86_64 = 0xC000003E
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000
BPF_LD_W_ABS = 0x20
BPF_JMP_JEQ_K = 0x15
BPF_RET_K = 0x06
EPERM = 1
F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
F_SEAL_SEAL = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
F_SEAL_SHRINK = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
F_SEAL_GROW = getattr(fcntl, "F_SEAL_GROW", 0x0004)
F_SEAL_WRITE = getattr(fcntl, "F_SEAL_WRITE", 0x0008)
MFD_ALLOW_SEALING = getattr(os, "MFD_ALLOW_SEALING", 0x0002)

# These operations can change namespaces, mount state, kernel instrumentation,
# or load/modify privileged kernel state. The profile allows ordinary scanner
# and interpreter syscalls while denying these operations with EPERM.
BLOCKED_SYSCALLS_X86_64 = {
    110,  # getppid (functional enforcement probe)
    101,  # ptrace
    155,  # pivot_root
    165,  # mount
    166,  # umount2
    169,  # reboot
    175,  # init_module
    176,  # delete_module
    246,  # kexec_load
    272,  # unshare
    298,  # perf_event_open
    304,  # open_by_handle_at
    308,  # setns
    310,  # process_vm_readv
    311,  # process_vm_writev
    313,  # finit_module
    321,  # bpf
}


def _instruction(code: int, jump_true: int = 0, jump_false: int = 0, constant: int = 0) -> bytes:
    return struct.pack("HBBI", code, jump_true, jump_false, constant)


def _build_profile() -> bytes:
    instructions = [
        _instruction(BPF_LD_W_ABS, constant=4),
        _instruction(BPF_JMP_JEQ_K, jump_true=1, constant=AUDIT_ARCH_X86_64),
        _instruction(BPF_RET_K, constant=SECCOMP_RET_KILL_PROCESS),
        _instruction(BPF_LD_W_ABS, constant=0),
    ]
    for syscall_number in sorted(BLOCKED_SYSCALLS_X86_64):
        instructions.extend(
            (
                _instruction(BPF_JMP_JEQ_K, jump_false=1, constant=syscall_number),
                _instruction(BPF_RET_K, constant=SECCOMP_RET_ERRNO | EPERM),
            )
        )
    instructions.append(_instruction(BPF_RET_K, constant=SECCOMP_RET_ALLOW))
    return b"".join(instructions)


@dataclass(frozen=True)
class SeccompProfile:
    profile_id: str
    profile_bytes: bytes
    architecture: str
    blocked_syscalls: tuple[int, ...]

    @property
    def profile_hash(self) -> str:
        return "sha256:" + hashlib.sha256(self.profile_bytes).hexdigest()

    def assert_trusted(self) -> None:
        if self.architecture != "x86_64" or platform.machine() not in {"x86_64", "amd64"}:
            raise GuardError("seccomp profile architecture does not match this host")
        if self.profile_bytes != _build_profile():
            raise GuardError("seccomp profile bytes are not the trusted Phase 0 profile")

    def verify_fd(self, fd: int) -> None:
        self.assert_trusted()
        if not hasattr(os, "pread") or os.pread(fd, len(self.profile_bytes), 0) != self.profile_bytes:
            raise GuardError("seccomp FD bytes do not match the trusted profile")
        required_seals = (
            F_SEAL_WRITE
            | F_SEAL_GROW
            | F_SEAL_SHRINK
            | F_SEAL_SEAL
        )
        if fcntl.fcntl(fd, F_GET_SEALS) & required_seals != required_seals:
            raise GuardError("seccomp FD is not sealed against mutation")

    def open_fd(self) -> int:
        """Open exact profile bytes for bubblewrap and keep the FD inheritable."""
        self.assert_trusted()
        required_seals = (
            F_SEAL_WRITE
            | F_SEAL_GROW
            | F_SEAL_SHRINK
            | F_SEAL_SEAL
        )
        if hasattr(os, "memfd_create"):
            fd = os.memfd_create(
                "forge-phase0-seccomp",
                os.MFD_CLOEXEC | MFD_ALLOW_SEALING,
            )
        else:
            raise GuardError("memfd_create is required for seccomp profile custody")
        try:
            remaining = memoryview(self.profile_bytes)
            while remaining:
                written = os.write(fd, remaining)
                remaining = remaining[written:]
            os.lseek(fd, 0, os.SEEK_SET)
            fcntl.fcntl(fd, F_ADD_SEALS, required_seals)
            if fcntl.fcntl(fd, F_GET_SEALS) & required_seals != required_seals:
                raise GuardError("seccomp profile memfd was not fully sealed")
            return fd
        except Exception:
            os.close(fd)
            raise


def default_profile() -> SeccompProfile:
    profile_bytes = _build_profile()
    return SeccompProfile(
        profile_id="forge-phase0-scanner-restrictive-v1",
        profile_bytes=profile_bytes,
        architecture="x86_64",
        blocked_syscalls=tuple(sorted(BLOCKED_SYSCALLS_X86_64)),
    )
