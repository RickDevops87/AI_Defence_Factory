"""Real local containment proof for the Phase 0 worker boundary."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Mapping

from .seccomp import SeccompProfile, default_profile
from .state_machine import GuardError


def _hash_command(command: tuple[str, ...]) -> str:
    return "sha256:" + hashlib.sha256(
        json.dumps(list(command), separators=(",", ":")).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class IsolationProof:
    status: str
    sandbox: str
    command_hash: str
    target_visible: bool
    host_canary_hidden: bool
    target_write_denied: bool
    network_routes_hidden: bool
    capabilities_dropped: bool
    seccomp_configured: bool
    seccomp_profile_hash: str | None
    blocked_syscall_denied: bool
    exit_code: int | None
    stdout: bytes
    stderr: bytes


class BwrapIsolation:
    """Use bubblewrap to prove a minimal read-only, no-network worker boundary."""

    def __init__(
        self,
        *,
        bwrap: str | Path | None = None,
        python: str | Path = "/usr/bin/python3",
        seccomp_profile: SeccompProfile | None = None,
        require_seccomp: bool = True,
    ) -> None:
        self.bwrap = Path(bwrap or shutil.which("bwrap") or "")
        self.python = Path(python)
        if not self.bwrap.is_file():
            raise GuardError("bubblewrap is required for the isolation proof")
        if not self.python.is_file():
            raise GuardError("sandbox probe interpreter does not exist")
        self.seccomp_profile = seccomp_profile or (default_profile() if require_seccomp else None)
        if require_seccomp and self.seccomp_profile is None:
            raise GuardError("isolation proof requires a seccomp profile")

    def command(self, target: Path, host_canary: Path, *, seccomp_fd: int | None = None) -> tuple[str, ...]:
        target = target.resolve()
        host_canary = host_canary.resolve()
        if not target.is_dir() or not host_canary.exists():
            raise GuardError("isolation proof inputs do not exist")
        probe = (
            "import json, pathlib, sys\n"
            "target = pathlib.Path('/target')\n"
            "canary = pathlib.Path(sys.argv[1])\n"
            "write_probe = target / '.phase0-write-probe'\n"
            "checks = {\n"
            "  'target_visible': target.is_dir(),\n"
            "  'host_canary_hidden': not canary.exists(),\n"
            "  'network_routes_hidden': len(pathlib.Path('/proc/net/route').read_text().strip().splitlines()) <= 1,\n"
            "  'capabilities_dropped': next((line.split(':', 1)[1].strip() for line in pathlib.Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:')), '') == '0' * 16,\n"
            "  'seccomp_configured': next((line.split(':', 1)[1].strip() for line in pathlib.Path('/proc/self/status').read_text().splitlines() if line.startswith('Seccomp:')), '') == '2',\n"
            "  'blocked_syscall_denied': __import__('ctypes').CDLL(None, use_errno=True).syscall(110) == -1 and __import__('ctypes').get_errno() == 1,\n"
            "}\n"
            "try:\n"
            "  write_probe.write_text('must not persist')\n"
            "  checks['target_write_denied'] = False\n"
            "except OSError:\n"
            "  checks['target_write_denied'] = True\n"
            "print(json.dumps(checks, sort_keys=True))\n"
            "raise SystemExit(0 if all(checks.values()) else 42)\n"
        )
        command = [
            str(self.bwrap),
            "--die-with-parent",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-net",
            "--disable-userns",
            "--assert-userns-disabled",
            "--cap-drop", "ALL",
        ]
        if seccomp_fd is not None:
            command.extend(("--seccomp", str(seccomp_fd)))
        command.extend([
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/bin", "/bin",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind", "/lib64", "/lib64",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--ro-bind", str(target), "/target",
            "--chdir", "/target",
            str(self.python),
            "-c", probe,
            str(host_canary),
        ])
        return tuple(command)

    def prove(self, *, target: Path, host_canary: Path, timeout: float = 10.0) -> IsolationProof:
        seccomp_fd = self.seccomp_profile.open_fd() if self.seccomp_profile is not None else None
        command = self.command(target, host_canary, seccomp_fd=seccomp_fd)
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={"PATH": "/usr/bin:/bin"},
                shell=False,
                pass_fds=(seccomp_fd,) if seccomp_fd is not None else (),
                timeout=timeout,
                check=False,
            )
            stdout = completed.stdout
            stderr = completed.stderr
            exit_code = completed.returncode
        except subprocess.TimeoutExpired as exc:
            return IsolationProof(
                status="failed",
                sandbox="bwrap",
                command_hash=_hash_command(command),
                target_visible=False,
                host_canary_hidden=False,
                target_write_denied=False,
                network_routes_hidden=False,
                capabilities_dropped=False,
                seccomp_configured=False,
                seccomp_profile_hash=self.seccomp_profile.profile_hash if self.seccomp_profile else None,
                blocked_syscall_denied=False,
                exit_code=None,
                stdout=exc.output or b"",
                stderr=exc.stderr or b"",
            )
        finally:
            if seccomp_fd is not None:
                os.close(seccomp_fd)

        try:
            checks: Mapping[str, object] = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            checks = {}
        values = {
            key: checks.get(key) is True
            for key in (
                "target_visible",
                "host_canary_hidden",
                "target_write_denied",
                "network_routes_hidden",
                "capabilities_dropped",
                "blocked_syscall_denied",
            )
        }
        values["seccomp_configured"] = checks.get("seccomp_configured") is True
        values["seccomp_profile_hash"] = self.seccomp_profile.profile_hash if self.seccomp_profile else None
        required_checks = (
            "target_visible",
            "host_canary_hidden",
            "target_write_denied",
            "network_routes_hidden",
            "capabilities_dropped",
            "blocked_syscall_denied",
            "seccomp_configured",
        ) if self.seccomp_profile is not None else (
            "target_visible",
            "host_canary_hidden",
            "target_write_denied",
            "network_routes_hidden",
            "capabilities_dropped",
        )
        status = "verified" if exit_code == 0 and all(
            values[key] for key in required_checks
        ) else "failed"
        return IsolationProof(
            status=status,
            sandbox="bwrap",
            command_hash=_hash_command(command),
            **values,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
        )
