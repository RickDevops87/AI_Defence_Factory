"""A narrow, deterministic, capability-gated scanner execution path."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import shutil
import stat
from typing import Callable, Mapping, Sequence

from .authorization import Grant, Lease, Worker, authorize_tool_call
from .audit import HASH_RE
from .evidence import EvidenceArtifact, EvidenceStore, ToolBinding
from .receipt import ExecutionReceipt, ReceiptLedger
from .seccomp import SeccompProfile, default_profile
from .state_machine import GuardError
from .supervisor import ExecutionSupervisor, parent_death_command


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def execution_arguments_hash(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
) -> str:
    """Hash the complete structured invocation, including no inherited env."""
    canonical = json.dumps(
        {
            "argv": list(argv),
            "cwd": str(cwd),
            "env": {key: env[key] for key in sorted(env)},
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def argv_hash(argv: Sequence[str]) -> str:
    return "sha256:" + hashlib.sha256(
        json.dumps(list(argv), separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def environment_hash(env: Mapping[str, str]) -> str:
    return "sha256:" + hashlib.sha256(
        json.dumps({key: env[key] for key in sorted(env)}, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class ScannerManifest:
    """Pinned scanner identity and invocation policy."""

    tool_id: str
    version: str
    manifest_hash: str
    executable: Path
    executable_hash: str
    argv_template: tuple[str, ...]
    env_allowlist: frozenset[str] = frozenset()
    network: str = "none"
    timeout_seconds: float = 30.0
    require_seccomp: bool = False

    def __post_init__(self) -> None:
        if not self.tool_id or not self.version or not self.argv_template:
            raise GuardError("scanner manifest identity is incomplete")
        if not HASH_RE.fullmatch(self.manifest_hash) or not HASH_RE.fullmatch(self.executable_hash):
            raise GuardError("scanner manifest hashes are invalid")
        if self.network not in {"none", "allowlisted", "unrestricted"}:
            raise GuardError("scanner manifest network policy is invalid")
        if self.timeout_seconds <= 0:
            raise GuardError("scanner timeout must be positive")

    def tool_binding(self) -> ToolBinding:
        return ToolBinding(self.tool_id, self.version, self.manifest_hash)

    def render_argv(self, target: Path) -> tuple[str, ...]:
        return tuple(value.replace("{target}", str(target)) for value in self.argv_template)


@dataclass(frozen=True)
class LauncherBinding:
    """Identified launcher implementation used to enforce execution policy."""

    launcher_id: str
    version: str
    identity_hash: str
    enforces_network: bool
    launch: Callable[[tuple[str, ...]], tuple[str, ...]] = field(compare=False, repr=False)
    test_double: bool = False
    seccomp_profile: SeccompProfile | None = field(default=None, compare=False, repr=False)
    pass_fds: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if not self.launcher_id or not self.version or not HASH_RE.fullmatch(self.identity_hash):
            raise GuardError("launcher identity is invalid")
        if self.seccomp_profile is not None:
            self.seccomp_profile.assert_trusted()

    @property
    def seccomp_profile_hash(self) -> str | None:
        return self.seccomp_profile.profile_hash if self.seccomp_profile is not None else None


def linux_network_namespace_launcher(command: tuple[str, ...]) -> tuple[str, ...]:
    """Return a command launched in a private Linux network namespace.

    The subprocess still fails closed if the host refuses namespace creation;
    this helper does not silently fall back to an ordinary host-network process.
    """
    unshare = shutil.which("unshare")
    if unshare is None:
        raise GuardError("unshare is required for scanner network isolation")
    return (unshare, "--net", "--", *command)


def linux_network_namespace_binding() -> LauncherBinding:
    """Construct the trusted launcher binding for the Linux namespace helper."""
    unshare = shutil.which("unshare")
    if unshare is None:
        raise GuardError("unshare is required for scanner network isolation")
    return LauncherBinding(
        "linux-unshare-net",
        "1",
        _hash_file(Path(unshare)),
        True,
        linux_network_namespace_launcher,
    )


CA_TRUST_ANCHOR = Path("/etc/ssl/certs/ca-certificates.crt")


def _ca_trust_anchor() -> Path:
    """Resolve the host bundle, exposing its file rather than its /etc symlinks."""
    try:
        bundle = CA_TRUST_ANCHOR.resolve(strict=True)
        metadata = bundle.stat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
                or metadata.st_mode & 0o022 or metadata.st_size == 0):
            raise GuardError("trusted CA bundle must be a nonempty root-owned regular file without group/world writes")
        with bundle.open("rb") as stream:
            if not stream.read(1):
                raise GuardError("trusted CA bundle is empty")
        return bundle
    except OSError as exc:
        raise GuardError("trusted CA bundle is unavailable or unreadable") from exc


def linux_bwrap_scanner_command(
    command: tuple[str, ...],
    target: Path,
    *,
    bwrap: str | Path | None = None,
    seccomp_fd: int | None = None,
    seccomp_profile_hash: str | None = None,
) -> tuple[str, ...]:
    """Build the exact production bwrap command for a target-bound scanner."""
    bwrap_path = Path(bwrap or shutil.which("bwrap") or "")
    target = target.resolve()
    if not bwrap_path.is_file() or not target.is_dir():
        raise GuardError("bubblewrap or scanner target is unavailable")
    ca_bundle = _ca_trust_anchor()
    translated = tuple(value.replace(str(target), "/target") for value in command)
    prefix = [
        str(bwrap_path),
        "--die-with-parent",
        "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net",
        "--disable-userns", "--assert-userns-disabled",
        "--cap-drop", "ALL",
    ]
    if seccomp_fd is not None:
        if seccomp_profile_hash is None:
            raise GuardError("seccomp FD requires its exact profile hash")
        prefix.extend(("--seccomp", str(seccomp_fd)))
    prefix.extend([
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", str(ca_bundle), "/etc/ssl/certs/ca-certificates.crt",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--ro-bind", str(target), "/target",
        "--chdir", "/target",
        "--",
        "/usr/bin/python3", "-c",
        "import os, pathlib, sys; expected = sys.argv[1]; mode = next((line.split(':', 1)[1].strip() for line in pathlib.Path('/proc/self/status').read_text().splitlines() if line.startswith('Seccomp:')), '');\nif mode != '2': raise SystemExit('seccomp runtime observation failed');\nos.write(2, ('forge-seccomp:' + expected + '\\n').encode()); os.execv(sys.argv[2], sys.argv[2:])",
        seccomp_profile_hash or "none",
        *translated,
    ])
    return parent_death_command(tuple(prefix))


def linux_bwrap_scanner_binding(target: Path, *, bwrap: str | Path | None = None) -> LauncherBinding:
    bwrap_path = Path(bwrap or shutil.which("bwrap") or "")
    if not bwrap_path.is_file():
        raise GuardError("bubblewrap is required for scanner isolation")
    profile = default_profile()
    seccomp_fd = profile.open_fd()
    return LauncherBinding(
        "linux-bwrap",
        "1",
        _hash_file(bwrap_path),
        True,
        lambda command: linux_bwrap_scanner_command(
            command,
            target,
            bwrap=bwrap_path,
            seccomp_fd=seccomp_fd,
            seccomp_profile_hash=profile.profile_hash,
        ),
        seccomp_profile=profile,
        pass_fds=(seccomp_fd,),
    )


@dataclass(frozen=True)
class ScannerRequest:
    evidence_id: str
    target_dir: Path
    argv: tuple[str, ...]
    env: Mapping[str, str]
    worker: Worker
    lease: Lease
    grant: Grant
    output_path: Path | None = None
    run_id: str | None = None


@dataclass(frozen=True)
class ScannerResult:
    status: str
    artifact: EvidenceArtifact
    argv: tuple[str, ...]
    cwd: Path
    stdout: bytes
    stderr: bytes
    exit_code: int | None
    timed_out: bool
    receipt: ExecutionReceipt


class ScannerAdapter:
    """Run exactly one pinned scanner command in a fixed target directory.

    A network isolation launcher is mandatory even for ``network=none``. The
    adapter does not pretend that subprocess creation alone disables networking.
    The launcher must return the command that enforces the requested namespace
    or sandbox policy; production wiring should provide an OS-level launcher.
    """

    def __init__(
        self,
        *,
        manifest: ScannerManifest,
        evidence_store: EvidenceStore,
        authorized_target: Path,
        launcher: LauncherBinding | None,
        now: datetime | None = None,
        popen: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
        allow_test_launcher: bool = False,
        clock: Callable[[], datetime] | None = None,
        supervisor: ExecutionSupervisor | None = None,
    ) -> None:
        self.manifest = manifest
        self.evidence_store = evidence_store
        self.authorized_target = authorized_target.resolve()
        self.launcher = launcher
        if now is not None and clock is not None:
            raise GuardError("provide either a fixed test time or a live scanner clock")
        self._clock = (lambda: now) if now is not None else (clock or (lambda: datetime.now(timezone.utc)))
        self.popen = popen
        self.supervisor = supervisor
        self.allow_test_launcher = allow_test_launcher
        self._consumed_grants: set[str] = set()
        self.receipts = ReceiptLedger(evidence_store.audit_chain)

    @property
    def now(self) -> datetime:
        return self._clock()

    def run(self, request: ScannerRequest) -> ScannerResult:
        target = request.target_dir.resolve()
        self._validate_request(request, target)

        if self.launcher is None:
            raise GuardError("network isolation launcher is required")
        if self.manifest.network != "none":
            raise GuardError("networked scanners require a separate approved adapter")
        if not self.launcher.enforces_network and not (self.launcher.test_double and self.allow_test_launcher):
            raise GuardError("configured launcher does not enforce network isolation")
        if self.manifest.require_seccomp and self.launcher.seccomp_profile_hash is None:
            raise GuardError("scanner policy requires a verified seccomp profile")
        if self.manifest.require_seccomp:
            if self.launcher.seccomp_profile is None or not self.launcher.pass_fds:
                raise GuardError("scanner policy requires a loaded seccomp profile FD")
            for fd in self.launcher.pass_fds:
                self.launcher.seccomp_profile.verify_fd(fd)

        self._consumed_grants.add(request.grant.grant_id)
        command = self.launcher.launch(request.argv)
        self._validate_launched_command(command, request.argv, target)
        if self.popen is not subprocess.Popen:
            raise GuardError("scanner cannot replace supervisor process creation")
        supervisor = self.supervisor
        if supervisor is None:
            if not (self.allow_test_launcher and self.launcher.test_double):
                raise GuardError("production scanner requires a durable execution supervisor")
            supervisor = ExecutionSupervisor(None, test_mode=True)
        if not self.launcher.test_double and supervisor.test_mode:
            raise GuardError("production scanner cannot use a test supervisor")
        run_id = request.run_id or request.evidence_id
        supervisor.prepare(
            run_id=run_id, session_id=self.evidence_store.session_id,
            target_revision=self.evidence_store.target_revision, manifest_hash=self.manifest.manifest_hash,
            capability_grant_id=request.grant.grant_id, lease_id=request.lease.lease_id,
        )
        observed = supervisor.execute(run_id=run_id, command=command, cwd=target, env=dict(request.env),
                                      launcher=self.launcher, requested_argv=request.argv, timeout=self.manifest_timeout(),
                                      authority=request, tool_id=self.manifest.tool_id)
        stdout, stderr = observed.stdout, observed.stderr
        exit_code, timed_out = observed.exit_code, observed.timed_out
        started_at, finished_at = observed.started_at, observed.finished_at
        execution_error = observed.error
        seccomp_mode = None
        if supervisor.store is not None:
            self.evidence_store.audit_chain.synchronize(supervisor.store.audit_chain(self.evidence_store.session_id))

        try:
            result_file = self._read_result_file(request.output_path, target)
        except GuardError as exc:
            result_file = None
            execution_error = str(exc)
        if self.launcher.seccomp_profile is not None:
            marker = f"forge-seccomp:{self.launcher.seccomp_profile.profile_hash}".encode()
            if marker not in stderr:
                raise GuardError("loaded seccomp profile was not observed at runtime")
            seccomp_mode = 2
        report_input = result_file if request.output_path is not None else stdout
        parsed_output, parse_error = self._parse_output(report_input)
        status = self._result_status(
            exit_code=exit_code,
            timed_out=timed_out,
            parse_error=parse_error,
            execution_error=execution_error,
        )
        limitations: list[str] = []
        if execution_error:
            limitations.append(execution_error)
        if timed_out:
            limitations.append("scanner execution exceeded the bounded timeout")
        if parse_error:
            limitations.append("scanner output was not valid JSON")

        report = {
            "schema_version": "scanner-report.v1",
            "tool_id": self.manifest.tool_id,
            "tool_version": self.manifest.version,
            "executable_hash": self.manifest.executable_hash,
            "argv": list(request.argv),
            "launched_argv": list(command),
            "cwd": str(target),
            "environment_keys": sorted(request.env),
            "exit_code": exit_code,
            "timed_out": timed_out,
            "seccomp_mode": seccomp_mode,
            "process_identity": observed.identity,
            "stdout_base64": base64.b64encode(stdout).decode("ascii"),
            "stderr_base64": base64.b64encode(stderr).decode("ascii"),
            "result_file_base64": (
                base64.b64encode(result_file).decode("ascii")
                if result_file is not None
                else None
            ),
            "parsed_output": parsed_output,
            "parse_error": parse_error,
            "execution_error": execution_error,
        }
        report_bytes = json.dumps(
            report,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        run_id = request.run_id or request.evidence_id
        receipt_id = f"execution-receipt:{run_id}"
        receipt_event_ref = f"execution-receipt-created:{run_id}"
        exit_state = self._exit_state(
            exit_code=exit_code,
            timed_out=timed_out,
            execution_error=execution_error,
        )
        with self.evidence_store.atomic():
            artifact = self.evidence_store.create(
                evidence_id=request.evidence_id,
                kind="scanner_report",
                status=status,
                source=f"scanner:{self.manifest.tool_id}",
                content=report_bytes,
                worker=request.worker,
                tool=self.manifest.tool_binding(),
                limitations=limitations,
            )
            receipt = ExecutionReceipt(
                schema_version="execution-receipt.v1",
                receipt_id=receipt_id,
                session_id=self.evidence_store.session_id,
                run_id=run_id,
                manifest_hash=self.manifest.manifest_hash,
                executable_hash=self.manifest.executable_hash,
                capability_grant_id=request.grant.grant_id,
                lease_id=request.lease.lease_id,
                target_id=self.evidence_store.target_id,
                target_revision=self.evidence_store.target_revision,
                launcher_id=self.launcher.launcher_id,
                launcher_version=self.launcher.version,
                launcher_hash=self.launcher.identity_hash,
                execution_mode="test" if self.launcher.test_double else "production",
                seccomp_profile_hash=self.launcher.seccomp_profile_hash,
                seccomp_mode=seccomp_mode,
                network_isolation_enforced=self.launcher.enforces_network,
                argv_hash=argv_hash(request.argv),
                launched_argv_hash=argv_hash(command),
                env_hash=environment_hash(request.env),
                started_at=started_at,
                finished_at=finished_at,
                exit_state=exit_state,
                exit_code=exit_code,
                timed_out=timed_out,
                evidence_ids=(artifact.evidence_id,),
                receipt_hash="sha256:" + "0" * 64,
                audit_event_ref=receipt_event_ref,
                audit_event_hash="sha256:" + "0" * 64,
            )
            receipt = replace(receipt, receipt_hash=receipt.calculate_hash())
            event = self.evidence_store.audit_chain.append(
                event_id=receipt_event_ref,
                event_type="execution_receipt_created",
                actor=request.worker.worker_id,
                payload_hash=receipt.receipt_hash,
                receipt_ref=receipt.receipt_id,
                occurred_at=finished_at,
            )
            receipt = replace(receipt, audit_event_hash=event.event_hash)
            supervisor.commit(run_id, artifact=artifact, content=report_bytes, receipt=receipt,
                              chain=self.evidence_store.audit_chain)
            self.receipts.accept(receipt)
        return ScannerResult(
            status=status,
            artifact=artifact,
            argv=request.argv,
            cwd=target,
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            timed_out=timed_out,
            receipt=receipt,
        )

    def manifest_timeout(self) -> float:
        return self.manifest.timeout_seconds

    def _validate_request(self, request: ScannerRequest, target: Path) -> None:
        if request.worker.session_id != self.evidence_store.session_id:
            raise GuardError("scanner worker belongs to another session")
        if request.grant.tool_id != self.manifest.tool_id:
            raise GuardError("capability grant names the wrong scanner")
        if request.grant.grant_id in self._consumed_grants:
            raise GuardError("capability grant has already been consumed")
        if target != self.authorized_target:
            raise GuardError("scanner target escapes the authorized scope")
        if not target.is_dir():
            raise GuardError("scanner target is not an existing directory")
        expected_argv = self.manifest.render_argv(target)
        if request.argv != expected_argv:
            raise GuardError("scanner arguments differ from the declared manifest")
        if not request.argv or request.argv[0] != str(self.manifest.executable):
            raise GuardError("scanner executable differs from the declared manifest")
        if set(request.env) - self.manifest.env_allowlist:
            raise GuardError("scanner environment contains an undeclared variable")
        if not self.manifest.executable.is_file():
            raise GuardError("declared scanner executable does not exist")
        if _hash_file(self.manifest.executable) != self.manifest.executable_hash:
            raise GuardError("scanner executable hash does not match its manifest")
        self.evidence_store.validate_tool(self.manifest.tool_binding())
        requested_scope = {f"repo:{target}"}
        authorize_tool_call(
            request.worker,
            request.lease,
            request.grant,
            session_id=self.evidence_store.session_id,
            tool_id=self.manifest.tool_id,
            scope=requested_scope,
            arguments_hash=execution_arguments_hash(
                request.argv,
                cwd=target,
                env=request.env,
            ),
            provenance_hash=self.evidence_store.provenance.canonical_hash,
            now=self.now,
        )
        self._validate_output_path(request.output_path, target)

    def _validate_launched_command(self, command: tuple[str, ...], requested: tuple[str, ...], target: Path) -> None:
        if not command or any(not isinstance(value, str) for value in command):
            raise GuardError("launcher returned an invalid command")
        if self.launcher is None:
            raise GuardError("network isolation launcher is required")
        if self.launcher.test_double:
            if not self.allow_test_launcher:
                raise GuardError("test launcher is not permitted in this execution mode")
            return
        if self.launcher.launcher_id == "linux-unshare-net":
            unshare = shutil.which("unshare")
            if unshare is None or tuple(command[:3]) != (unshare, "--net", "--"):
                raise GuardError("launcher did not establish the declared network namespace")
            if tuple(command[3:]) != requested:
                raise GuardError("launcher substituted the requested command")
            if _hash_file(Path(unshare)) != self.launcher.identity_hash:
                raise GuardError("launcher executable hash does not match its identity")
            return
        if self.launcher.launcher_id == "linux-bwrap":
            seccomp_fd = self.launcher.pass_fds[0] if self.launcher.pass_fds else None
            expected = linux_bwrap_scanner_command(
                requested,
                target,
                seccomp_fd=seccomp_fd,
                seccomp_profile_hash=self.launcher.seccomp_profile_hash,
            )
            if command != expected:
                raise GuardError("bubblewrap launcher substituted its isolation policy or command")
            if _hash_file(Path(command[4])) != self.launcher.identity_hash:
                raise GuardError("bubblewrap executable hash does not match its identity")
            return
        raise GuardError("untrusted launcher identity")

    @staticmethod
    def _exit_state(*, exit_code: int | None, timed_out: bool, execution_error: str | None) -> str:
        if timed_out:
            return "timed_out"
        if execution_error and exit_code is None:
            return "start_failed"
        if exit_code == 0:
            return "completed"
        return "failed"

    @staticmethod
    def _validate_output_path(output_path: Path | None, target: Path) -> None:
        if output_path is None:
            return
        resolved = output_path.resolve()
        try:
            resolved.relative_to(target)
        except ValueError as exc:
            raise GuardError("scanner result path escapes the target scope") from exc

    @staticmethod
    def _read_result_file(output_path: Path | None, target: Path) -> bytes | None:
        if output_path is None:
            return None
        ScannerAdapter._validate_output_path(output_path, target)
        try:
            return output_path.resolve().read_bytes()
        except OSError as exc:
            raise GuardError(f"scanner result file could not be captured: {exc}") from exc

    @staticmethod
    def _parse_output(output: bytes) -> tuple[object | None, str | None]:
        try:
            return json.loads(output.decode("utf-8")), None
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"{type(exc).__name__}: {exc}"

    @staticmethod
    def _result_status(
        *,
        exit_code: int | None,
        timed_out: bool,
        parse_error: str | None,
        execution_error: str | None,
    ) -> str:
        if timed_out or execution_error or exit_code not in (0, None):
            return "failed"
        if parse_error:
            return "inconclusive"
        return "unreviewed"
