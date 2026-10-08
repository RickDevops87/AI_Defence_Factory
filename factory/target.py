"""Bounded committed-tree reads; no checkout filters or repository execution."""

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import subprocess

from core.evidence import content_hash
from core.persistence import record_hash
from core.state_machine import GuardError


POLICY_DIR = ".factory-policy"
MAX_FILES = 10_000
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
GIT_ENV = {
    "PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
    "GIT_TERMINAL_PROMPT": "0",
}


def git(root: Path, *args: str) -> bytes:
    command = ("/usr/bin/git", "--no-optional-locks", "-c", "core.fsmonitor=false",
               "-c", "core.hooksPath=/dev/null", "-C", str(root), *args)
    try:
        result = subprocess.run(command, env=GIT_ENV, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GuardError("local Git object inspection unavailable") from exc
    if result.returncode:
        # Git errors can contain repository-controlled names or configuration.
        raise GuardError("local Git object inspection failed")
    return result.stdout


def object_hash(kind: str, data: bytes, oid: str) -> str:
    digest = hashlib.sha1() if len(oid) == 40 else hashlib.sha256()
    digest.update(f"{kind} {len(data)}\0".encode() + data)
    return digest.hexdigest()


def object_bytes(root: Path, kind: str, oid: str, limit: int) -> bytes:
    size = int(git(root, "cat-file", "-s", oid))
    if size > limit:
        raise GuardError("Git object exceeds bounded scan input limits")
    data = git(root, "cat-file", kind, oid)
    if len(data) != size or object_hash(kind, data, oid) != oid:
        raise GuardError("Git object content does not match its declared identity")
    return data


@dataclass(frozen=True)
class CommittedTarget:
    root: Path
    revision: str
    tree: str
    entries: tuple[tuple[str, str, str, int], ...]

    def materialize(self, workspace: Path) -> dict:
        workspace.mkdir(mode=0o700)
        inventory = []
        for name, mode, oid, size in self.entries:
            data = object_bytes(self.root, "blob", oid, MAX_FILE_BYTES)
            if len(data) != size:
                raise GuardError("Git blob size changed during materialization")
            path = workspace / name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with path.open("xb") as stream:
                stream.write(data)
            path.chmod(0o400)
            inventory.append({"path": name, "git_mode": mode, "blob": oid,
                              "file_id": content_hash(name.encode()),
                              "size": size, "content_hash": content_hash(data)})
        payload = {"revision": self.revision, "tree": self.tree, "files": inventory}
        return {**payload, "snapshot_hash": record_hash(payload)}


def inspect_target(path: Path, revision: str) -> CommittedTarget:
    if not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", revision):
        raise GuardError("revision must be a full lowercase Git commit ID")
    try:
        root = path.resolve(strict=True)
    except OSError as exc:
        raise GuardError("target does not exist") from exc
    if not root.is_dir():
        raise GuardError("target must be a repository root directory")
    top = git(root, "rev-parse", "--show-toplevel").decode("utf-8").rstrip("\n")
    if Path(top).resolve() != root:
        raise GuardError("target must name the exact repository root")
    resolved = git(root, "rev-parse", "--verify", revision + "^{commit}").decode().strip()
    if resolved != revision:
        raise GuardError("revision does not name the exact commit")
    commit = object_bytes(root, "commit", revision, 1024 * 1024)
    header = commit.split(b"\n", 1)[0]
    if not re.fullmatch(rb"tree [a-f0-9]{" + str(len(revision)).encode() + rb"}", header):
        raise GuardError("Git commit tree identity is invalid")
    tree = header[5:].decode()
    entries = []
    total = 0
    tree_count = 0
    metadata_bytes = 0

    def walk(oid: str, prefix: str = "", depth: int = 0) -> None:
        nonlocal total, tree_count, metadata_bytes
        tree_count += 1
        if depth > 128 or tree_count > MAX_FILES:
            raise GuardError("Git tree depth or count exceeds bounded scan input limits")
        raw = object_bytes(root, "tree", oid, MAX_FILE_BYTES)
        metadata_bytes += len(raw)
        if metadata_bytes > MAX_TOTAL_BYTES:
            raise GuardError("Git tree metadata exceeds bounded scan input limits")
        cursor = 0
        oid_bytes = len(revision) // 2
        while cursor < len(raw):
            space, nul = raw.find(b" ", cursor), raw.find(b"\0", cursor)
            if space < cursor or nul < space or nul + 1 + oid_bytes > len(raw):
                raise GuardError("malformed Git tree entry")
            mode = raw[cursor:space]
            try:
                component = raw[space + 1:nul].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise GuardError("non-UTF-8 Git paths are not supported") from exc
            if (not component or component in {".", "..", ".git", POLICY_DIR}
                    or "/" in component or "\\" in component
                    or any(ord(c) < 32 or ord(c) == 127 for c in component)):
                raise GuardError("unsafe or reserved Git path")
            name = prefix + component
            child = raw[nul + 1:nul + 1 + oid_bytes].hex()
            cursor = nul + 1 + oid_bytes
            if mode == b"40000":
                walk(child, name + "/", depth + 1)
                continue
            if mode not in {b"100644", b"100755"}:
                raise GuardError("symlinks, submodules and non-regular Git entries are unsupported")
            size = int(git(root, "cat-file", "-s", child))
            total += size
            if size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES or len(entries) >= MAX_FILES:
                raise GuardError("committed tree exceeds bounded scan input limits")
            entries.append((name, mode.decode(), child, size))

    walk(tree)
    return CommittedTarget(root, revision, tree, tuple(sorted(entries)))
