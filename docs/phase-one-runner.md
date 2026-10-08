# Phase 1, slice 1 — committed-tree Gitleaks runner

## Design and invariants

This slice adds a model-free local CLI above the accepted Phase 0 execution
boundary. Its bounded scope is **Gitleaks directory scanning of one exact local
Git commit**. Semgrep is implemented as a separate follow-on slice; Trivy,
working-tree/history scanning, finding deduplication and automatic recovery/retry
remain later work. Phase 1's overall gate is not claimed by this slice.

Before implementation, the following invariants define the slice:

1. The operator names the repository root, full commit ID, owner, operator and
   authorization reference. A fresh run records that declaration as local
   operator authority; this is not independent proof of ownership.
2. Only committed blobs are inputs. Git object reads disable replacement objects,
   lazy fetching, inherited Git configuration and filesystem monitors. No checkout
   hooks, smudge filters, archive attributes or repository code execute. Commit,
   tree and materialized blob bytes are checked against their Git object IDs.
   Symlinks,
   submodules, reserved policy paths, unsafe names and oversized inputs fail closed.
3. A fresh owner-only run directory lives outside the source repository. Its
   snapshot is read-only in Bubblewrap, with the accepted seccomp profile and
   private network namespace. The original checkout is never a scanner mount.
4. Gitleaks and the wrapper interpreter have exact executable hashes. The caller
   supplies the Gitleaks version label and expected binary hash; a label is declared
   metadata, not an observed upstream version. The manifest also binds wrapper
   bytes, fixed arguments, trusted configuration, input inventory and environment.
5. Repository `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments cannot
   change scanner policy. Configuration extends only the pinned binary's built-in
   rules. No baseline, network, credentials or arbitrary arguments are exposed.
6. A trusted wrapper holds raw child output in memory. Only validated, allowlisted
   finding fields cross into the supervisor. Raw matches, secret fields and child
   logs never enter its stdout/stderr or database. Gitleaks additionally receives
   `--redact=100`. Reports use hashed file IDs rather than repository-controlled
   filenames; private `inputs.json` maps those IDs back to authorized input paths.
7. Scan findings remain `unreviewed`. Tool failure, timeout and malformed output
   are failed/inconclusive evidence. A reproducible report excludes run identity,
   timestamps and process identity; execution evidence retains those facts.
8. Failed launches preserve interrupted durable state. They do not fabricate a
   successful scan, retry automatically or reuse authority. Recovery uses the
   accepted Phase 0 reconciliation boundary.

Snapshot source files intentionally contain the authorized scan inputs, which
can include secrets. They are private inputs, not redacted scanner logs. Retention
is recorded (30 days), without an automated cleanup claim. Host runtime mounts,
local custody trust and resource limits retain Phase 0's documented boundaries.

## CLI

From the project venv, use `python -m factory.cli --help`. The scan command is:

```bash
.venv/bin/python -m factory.cli scan \
  --target /absolute/repository/root \
  --revision FULL_COMMIT_ID \
  --owner repository-owner --operator local-operator \
  --authorization-ref local-authorization-record \
  --gitleaks-version DECLARED_VERSION \
  --gitleaks-sha256 sha256:EXPECTED_BINARY_DIGEST \
  --runs-dir /absolute/private-run-parent
```

The executable is `/usr/bin/gitleaks`. `--timeout` bounds the full sandbox
invocation (default 60 seconds, maximum 600). The run parent must already exist.
Inputs are limited to 10,000 files, 8 MiB per file and 64 MiB in total; tree
metadata has the same byte bounds, at most 10,000 trees and depth 128.
Output is a JSON summary naming the fresh run directory. Exit codes: `0` means
a completed, unreviewed scan (including scans with findings); `2` means blocked
preflight/launch; `3` means scanner failure; `4` means inconclusive output.

Run files:

- `inputs.json`: commit/tree, blob inventory, snapshot/configuration identity;
- `manifest.json`: pinned scanner and wrapper identity, invocation and environment;
- `authority.json`: operator declaration, owner and authorization reference;
- `control.sqlite`: authoritative Phase 0 session, audit, observations and custody;
- `execution.json`, `artifact.json`, `receipt.json`: private custody exports;
- `report.json`: canonical reproducible, sanitized scanner report;
- `summary.json`: final orchestration status and report hash;
- `workspace/`: private committed inputs plus reserved trusted scanner policy.

Compare `report.json` bytes only when commit, tool hashes, wrapper/configuration,
runtime and environment are equal. Byte-identical reports do not establish scanner
accuracy or repository security. Exported files are conveniences; the database,
receipt and audit binding remain execution authority.

Implementation checks and retained evidence are recorded in
[`phase-one-slice-one-verification.md`](phase-one-slice-one-verification.md).
