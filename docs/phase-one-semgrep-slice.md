# Phase 1, slice 2 — Semgrep adapter

## Scope

This bounded slice adds Semgrep as a separate model-free adapter above the
accepted Phase 0 execution boundary. It scans one exact committed Git tree using
one explicit local YAML rules file. It does not add Trivy, Git history scanning,
finding deduplication, model analysis or overall Phase 1 acceptance.

The host used for implementation verification does not have a Semgrep executable.
The adapter's child-process, report-normalization and custody boundary is tested
with controlled Semgrep-shaped fixtures. A connected Semgrep qualification must
be run on a host with Semgrep installed and a reviewed offline rules bundle before
this slice can receive primary QC acceptance.

## Semgrep invariants

1. The target, revision, owner, operator and authorization reference follow the
   accepted Gitleaks contract. The source is a verified Git object snapshot; dirty
   and untracked checkout content is excluded.
2. The caller must supply a regular, operator-readable, non-group/world-writable
   rules file no larger than 4 MiB. Its SHA-256 is recorded in the scanner
   manifest, provenance input set and private run input record. The runner copies
   exact bytes into the reserved policy directory before launch.
3. Semgrep runs with a fixed local config path and fixed arguments: JSON output,
   no Git-ignore behavior, version-check disabled, metrics disabled, autofix
   disabled, quiet diagnostics, reserved-policy exclusion and no network policy.
   Repository-controlled `.semgrepignore`, configuration and autofix behavior are
   not authority.
4. The executable, wrapper interpreter, wrapper bytes and rules bytes are bound
   to the manifest. The supplied Semgrep version label is explicit operator
   metadata; the executable hash is the identity check. A missing binary, changed
   binary or changed rules file fails closed.
5. Raw Semgrep JSON, source snippets, messages, metavariables and diagnostics do
   not cross the wrapper boundary. Only validated rule ID, hashed file identity,
   source range and `ERROR`/`WARNING`/`INFO` severity are emitted. Findings must
   name a regular file in the materialized snapshot.
6. Findings remain `unreviewed`. Scanner failures are `failed`; malformed JSON,
   Semgrep report errors and invalid findings are `inconclusive`; preflight and
   containment failures are `blocked`. No status is promoted to confirmation or
   human verification.
7. Execution uses the same durable supervisor, Bubblewrap, sealed seccomp profile,
   private network namespace, capability grant, lease, evidence artifact, receipt
   and audit ordering as the accepted Gitleaks slice.

## CLI

```bash
.venv/bin/python -m factory.cli semgrep \
  --target /absolute/repository/root \
  --revision FULL_COMMIT_ID \
  --owner repository-owner --operator local-operator \
  --authorization-ref local-authorization-record \
  --semgrep-version DECLARED_VERSION \
  --semgrep-sha256 sha256:EXPECTED_BINARY_DIGEST \
  --semgrep-rules /absolute/private/reviewed-rules.yml \
  --runs-dir /absolute/private-run-parent
```

The default executable is `/usr/bin/semgrep`. The rules file is an explicit
operator input, copied into the private run directory and never read from the
target checkout. It is not a claim that the project now ships a curated or
fully qualified offline Semgrep rule database. A clean or finding-bearing report
remains unreviewed until a separate human review path exists.

## Verification boundary

The Semgrep tests exercise valid finding normalization, severity/range/path
validation, tool/rules identity mismatch, raw message/metavariable/diagnostic
redaction, child failure handling, explicit rules requirements and private rules
permissions. The existing Gitleaks tests remain green through the shared runner
refactor. Connected Semgrep execution, tool package/version qualification and
reviewed rules-bundle qualification are pending.

The implementation handoff is recorded in
[`phase-one-semgrep-verification.md`](phase-one-semgrep-verification.md).
