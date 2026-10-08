# Phase 1, slice 3 — Trivy adapter

## Scope

This bounded slice adds Trivy as a model-free filesystem adapter above the
accepted Phase 0 execution boundary. It scans one exact committed Git tree using
an explicit local Trivy cache/database directory. It does not grant Phase 1
overall acceptance, close Semgrep's connected-qualification gap, or add findings
deduplication, Git history scanning or model analysis.

The host now has Trivy 0.73.0 and a reviewed candidate database input. A real
offline integration smoke has passed through the current production path; full
connected qualification and independent primary QC remain pending.

## Trivy invariants

1. The target, full revision, operator authority and committed-tree snapshot use
   the accepted Gitleaks/Semgrep runner boundary. Dirty and untracked checkout
   content is excluded.
2. The caller must provide an explicit private cache/database directory. The
   adapter rejects symlinks, unsafe entries, writable group/world permissions,
   oversized caches and excessive file counts. Every database file is copied
   exactly into the private run workspace and the canonical database-directory
   hash is recorded in the manifest, provenance and input record.
3. Trivy receives fixed filesystem arguments: JSON output, vulnerability/
   misconfiguration/secret scanners, offline scan, skipped database updates,
    skipped Java database and misconfiguration-check updates, a fixed empty ignore
    file, no progress, quiet diagnostics and exit code zero. Network access is
    denied by the production Bubblewrap boundary.
4. The executable, wrapper, database bytes and invocation are bound to the
   manifest. A changed tool or cache fails closed. The supplied Trivy version
   label is operator-declared metadata; the executable digest is the identity
   check.
5. Raw Trivy descriptions, titles, messages, source snippets, secret matches,
   URLs and diagnostics do not cross the wrapper boundary. Findings contain only
   category, rule ID, hashed file identity, severity, source range and—where
   useful—a hash of the package subject. Target paths must resolve inside the
   materialized snapshot.
6. Findings remain `unreviewed`. Scanner failures are `failed`; malformed JSON,
   report errors and invalid findings are `inconclusive`; preflight and
   containment failures are `blocked`.
7. Durable SQLite state, one-use grants and leases, Bubblewrap/seccomp, receipts,
    audit ordering and reopened-custody checks are inherited from the shared
    runner. Fixture tests do not replace real-tool qualification.

## CLI

```bash
.venv/bin/python -m factory.cli trivy \
  --target /absolute/repository/root \
  --revision FULL_COMMIT_ID \
  --owner repository-owner --operator local-operator \
  --authorization-ref local-authorization-record \
  --trivy-version DECLARED_VERSION \
  --trivy-sha256 sha256:EXPECTED_BINARY_DIGEST \
  --trivy-db /absolute/private/reviewed-trivy-cache \
  --runs-dir /absolute/private-run-parent
```

The default executable is `/usr/bin/trivy`. The cache/database input must already
exist and is copied into the run directory; no database update or registry access
is attempted. A per-run database hash is necessary custody metadata, not proof that
the database is complete, current, authentic or appropriate for production.

## Qualification boundary

The adapter tests cover vulnerability, misconfiguration and secret-shaped results;
raw-field minimization; error, path, severity and range rejection; child failure;
tool/database identity mismatch; explicit database requirements; exact cache copy;
nested cache directories and symlink rejection. A connected qualification still
must prove that repeated
canonical reports are deterministic, that repository suppression/configuration
cannot change policy, and that database-hash provenance and durable receipt/audit
custody remain intact.

The implementation handoff is recorded in
[`phase-one-trivy-verification.md`](phase-one-trivy-verification.md).
