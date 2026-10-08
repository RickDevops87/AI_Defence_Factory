# Phase 1 slice 3 — Trivy implementation and smoke verification

**Scope disposition:** the original implementation-only handoff is superseded by
fresh real-binary smoke evidence. Full connected qualification and independent
production promotion remain pending; smoke evidence does not pass either gate.

## Status — 2026-10-07

**REAL BOUNDED RUN PASS; full qualification pending.** The real `/usr/bin/trivy`
0.73.0 binary and complete offline database executed through the current
Bubblewrap/seccomp production path. This is a separately bounded Trivy adapter
slice. Gitleaks Slice 1 remains PRIMARY QC PASS. Semgrep has a real bounded run
pass with full qualification pending. Phase 1 overall is PENDING.

The accepted Phase 0 implementation core, schemas and existing tests remain
unchanged; related documentation and factory-layer code have evolved.

## Delivered

- `factory/trivy.py`: explicit offline cache/database input, bounded recursive
  custody copy, canonical database hash, pinned binary manifest and fixed Trivy
  invocation.
- Shared scanner-module runner support and `factory.cli trivy`.
- Sanitized result boundary for vulnerability, misconfiguration and secret-shaped
  findings. Raw titles, descriptions, messages, matches, URLs and diagnostics are
  excluded from durable scanner output.
- No registry/database update, network access, autofix or repository-controlled
  ignore policy is accepted by the adapter contract.

## Verification completed

The Trivy-specific suite reports **11 passed**, including normalization of all
three result families, raw-field redaction, report/error handling, unsafe path and
severity/range rejection, child-failure handling, tool/database identity mismatch,
required database pinning, exact cache copy and symlink rejection.

The earlier full regression was **175 passed, 0 failures, 0 errors and 0 skips**;
the current Trivy slice adds eleven focused tests. The current full regression
reports **186 passed, 0 failures, 0 errors and 0 skips**.

The fresh bounded smoke produced two identical seven-finding reports and one clean
zero-finding report, all with status `unreviewed`. Report hashes were stable while
execution/session/receipt identities differed. Each successful run recorded
`seccomp_mode: 2`, enforced network isolation, production execution receipts,
valid receipt/audit chains and SQLite `PRAGMA integrity_check = ok`.

## Qualification limits

The host now has `/usr/bin/trivy` 0.73.0. A real offline integration smoke used
the complete official schema-v2 database and the current production path. The
finding fixture returned seven sanitized findings and the clean fixture returned
zero findings. This is an integration smoke result, not independent primary QC or
full Trivy qualification.

The complete official schema-v2 database was downloaded from a digest-pinned
`aquasecurity/trivy-db` artifact and is retained as a broader defense-platform
input at `runs/trivy-db-input-20261007/`. The adapter now accepts the whole
database, streams inventory/hash/copy operations, and handles the legitimate
nested `cache/db/` directory under a revised 2 GiB input bound. Semgrep connected
qualification and complete Phase 1 qualification remain pending.

Smoke evidence was retained outside the repository under
`/tmp/omnirush/phase1-trivy-1r2hb807/` and
`/tmp/omnirush/phase1-clean-eeen235m/`; it is not an acceptance archive.

## QC request

For independent QC, provide an authorized Trivy executable and reviewed local
offline cache/database, record their hashes, then verify:

1. known-safe, vulnerability, misconfiguration and secret fixtures produce
   expected sanitized `unreviewed` reports;
2. repeated reports are byte-identical while execution identities differ;
3. repository ignore/configuration files and update paths cannot change policy;
4. raw Trivy descriptions, source snippets, secret matches and diagnostics do not
   enter run exports or SQLite custody;
5. real Bubblewrap/seccomp, reopened SQLite, receipt/audit binding and database
   hash provenance verify together.

Connected qualification remains pending until the adversarial, failure/recovery,
resource/cleanup and independent-review gates pass for the exact binary, database,
host assumptions and declared scanner lane. The current status is not production
qualified.
