# Phase 1 slice 1 — implementation verification

## Checkpoint — 2026-10-07

**PRIMARY QC PASS for the bounded Gitleaks slice on this host.** Independent
review and execution accepted this slice; this does not accept Phase 1 overall.
The accepted Phase 0 implementation core, schemas and existing tests remain
unchanged. Phase 0-related documentation has been updated to describe the Phase 1
integration and boundaries. The new factory workflow and CLI build above that
boundary. Changes are currently uncommitted.

Design and usage: [`phase-one-runner.md`](phase-one-runner.md).

## Delivered

- Local module and installed `defense-factory scan` CLI, with explicit repository,
  full commit, owner, operator, authorization reference and tool pin.
- Git object-ID verification and bounded committed-tree materialization, including
  SHA-1/SHA-256 repositories and nested UTF-8 paths. Working-tree changes and
  untracked files are excluded. Unsupported/unsafe inputs block the scan.
- Gitleaks adapter with trusted built-in-rule configuration, no repository-controlled
  suppression and no inherited scanner environment.
- In-sandbox wrapper that emits only rule IDs, hashed file IDs and line ranges.
  Raw matches, secret fields and child logs are excluded before durable capture.
- Fresh private run directories, production Bubblewrap/seccomp execution,
  one-use authority, SQLite custody, audit/receipt exports, reproducible reports
  and explicit blocked/failed/inconclusive results.

## Verification

### Primary QC decision

Rick's independent review and fresh qualification accepted **Phase 1 / Slice 1 —
Gitleaks runner**. The independent complete suite reported **158 passed in 13.39
seconds**. A fresh qualification independently exercised both the module and
installed CLI paths, committed-tree-only behavior, suppression resistance, source
preservation, sanitized custody, real Bubblewrap/seccomp execution, reopened
SQLite integrity, receipt/audit custody and provenance binding.

That fresh qualification found two synthetic findings in each execution. Both
reports remained `unreviewed` and were byte-identical with independent report hash:

```text
sha256:ed942c88620ce81b458ce40b3e6306984febe42ec7591d42e3ade5d65b46b044
```

Execution, session and receipt identities remained distinct between runs. The
deterministic report and non-fabricated execution identity are separate claims.
Semgrep, Trivy, offline input pinning and full Phase 1 qualification remain
outstanding; Phase 1 overall is **PENDING**.

**158 tests passed in 13.85 seconds**, with **zero failures, errors or skips**.
This includes the existing 122-test substrate suite plus 36 Phase 1 cases.

Phase 1 checks cover committed vs dirty/untracked inputs, archive-attribute
independence, SHA-1/SHA-256 object parsing, commit/tree/blob corruption, replacement
objects, filesystem-monitor/configuration injection, scope/root/path validation,
symlinks/submodules, reserved/control-character paths, size limits, bad tool pins,
invalid timeouts, source/run separation, missing authority, scanner suppression,
secret minimization, reproducibility and durable receipt/audit verification.

Controlled wrapper fixtures separately exercise real supervised failure,
malformed/partial output and timeout handling. A rejected launcher creates no
scanner report or receipt and records a blocked session. Those controlled-wrapper
cases verify orchestration semantics, not Gitleaks accuracy.

### Connected CLI exercises

Two separate executions used the module CLI and installed console command against
the same authorized synthetic commit:
`107e150c690aae1a776e8b076ef1cb8bf877cd52`.

Both observed **two synthetic findings**, scanner exit **0**, runtime seccomp mode
**2**, completed execution custody and `unreviewed` evidence. Both produced
byte-identical `report.json` with SHA-256:

```text
a0e4976e4e180670e4ccf7ef9bd8b7d5369f2fc3620ad14fa6d997a180d59036
```

The driver checked source working-tree preservation, exclusion of dirty/untracked
inputs, resistance to repository suppression, absence of the synthetic secret from
scanner exports and the database, input/authority provenance hashes, SQLite integrity
after reopen, receipt/audit verification and exit-before-artifact ordering. Each run
retained distinct process/session/receipt identities; those are not reproducible
report fields.

## Environment and retained evidence

- Python **3.14.7**, kernel **7.2.5-3-omarchy**, Bubblewrap **0.12.0**.
- Installed Arch package: **gitleaks 8.30.1-1**.
- Gitleaks reports `version is set by build process`, so the CLI version label is
  explicitly operator-declared package metadata, not an observed upstream version.
- Gitleaks binary pin:
  `sha256:ef931a755d99f66e78923685cde6b475e16f2eda0e044ede2f396421d1984ef3`.
- Project-local `.venv`; editable installation and `pip check` passed.

Private, Git-ignored evidence is retained under
`runs/phase1-slice1-qualification/`:

- `full-suite-final.xml`: final complete suite;
- `qualify.py`, `connected-summary-final.json`: connected driver and checks;
- `target-final/`: deliberately dirty synthetic source repository;
- `executions-final/scan-*/`: both complete run directories and custody databases;
- `verify.py`, `verification-summary.json`, `SHA256SUMS`: evidence/source identity
  checks and checksum index.

Earlier exploratory qualification outputs are also preserved; the `*-final`
artifacts identify this checkpoint. The connected driver uses fixed fresh paths:
rerun from a fresh evidence directory rather than overwriting preserved runs.

From the project root, final execution commands were:

```bash
env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q -ra --junitxml=runs/phase1-slice1-qualification/full-suite-final.xml
env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 .venv/bin/python runs/phase1-slice1-qualification/qualify.py
```

## Next gate

Semgrep primary QC, Trivy, broader scanner coverage, reviewed offline
rules/database inputs and complete Phase 1 qualification remain pending. This slice scans
committed directory contents, not Git history. It does not prove scanner accuracy,
repository security, human verification, automatic recovery or public-distribution
readiness. Retention is metadata; authorized snapshot inputs remain private and can
contain secrets. Phase 0's local-custody, runtime and resource-limit boundaries
continue to apply.
