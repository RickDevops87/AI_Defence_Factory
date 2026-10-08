# Phase 1 slice 2 — Semgrep implementation handoff

## Status — 2026-10-07

**IMPLEMENTATION QC PASS; connected qualification pending.** Independent review
accepted the bounded implementation, but no real Semgrep binary has executed on
this host. This is a reviewable Semgrep adapter slice, not Phase 1 overall
acceptance. Gitleaks Slice 1 remains PRIMARY QC PASS. The accepted Phase 0
implementation core, schemas and existing tests remain unchanged; related
documentation has evolved.

## Delivered

- `factory/semgrep.py`: pinned executable/rules manifest, exact rules copy,
  fixed offline invocation and sanitized Semgrep JSON wrapper.
- Shared `factory/runner.py` scanner-module boundary, preserving the Gitleaks
  authority, custody and production supervisor path.
- `factory.cli semgrep` command with explicit tool version, binary hash, rules
  path, repository authority and run-parent requirements.
- No Semgrep installation, repository-controlled config, ignore file, autofix,
  metrics, version-check network access or raw result/message forwarding is
  accepted by the adapter contract.

## Verification completed

The Semgrep-specific suite reports **11 passed**, including:

- valid Semgrep-shaped finding normalization;
- allowlisted rule ID, range, path and severity validation;
- rejection of Semgrep report errors, unsafe paths, bad lines and unknown severity;
- child failure and stderr redaction;
- tool and rules identity mismatch;
- required offline rules and binary pinning;
- private rules-file permissions and exact policy copy.

The combined bounded scanner suites report **47 passed** (11 Semgrep cases plus
the 36 Gitleaks Phase 1 cases). The complete repository regression now reports
**169 passed, 0 failures, 0 errors and 0 skips**. The preserved Gitleaks
qualification evidence remains independently checksum-verified; no connected
Semgrep evidence is claimed.

Primary QC independently reconfirmed **169/169**, **11/11 Semgrep-specific** and
**36/36 Gitleaks Slice 1** tests, along with `pip check`, `git diff --check` and
both Semgrep CLI help paths. The absence of Semgrep on the host was confirmed;
connected qualification was intentionally not fabricated.

## Qualification limits

The implementation host has no `/usr/bin/semgrep`, so no connected Semgrep scan is
claimed here. The controlled child fixtures prove the adapter boundary, not Semgrep
rule accuracy, package identity, runtime compatibility or a reviewed ruleset.
The rules path is pinned per run, but the project does not yet ship or qualify a
curated offline Semgrep rules bundle. Trivy and complete Phase 1 qualification are
still pending.

Regression command:

```bash
env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q -ra
```

## QC request

For independent QC, install or provide an authorized Semgrep executable and a
reviewed local rules file, record their hashes, run the CLI and verify:

1. a known safe fixture and a known finding fixture produce expected sanitized,
   `unreviewed` reports;
2. repeated reports are byte-identical while execution identities differ;
3. target config/ignore/autofix/network behavior cannot change policy;
4. raw messages, source snippets, metavariables and diagnostics do not enter run
   exports or SQLite custody;
5. Bubblewrap/seccomp, reopened SQLite, receipt/audit binding and provenance
   rules-hash lineage verify as they did for Gitleaks Slice 1.

Connected qualification remains pending until a real Semgrep binary and reviewed
offline rules fixture execute through the production path.
