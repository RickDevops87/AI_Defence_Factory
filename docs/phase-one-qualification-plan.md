# Historical three-scanner runtime evidence-closure plan

## Status — 2026-10-07

**Scope update:** the user requested a target-grounded AI assessment approach.
This scanner-only sequence is preserved but superseded as the active critical
path. Trivy integration is deferred pending scope review. The original gates
were not completed or passed by this scope change. Current direction and proposed
replacement gates are in [`ai-assessment-direction.md`](ai-assessment-direction.md).

At the original checkpoint, the 179-test result was regression evidence only,
not acceptance evidence. The original three-scanner gate would require the
runtime steps below. Phase 1 remains **PENDING** under the revised direction;
Rick + Primary review the replacement contract and retain acceptance/commit
decisions. No additional scanner implementation is authorized by this document.

## Ordered gates

### Gate 1 — Semgrep connected qualification

Inputs:

- exact Semgrep executable and observed version/package identity;
- executable SHA-256 recorded in the manifest;
- reviewed local rules fixture or bundle, exact bytes and SHA-256;
- known-safe and known-finding repository fixtures;
- fresh owner-only run parent outside each target.

Required observations:

1. Real Semgrep runs through Bubblewrap, sealed seccomp and the durable supervisor.
2. Safe and finding fixtures produce the expected normalized `unreviewed` reports.
3. Repeated reports are byte-identical while execution/session/receipt identities
   differ.
4. Target configuration, ignore behavior, autofix, metrics, version checks and
   network attempts cannot change scanner policy.
5. Raw messages, snippets, metavariables and diagnostics are absent from the
   wrapper output, report, exports and SQLite custody.
6. Rules hash is present and consistent in manifest, inputs, provenance, receipt
   context and reopened control-plane records.

### Gate 2 — Trivy connected qualification

Inputs:

- exact Trivy executable and observed version/package identity;
- executable SHA-256 recorded in the manifest;
- reviewed local offline cache/database, exact recursive inventory and SHA-256;
- known-safe, vulnerability, misconfiguration and secret fixtures;
- fresh owner-only run parent outside each target.

Required observations:

1. Real Trivy runs through Bubblewrap, sealed seccomp and the durable supervisor.
2. Safe and finding fixtures produce the expected normalized `unreviewed` reports.
3. Repeated reports are byte-identical while execution/session/receipt identities
   differ.
4. Database update, registry access, repository ignore/configuration and other
   suppression paths cannot change scanner policy.
5. Raw descriptions, titles, messages, URLs, source snippets, secret matches and
   diagnostics are absent from wrapper output, reports, exports and SQLite.
6. Recursive database hash is consistent in manifest, inputs, provenance, receipt
   context and reopened control-plane records.

### Gate 3 — same-state Gitleaks reconfirmation

Run the accepted Gitleaks qualification against the same current checkout, runner,
Bubblewrap/seccomp prerequisites and qualification environment used for Gates 1
and 2. Confirm:

- known-safe and known-finding behavior;
- deterministic canonical reports;
- suppression resistance and redaction boundary;
- reopened SQLite, receipt/audit ordering and provenance/input hashes;
- no regression from the shared runner refactor.

The historical Gitleaks Slice 1 evidence remains preserved. This gate creates the
current-state evidence needed for the combined Phase 1 package.

### Gate 4 — complete Phase 1 qualification

Execute all three scanners through the current CLI and production runner with
fresh databases and fresh run directories. The qualification package must cover:

- deterministic report bytes and distinct execution identities;
- committed-tree-only input and source working-tree preservation;
- exact tool, wrapper, rules/database and input hashes;
- containment, private network namespace, capability drop and runtime seccomp;
- suppression resistance and redacted logs/results;
- provenance, operator authority, grant/lease custody and input lineage;
- SQLite integrity after close/reopen;
- receipt hashes, audit-chain tips, event ordering and artifact binding;
- clean, finding-bearing, malformed, partial-output, scanner-failure and timeout
  semantics;
- interrupted/recovery behavior where exercised;
- Phase 0 regression and unchanged accepted core/schema/existing-test substrate.

Any missing prerequisite, ambiguous observation, unexpected report field or
unverified claim blocks the corresponding gate. No scanner result becomes
`confirmed`, `fixed` or `human_verified` through this process.

### Gate 5 — human decision

After the complete evidence package is preserved and independently inspectable:

1. Rick reviews the implementation and runtime evidence.
2. Primary independently executes the acceptance gates.
3. Rick and Primary decide whether Phase 1 is accepted.
4. Only then is a commit decision made.

The qualification driver must not create an acceptance commit or silently promote
scanner evidence. Evidence is authority.

## Prerequisites at the original plan checkpoint

Both binaries were absent when this plan was authored. Later acquisition supplied
real binaries and an official Trivy vulnerability database, but did not establish
successful connected qualification. Semgrep qualification exposed a CA trust-anchor
filesystem omission; the separately requested narrow mount repair awaits independent
real-tool qualification. The downloaded Trivy cache exceeds the current adapter's
size bound. Its integration is now deferred by scope review, rather than promoted
to a successful qualification. These facts do not authorize further acquisition.

## Evidence package layout

Use a fresh owner-only directory outside the repository, for example:

```text
phase1-qualification-<identifier>/
  environment.json
  prerequisites.json
  semgrep/
  trivy/
  gitleaks/
  combined-summary.json
  full-suite.xml
  SHA256SUMS
```

Keep target fixtures and run databases private. The package records observed facts,
not only pass/fail summaries. Historical Slice 1 evidence remains separate and is
not overwritten by current-state qualification.
