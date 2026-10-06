# MVP plan

## Phase 1: local scanning

Use Semgrep, Gitleaks, and Trivy where applicable. Store raw reports under a
run-specific directory and preserve tool versions and command arguments.

## Phase 2: findings store

Normalize findings into SQLite with fields for fingerprint, source tool,
severity, repository, file/line, evidence, status, and review history. A
finding is not considered confirmed solely because a scanner reported it.

## Phase 3: controlled agent review

The agent receives the finding, relevant source excerpts, repository
instructions, and scanner evidence. It may propose a test or patch, but the
operator decides whether to run networked or state-changing actions.

## Phase 4: verification

Run the existing test suite, the relevant scanner, and a focused regression
test. Record results as evidence attached to the finding. Keep deployment
verification as a later, separately approved integration.
