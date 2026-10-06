# Forge Defense Factory

An isolated, human-reviewed security workflow for repositories and services
that we own or are explicitly authorized to assess.

## Local development environment

Create a project-local virtual environment and install the project in editable
mode so the top-level `core` package resolves regardless of the working
directory:

```bash
cd /home/forge/defense_factory
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[test]"
python -m pytest -q
```

Running `python tests/test_evidence.py` directly is not the supported test
invocation. Use `python -m pytest` from the project root or install the project
editable as shown above.

This is an MVP inspired by OpenAI's Defense Factory concept. It starts with
local, reproducible scans and evidence-backed patch proposals. It does not
give an agent unrestricted access to the host, credentials, production, or
other repositories.

## Initial workflow

1. Select one authorized repository.
2. Run scanners in an isolated environment.
3. Normalize and deduplicate findings.
4. Have an agent explain and triage findings using only mounted repository
   context and scanner output.
5. Reproduce a finding in a disposable test environment when possible.
6. Prepare a patch on a separate branch.
7. Run tests and scans again.
8. Require human review before merge, deployment, or issue-tracker changes.

## Safety boundary

The first implementation is local-only and read-mostly. No production
credentials, network-wide scanning, autonomous exploitation, automatic merge,
or automatic deployment is part of the MVP.

See [`docs/security-boundaries.md`](docs/security-boundaries.md) and
[`docs/mvp.md`](docs/mvp.md).

The factory follows the human-AI verification doctrine in
[`docs/verification-doctrine.md`](docs/verification-doctrine.md). Agent
agreement is supporting evidence; consequential findings require a separate
human-led verification path.

The planned open-source, Pro, and Enterprise boundary is documented in
[`docs/product-tiers.md`](docs/product-tiers.md).

The completed investigation comparison is documented in
[`docs/investigation-results.md`](docs/investigation-results.md). Implementation
remains evidence-gated until the comparison decisions are accepted.

Phase 0 design and control-substrate implementation has begun with the canonical contracts in
[`docs/schema-catalog.md`](docs/schema-catalog.md) and the fail-closed lifecycle
in [`docs/state-machine.md`](docs/state-machine.md).
Evidence/artifact custody is bound to the audit chain; see
[`docs/evidence-lineage.md`](docs/evidence-lineage.md).
The first deterministic scanner execution boundary is documented in
[`docs/deterministic-scanner.md`](docs/deterministic-scanner.md).
Its tamper-evident execution claim is documented in
[`docs/execution-receipts.md`](docs/execution-receipts.md).
The durable Phase 0 control plane and containment proof are documented in
[`docs/phase-zero-persistence.md`](docs/phase-zero-persistence.md) and
[`docs/isolation-proof.md`](docs/isolation-proof.md).
Crash/restart and interrupted-execution handling is documented in
[`docs/recovery.md`](docs/recovery.md).
Production process ownership and fail-closed restart inspection are documented
in [`docs/supervisor-reconciliation.md`](docs/supervisor-reconciliation.md).

The orchestration layer will follow a Claude-harness-style structure: a
supervisor starts bounded sessions, skills describe repeatable workflows,
tools are explicitly allowlisted, and every run produces inspectable state and
audit events. See [`docs/harness.md`](docs/harness.md).
